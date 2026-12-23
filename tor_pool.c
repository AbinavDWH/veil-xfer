/*
 * Veil-Xfer — Encrypted File Sharing over Tor
 * Copyright (C) 2026  Abinav
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "tor_pool.h"
#include "gui_helpers.h"
#include "util.h"

#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static TorPool pool = {0};

/* T-21: serialises the whole pool lifecycle (start, stop, readers).
   pool.mutex only ever guarded pool.next.  Lock order: pool_life_mu
   before pool.mutex.  Nothing called with it held calls back into
   tor_pool (gui_post_log only queues an idle callback). */
static pthread_mutex_t pool_life_mu = PTHREAD_MUTEX_INITIALIZER;

/* Set by tor_pool_stop so that a bootstrap in progress (which holds
   pool_life_mu for up to TOR_POOL_TIMEOUT) gives up quickly. */
static int pool_abort = 0;

/* T-21: proxy URLs handed out to callers.  They live here, not in
   pool.entries[], and are never cleared, so a later pool restart
   (memset) cannot turn a pointer a running transfer still holds into
   an empty string, which would mean a direct connection. */
static char stable_proxy[TOR_POOL_MAX][40];
static pthread_once_t stable_once = PTHREAD_ONCE_INIT;

static void stable_proxy_init(void)
{
    for (int i = 0; i < TOR_POOL_MAX; i++)
        snprintf(stable_proxy[i], sizeof(stable_proxy[i]),
                 "socks5h://127.0.0.1:%d",
                 TOR_POOL_BASE_PORT + i);
}

static const char *stable_proxy_for(int port)
{
    if (port < TOR_POOL_BASE_PORT ||
        port >= TOR_POOL_BASE_PORT + TOR_POOL_MAX)
        return NULL;
    pthread_once(&stable_once, stable_proxy_init);
    return stable_proxy[port - TOR_POOL_BASE_PORT];
}

static int  tor_pool_ready_count_locked(void);
static void tor_pool_stop_locked(int log_target);

/* ────────────────────────────────────────────────────────────
   FIND TOR BINARY
   ──────────────────────────────────────────────────────────── */

static int find_tor_bin(char *out, size_t sz)
{
    const char *paths[] = {
        "/usr/bin/tor",
        "/usr/sbin/tor",
        "/usr/local/bin/tor",
        "/snap/bin/tor",
        NULL
    };

    for (int i = 0; paths[i]; i++) {
        if (access(paths[i], X_OK) == 0) {
            strncpy(out, paths[i], sz - 1);
            out[sz - 1] = '\0';
            return 0;
        }
    }

    /* T-34: no PATH-dependent popen("which tor")
       fallback; only the fixed absolute paths above
       (as sub_tor.c already does). */
    return -1;
}

/* ────────────────────────────────────────────────────────────
   CHECK IF PORT IS ACCEPTING CONNECTIONS
   ──────────────────────────────────────────────────────────── */

static int port_open(int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    struct timeval tv = {2, 0};
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
               &tv, sizeof(tv));

    int ok = (connect(s, (struct sockaddr *)&addr,
                      sizeof(addr)) == 0);
    close(s);
    return ok;
}

/* ────────────────────────────────────────────────────────────
   VERIFY SOCKS5 HANDSHAKE
   Some ports accept TCP but aren't SOCKS5.
   ──────────────────────────────────────────────────────────── */

static int verify_socks5_port(int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO,
               &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
               &tv, sizeof(tv));

    if (connect(s, (struct sockaddr *)&addr,
                sizeof(addr)) != 0) {
        close(s);
        return 0;
    }

    /* SOCKS5 greeting: version=5, 1 method, no auth */
    unsigned char greeting[] = {0x05, 0x01, 0x00};
    if (send(s, greeting, 3, 0) != 3) {
        close(s);
        return 0;
    }

    unsigned char response[2] = {0};
    ssize_t n = recv(s, response, 2, 0);
    close(s);

    /* Valid SOCKS5 response: version=5 and the
       "no auth" method we offered (T-32: 0xFF =
       "no acceptable method" is not usable) */
    return (n == 2 && response[0] == 0x05 &&
            response[1] == 0x00);
}

/* ────────────────────────────────────────────────────────────
   START TOR POOL
   Launches N independent Tor SOCKS5 proxy instances.
   Each on its own port with own DataDirectory.
   ──────────────────────────────────────────────────────────── */

static int tor_pool_start_locked(int count, int log_target)
{
    /* Already running? Return existing count */
    if (pool.initialized && pool.count > 0) {
        int ready = tor_pool_ready_count_locked();
        if (ready > 0) {
            gui_post_log(log_target,
                "Tor pool already running: "
                "%d/%d ready",
                ready, pool.count);
            return ready;
        }
    }

    if (count <= 0) count = 8;
    if (count > TOR_POOL_MAX)
        count = TOR_POOL_MAX;

    char tor_bin[512];
    if (find_tor_bin(tor_bin, sizeof(tor_bin)) != 0) {
        gui_post_log(log_target,
            "Tor binary not found — "
            "cannot create proxy pool");
        gui_post_log(log_target,
            "  sudo apt install tor");
        return 0;
    }

    /* T-21: never discard live children: reap/kill whatever a
       previous (e.g. timed-out, 0-ready) pool still owns. */
    if (pool.initialized || pool.count > 0)
        tor_pool_stop_locked(log_target);

    memset(&pool, 0, sizeof(pool));
    pthread_mutex_init(&pool.mutex, NULL);

    gui_post_log(log_target,
        "═══════════════════════════════════");
    gui_post_log(log_target,
        "Starting Tor proxy pool: "
        "%d instances", count);
    gui_post_log(log_target,
        "Ports: %d–%d",
        TOR_POOL_BASE_PORT,
        TOR_POOL_BASE_PORT + count - 1);
    gui_post_log(log_target,
        "═══════════════════════════════════");

    int launched = 0;

    for (int i = 0; i < count; i++) {
        if (pool.count >= TOR_POOL_MAX)
            break;
        int sport = TOR_POOL_BASE_PORT + i;
        TorPoolEntry *e = &pool.entries[pool.count];

        /* Check if port already in use.
           T-32 (interim): never adopt a listener
           we did not start (pid <= 0).  Any local
           user can bind 9060+ and speak SOCKS5;
           adopting it would hand them the onion
           address, file id and password. */
        if (port_open(sport)) {
            gui_post_log(log_target,
                "  Pool[%d] port %d in use by "
                "another process, skipping",
                i, sport);
            continue;
        }

        /* Create DataDirectory */
        char ddir[512];
        snprintf(ddir, sizeof(ddir),
                 "tor_data/pool_%d", i);
        mkdir_p(ddir, 0700);

        /* Write minimal torrc */
        char torrc_path[600];
        snprintf(torrc_path, sizeof(torrc_path),
                 "%s/torrc", ddir);

        FILE *fp = NULL;
        int tfd = open(torrc_path,
                       O_WRONLY | O_CREAT | O_TRUNC |
                       O_NOFOLLOW | O_CLOEXEC, 0600);
        if (tfd >= 0) {
            if (fchmod(tfd, 0600) != 0 ||
                !(fp = fdopen(tfd, "w")))
                close(tfd);
        }
        if (!fp) {
            gui_post_log(log_target,
                "  Pool[%d] cannot create torrc",
                i);
            continue;
        }

        fprintf(fp,
            "# Tor pool instance %d\n"
            "SocksPort %d\n"
            "DataDirectory %s\n"
            "Log notice file %s/tor.log\n"
            "AvoidDiskWrites 1\n"
            "SafeSocks 0\n",
            i, sport, ddir, ddir);

        fclose(fp);

        /* T-51: everything the child needs is built
           before fork(): only async-signal-safe calls
           run in the child of this threaded process */
        char logpath[600];
        snprintf(logpath, sizeof(logpath),
                 "%s/stdout.log", ddir);
        char *const targv[] = {
            "tor", "-f", torrc_path, NULL
        };

        /* Fork and exec Tor */
        pid_t pid = fork();

        if (pid < 0) {
            gui_post_log(log_target,
                "  Pool[%d] fork failed", i);
            continue;
        }

        if (pid == 0) {
            /* Child process */

            /* stdin from /dev/null */
            int nfd = open("/dev/null", O_RDONLY);
            if (nfd >= 0) {
                dup2(nfd, STDIN_FILENO);
                if (nfd > STDERR_FILENO)
                    close(nfd);
            }

            /* Redirect stdout/stderr */
            int fd = open(logpath,
                O_WRONLY | O_CREAT | O_TRUNC |
                O_NOFOLLOW | O_CLOEXEC,
                0600);
            if (fd >= 0) {
                (void)fchmod(fd, 0600);
                dup2(fd, STDOUT_FILENO);
                dup2(fd, STDERR_FILENO);
                if (fd > STDERR_FILENO)
                    close(fd);
            }

            /* Close ALL inherited FDs (not just
               < 1024); loop only if close_range
               is unavailable */
            if (close_range(3, ~0U, 0) != 0) {
                for (int f = 3; f < 65536; f++)
                    close(f);
            }

            execv(tor_bin, targv);

            _exit(127);
        }

        /* Parent */
        e->pid = pid;
        e->socks_port = sport;
        snprintf(e->proxy, sizeof(e->proxy),
            "socks5h://127.0.0.1:%d", sport);
        strncpy(e->data_dir, ddir,
                sizeof(e->data_dir) - 1);
        e->ready = 0;
        pool.count++;
        launched++;

        gui_post_log(log_target,
            "  Pool[%d] launched (PID %d, "
            "port %d)",
            i, pid, sport);
    }

    if (launched == 0) {
        gui_post_log(log_target,
            "No Tor pool instances launched");
        return 0;
    }

    /* ── Wait for bootstrap ────────────────────────── */

    gui_post_log(log_target,
        "Waiting for %d Tor instances to "
        "bootstrap (timeout %ds)...",
        launched, TOR_POOL_TIMEOUT);

    time_t start = time(NULL);
    int last_ready = 0;

    while (time(NULL) - start < TOR_POOL_TIMEOUT) {
        int ready = 0;

        if (__atomic_load_n(&pool_abort, __ATOMIC_ACQUIRE))
            break;

        for (int i = 0; i < pool.count; i++) {
            TorPoolEntry *e = &pool.entries[i];

            if (e->ready) {
                /* T-51: our tor died after it was
                   ready -> its port is no longer ours */
                if (e->pid > 0 &&
                    waitpid(e->pid, NULL, WNOHANG) > 0) {
                    e->ready = 0;
                    e->pid = 0;
                    continue;
                }
                ready++;
                continue;
            }

            /* Check if process died */
            if (e->pid > 0) {
                int status;
                pid_t r = waitpid(e->pid, &status,
                                  WNOHANG);
                if (r > 0) {
                    gui_post_log(log_target,
                        "  Pool[%d] Tor exited "
                        "(status %d)",
                        i, status);
                    e->pid = 0;
                    continue;
                }
            }

            /* T-32 (interim): only our own, still
               running tor may become ready; after
               it exits, whatever listens on the
               port now is not ours */
            if (e->pid <= 0)
                continue;

            /* Check if SOCKS5 port is ready */
            if (verify_socks5_port(e->socks_port)) {
                e->ready = 1;
                ready++;
                gui_post_log(log_target,
                    "  \xE2\x9C\x93 Pool[%d] "
                    "READY (port %d)",
                    i, e->socks_port);
            }
        }

        /* Progress update */
        if (ready > last_ready) {
            gui_post_log(log_target,
                "  Bootstrap: %d/%d ready",
                ready, pool.count);
            last_ready = ready;
        }

        /* All ready */
        if (ready >= pool.count)
            break;

        /* Have at least half and waited 60s */
        int elapsed = (int)(time(NULL) - start);
        if (ready > 0 &&
            ready >= pool.count / 2 &&
            elapsed > 60) {
            gui_post_log(log_target,
                "  Using %d/%d (timeout "
                "approaching)",
                ready, pool.count);
            break;
        }

        /* At least 1 and waited 45s */
        if (ready > 0 && elapsed > 45) {
            gui_post_log(log_target,
                "  Using %d/%d available",
                ready, pool.count);
            break;
        }

        usleep(500000);  /* 0.5s */
    }

    pool.initialized = 1;

    int final_ready = tor_pool_ready_count_locked();

    gui_post_log(log_target,
        "═══════════════════════════════════");
    gui_post_log(log_target,
        "Tor pool: %d/%d circuits ready",
        final_ready, pool.count);

    if (final_ready > 0) {
        gui_post_log(log_target,
            "Each circuit = independent "
            "Tor path");
        gui_post_log(log_target,
            "Parallel bandwidth: ~%d× single",
            final_ready);
    }
    gui_post_log(log_target,
        "═══════════════════════════════════");

    return final_ready;
}

int tor_pool_start(int count, int log_target)
{
    pthread_mutex_lock(&pool_life_mu);
    int r = tor_pool_start_locked(count, log_target);
    pthread_mutex_unlock(&pool_life_mu);
    return r;
}

/* ────────────────────────────────────────────────────────────
   GET PROXY BY INDEX
   ──────────────────────────────────────────────────────────── */

static const char *tor_pool_get_proxy_locked(int index)
{
    if (!pool.initialized) return NULL;

    /* Find the index'th ready proxy */
    int found = 0;
    for (int i = 0; i < pool.count; i++) {
        if (pool.entries[i].ready) {
            if (found == index)
                return stable_proxy_for(
                    pool.entries[i].socks_port);
            found++;
        }
    }

    return NULL;
}

const char *tor_pool_get_proxy(int index)
{
    pthread_mutex_lock(&pool_life_mu);
    const char *p = tor_pool_get_proxy_locked(index);
    pthread_mutex_unlock(&pool_life_mu);
    return p;
}

/* ────────────────────────────────────────────────────────────
   ROUND-ROBIN NEXT PROXY
   ──────────────────────────────────────────────────────────── */

const char *tor_pool_next_proxy(void)
{
    pthread_mutex_lock(&pool_life_mu);
    if (!pool.initialized) {
        pthread_mutex_unlock(&pool_life_mu);
        return NULL;
    }

    int ready = tor_pool_ready_count_locked();
    if (ready == 0) {
        pthread_mutex_unlock(&pool_life_mu);
        return NULL;
    }

    pthread_mutex_lock(&pool.mutex);
    int idx = pool.next % ready;
    pool.next++;
    pthread_mutex_unlock(&pool.mutex);

    const char *p = tor_pool_get_proxy_locked(idx);
    pthread_mutex_unlock(&pool_life_mu);
    return p;
}

/* ────────────────────────────────────────────────────────────
   READY COUNT
   ──────────────────────────────────────────────────────────── */

static int tor_pool_ready_count_locked(void)
{
    int count = 0;
    for (int i = 0; i < pool.count; i++) {
        if (pool.entries[i].ready)
            count++;
    }
    return count;
}

int tor_pool_ready_count(void)
{
    pthread_mutex_lock(&pool_life_mu);
    int count = tor_pool_ready_count_locked();
    pthread_mutex_unlock(&pool_life_mu);
    return count;
}

/* ────────────────────────────────────────────────────────────
   BUILD ARRAY OF ALL READY PROXY STRINGS
   Returns number of proxies written to out[]
   The strings are static and never freed or cleared (T-21), so
   callers may keep the pointers across a pool restart.
   ──────────────────────────────────────────────────────────── */

int tor_pool_get_all_proxies(const char **out,
                             int max_out)
{
    pthread_mutex_lock(&pool_life_mu);
    int n = 0;
    for (int i = 0; i < pool.count && n < max_out;
         i++) {
        TorPoolEntry *e = &pool.entries[i];
        /* T-51: drop entries whose tor has exited */
        if (e->ready && e->pid > 0 &&
            waitpid(e->pid, NULL, WNOHANG) > 0) {
            e->ready = 0;
            e->pid = 0;
        }
        if (pool.entries[i].ready) {
            const char *p = stable_proxy_for(
                pool.entries[i].socks_port);
            if (p)
                out[n++] = p;
        }
    }
    pthread_mutex_unlock(&pool_life_mu);
    return n;
}

/* ────────────────────────────────────────────────────────────
   STOP ALL TOR POOL INSTANCES
   ──────────────────────────────────────────────────────────── */

static void tor_pool_stop_locked(int log_target)
{
    if (!pool.initialized && pool.count == 0) return;

    gui_post_log(log_target,
        "Stopping Tor pool (%d instances)...",
        pool.count);

    /* SIGTERM all */
    for (int i = 0; i < pool.count; i++) {
        if (pool.entries[i].pid > 0) {
            kill(pool.entries[i].pid, SIGTERM);
        }
    }

    /* Wait 5 seconds */
    for (int w = 0; w < 10; w++) {
        int alive = 0;
        for (int i = 0; i < pool.count; i++) {
            if (pool.entries[i].pid > 0) {
                int status;
                pid_t r = waitpid(
                    pool.entries[i].pid,
                    &status, WNOHANG);
                if (r > 0) {
                    pool.entries[i].pid = 0;
                } else {
                    alive++;
                }
            }
        }
        if (alive == 0) break;
        usleep(500000);
    }

    /* Force kill any remaining */
    for (int i = 0; i < pool.count; i++) {
        if (pool.entries[i].pid > 0) {
            kill(pool.entries[i].pid, SIGKILL);
            waitpid(pool.entries[i].pid, NULL, 0);
            gui_post_log(log_target,
                "  Force-killed pool[%d] "
                "(PID %d)",
                i, pool.entries[i].pid);
        }
    }

    memset(&pool, 0, sizeof(pool));

    gui_post_log(log_target,
        "Tor pool stopped");
}

void tor_pool_stop(int log_target)
{
    /* Make a bootstrap in progress give up, then wait for it. */
    __atomic_store_n(&pool_abort, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&pool_life_mu);
    tor_pool_stop_locked(log_target);
    __atomic_store_n(&pool_abort, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&pool_life_mu);
}
