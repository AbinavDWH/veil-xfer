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

#include "sub_tor.h"
#include "onion.h"
#include "gui_helpers.h"
#include "util.h"

#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>

#define SUB_TOR_TIMEOUT  180

/* ────────────────────────────────────────────────────────────
   FIND TOR BINARY
   ──────────────────────────────────────────────────────────── */

static int find_tor(char *out, size_t sz)
{
    const char *p[] = {
        "/usr/bin/tor", "/usr/sbin/tor",
        "/usr/local/bin/tor", "/snap/bin/tor",
        NULL
    };

    for (int i = 0; p[i]; i++) {
        if (access(p[i], X_OK) == 0) {
            strncpy(out, p[i], sz - 1);
            out[sz - 1] = '\0';
            return 0;
        }
    }
    return -1;
}

/* ────────────────────────────────────────────────────────────
   CLEAN DATA DIRECTORY

   Remove old logs and half-written cache files only.
   Keep the hs/hostname and hs keys so the
   .onion address is reused across restarts.

   SECURITY: never delete the tor state file
   (persistent entry guards: rotating guards on every
   launch defeats Tor's guard-discovery defence for
   onion services), the lock file (tor's single-
   instance protection; tor detects a stale lock
   itself via fcntl) or the DataDirectory keys/
   contents.
   ──────────────────────────────────────────────────────────── */

static void clean_tor_datadir(const char *ddir,
                              int log_target)
{
    (void)log_target;

    /* Files that are safe to remove before relaunch */
    const char *stale_files[] = {
        "tor.log",
        "stdout.log",
        "cached-descriptors.new",
        "cached-microdescs.new",
        "unverified-consensus",
        "unverified-microdesc-consensus",
        NULL
    };

    for (int i = 0; stale_files[i]; i++) {
        char path[512];
        snprintf(path, sizeof(path),
                 "%s/%s", ddir, stale_files[i]);
        unlink(path);  /* ignore errors */
    }
}

/* ────────────────────────────────────────────────────────────
   FIX HS DIRECTORY PERMISSIONS

   Tor REQUIRES HiddenServiceDir to be mode 0700.
   If it's anything else, Tor exits immediately
   with code 1.
   ──────────────────────────────────────────────────────────── */

static void fix_hs_permissions(const char *hsdir)
{
    chmod(hsdir, 0700);

    /* Also fix files inside */
    DIR *d = opendir(hsdir);
    if (!d) return;

    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof(path),
                 "%s/%s", hsdir, e->d_name);
        chmod(path, 0600);
    }
    closedir(d);
}

/* ────────────────────────────────────────────────────────────
   READ TOR LOG FOR ERROR DIAGNOSIS
   ──────────────────────────────────────────────────────────── */

static void dump_tor_errors(const char *ddir,
                            int sub_index,
                            int log_target)
{
    char log_path[512];
    snprintf(log_path, sizeof(log_path),
             "%s/tor.log", ddir);

    FILE *f = fopen(log_path, "r");
    if (!f) {
        /* Try stdout.log instead */
        snprintf(log_path, sizeof(log_path),
                 "%s/stdout.log", ddir);
        f = fopen(log_path, "r");
    }
    if (!f) {
        gui_post_log(log_target,
            "  Sub[%d] no log file found",
            sub_index);
        return;
    }

    char line[1024];
    int printed = 0;

    while (fgets(line, sizeof(line), f) &&
           printed < 5) {
        /* Show error/warning lines */
        if (strstr(line, "[err]") ||
            strstr(line, "[warn]") ||
            strstr(line, "Permission denied") ||
            strstr(line, "Cannot") ||
            strstr(line, "Failed") ||
            strstr(line, "lock") ||
            strstr(line, "already running")) {

            /* Trim newline */
            size_t len = strlen(line);
            while (len > 0 &&
                   (line[len - 1] == '\n' ||
                    line[len - 1] == '\r'))
                line[--len] = '\0';

            gui_post_log(log_target,
                "  Sub[%d] LOG: %s",
                sub_index, line);
            printed++;
        }
    }

    fclose(f);

    if (printed == 0) {
        gui_post_log(log_target,
            "  Sub[%d] no error lines in log",
            sub_index);
    }
}

/* ────────────────────────────────────────────────────────────
   CHECK TOR LOG FOR HS DESCRIPTOR UPLOAD
   ──────────────────────────────────────────────────────────── */

static int check_hs_published(const char *ddir)
{
    char log_path[512];
    snprintf(log_path, sizeof(log_path),
             "%s/tor.log", ddir);

    FILE *f = fopen(log_path, "r");
    if (!f) return 0;

    char line[1024];
    int found = 0;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line,
                "Uploaded rendezvous "
                "descriptor") ||
            strstr(line,
                "Successfully uploaded") ||
            strstr(line,
                "upload rendezvous desc") ||
            strstr(line,
                "Descriptor uploaded") ||
            strstr(line,
                "hs_service_upload_desc")) {
            found = 1;
            break;
        }
    }

    fclose(f);
    return found;
}

/* ────────────────────────────────────────────────────────────
   CHECK TOR LOG FOR BOOTSTRAP COMPLETE
   ──────────────────────────────────────────────────────────── */

static int check_bootstrapped(const char *ddir)
{
    char log_path[512];
    snprintf(log_path, sizeof(log_path),
             "%s/tor.log", ddir);

    FILE *f = fopen(log_path, "r");
    if (!f) return 0;

    char line[1024];
    int found = 0;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "Bootstrapped 100%")) {
            found = 1;
            break;
        }
    }

    fclose(f);
    return found;
}

/* ────────────────────────────────────────────────────────────
   CHILD FD HYGIENE (between fork and exec)

   Only async-signal-safe calls: open/dup2/close/
   close_range. stdin from /dev/null, stdout+stderr to
   log_path (built by the parent), every other fd
   closed, including fds >= 1024 (T-51).
   ──────────────────────────────────────────────────────────── */

static void child_setup_fds(const char *log_path)
{
    int nfd = open("/dev/null", O_RDONLY);
    if (nfd >= 0) {
        dup2(nfd, STDIN_FILENO);
        if (nfd > STDERR_FILENO) close(nfd);
    }

    int fd = open(log_path,
                  O_WRONLY | O_CREAT | O_TRUNC |
                  O_NOFOLLOW, 0600);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO) close(fd);
    }

    if (close_range(3, ~0U, 0) != 0) {
        /* e.g. ENOSYS on old kernels */
        for (int i = 3; i < 1024; i++)
            close(i);
    }
}

/* ────────────────────────────────────────────────────────────
   START INDEPENDENT TOR FOR ONE SUB-SERVER
   ──────────────────────────────────────────────────────────── */

/* Stop generation (R6-a/b/c). sub_tor_stop_all bumps it
   under app.subserver_mutex; it is only read under that
   lock. A start or wait that began under an older
   generation must not launch, record or publish a Tor:
   a later start captures the new value, so Start after
   Stop works. */
static unsigned int stop_gen;

static unsigned int stop_gen_get(void)
{
    pthread_mutex_lock(&app.subserver_mutex);
    unsigned int g = stop_gen;
    pthread_mutex_unlock(&app.subserver_mutex);
    return g;
}

static int stop_gen_changed(unsigned int gen)
{
    return stop_gen_get() != gen;
}

/* Terminate and reap a child nobody else knows about
   (same SIGTERM → bounded waitpid → SIGKILL pattern as
   sub_tor_stop_one). */
static void reap_child(pid_t pid)
{
    kill(pid, SIGTERM);
    for (int i = 0; i < 20; i++) {
        pid_t r = waitpid(pid, NULL, WNOHANG);
        if (r > 0 || (r < 0 && errno == ECHILD))
            return;
        usleep(100000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

/* Undo the "starting" reservation (tor_pid == -1)
   taken by sub_tor_start on a failure path. */
static void release_slot(int sub_index)
{
    pthread_mutex_lock(&app.subserver_mutex);
    if (app.sub_servers &&
        sub_index >= 0 &&
        sub_index < app.num_sub_servers &&
        app.sub_servers[sub_index].tor_pid == -1)
        app.sub_servers[sub_index].tor_pid = 0;
    pthread_mutex_unlock(&app.subserver_mutex);
}

static int start_one(int sub_index, int log_target,
                     unsigned int gen);

int sub_tor_start(int sub_index, int log_target)
{
    return start_one(sub_index, log_target,
                     stop_gen_get());
}

/* gen: stop generation the caller's request belongs
   to; a sub_tor_stop_all since then cancels it. */
static int start_one(int sub_index, int log_target,
                     unsigned int gen)
{
    pthread_mutex_lock(&app.subserver_mutex);

    if (sub_index < 0 ||
        sub_index >= app.num_sub_servers) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return -1;
    }

    if (stop_gen != gen) {
        /* Stopped since this start was requested */
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return -1;
    }

    SubServer *ss = &app.sub_servers[sub_index];

    if (!ss->active) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        gui_post_log(log_target,
            "Sub[%d] not active, "
            "skipping Tor", sub_index);
        return -1;
    }

    /* Already running (>0) or being started by
       another thread (-1): do not launch twice. */
    if (ss->tor_pid != 0) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return 0;
    }

    /* Reserve the slot before dropping the lock
       (TOCTOU: two callers would both fork). Every
       failure path below must release_slot(). */
    ss->tor_pid = -1;
    int port = ss->port;
    ss = NULL;   /* array may be realloc'd after unlock */
    pthread_mutex_unlock(&app.subserver_mutex);

    char tor_bin[512];
    if (find_tor(tor_bin,
                 sizeof(tor_bin)) != 0) {
        gui_post_log(log_target,
            "Tor binary not found");
        release_slot(sub_index);
        return -1;
    }

    /* ── Create directories ──────────────────── */

    char ddir[256];
    snprintf(ddir, sizeof(ddir),
             "tor_data/sub_%d", sub_index);
    mkdir_p(ddir, 0700);
    chmod(ddir, 0700);

    char hsdir[300];
    snprintf(hsdir, sizeof(hsdir),
             "%s/hs", ddir);
    mkdir_p(hsdir, 0700);

    /* ── Clean stale files ───────────────────── */

    clean_tor_datadir(ddir, log_target);
    fix_hs_permissions(hsdir);

    /* ── Write torrc ─────────────────────────── */

    char torrc[300];
    snprintf(torrc, sizeof(torrc),
             "%s/torrc", ddir);

    /* 0600, never through a symlink (T-35) */
    FILE *fp = NULL;
    int tfd = open(torrc,
                   O_WRONLY | O_CREAT | O_TRUNC |
                   O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tfd >= 0) {
        if (fchmod(tfd, 0600) != 0 ||
            !(fp = fdopen(tfd, "w")))
            close(tfd);
    }
    if (!fp) {
        gui_post_log(log_target,
            "Sub[%d] cannot create torrc",
            sub_index);
        release_slot(sub_index);
        return -1;
    }

    /*
     * Key points in this torrc:
     *
     * SocksPort 0    — no SOCKS listener
     *                  (this is a server, not
     *                   a client proxy)
     *
     * DataDirectory  — unique per sub-server
     *                  MUST NOT overlap with
     *                  main Tor or other subs
     *
     * HiddenServiceDir — unique, mode 0700
     *
     * Log notice file — fresh log for error
     *                   diagnosis
     *
     * RunAsDaemon 0  — stay in foreground so
     *                  we can track the PID
     *
     * No shared state with main Tor instance
     */

    int werr = fprintf(fp,
        "# Sub-server %d — independent Tor\n"
        "SocksPort 0\n"
        "RunAsDaemon 0\n"
        "DataDirectory %s\n"
        "HiddenServiceDir %s\n"
        "HiddenServicePort 80 127.0.0.1:%d\n"
        "Log notice file %s/tor.log\n"
        "AvoidDiskWrites 1\n"
        "\n"
        "# Allow multiple Tor instances\n"
        "# Each has unique DataDirectory so\n"
        "# no lock conflicts\n"
        "\n"
        "# HS tuning\n"
        "HiddenServiceMaxStreams 64\n"
        "HiddenServiceMaxStreamsCloseCircuit 0\n",
        sub_index, ddir, hsdir, port, ddir);

    if (fclose(fp) != 0 || werr < 0) {
        gui_post_log(log_target,
            "Sub[%d] cannot write torrc",
            sub_index);
        release_slot(sub_index);
        return -1;
    }

    /* ── Verify directory permissions ────────── */

    struct stat st;
    if (stat(hsdir, &st) == 0) {
        if ((st.st_mode & 0777) != 0700) {
            gui_post_log(log_target,
                "Sub[%d] fixing hs dir "
                "permissions: %o → 700",
                sub_index,
                st.st_mode & 0777);
            chmod(hsdir, 0700);
        }
    }

    if (stat(ddir, &st) == 0) {
        if ((st.st_mode & 0777) != 0700) {
            chmod(ddir, 0700);
        }
    }

    /* ── Fork Tor ────────────────────────────── */

    /* argv and log path built before fork(): the
       child only makes async-signal-safe calls */
    char *tor_argv[] = { "tor", "-f", torrc, NULL };
    char logp[300];
    snprintf(logp, sizeof(logp),
             "%s/stdout.log", ddir);

    pid_t pid = fork();

    if (pid < 0) {
        gui_post_log(log_target,
            "Sub[%d] fork failed", sub_index);
        release_slot(sub_index);
        return -1;
    }

    if (pid == 0) {
        /* Child — stdin /dev/null, stdout/stderr to
           log, close ALL inherited fds (especially
           MHD sockets, also >= 1024), exec tor */
        child_setup_fds(logp);

        execv(tor_bin, tor_argv);
        _exit(127);
    }

    /* Parent — re-resolve the slot under the lock:
       app.sub_servers may have been realloc'd while
       we were unlocked, so never reuse `ss` here. */
    pthread_mutex_lock(&app.subserver_mutex);
    if (sub_index >= app.num_sub_servers ||
        !app.sub_servers ||
        app.sub_servers[sub_index].tor_pid != -1 ||
        stop_gen != gen) {
        /* Slot vanished, or a stop reset our "starting"
           reservation (possibly re-reserved by a newer
           start) while we forked: never record this PID
           (it would overwrite/orphan), never orphan it. */
        pthread_mutex_unlock(&app.subserver_mutex);
        reap_child(pid);
        gui_post_log(log_target,
            "Sub[%d] stopped while Tor was launching "
            "— child terminated", sub_index);
        return -1;
    }
    SubServer *cur = &app.sub_servers[sub_index];
    cur->tor_pid = pid;
    snprintf(cur->tor_datadir,
             sizeof(cur->tor_datadir), "%s", ddir);
    cur->tor_ready = 0;
    cur->onion_addr[0] = '\0';
    pthread_mutex_unlock(&app.subserver_mutex);

    gui_post_log(log_target,
        "Sub[%d] Tor launched "
        "(PID %d, port %d)",
        sub_index, pid, port);

    return 0;
}

/* ────────────────────────────────────────────────────────────
   WAIT FOR ONE SUB-SERVER'S .ONION

   Three-phase readiness:
     Phase 0: waiting for hostname file
     Phase 1: waiting for bootstrap 100%
     Phase 2: waiting for HS descriptor upload
   ──────────────────────────────────────────────────────────── */

/* Caller holds app.subserver_mutex. True while the slot
   still runs the Tor this waiter started with (same PID,
   no sub_tor_stop_all since): only then may it be
   published (R6-c / N-4). */
static int slot_is_current(int sub_index, pid_t pid,
                           unsigned int gen)
{
    return app.sub_servers &&
           sub_index >= 0 &&
           sub_index < app.num_sub_servers &&
           app.sub_servers[sub_index].tor_pid == pid &&
           stop_gen == gen;
}

/* Wait for the Tor that was running in the slot when the
   caller looked (pid, gen), not whatever the slot holds by
   the time this runs. If it is already gone (a
   sub_tor_stop_all between the caller's check and here),
   return at once instead of polling a stopped slot until
   the timeout and then publishing its kept hostname
   (N-RVC-1). need_live: pid must be > 0 (start paths). */
static int wait_one(int sub_index, int timeout_sec,
                    int log_target, unsigned int gen,
                    pid_t pid, int need_live)
{
    pthread_mutex_lock(&app.subserver_mutex);

    if (sub_index < 0 ||
        sub_index >= app.num_sub_servers) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return -1;
    }

    if (!slot_is_current(sub_index, pid, gen) ||
        (need_live && pid <= 0)) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        gui_post_log(log_target,
            "Sub[%d] Tor stopped — no longer "
            "waiting", sub_index);
        return -1;
    }

    /* Only valid while subserver_mutex is held:
       the array can be realloc'd once we unlock. */
    SubServer *ss = &app.sub_servers[sub_index];

    if (ss->tor_ready) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return 0;
    }

    char ddir[256];
    strncpy(ddir, ss->tor_datadir,
            sizeof(ddir) - 1);
    ddir[sizeof(ddir) - 1] = '\0';
    ss = NULL;
    pthread_mutex_unlock(&app.subserver_mutex);

    char hostname_path[400];
    snprintf(hostname_path,
             sizeof(hostname_path),
             "%s/hs/hostname", ddir);

    time_t start = time(NULL);
    int phase = 0;
    char onion_buf[256] = {0};

    while (time(NULL) - start < timeout_sec) {
        /* Stopped (or slot reused) meanwhile: stop
           waiting instead of polling a dead Tor until
           the timeout (and holding start_selected_mu) */
        pthread_mutex_lock(&app.subserver_mutex);
        int current = slot_is_current(sub_index,
                                      pid, gen);
        pthread_mutex_unlock(&app.subserver_mutex);
        if (!current) {
            gui_post_log(log_target,
                "Sub[%d] Tor stopped — no longer "
                "waiting", sub_index);
            return -1;
        }

        /* Check if process died */
        if (pid > 0) {
            int status;
            pid_t r = waitpid(pid, &status,
                              WNOHANG);
            if (r > 0) {
                int exit_code =
                    WIFEXITED(status) ?
                    WEXITSTATUS(status) : -1;

                /* Reaped: forget the PID so stop paths
                   never signal a recycled PID and a
                   later sub_tor_start can relaunch. */
                pthread_mutex_lock(
                    &app.subserver_mutex);
                if (app.sub_servers &&
                    sub_index < app.num_sub_servers &&
                    app.sub_servers[sub_index].tor_pid
                        == pid)
                    app.sub_servers[sub_index].tor_pid
                        = 0;
                pthread_mutex_unlock(
                    &app.subserver_mutex);

                gui_post_log(log_target,
                    "Sub[%d] Tor died "
                    "(exit code %d)",
                    sub_index, exit_code);

                /* Dump the actual error */
                dump_tor_errors(ddir,
                    sub_index, log_target);

                return -1;
            }
        }

        if (phase == 0) {
            FILE *fp =
                fopen(hostname_path, "r");
            if (fp) {
                if (fgets(onion_buf,
                    sizeof(onion_buf), fp)) {

                    size_t len =
                        strlen(onion_buf);
                    while (len > 0 &&
                        (onion_buf[len-1] == '\n'
                        || onion_buf[len-1] == '\r'
                        || onion_buf[len-1] == ' '))
                        onion_buf[--len] = '\0';

                    if (onion_is_valid_v3(
                            onion_buf)) {
                        gui_post_log(log_target,
                            "  Sub[%d] hostname "
                            "created: %.20s...",
                            sub_index, onion_buf);
                        phase = 1;
                    }
                }
                fclose(fp);
            }
        }

        if (phase == 1) {
            if (check_bootstrapped(ddir)) {
                gui_post_log(log_target,
                    "  Sub[%d] bootstrapped",
                    sub_index);
                phase = 2;
            }
        }

        if (phase == 2) {
            if (check_hs_published(ddir)) {
                int pub = 0;
                pthread_mutex_lock(
                    &app.subserver_mutex);
                if (slot_is_current(sub_index,
                                    pid, gen)) {
                    SubServer *cur =
                        &app.sub_servers[sub_index];
                    snprintf(cur->onion_addr,
                        sizeof(cur->onion_addr),
                        "%s", onion_buf);
                    cur->tor_ready = 1;
                    pub = 1;
                }
                pthread_mutex_unlock(
                    &app.subserver_mutex);

                if (!pub)
                    return -1;   /* stopped meanwhile */

                gui_post_log(log_target,
                    "\xE2\x9C\x93 Sub[%d] "
                    "PUBLISHED: %.20s..."
                    "onion",
                    sub_index, onion_buf);
                return 0;
            }
        }

        usleep(500000);
    }

    /* Timeout fallback */
    if (phase >= 1 && onion_buf[0] != '\0') {
        /* Re-check: a stop during the last poll must
           not leave a stopped slot advertised (N-4) */
        int pub = 0;
        pthread_mutex_lock(
            &app.subserver_mutex);
        if (slot_is_current(sub_index, pid, gen)) {
            SubServer *cur =
                &app.sub_servers[sub_index];
            snprintf(cur->onion_addr,
                sizeof(cur->onion_addr),
                "%s", onion_buf);
            cur->tor_ready = 1;
            pub = 1;
        }
        pthread_mutex_unlock(
            &app.subserver_mutex);

        if (!pub) {
            gui_post_log(log_target,
                "Sub[%d] Tor stopped — not "
                "published", sub_index);
            return -1;
        }

        gui_post_log(log_target,
            "\xE2\x9A\xA0 Sub[%d] HS not "
            "confirmed but hostname ready",
            sub_index);
        return 0;
    }

    gui_post_log(log_target,
        "Sub[%d] Tor timeout (phase %d)",
        sub_index, phase);

    /* Dump errors on timeout too */
    dump_tor_errors(ddir, sub_index, log_target);

    return -1;
}

/* Public API, unchanged semantics: waits for whatever the
   slot runs now (tor_pid may be 0). */
int sub_tor_wait(int sub_index, int timeout_sec,
                 int log_target)
{
    pthread_mutex_lock(&app.subserver_mutex);
    if (sub_index < 0 ||
        sub_index >= app.num_sub_servers) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return -1;
    }
    pid_t pid = app.sub_servers[sub_index].tor_pid;
    unsigned int gen = stop_gen;
    pthread_mutex_unlock(&app.subserver_mutex);

    return wait_one(sub_index, timeout_sec, log_target,
                    gen, pid, 0);
}

/* ────────────────────────────────────────────────────────────
   START ALL AND WAIT
   ──────────────────────────────────────────────────────────── */

typedef struct {
    int sub_index;
    int log_target;
    unsigned int gen;   /* request's stop generation */
    pid_t pid;          /* tor_pid seen by the has_tor check */
} SubTorWaitArg;

static void *wait_thread(void *arg)
{
    SubTorWaitArg *a = arg;
    wait_one(a->sub_index, SUB_TOR_TIMEOUT,
             a->log_target, a->gen, a->pid, 1);
    free(a);
    return NULL;
}

int sub_tor_start_all(int log_target)
{
    char tor_bin[512];
    if (find_tor(tor_bin,
                 sizeof(tor_bin)) != 0) {
        gui_post_log(log_target,
            "Tor not found — sub-servers "
            "LAN-only");
        return 0;
    }

    pthread_mutex_lock(&app.subserver_mutex);
    int n = app.num_sub_servers;
    pthread_mutex_unlock(&app.subserver_mutex);

    if (n == 0) return 0;

    /* Cap at reasonable number to avoid
       overwhelming the system */
        int max_tor = app.user_tor_count;
    if (max_tor <= 0) max_tor = n;
    if (max_tor > n) max_tor = n;
    if (max_tor > MAX_SUB_SERVERS) max_tor = MAX_SUB_SERVERS;
    n = max_tor;

    gui_post_log(log_target,
        "══════════════════════════"
        "═══════════");
    gui_post_log(log_target,
        "Starting %d independent Tor "
        "hidden services...", n);
    gui_post_log(log_target,
        "Each sub-server gets its own "
        ".onion");
    gui_post_log(log_target,
        "Cleaning stale state from "
        "previous runs...");
    gui_post_log(log_target,
        "══════════════════════════"
        "═══════════");

    /* Launch all Tor processes with stagger */
    unsigned int gen = stop_gen_get();
    int launched = 0;
    for (int i = 0; i < n; i++) {
        if (stop_gen_changed(gen))
            return 0;   /* stopped: start nothing more */
        if (start_one(i, log_target, gen) == 0)
            launched++;
        else if (!stop_gen_changed(gen))
            gui_post_log(log_target,
                "  Sub[%d] launch failed", i);

        /* 1 second stagger between launches
           to reduce simultaneous load */
        if (i < n - 1)
            usleep(1000000);
    }

    if (stop_gen_changed(gen))
        return 0;

    if (launched == 0) {
        gui_post_log(log_target,
            "No sub-server Tor instances "
            "started");
        return 0;
    }

    gui_post_log(log_target,
        "Launched %d Tor instances, "
        "waiting for HS publication "
        "(up to %ds)...",
        launched, SUB_TOR_TIMEOUT);

    /* Wait for all in parallel */
    pthread_t *threads = malloc(
        (size_t)n * sizeof(pthread_t));
    int *thread_valid = calloc(
        (size_t)n, sizeof(int));

    for (int i = 0; i < n; i++) {
        /* Capture PID and generation with the check, so
           the waiter waits for THIS tor (N-RVC-1) */
        pthread_mutex_lock(
            &app.subserver_mutex);
        pid_t pid = app.sub_servers[i].tor_pid;
        int has_tor = (pid > 0 && stop_gen == gen);
        pthread_mutex_unlock(
            &app.subserver_mutex);

        if (!has_tor) continue;

        SubTorWaitArg *a = (threads && thread_valid)
            ? malloc(sizeof(*a)) : NULL;
        if (!a) {
            /* OOM: wait inline (sequential) */
            wait_one(i, SUB_TOR_TIMEOUT, log_target,
                     gen, pid, 1);
            continue;
        }
        a->sub_index = i;
        a->log_target = log_target;
        a->gen = gen;
        a->pid = pid;

        if (pthread_create(&threads[i], NULL,
                           wait_thread, a) == 0)
            thread_valid[i] = 1;
        else
            wait_thread(a);   /* inline; frees a */
    }

    for (int i = 0; i < n; i++) {
        if (thread_valid && thread_valid[i])
            pthread_join(threads[i], NULL);
    }

    free(threads);
    free(thread_valid);

    /* Count ready */
    int ready = 0;
    pthread_mutex_lock(&app.subserver_mutex);
    for (int i = 0;
         i < app.num_sub_servers; i++) {
        if (app.sub_servers[i].tor_ready)
            ready++;
    }
    pthread_mutex_unlock(&app.subserver_mutex);

    gui_post_log(log_target,
        "══════════════════════════"
        "═══════════");
    gui_post_log(log_target,
        "%d/%d sub-server .onion "
        "services PUBLISHED", ready, n);

    if (ready > 0) {
        gui_post_log(log_target,
            "Each chunk travels through "
            "INDEPENDENT Tor circuit");
        gui_post_log(log_target,
            "Expected speed: "
            "~%d\xC3\x97 single circuit",
            ready);
    }

    if (ready < n) {
        gui_post_log(log_target,
            "\xE2\x9A\xA0 %d services "
            "failed — will use %d "
            "for parallel",
            n - ready, ready);
    }

    gui_post_log(log_target,
        "══════════════════════════"
        "═══════════");

    return ready;
}

/* (sub_tor_get_onion removed: it returned a pointer
   into app.sub_servers after unlocking, and had no
   callers.) */

/* ────────────────────────────────────────────────────────────
   STOP ONE
   ──────────────────────────────────────────────────────────── */

void sub_tor_stop_one(int sub_index,
                      int log_target)
{
    pthread_mutex_lock(&app.subserver_mutex);

    if (sub_index < 0 ||
        sub_index >= app.num_sub_servers) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return;
    }

    SubServer *ss =
        &app.sub_servers[sub_index];
    pid_t pid = ss->tor_pid;

    if (pid <= 0) {
        pthread_mutex_unlock(
            &app.subserver_mutex);
        return;
    }

    ss->tor_pid = 0;
    ss->tor_ready = 0;
    ss->onion_addr[0] = '\0';
    pthread_mutex_unlock(&app.subserver_mutex);

    kill(pid, SIGTERM);

    for (int i = 0; i < 10; i++) {
        int status;
        pid_t r = waitpid(pid, &status,
                          WNOHANG);
        /* exited, or already reaped elsewhere */
        if (r > 0 || (r < 0 && errno == ECHILD))
            return;
        usleep(500000);
    }

    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

/* ────────────────────────────────────────────────────────────
   STOP ALL
   ──────────────────────────────────────────────────────────── */

void sub_tor_stop_all(int log_target)
{
    pthread_mutex_lock(&app.subserver_mutex);
    /* Cancel every start/wait requested before this
       stop (in-flight start loops, a loop queued on
       start_selected_mu, a fork in progress). */
    stop_gen++;
    int n = app.num_sub_servers;
    pthread_mutex_unlock(&app.subserver_mutex);

    gui_post_log(log_target,
        "Stopping %d sub-server Tor "
        "instances...", n);

    /* SIGTERM all first */
    int signalled = 0;
    pthread_mutex_lock(&app.subserver_mutex);
    for (int i = 0; i < n; i++) {
        if (app.sub_servers[i].tor_pid > 0) {
            kill(app.sub_servers[i].tor_pid,
                 SIGTERM);
            signalled++;
        }
    }
    pthread_mutex_unlock(&app.subserver_mutex);

    /* Grace period only if something was signalled
       (keeps the unconditional exit-path call cheap) */
    if (signalled > 0)
        usleep(3000000);

    /* Cleanup */
    for (int i = 0; i < n; i++) {
        pthread_mutex_lock(
            &app.subserver_mutex);
        pid_t pid =
            app.sub_servers[i].tor_pid;
        pthread_mutex_unlock(
            &app.subserver_mutex);

        if (pid > 0) {
            int status;
            pid_t r = waitpid(pid, &status,
                              WNOHANG);
            /* SIGKILL only a child that still exists
               and has not exited (r == 0). r < 0
               (ECHILD) means it was already reaped,
               e.g. by sub_tor_wait: the PID may have
               been recycled, so never signal it. */
            if (r == 0) {
                kill(pid, SIGKILL);
                waitpid(pid, NULL, 0);
            }
        }

        pthread_mutex_lock(
            &app.subserver_mutex);
        app.sub_servers[i].tor_pid = 0;
        app.sub_servers[i].tor_ready = 0;
        app.sub_servers[i].onion_addr[0] = '\0';
        pthread_mutex_unlock(
            &app.subserver_mutex);
    }

    gui_post_log(log_target,
        "All sub-server Tor instances "
        "stopped");


        
}

static int start_selected_locked(int count, int log_target,
                                 unsigned int gen);

/* Serialise whole start-selected runs: the server's
   onion_setup_thread and the GUI "Start Tor" thread
   can both call this concurrently (T-29B / M6-06).
   A second caller waits, then finds the slots
   already started (tor_pid != 0) and only waits. */
static pthread_mutex_t start_selected_mu =
    PTHREAD_MUTEX_INITIALIZER;

int sub_tor_start_selected(int count, int log_target)
{
    /* Take the request's stop generation BEFORE queueing
       on start_selected_mu, so a sub_tor_stop_all issued
       while we wait cancels us too (R6-a). subserver_mutex
       is released before start_selected_mu is taken:
       lock order stays start_selected_mu → subserver_mutex. */
    unsigned int gen = stop_gen_get();
    pthread_mutex_lock(&start_selected_mu);
    int r = start_selected_locked(count, log_target, gen);
    pthread_mutex_unlock(&start_selected_mu);
    return r;
}

static int start_selected_locked(int count, int log_target,
                                 unsigned int gen)
{
    if (stop_gen_changed(gen))
        return 0;   /* stopped while queued */

    char tor_bin[512];
    if (find_tor(tor_bin, sizeof(tor_bin)) != 0) {
        gui_post_log(log_target,
            "Tor not found — sub-servers LAN-only");
        return 0;
    }

    pthread_mutex_lock(&app.subserver_mutex);
    int n = app.num_sub_servers;
    pthread_mutex_unlock(&app.subserver_mutex);

    if (n == 0) return 0;
    if (count <= 0) count = n;
    if (count > n) count = n;
    if (count > 64) count = 64;

    gui_post_log(log_target,
        "══════════════════════════════════════");
    gui_post_log(log_target,
        "Starting %d independent Tor hidden services...",
        count);
    gui_post_log(log_target,
        "Each sub-server gets its own .onion address");
    gui_post_log(log_target,
        "══════════════════════════════════════");

    int launched = 0;
    for (int i = 0; i < count; i++) {
        /* Checked before each start, i.e. also after
           each 1 s stagger: Stop/exit ends the loop. */
        if (stop_gen_changed(gen)) {
            gui_post_log(log_target,
                "Stop requested — remaining sub-server "
                "Tor instances not started");
            return 0;
        }
        if (start_one(i, log_target, gen) == 0)
            launched++;
        else if (!stop_gen_changed(gen))
            gui_post_log(log_target,
                "  Sub[%d] launch failed", i);

        if (i < count - 1)
            usleep(1000000);
    }

    if (stop_gen_changed(gen))
        return 0;   /* stopped during the last launch */

    if (launched == 0) {
        gui_post_log(log_target,
            "No sub-server Tor instances started");
        return 0;
    }

    gui_post_log(log_target,
        "Launched %d Tor instances, waiting for "
        "HS publication (up to %ds)...",
        launched, SUB_TOR_TIMEOUT);

    pthread_t *threads = malloc(
        (size_t)count * sizeof(pthread_t));
    int *thread_valid = calloc(
        (size_t)count, sizeof(int));

    for (int i = 0; i < count; i++) {
        /* Capture PID and generation with the check, so
           the waiter waits for THIS tor: a Stop before
           the waiter runs makes it return at once instead
           of polling (and later publishing) a stopped
           slot while holding start_selected_mu (N-RVC-1) */
        pthread_mutex_lock(&app.subserver_mutex);
        pid_t pid = app.sub_servers[i].tor_pid;
        int has_tor = (pid > 0 && stop_gen == gen);
        pthread_mutex_unlock(&app.subserver_mutex);

        if (!has_tor) continue;

        SubTorWaitArg *a = (threads && thread_valid)
            ? malloc(sizeof(*a)) : NULL;
        if (!a) {
            /* OOM: wait inline (sequential) */
            wait_one(i, SUB_TOR_TIMEOUT, log_target,
                     gen, pid, 1);
            continue;
        }
        a->sub_index = i;
        a->log_target = log_target;
        a->gen = gen;
        a->pid = pid;

        if (pthread_create(&threads[i], NULL,
                           wait_thread, a) == 0)
            thread_valid[i] = 1;
        else
            wait_thread(a);   /* inline; frees a */
    }

    for (int i = 0; i < count; i++) {
        if (thread_valid && thread_valid[i])
            pthread_join(threads[i], NULL);
    }

    free(threads);
    free(thread_valid);

    int ready = 0;
    pthread_mutex_lock(&app.subserver_mutex);
    for (int i = 0; i < app.num_sub_servers; i++) {
        if (app.sub_servers[i].tor_ready)
            ready++;
    }
    pthread_mutex_unlock(&app.subserver_mutex);

    gui_post_log(log_target,
        "══════════════════════════════════════");
    gui_post_log(log_target,
        "%d/%d sub-server .onion services ready",
        ready, count);
    gui_post_log(log_target,
        "══════════════════════════════════════");

    return ready;
}