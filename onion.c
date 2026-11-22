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

#include "onion.h"
#include "gui_helpers.h"
#include "util.h"

#include <signal.h>
#include <sys/wait.h>

/* Shorthand */
#define ON app.onion

/* ────────────────────────────────────────────────────────────
   FIND TOR BINARY
   ──────────────────────────────────────────────────────────── */

static int find_tor_binary(char *out, size_t sz)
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

    /* No PATH-search fallback: the old one ran
       "which tor" through a shell with the inherited
       PATH and exec'd whatever it printed (T-34).
       Same policy as sub_tor.c. */
    return -1;
}

/* ────────────────────────────────────────────────────────────
   WRITE TORRC WITH MULTIPLE PORTS
   ──────────────────────────────────────────────────────────── */

static int write_torrc(int main_port,
                       const int *sub_ports,
                       int num_sub_ports,
                       int log_target)
{
    /* Setup directories */
    snprintf(ON.data_dir, sizeof(ON.data_dir),
             "%s", TOR_DATA_DIR);
    mkdir_p(ON.data_dir, 0700);
    mkdir_p(TOR_HS_DIR, 0700);
    /* mkdir_p leaves pre-existing dirs untouched:
       tighten them (tor requires 0700 for the HS dir;
       same as sub_tor.c does) */
    chmod(ON.data_dir, 0700);
    chmod(TOR_HS_DIR, 0700);

    snprintf(ON.torrc_path, sizeof(ON.torrc_path),
             "%s/torrc", ON.data_dir);

    /* 0600, never through a symlink (T-35) */
    FILE *fp = NULL;
    int tfd = open(ON.torrc_path,
                   O_WRONLY | O_CREAT | O_TRUNC |
                   O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tfd >= 0) {
        if (fchmod(tfd, 0600) != 0 ||
            !(fp = fdopen(tfd, "w")))
            close(tfd);
    }
    if (!fp) {
        gui_post_log(log_target,
            "Cannot create torrc: %s",
            ON.torrc_path);
        return -1;
    }

    int werr = 0;

    /* Basic config */
    werr |= fprintf(fp,
        "# Veil-Xfer auto-generated torrc\n"
        "SocksPort 0\n"
        "DataDirectory %s\n"
        "HiddenServiceDir %s\n",
        ON.data_dir, TOR_HS_DIR);

    /* Main server port */
    werr |= fprintf(fp,
        "HiddenServicePort %d 127.0.0.1:%d\n",
        ONION_VIRTUAL_PORT, main_port);

    gui_post_log(log_target,
        "Torrc: port %d → 127.0.0.1:%d (main)",
        ONION_VIRTUAL_PORT, main_port);

    /* Sub-server ports — each gets its own
       HiddenServicePort line on the SAME .onion */
    for (int i = 0; i < num_sub_ports; i++) {
        werr |= fprintf(fp,
            "HiddenServicePort %d 127.0.0.1:%d\n",
            sub_ports[i], sub_ports[i]);
    }

    if (num_sub_ports > 0) {
        gui_post_log(log_target,
            "Torrc: %d sub-server ports "
            "(%d–%d) added to hidden service",
            num_sub_ports,
            sub_ports[0],
            sub_ports[num_sub_ports - 1]);
    }

    /* Logging */
    werr |= fprintf(fp,
        "Log notice file %s/tor.log\n",
        ON.data_dir);

    /* fprintf < 0 sets the sign bit in werr */
    if (fclose(fp) != 0 || werr < 0) {
        gui_post_log(log_target,
            "Cannot write torrc: %s",
            ON.torrc_path);
        return -1;
    }

    ON.virtual_port = ONION_VIRTUAL_PORT;
    ON.local_port   = main_port;

    return 0;
}

/* ────────────────────────────────────────────────────────────
   CHILD FD HYGIENE (between fork and exec)

   Only async-signal-safe calls: open/dup2/close/
   close_range. stdin from /dev/null, stdout+stderr to
   log_path (built by the parent), every other fd
   closed, including fds >= 1024 (T-51).
   ──────────────────────────────────────────────────────────── */

static void onion_child_fds(const char *log_path)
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
   START TOR PROCESS (internal)
   ──────────────────────────────────────────────────────────── */

static int start_tor_process(int log_target)
{
    char tor_bin[512];
    if (find_tor_binary(tor_bin, sizeof(tor_bin)) != 0) {
        gui_post_log(log_target,
            "Tor binary not found. Install:");
        gui_post_log(log_target,
            "  sudo apt install tor");
        return -1;
    }

    gui_post_log(log_target,
        "Tor binary: %s", tor_bin);
    gui_post_log(log_target,
        "Torrc: %s", ON.torrc_path);

    /* argv and log path built before fork(): the
       child only makes async-signal-safe calls */
    char *tor_argv[] = { "tor", "-f", ON.torrc_path, NULL };
    char log_path[512];
    snprintf(log_path, sizeof(log_path),
             "%s/tor_stdout.log", ON.data_dir);

    pid_t pid = fork();
    if (pid < 0) {
        gui_post_log(log_target, "Fork failed");
        return -1;
    }

    if (pid == 0) {
        /* Child — stdin /dev/null, stdout/stderr to
           log, close every other fd, exec tor */
        onion_child_fds(log_path);

        /* Absolute path, no PATH search */
        execv(tor_bin, tor_argv);

        _exit(127);
    }

    /* Parent */
    ON.tor_pid = pid;
    ON.running = 1;

    gui_post_log(log_target,
        "Tor started (PID %d)", pid);

    return 0;
}

/* ────────────────────────────────────────────────────────────
   PUBLIC: START WITH MAIN PORT ONLY
   ──────────────────────────────────────────────────────────── */

int onion_start(int local_port, int log_target)
{
    return onion_start_with_ports(
        local_port, NULL, 0, log_target);
}

/* ────────────────────────────────────────────────────────────
   PUBLIC: START WITH MAIN + SUB-SERVER PORTS
   ──────────────────────────────────────────────────────────── */

int onion_start_with_ports(int main_port,
                           const int *sub_ports,
                           int num_sub_ports,
                           int log_target)
{
    if (ON.running) {
        gui_post_log(log_target,
            "Tor already running (PID %d)",
            ON.tor_pid);
        return 0;
    }

    memset(&ON, 0, sizeof(ON));

    gui_post_log(log_target,
        "Configuring Tor hidden service...");
    gui_post_log(log_target,
        "  Main port: %d → virtual port %d",
        main_port, ONION_VIRTUAL_PORT);

    if (num_sub_ports > 0) {
        gui_post_log(log_target,
            "  Sub-server ports: %d "
            "(range %d–%d)",
            num_sub_ports,
            sub_ports[0],
            sub_ports[num_sub_ports - 1]);
    }

    /* Write torrc with all ports */
    if (write_torrc(main_port, sub_ports,
                    num_sub_ports, log_target) != 0)
        return -1;

    /* Start tor process */
    return start_tor_process(log_target);
}

/* ────────────────────────────────────────────────────────────
   WAIT FOR .ONION ADDRESS
   ──────────────────────────────────────────────────────────── */

int onion_wait_for_address(int timeout_sec,
                           int log_target)
{
    char hostname_path[512];
    snprintf(hostname_path, sizeof(hostname_path),
             "%s/hostname", TOR_HS_DIR);

    gui_post_log(log_target,
        "Waiting for onion address "
        "(timeout %ds)...", timeout_sec);

    time_t start = time(NULL);

    while (time(NULL) - start < timeout_sec) {
        /* Check if tor process died */
        pid_t tpid = ON.tor_pid;
        if (tpid > 0) {
            int status;
            pid_t r = waitpid(tpid, &status,
                              WNOHANG);
            if (r > 0) {
                /* Reaped here: clear the PID so
                   onion_stop never signals a
                   recycled PID. */
                ON.tor_pid = 0;
                gui_post_log(log_target,
                    "Tor process exited "
                    "(status %d)", status);

                /* Try to show tor log */
                char log_path[512];
                snprintf(log_path, sizeof(log_path),
                         "%s/tor.log", ON.data_dir);
                FILE *lf = fopen(log_path, "r");
                if (lf) {
                    char line[512];
                    int lines = 0;
                    /* Show last few lines */
                    while (fgets(line, sizeof(line),
                                 lf)) {
                        lines++;
                    }
                    fseek(lf, 0, SEEK_SET);
                    int skip = lines > 10 ?
                               lines - 10 : 0;
                    int n = 0;
                    while (fgets(line, sizeof(line),
                                 lf)) {
                        if (n++ >= skip) {
                            size_t ll = strlen(line);
                            if (ll > 0 &&
                                line[ll-1] == '\n')
                                line[ll-1] = '\0';
                            gui_post_log(log_target,
                                "  tor: %s", line);
                        }
                    }
                    fclose(lf);
                }

                ON.running = 0;
                return -1;
            }
        }

        /* Check for hostname file */
        FILE *fp = fopen(hostname_path, "r");
        if (fp) {
            char addr[256];
            if (fgets(addr, sizeof(addr), fp)) {
                fclose(fp);

                /* Trim whitespace */
                size_t len = strlen(addr);
                while (len > 0 &&
                       (addr[len-1] == '\n' ||
                        addr[len-1] == '\r' ||
                        addr[len-1] == ' '))
                    addr[--len] = '\0';

                if (onion_is_valid_v3(addr)) {

                    snprintf(ON.onion_address,
                             sizeof(ON.onion_address),
                             "%s", addr);

                    snprintf(ON.full_address,
                             sizeof(ON.full_address),
                             "%s:%d",
                             ON.onion_address,
                             ON.virtual_port);

                    gui_post_log(log_target,
                        "Onion address ready: %s",
                        ON.full_address);

                    return 0;
                }
            } else {
                fclose(fp);
            }
        }

        /* Progress indicator */
        int elapsed = (int)(time(NULL) - start);
        if (elapsed > 0 && elapsed % 10 == 0) {
            gui_post_log(log_target,
                "  Still waiting... (%ds/%ds)",
                elapsed, timeout_sec);
        }

        usleep(500000);  /* 0.5 seconds */
    }

    gui_post_log(log_target,
        "Timeout waiting for onion address");
    return -1;
}

/* ────────────────────────────────────────────────────────────
   GET FULL ADDRESS (with port)
   Returns "xyz.onion:80" or NULL
   ──────────────────────────────────────────────────────────── */

const char *onion_get_full_address(void)
{
    if (ON.full_address[0] != '\0')
        return ON.full_address;
    return NULL;
}

/* ────────────────────────────────────────────────────────────
   GET HOSTNAME ONLY (no port)
   Returns "xyz.onion" or NULL
   ──────────────────────────────────────────────────────────── */

const char *onion_get_hostname(void)
{
    if (ON.onion_address[0] != '\0')
        return ON.onion_address;
    return NULL;
}

/* ────────────────────────────────────────────────────────────
   STOP TOR
   ──────────────────────────────────────────────────────────── */

void onion_stop(int log_target)
{
    /* Local copy: onion_wait_for_address (another
       thread) may reap the child and zero ON.tor_pid
       meanwhile; waitpid(0)/kill(0) would hit the
       whole process group. */
    pid_t pid = ON.tor_pid;

    if (!ON.running || pid <= 0) {
        ON.running = 0;
        return;
    }

    gui_post_log(log_target,
        "Stopping Tor (PID %d)...", pid);

    /* Send SIGTERM first */
    kill(pid, SIGTERM);

    /* Wait up to 10 seconds */
    for (int i = 0; i < 20; i++) {
        int status;
        pid_t r = waitpid(pid, &status,
                          WNOHANG);
        if (r > 0 || (r < 0 && errno == ECHILD)) {
            /* exited, or already reaped by the
               wait thread: never SIGKILL it */
            gui_post_log(log_target,
                "Tor stopped (PID %d)", pid);
            goto cleanup;
        }
        usleep(500000);
    }

    /* Force kill */
    gui_post_log(log_target,
        "Force-killing Tor (PID %d)", pid);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);

cleanup:
    ON.tor_pid = 0;
    ON.running = 0;
    ON.onion_address[0] = '\0';
    ON.full_address[0]  = '\0';

    gui_post_log(log_target, "Tor hidden service stopped");
}