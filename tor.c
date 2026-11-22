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

#include "tor.h"
#include "gui_helpers.h"

#include <sys/socket.h>
#include <netinet/in.h>

/* ── Check that a port speaks SOCKS5 (no-auth) ──────────────
   A bare connect() accepted any listener (e.g. Tor's
   ControlPort, or another local user's socket).  Require the
   SOCKS5 "no authentication" reply 05 00.  This only raises the
   bar: it does not prove the listener is Tor (T-32). */

static int check_socks_port(int port)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* A local Tor answers the greeting from its event loop
       (no network round trip), so 500 ms is ample. Probes
       run on the main thread at startup: a silent listener
       must not stall the UI (9 ports x 3 s before, N-6). */
    struct timeval tv = {0, 500000};
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int ok = 0;
    if (connect(s, (struct sockaddr *)&addr,
                sizeof(addr)) == 0) {
        static const unsigned char greet[3] = {0x05, 0x01, 0x00};
        unsigned char resp[2] = {0, 0};
        if (send(s, greet, sizeof(greet), MSG_NOSIGNAL) ==
                (ssize_t)sizeof(greet) &&
            recv(s, resp, sizeof(resp), MSG_WAITALL) ==
                (ssize_t)sizeof(resp) &&
            resp[0] == 0x05 && resp[1] == 0x00)
            ok = 1;
    }
    close(s);
    return ok;
}

/* ── Scan for available Tor SOCKS5 ports ───────────────────── */

void tor_init_circuits(void)
{
    /* Known Tor SOCKS ports.  9051 (Tor's default ControlPort)
       and 9040 (TransPort) are not SOCKS and were removed. */
    static const int ports[] = {
        9050,   /* Tor daemon default */
        9150,   /* Tor Browser default */
        9052,   /* Additional instances */
        9053,
        9054,
        9055,
        9056,
        9057,
        9058,
        0       /* sentinel */
    };

    /* Probe without holding circuit_mutex (each probe may take
       up to a few seconds), then publish the result under it. */
    int found[MAX_TOR_CIRCUITS];
    int nfound = 0;
    for (int i = 0; ports[i] != 0 &&
                     nfound < MAX_TOR_CIRCUITS; i++) {
        if (check_socks_port(ports[i]))
            found[nfound++] = ports[i];
    }

    pthread_mutex_lock(&app.circuit_mutex);
    app.num_circuits = 0;
    for (int i = 0; i < nfound; i++) {
        TorCircuit *tc = &app.circuits[app.num_circuits];
        tc->port   = found[i];
        tc->active = 1;
        snprintf(tc->proxy, sizeof(tc->proxy),
                 "socks5h://127.0.0.1:%d", found[i]);
        app.num_circuits++;
    }

    app.next_circuit = 0;
    pthread_mutex_unlock(&app.circuit_mutex);
}

/* tor_get_next_proxy() was removed (T-32): it had no callers,
   fell back to an unverified 9050, and returned a pointer into
   app.circuits[] after dropping the lock. */

int tor_active_count(void)
{
    pthread_mutex_lock(&app.circuit_mutex);
    int n = app.num_circuits;
    pthread_mutex_unlock(&app.circuit_mutex);
    return n;
}

void tor_log_status(int log_target)
{
    pthread_mutex_lock(&app.circuit_mutex);

    if (app.num_circuits == 0) {
        gui_post_log(log_target,
            "No Tor circuits detected — "
            "direct connection will be used");
        gui_post_log(log_target,
            "Note: .onion addresses require Tor. "
            "Install: sudo apt install tor");
    } else {
        gui_post_log(log_target,
            "%d Tor circuit(s) available:",
            app.num_circuits);
        for (int i = 0; i < app.num_circuits; i++)
            gui_post_log(log_target,
                "  Circuit %d: socks5h://127.0.0.1:%d",
                i + 1, app.circuits[i].port);
    }

    pthread_mutex_unlock(&app.circuit_mutex);
}