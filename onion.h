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

#ifndef ONION_H
#define ONION_H

#include "app.h"

/* Start Tor with main port only */
int onion_start(int local_port, int log_target);

/* Start Tor with main port + sub-server ports */
int onion_start_with_ports(int main_port,
                           const int *sub_ports,
                           int num_sub_ports,
                           int log_target);

/* Wait for .onion hostname file to appear */
int onion_wait_for_address(int timeout_sec,
                           int log_target);

/* Get "xyz.onion:80" */
const char *onion_get_full_address(void);

/* Get just "xyz.onion" (no port) */
const char *onion_get_hostname(void);

/* Stop Tor process */
void onion_stop(int log_target);

/* 1 if s is exactly a v3 onion hostname: 56 base32
   chars [a-z2-7] + ".onion" (62 chars), else 0.
   Used to validate tor's hs/hostname before it is
   published (e.g. in /servers). static inline so
   that harnesses including one .c still link. */
static inline int onion_is_valid_v3(const char *s)
{
    if (!s || strlen(s) != 62 ||
        strcmp(s + 56, ".onion") != 0)
        return 0;
    for (int i = 0; i < 56; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= '2' && c <= '7')))
            return 0;
    }
    return 1;
}

#endif /* ONION_H */