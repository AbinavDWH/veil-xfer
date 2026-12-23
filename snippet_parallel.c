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

#include "parallel.h"
#include "gui_helpers.h"
#include "util.h"
#include "app.h"
#include "advanced_config.h"
#include "onion.h"

#include <curl/curl.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <time.h>
#include <sys/time.h>
#include <math.h>

/* ──────────────────────────────────────────────────────────────
 * TUNING CONSTANTS — OPTIMIZED FOR BANDWIDTH
 * ────────────────────────────────────────────────────────────── */

#define CHUNK_MAX_RETRIES       4
#define CHUNK_RETRY_BASE_SEC    2      /* was 3 */

#define ONION_TIMEOUT_SEC     120      /* was 180 */
#define ONION_CONNECT_SEC      60      /* was 90  */
#define LAN_TIMEOUT_SEC        30      /* was 60  */
#define LAN_CONNECT_SEC        10      /* was 15  */

#define THREAD_STAGGER_ONION_US  500000   /* was 1500000 */
#define THREAD_STAGGER_LAN_US    50000    /* 50ms for LAN */

/* Connection reuse: keep TCP alive between chunks */
#define CURL_KEEPALIVE_IDLE    30
#define CURL_KEEPALIVE_INTVL   15

/* Low speed detection: abort if < 500 B/s for 45s */
#define LOW_SPEED_LIMIT       500      /* was 100 */
#define LOW_SPEED_TIME         45      /* was 60  */

/* Max concurrent connections per sub-server */
#define MAX_CONN_PER_SERVER     4      /* was 2 */

/* Receive buffer size hint (256KB) */
#define CURL_RECV_BUFSIZE    262144

/* Speed tracking window */
#define SPEED_WINDOW_SEC       5

typedef struct {
    Buf *buf;
} PCurlCtx;

static size_t p_write_cb(void *data, size_t size,
                         size_t nmemb, void *userp)
{
    PCurlCtx *ctx = userp;
    if (size != 0 && nmemb > SIZE_MAX / size)
        return 0;
    size_t total = size * nmemb;
    if (ctx->buf->len + total > (size_t)64 * 1024 * 1024)
        return 0;
    if (buf_add(ctx->buf, data, total) != 0)
        return 0;
    return total;
}

static int addr_is_onion(const char *host)
{
    if (!host) return 0;
    const char *colon = strrchr(host, ':');
    size_t len = colon ? (size_t)(colon - host)
                       : strlen(host);
    if (len != 62) return 0;
    char hbuf[63];
    memcpy(hbuf, host, len);
    hbuf[len] = '\0';
    return onion_is_valid_v3(hbuf);
}

/* ──────────────────────────────────────────────────────────────
 * SPEED TRACKER
 *
 * Tracks aggregate download speed across all
 * threads to show real-time bandwidth and
 * detect stalls.
 * ────────────────────────────────────────────────────────────── */

typedef struct {
    pthread_mutex_t  mutex;
    size_t           total_bytes;
    struct timeval   start_time;
    size_t           window_bytes;
    struct timeval   window_start;
