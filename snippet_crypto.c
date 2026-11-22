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

#include "crypto.h"
#include "util.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <fcntl.h>

/* ── Error logging ─────────────────────────────────────────── */

void log_ssl_errors(const char *ctx)
{
    unsigned long e;
    char buf[256];
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        fprintf(stderr, "[SSL %s] %s\n", ctx, buf);
    }
}

/* ── Secure memory ─────────────────────────────────────────── */

int secure_random(unsigned char *buf, size_t len)
{
    if (RAND_bytes(buf, (int)len) != 1) {
        log_ssl_errors("RAND_bytes");
        return -1;
    }
    return 0;
}

void secure_wipe(void *buf, size_t len)
{
    OPENSSL_cleanse(buf, len);
}

/* ── HKDF-SHA256 chunk key derivation ──────────────────────── */

int derive_chunk_key(const unsigned char *master, size_t mlen,
                     uint32_t chunk_idx,
                     unsigned char *out, size_t olen)
{
    int ret = -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) { log_ssl_errors("HKDF-fetch"); return -1; }

    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) return -1;

    uint32_t idx_be = htonl(chunk_idx);
    char salt_str[] = "Veil-Xfer-chunk-v5";

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest",
                                         (char *)"SHA256", 0),
        OSSL_PARAM_construct_octet_string("key",
                                         (void *)master, mlen),
        OSSL_PARAM_construct_octet_string("salt",
                                         salt_str,
                                         strlen(salt_str)),
        OSSL_PARAM_construct_octet_string("info",
                                         &idx_be,
                                         sizeof(idx_be)),
        OSSL_PARAM_construct_end()
    };

    if (EVP_KDF_derive(kctx, out, olen, params) > 0)
        ret = 0;
    else
        log_ssl_errors("HKDF-derive");

    EVP_KDF_CTX_free(kctx);
    return ret;
}

