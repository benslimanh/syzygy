/***************************************************************************
 *                                                                         *
 *   ____ ___  _ ____ ___  _ ________  _                                   *
 *  / ___\\  \///_   \\  \///  __/\  \//                                   *
 *  |    \ \  /  /   / \  / | |  _ \  /                                    *
 *  \___ | / /  /   /_ / /  | |_// / /                                     *
 *  \____//_/   \____//_/   \____\/_/                                      *
 *                                                                         *
 *  Syzygy                                                                 *
 *                                                                         *
 *  Created by Hamza Bensliman <benslimanh> for 2026                       *
 *                                                                         *
 *  This software is licensed under the terms of the MIT license.          *
 *  You may use, copy, modify, merge, publish, distribute and/or sell      *
 *  copies of the Software, and permit persons to whom the Software is     *
 *  furnished to do so, under the terms of the MIT license.                *
 *                                                                         *
 *  This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF  *
 *  ANY KIND, either express or implied.                                   *
 *                                                                         *
 ***************************************************************************/

/*
 * tls.c - mbedTLS initialisation, per-connection non-blocking handshake,
 * ALPN (h2 / http/1.1), and cross-worker TLS 1.2 + TLS 1.3 session ticket
 * resumption backed by shared memory and an optional shared ticket key file.
 */
#include "tls.h"
#include "h2.h"
#include "metrics.h"
#include <mbedtls/ssl_ticket.h>
#include <psa/crypto.h>
#include <stdatomic.h>

#define TICKET_NAME_LEN 4
#define TICKET_KEY_LEN  32
#define TICKET_RAW_ONE  (TICKET_NAME_LEN + TICKET_KEY_LEN) /* 36 bytes */
#define TICKET_RAW_TWO  (2 * TICKET_RAW_ONE)               /* 72 bytes */

typedef struct {
    pthread_mutex_t      mtx;
    atomic_uint_fast64_t gen;
    uint32_t             lifetime;
    time_t               rotated_at;
    bool                 external_file;
    unsigned char        prev_name[TICKET_NAME_LEN];
    unsigned char        prev_key[TICKET_KEY_LEN];
    unsigned char        curr_name[TICKET_NAME_LEN];
    unsigned char        curr_key[TICKET_KEY_LEN];
} tls_ticket_shm_t;

mbedtls_x509_crt              g_srvcert;
mbedtls_pk_context            g_srvkey;
mbedtls_ctr_drbg_context      g_ctr_drbg;
mbedtls_entropy_context       g_entropy;
mbedtls_ssl_config            g_ssl_conf;

static bool                       g_tls_ready = false;
static bool                       g_worker_ticket_ready = false;
static mbedtls_ssl_ticket_context g_ticket_ctx;
static uint64_t                   g_worker_ticket_gen = 0;
static tls_ticket_shm_t          *g_ticket_shm = NULL;

static const char *g_alpn_protos[] = { "h2", "http/1.1", NULL };
static const char *g_alpn_http1[]  = { "http/1.1", NULL };

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool is_all_hex(const unsigned char *buf, size_t len, size_t *trimmed_len)
{
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' '  || buf[len - 1] == '\t'))
        len--;
    if (len < TICKET_RAW_ONE * 2 || (len % 2) != 0) return false;
    for (size_t i = 0; i < len; i++) {
        if (hex_nibble((char)buf[i]) < 0) return false;
    }
    *trimmed_len = len;
    return true;
}

static int load_ticket_key_file(const char *path,
                                unsigned char prev_name[TICKET_NAME_LEN],
                                unsigned char prev_key[TICKET_KEY_LEN],
                                unsigned char curr_name[TICKET_NAME_LEN],
                                unsigned char curr_key[TICKET_KEY_LEN],
                                bool *has_prev_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    unsigned char raw[256];
    ssize_t n = read(fd, raw, sizeof raw);
    close(fd);
    if (n < (ssize_t)TICKET_RAW_ONE) return -1;

    unsigned char decoded[TICKET_RAW_TWO];
    const unsigned char *bytes = raw;
    size_t blen = (size_t)n;

    size_t hexlen = 0;
    if (is_all_hex(raw, (size_t)n, &hexlen)) {
        size_t outcap = MIN(hexlen / 2, sizeof decoded);
        for (size_t i = 0; i < outcap; i++) {
            int hi = hex_nibble((char)raw[2 * i]);
            int lo = hex_nibble((char)raw[2 * i + 1]);
            if (hi < 0 || lo < 0) return -1;
            decoded[i] = (unsigned char)((hi << 4) | lo);
        }
        bytes = decoded;
        blen = outcap;
    }

    if (blen >= TICKET_RAW_TWO) {
        memcpy(prev_name, bytes, TICKET_NAME_LEN);
        memcpy(prev_key,  bytes + TICKET_NAME_LEN, TICKET_KEY_LEN);
        memcpy(curr_name, bytes + TICKET_RAW_ONE, TICKET_NAME_LEN);
        memcpy(curr_key,  bytes + TICKET_RAW_ONE + TICKET_NAME_LEN, TICKET_KEY_LEN);
        if (has_prev_out) *has_prev_out = true;
    } else if (blen >= TICKET_RAW_ONE) {
        memcpy(curr_name, bytes, TICKET_NAME_LEN);
        memcpy(curr_key,  bytes + TICKET_NAME_LEN, TICKET_KEY_LEN);
        if (has_prev_out) *has_prev_out = false;
    } else {
        return -1;
    }
    mbedtls_platform_zeroize(raw, sizeof raw);
    mbedtls_platform_zeroize(decoded, sizeof decoded);
    return 0;
}

static int worker_sync_ticket_keys(void)
{
    if (!g_ticket_shm || !g_worker_ticket_ready) return 0;
    uint64_t shm_gen = atomic_load_explicit(&g_ticket_shm->gen, memory_order_acquire);
    if (g_worker_ticket_gen == shm_gen) return 0;

    unsigned char pn[TICKET_NAME_LEN], pk[TICKET_KEY_LEN];
    unsigned char cn[TICKET_NAME_LEN], ck[TICKET_KEY_LEN];
    uint32_t life;

    pthread_mutex_lock(&g_ticket_shm->mtx);
    shm_gen = atomic_load_explicit(&g_ticket_shm->gen, memory_order_relaxed);
    life = g_ticket_shm->lifetime;
    memcpy(pn, g_ticket_shm->prev_name, TICKET_NAME_LEN);
    memcpy(pk, g_ticket_shm->prev_key,  TICKET_KEY_LEN);
    memcpy(cn, g_ticket_shm->curr_name, TICKET_NAME_LEN);
    memcpy(ck, g_ticket_shm->curr_key,  TICKET_KEY_LEN);
    pthread_mutex_unlock(&g_ticket_shm->mtx);

    /* Calling rotate twice populates keys[0]=prev and keys[1]=curr (active). */
    int r1 = mbedtls_ssl_ticket_rotate(&g_ticket_ctx, pn, TICKET_NAME_LEN,
                                       pk, TICKET_KEY_LEN, life);
    int r2 = mbedtls_ssl_ticket_rotate(&g_ticket_ctx, cn, TICKET_NAME_LEN,
                                       ck, TICKET_KEY_LEN, life);
    mbedtls_platform_zeroize(pk, sizeof pk);
    mbedtls_platform_zeroize(ck, sizeof ck);
    if (r1 != 0 || r2 != 0) return -1;

    g_worker_ticket_gen = shm_gen;
    return 0;
}

static void maybe_rotate_shared_tickets(void)
{
    if (!g_ticket_shm || g_ticket_shm->external_file) return;
    time_t now = time(NULL);
    if (now - g_ticket_shm->rotated_at < (time_t)g_ticket_shm->lifetime)
        return;

    pthread_mutex_lock(&g_ticket_shm->mtx);
    now = time(NULL);
    if (now - g_ticket_shm->rotated_at >= (time_t)g_ticket_shm->lifetime) {
        unsigned char new_material[TICKET_RAW_ONE];
        if (mbedtls_ctr_drbg_random(&g_ctr_drbg, new_material,
                                    sizeof new_material) == 0) {
            memcpy(g_ticket_shm->prev_name, g_ticket_shm->curr_name, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->prev_key,  g_ticket_shm->curr_key,  TICKET_KEY_LEN);
            memcpy(g_ticket_shm->curr_name, new_material, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->curr_key,  new_material + TICKET_NAME_LEN, TICKET_KEY_LEN);
            /* Ensure prev_name and curr_name remain distinct so lookup is unambiguous */
            if (memcmp(g_ticket_shm->prev_name, g_ticket_shm->curr_name, TICKET_NAME_LEN) == 0)
                g_ticket_shm->curr_name[0] ^= 0x01u;
            g_ticket_shm->rotated_at = now;
            atomic_fetch_add_explicit(&g_ticket_shm->gen, 1, memory_order_release);
            mbedtls_platform_zeroize(new_material, sizeof new_material);
        }
    }
    pthread_mutex_unlock(&g_ticket_shm->mtx);
}

static int syzygy_ticket_write(void *p_ticket,
                               const mbedtls_ssl_session *session,
                               unsigned char *start,
                               const unsigned char *end,
                               size_t *tlen,
                               uint32_t *lifetime)
{
    maybe_rotate_shared_tickets();
    worker_sync_ticket_keys();
    int rc = mbedtls_ssl_ticket_write(p_ticket, session, start, end, tlen, lifetime);
    if (rc == 0 && g_metrics) {
        atomic_fetch_add_explicit(&g_metrics->tls_tickets_issued, 1,
                                  memory_order_relaxed);
    }
    return rc;
}

static int syzygy_ticket_parse(void *p_ticket,
                               mbedtls_ssl_session *session,
                               unsigned char *buf,
                               size_t len)
{
    worker_sync_ticket_keys();
    int rc = mbedtls_ssl_ticket_parse(p_ticket, session, buf, len);
    if (rc == 0 && g_metrics) {
        atomic_fetch_add_explicit(&g_metrics->tls_tickets_resumed, 1,
                                  memory_order_relaxed);
    }
    return rc;
}

int tls_reload_tickets(void)
{
    if (!g_ticket_shm) return 0;
    if (g_cfg.tls_ticket_key_path[0]) {
        unsigned char pn[TICKET_NAME_LEN], pk[TICKET_KEY_LEN];
        unsigned char cn[TICKET_NAME_LEN], ck[TICKET_KEY_LEN];
        bool has_prev = false;
        if (load_ticket_key_file(g_cfg.tls_ticket_key_path,
                                 pn, pk, cn, ck, &has_prev) < 0) {
            syzygy_log(LOG_ERR, "TLS: failed to reload ticket key %s",
                       g_cfg.tls_ticket_key_path);
            return -1;
        }
        pthread_mutex_lock(&g_ticket_shm->mtx);
        if (has_prev) {
            memcpy(g_ticket_shm->prev_name, pn, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->prev_key,  pk, TICKET_KEY_LEN);
        } else {
            /* Preserve the currently active key as prev for zero-drop rotation */
            memcpy(g_ticket_shm->prev_name, g_ticket_shm->curr_name, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->prev_key,  g_ticket_shm->curr_key,  TICKET_KEY_LEN);
        }
        memcpy(g_ticket_shm->curr_name, cn, TICKET_NAME_LEN);
        memcpy(g_ticket_shm->curr_key,  ck, TICKET_KEY_LEN);
        g_ticket_shm->rotated_at = time(NULL);
        atomic_fetch_add_explicit(&g_ticket_shm->gen, 1, memory_order_release);
        pthread_mutex_unlock(&g_ticket_shm->mtx);
        mbedtls_platform_zeroize(pk, sizeof pk);
        mbedtls_platform_zeroize(ck, sizeof ck);
    }
    return worker_sync_ticket_keys();
}

static int init_shared_tickets(mbedtls_ctr_drbg_context *drbg)
{
    if (g_ticket_shm) return 0;
    g_ticket_shm = mmap(NULL, sizeof *g_ticket_shm,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_ticket_shm == MAP_FAILED) {
        g_ticket_shm = NULL;
        return -1;
    }
    memset(g_ticket_shm, 0, sizeof *g_ticket_shm);

    pthread_mutexattr_t ma;
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(&g_ticket_shm->mtx, &ma);
    pthread_mutexattr_destroy(&ma);

    uint32_t life = g_cfg.tls_ticket_lifetime_sec
                    ? g_cfg.tls_ticket_lifetime_sec
                    : SYZYGY_DEFAULT_TICKET_SEC;
    /* RFC 8446 s4.6.1: TLS 1.3 ticket lifetime must be < 7 days (604800s) */
    if (life >= 604800) life = 604799;
    g_ticket_shm->lifetime = life;
    g_ticket_shm->rotated_at = time(NULL);

    /* Generate baseline random keys first so prev is always valid */
    unsigned char rnd[TICKET_RAW_TWO];
    if (mbedtls_ctr_drbg_random(drbg, rnd, sizeof rnd) != 0)
        return -1;
    memcpy(g_ticket_shm->prev_name, rnd, TICKET_NAME_LEN);
    memcpy(g_ticket_shm->prev_key,  rnd + TICKET_NAME_LEN, TICKET_KEY_LEN);
    memcpy(g_ticket_shm->curr_name, rnd + TICKET_RAW_ONE, TICKET_NAME_LEN);
    memcpy(g_ticket_shm->curr_key,  rnd + TICKET_RAW_ONE + TICKET_NAME_LEN, TICKET_KEY_LEN);
    if (memcmp(g_ticket_shm->prev_name, g_ticket_shm->curr_name, TICKET_NAME_LEN) == 0)
        g_ticket_shm->curr_name[0] ^= 0x01u;
    mbedtls_platform_zeroize(rnd, sizeof rnd);

    if (g_cfg.tls_ticket_key_path[0]) {
        bool has_prev = false;
        unsigned char pn[TICKET_NAME_LEN], pk[TICKET_KEY_LEN];
        unsigned char cn[TICKET_NAME_LEN], ck[TICKET_KEY_LEN];
        if (load_ticket_key_file(g_cfg.tls_ticket_key_path,
                                 pn, pk, cn, ck, &has_prev) < 0) {
            syzygy_log(LOG_ERR, "TLS: invalid ticket key file %s (need >=36 raw bytes or >=72 hex chars)",
                       g_cfg.tls_ticket_key_path);
            return -1;
        }
        if (has_prev) {
            memcpy(g_ticket_shm->prev_name, pn, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->prev_key,  pk, TICKET_KEY_LEN);
        } else {
            memcpy(g_ticket_shm->prev_name, cn, TICKET_NAME_LEN);
            memcpy(g_ticket_shm->prev_key,  ck, TICKET_KEY_LEN);
        }
        memcpy(g_ticket_shm->curr_name, cn, TICKET_NAME_LEN);
        memcpy(g_ticket_shm->curr_key,  ck, TICKET_KEY_LEN);
        g_ticket_shm->external_file = true;
        mbedtls_platform_zeroize(pk, sizeof pk);
        mbedtls_platform_zeroize(ck, sizeof ck);
    }

    atomic_init(&g_ticket_shm->gen, 1);
    return 0;
}

int tls_init(const char *cert, const char *key, bool tls13_only,
             const char *ciphers, const char *ciphersuites)
{
    (void)ciphers;
    (void)ciphersuites;
    if (g_tls_ready) tls_shutdown();
    psa_crypto_init();
    mbedtls_x509_crt_init(&g_srvcert);
    mbedtls_pk_init(&g_srvkey);
    mbedtls_ssl_config_init(&g_ssl_conf);

    mbedtls_ctr_drbg_context temp_drbg;
    mbedtls_entropy_context temp_entropy;
    mbedtls_ctr_drbg_init(&temp_drbg);
    mbedtls_entropy_init(&temp_entropy);

    const unsigned char pers[] = "syzygy_init";
    if (mbedtls_ctr_drbg_seed(&temp_drbg, mbedtls_entropy_func, &temp_entropy,
                              pers, sizeof pers - 1) != 0) {
        mbedtls_ctr_drbg_free(&temp_drbg);
        mbedtls_entropy_free(&temp_entropy);
        goto fail;
    }

    if (mbedtls_x509_crt_parse_file(&g_srvcert, cert) != 0) {
        syzygy_log(LOG_ERR, "TLS: cannot load cert %s", cert);
        mbedtls_ctr_drbg_free(&temp_drbg);
        mbedtls_entropy_free(&temp_entropy);
        goto fail;
    }
    if (mbedtls_pk_parse_keyfile(&g_srvkey, key, NULL,
                                 mbedtls_ctr_drbg_random, &temp_drbg) != 0) {
        syzygy_log(LOG_ERR, "TLS: cannot load key %s", key);
        mbedtls_ctr_drbg_free(&temp_drbg);
        mbedtls_entropy_free(&temp_entropy);
        goto fail;
    }

    if (init_shared_tickets(&temp_drbg) < 0) {
        mbedtls_ctr_drbg_free(&temp_drbg);
        mbedtls_entropy_free(&temp_entropy);
        goto fail;
    }

    mbedtls_ctr_drbg_free(&temp_drbg);
    mbedtls_entropy_free(&temp_entropy);

    if (mbedtls_ssl_config_defaults(&g_ssl_conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        goto fail;
    mbedtls_ssl_conf_authmode(&g_ssl_conf, MBEDTLS_SSL_VERIFY_NONE);

    mbedtls_ssl_conf_ca_chain(&g_ssl_conf, g_srvcert.next, NULL);
    if (mbedtls_ssl_conf_own_cert(&g_ssl_conf, &g_srvcert, &g_srvkey) != 0)
        goto fail;
    if (tls13_only) {
        mbedtls_ssl_conf_min_version(&g_ssl_conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                     MBEDTLS_SSL_MINOR_VERSION_4); /* TLS 1.3 only */
        mbedtls_ssl_conf_max_version(&g_ssl_conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                     MBEDTLS_SSL_MINOR_VERSION_4);
    } else {
        mbedtls_ssl_conf_min_version(&g_ssl_conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                     MBEDTLS_SSL_MINOR_VERSION_3); /* TLS 1.2+ */
    }
    mbedtls_ssl_conf_alpn_protocols(&g_ssl_conf,
        (g_cfg.nmodules || g_cfg.nv1modules) ? g_alpn_http1 : g_alpn_protos);
    g_tls_ready = true;
    return 0;

fail:
    tls_shutdown();
    return -1;
}

int tls_worker_init(void)
{
    if (!g_tls_ready) return 0;

    psa_crypto_init();
    mbedtls_ctr_drbg_init(&g_ctr_drbg);
    mbedtls_entropy_init(&g_entropy);

    char pers[48];
    int plen = snprintf(pers, sizeof pers, "syzygy_worker_%d", (int)getpid());
    if (plen < 0) plen = 13;
    if (mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
                              (const unsigned char *)pers, (size_t)plen) != 0) {
        return -1;
    }

    mbedtls_ssl_conf_rng(&g_ssl_conf, mbedtls_ctr_drbg_random, &g_ctr_drbg);

    /* Configure cross-worker session tickets (TLS 1.2 + TLS 1.3). */
    mbedtls_ssl_ticket_init(&g_ticket_ctx);
    uint32_t life = g_ticket_shm ? g_ticket_shm->lifetime : SYZYGY_DEFAULT_TICKET_SEC;
    if (mbedtls_ssl_ticket_setup(&g_ticket_ctx, mbedtls_ctr_drbg_random, &g_ctr_drbg,
                                 MBEDTLS_CIPHER_AES_256_GCM, life) != 0) {
        mbedtls_ssl_ticket_free(&g_ticket_ctx);
        return -1;
    }
    g_worker_ticket_ready = true;
    g_worker_ticket_gen = 0;
    if (worker_sync_ticket_keys() < 0) {
        g_worker_ticket_ready = false;
        mbedtls_ssl_ticket_free(&g_ticket_ctx);
        return -1;
    }

    mbedtls_ssl_conf_session_tickets_cb(&g_ssl_conf,
                                        syzygy_ticket_write,
                                        syzygy_ticket_parse,
                                        &g_ticket_ctx);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
    mbedtls_ssl_conf_new_session_tickets(&g_ssl_conf, 2);
#endif
    return 0;
}

void tls_shutdown(void)
{
    if (g_worker_ticket_ready) {
        mbedtls_ssl_ticket_free(&g_ticket_ctx);
        g_worker_ticket_ready = false;
    }
    if (g_ticket_shm) {
        mbedtls_platform_zeroize(g_ticket_shm->prev_key, sizeof g_ticket_shm->prev_key);
        mbedtls_platform_zeroize(g_ticket_shm->curr_key, sizeof g_ticket_shm->curr_key);
        pthread_mutex_destroy(&g_ticket_shm->mtx);
        munmap(g_ticket_shm, sizeof *g_ticket_shm);
        g_ticket_shm = NULL;
    }
    if (!g_tls_ready) return;
    mbedtls_x509_crt_free(&g_srvcert);
    mbedtls_pk_free(&g_srvkey);
    mbedtls_ssl_config_free(&g_ssl_conf);
    mbedtls_ctr_drbg_free(&g_ctr_drbg);
    mbedtls_entropy_free(&g_entropy);
    g_tls_ready = false;
}

int tls_handshake(conn_t *c)
{
    if (!c->ssl_ready) {
        mbedtls_ssl_init(&c->ssl);
        if (mbedtls_ssl_setup(&c->ssl, &g_ssl_conf) != 0) return -1;
        mbedtls_ssl_set_bio(&c->ssl, &c->fd,
                            (mbedtls_ssl_send_t *)mbedtls_net_send,
                            (mbedtls_ssl_recv_t *)mbedtls_net_recv, NULL);
        c->ssl_ready = true;
        c->ssl_hs_done = false;
        c->tls_want_read = true;
        c->tls_want_write = true;
    }
    if (c->ssl_hs_done) return SYZYGY_OK;
    c->tls_want_read = false;
    c->tls_want_write = false;
    int rc = mbedtls_ssl_handshake(&c->ssl);
    if (rc == 0) {
        c->ssl_hs_done = true;
        const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
        if (alpn && strcmp(alpn, "h2") == 0) {
            c->h2_active = true;
            if (h2_session_init(c) < 0) return SYZYGY_ERR;
            c->state = CONN_H2;
        }
        return SYZYGY_OK;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ)  { c->tls_want_read = true;  return SYZYGY_RC_AGAIN; }
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) { c->tls_want_write = true; return SYZYGY_RC_AGAIN; }
    return SYZYGY_ERR;
}
