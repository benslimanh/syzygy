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
 * ratelimit.c - Native standalone token-bucket rate-limiting module (ABI v1).
 *
 * Works over plain HTTP/1.1 as well as HTTPS without ModSecurity or external
 * sidecars. Allocates a MAP_SHARED 4-way set-associative token-bucket table
 * in init() (before worker fork) so pre-fork workers enforce a single
 * unified rate limit per client key.
 *
 * Usage:
 *   ./syzygy -M modules/ratelimit.so:rps=50,burst=100,key=ip,prefix=/api/
 *
 * Supported options (comma- or semicolon-delimited):
 *   rps=<N> | rate=<N>     Refill rate in requests/sec (default: 20)
 *   burst=<N>              Bucket capacity in tokens (default: max(rps, 20))
 *   key=ip|xff|global|header:<Header-Name>
 *                          Client bucketing key (default: ip)
 *   prefix=<URI-prefix>    Only rate-limit paths starting with prefix
 *   exempt_health=0|1      Skip /healthz and /metrics (default: 1)
 *   status=<HTTP-code>     Rejection status code (default: 429)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../include/syzygy_hooks.h"
#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>

#define RL_NSETS    1024u
#define RL_WAYS     4u
#define RL_NLOCKS   64u
#define RL_MTOK_ONE UINT64_C(1000)

typedef enum {
    RL_KEY_IP     = 0,
    RL_KEY_XFF    = 1,
    RL_KEY_HEADER = 2,
    RL_KEY_GLOBAL = 3
} rl_key_mode_t;

typedef struct {
    uint64_t tag;         /* full 64-bit FNV-1a hash (0 = empty) */
    uint64_t mtok;        /* available millitokens (1000 = 1 request) */
    uint64_t last_ns;     /* last refill timestamp (monotonic ns) */
    char     key[96];     /* stored key to prevent hash-collision aliasing */
} rl_bucket_t;

typedef struct {
    atomic_uint_fast64_t rps;
    atomic_uint_fast64_t burst;
    atomic_int           key_mode;
    atomic_int           exempt_health;
    atomic_int           reject_status;
    char                 header_name[64];
    char                 uri_prefix[128];
    pthread_mutex_t      cfg_mtx;
    pthread_mutex_t      locks[RL_NLOCKS];
    rl_bucket_t          sets[RL_NSETS][RL_WAYS];
} rl_shm_t;

typedef struct {
    const syzygy_host_v1_t *host;
    uint32_t                mod_id;
    rl_shm_t               *shm;
} rl_ctx_t;

typedef struct {
    uint64_t limit;
    uint64_t remaining;
    uint64_t reset_sec;
} rl_req_meta_t;

static uint64_t fnv1a_str(const char *s)
{
    uint64_t h = UINT64_C(1469598103934665603);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= *p;
        h *= UINT64_C(1099511628211);
    }
    return h ? h : 1u;
}

static void parse_rl_config(rl_shm_t *shm, const char *cfg, size_t cfglen)
{
    uint64_t rps = 20;
    uint64_t burst = 0;
    bool burst_set = false;
    int key_mode = RL_KEY_IP;
    int exempt_health = 1;
    int reject_status = 429;
    char hdr_name[64] = {0};
    char prefix[128] = {0};

    if (cfg && cfglen > 0) {
        char buf[1024];
        size_t copy = cfglen < sizeof buf - 1 ? cfglen : sizeof buf - 1;
        memcpy(buf, cfg, copy);
        buf[copy] = '\0';

        char *save = NULL;
        for (char *tok = strtok_r(buf, ",;", &save); tok; tok = strtok_r(NULL, ",;", &save)) {
            while (*tok == ' ' || *tok == '\t') tok++;
            char *eq = strchr(tok, '=');
            if (!eq) continue;
            *eq = '\0';
            char *k = tok;
            char *v = eq + 1;
            size_t kl = strlen(k);
            while (kl > 0 && isspace((unsigned char)k[kl - 1])) k[--kl] = '\0';
            while (*v == ' ' || *v == '\t') v++;
            size_t vl = strlen(v);
            while (vl > 0 && isspace((unsigned char)v[vl - 1])) v[--vl] = '\0';

            if (!strcasecmp(k, "rps") || !strcasecmp(k, "rate")) {
                unsigned long n = strtoul(v, NULL, 10);
                if (n >= 1 && n <= 10000000UL) rps = (uint64_t)n;
            } else if (!strcasecmp(k, "burst")) {
                unsigned long n = strtoul(v, NULL, 10);
                if (n >= 1 && n <= 10000000UL) { burst = (uint64_t)n; burst_set = true; }
            } else if (!strcasecmp(k, "key")) {
                if (!strcasecmp(v, "ip")) {
                    key_mode = RL_KEY_IP;
                } else if (!strcasecmp(v, "xff")) {
                    key_mode = RL_KEY_XFF;
                } else if (!strcasecmp(v, "global")) {
                    key_mode = RL_KEY_GLOBAL;
                } else if (!strncasecmp(v, "header:", 7) && v[7] != '\0') {
                    key_mode = RL_KEY_HEADER;
                    snprintf(hdr_name, sizeof hdr_name, "%s", v + 7);
                }
            } else if (!strcasecmp(k, "prefix")) {
                snprintf(prefix, sizeof prefix, "%s", v);
            } else if (!strcasecmp(k, "exempt_health")) {
                exempt_health = atoi(v) ? 1 : 0;
            } else if (!strcasecmp(k, "status")) {
                int st = atoi(v);
                if (st >= 400 && st <= 599) reject_status = st;
            }
        }
    }

    if (!burst_set) burst = rps > 20 ? rps : 20;

    pthread_mutex_lock(&shm->cfg_mtx);
    atomic_store_explicit(&shm->rps, rps, memory_order_relaxed);
    atomic_store_explicit(&shm->burst, burst, memory_order_relaxed);
    atomic_store_explicit(&shm->key_mode, key_mode, memory_order_relaxed);
    atomic_store_explicit(&shm->exempt_health, exempt_health, memory_order_relaxed);
    atomic_store_explicit(&shm->reject_status, reject_status, memory_order_relaxed);
    snprintf(shm->header_name, sizeof shm->header_name, "%s", hdr_name);
    snprintf(shm->uri_prefix, sizeof shm->uri_prefix, "%s", prefix);
    pthread_mutex_unlock(&shm->cfg_mtx);
}

static int rl_init(void **ctxp, const char *cfg, size_t cfglen,
                   const syzygy_host_v1_t *host, uint32_t module_id)
{
    if (!host || host->host_abi < SYZYGY_ABI_V1) return -1;

    rl_shm_t *shm = mmap(NULL, sizeof *shm, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) return -1;
    memset(shm, 0, sizeof *shm);

    pthread_mutexattr_t ma;
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(&shm->cfg_mtx, &ma);
    for (size_t i = 0; i < RL_NLOCKS; i++)
        pthread_mutex_init(&shm->locks[i], &ma);
    pthread_mutexattr_destroy(&ma);

    parse_rl_config(shm, cfg, cfglen);

    rl_ctx_t *ctx = calloc(1, sizeof *ctx);
    if (!ctx) {
        munmap(shm, sizeof *shm);
        return -1;
    }
    ctx->host   = host;
    ctx->mod_id = module_id;
    ctx->shm    = shm;
    *ctxp = ctx;

    host->log(SYZYGY_LOG_INFO,
              "ratelimit module initialised (rps=%llu, burst=%llu)",
              (unsigned long long)atomic_load(&shm->rps),
              (unsigned long long)atomic_load(&shm->burst));
    return 0;
}

static int rl_reload(void *vctx, const char *cfg, size_t cfglen)
{
    rl_ctx_t *ctx = vctx;
    if (!ctx || !ctx->shm) return -1;
    parse_rl_config(ctx->shm, cfg, cfglen);
    return 0;
}

static void rl_shutdown(void *vctx)
{
    rl_ctx_t *ctx = vctx;
    if (!ctx) return;
    if (ctx->shm) {
        for (size_t i = 0; i < RL_NLOCKS; i++)
            pthread_mutex_destroy(&ctx->shm->locks[i]);
        pthread_mutex_destroy(&ctx->shm->cfg_mtx);
        munmap(ctx->shm, sizeof *ctx->shm);
    }
    free(ctx);
}

static void extract_client_key(rl_ctx_t *ctx, syzygy_req_t *r,
                               char *out, size_t cap)
{
    rl_shm_t *shm = ctx->shm;
    int mode = atomic_load_explicit(&shm->key_mode, memory_order_relaxed);
    if (mode == RL_KEY_GLOBAL) {
        snprintf(out, cap, "global");
        return;
    }
    if (mode == RL_KEY_XFF) {
        const char *xff = ctx->host->header_get(r, "X-Forwarded-For");
        if (xff && xff[0]) {
            while (*xff == ' ' || *xff == '\t') xff++;
            const char *comma = strchr(xff, ',');
            size_t len = comma ? (size_t)(comma - xff) : strlen(xff);
            while (len > 0 && isspace((unsigned char)xff[len - 1])) len--;
            if (len > 0) {
                size_t copy = len < cap - 1 ? len : cap - 1;
                memcpy(out, xff, copy);
                out[copy] = '\0';
                return;
            }
        }
    } else if (mode == RL_KEY_HEADER) {
        char hname[64];
        pthread_mutex_lock(&shm->cfg_mtx);
        snprintf(hname, sizeof hname, "%s", shm->header_name);
        pthread_mutex_unlock(&shm->cfg_mtx);
        if (hname[0]) {
            const char *hv = ctx->host->header_get(r, hname);
            if (hv && hv[0]) {
                snprintf(out, cap, "h:%s", hv);
                return;
            }
        }
    }
    const char *ip = ctx->host->remote_addr(r);
    snprintf(out, cap, "%s", (ip && ip[0]) ? ip : "unknown");
}

static int rl_on_request_headers(void *vctx, syzygy_req_t *r)
{
    rl_ctx_t *ctx = vctx;
    if (!ctx || !ctx->shm || !ctx->host) return SYZYGY_PASS;
    rl_shm_t *shm = ctx->shm;

    const char *path = NULL;
    size_t plen = 0;
    if (ctx->host->path(r, &path, &plen) < 0 || !path) return SYZYGY_PASS;

    if (atomic_load_explicit(&shm->exempt_health, memory_order_relaxed)) {
        if ((plen == 8 && memcmp(path, "/healthz", 8) == 0) ||
            (plen == 8 && memcmp(path, "/metrics", 8) == 0)) {
            return SYZYGY_PASS;
        }
    }

    char pfx[128];
    pthread_mutex_lock(&shm->cfg_mtx);
    snprintf(pfx, sizeof pfx, "%s", shm->uri_prefix);
    pthread_mutex_unlock(&shm->cfg_mtx);
    if (pfx[0]) {
        size_t pfx_len = strlen(pfx);
        if (plen < pfx_len || memcmp(path, pfx, pfx_len) != 0)
            return SYZYGY_PASS;
    }

    char key[96];
    extract_client_key(ctx, r, key, sizeof key);
    uint64_t tag = fnv1a_str(key);
    uint32_t set_idx = (uint32_t)(tag % RL_NSETS);
    uint32_t lock_idx = set_idx % RL_NLOCKS;

    uint64_t rps = atomic_load_explicit(&shm->rps, memory_order_relaxed);
    uint64_t burst = atomic_load_explicit(&shm->burst, memory_order_relaxed);
    if (rps == 0) rps = 1;
    if (burst == 0) burst = 1;
    uint64_t cap_mtok = burst * RL_MTOK_ONE;
    uint64_t now_ns = ctx->host->now_ns();

    pthread_mutex_lock(&shm->locks[lock_idx]);

    rl_bucket_t *set = shm->sets[set_idx];
    rl_bucket_t *chosen = NULL;
    size_t oldest_way = 0;
    uint64_t oldest_ns = UINT64_MAX;

    for (size_t w = 0; w < RL_WAYS; w++) {
        if (set[w].tag == tag && strcmp(set[w].key, key) == 0) {
            chosen = &set[w];
            break;
        }
        if (set[w].tag == 0 && !chosen) {
            chosen = &set[w];
        }
        if (set[w].last_ns < oldest_ns) {
            oldest_ns = set[w].last_ns;
            oldest_way = w;
        }
    }
    if (!chosen) {
        chosen = &set[oldest_way];
        chosen->tag = 0;
    }

    if (chosen->tag == 0) {
        chosen->tag = tag;
        snprintf(chosen->key, sizeof chosen->key, "%s", key);
        chosen->mtok = cap_mtok;
        chosen->last_ns = now_ns;
    } else if (now_ns > chosen->last_ns) {
        uint64_t elapsed_ns = now_ns - chosen->last_ns;
        /* Avoid uint64 overflow on long idle gaps (> 1 hour -> full refill) */
        if (elapsed_ns >= UINT64_C(3600000000000)) {
            chosen->mtok = cap_mtok;
        } else {
            uint64_t add_mtok = (elapsed_ns * rps * RL_MTOK_ONE) / UINT64_C(1000000000);
            uint64_t next_mtok = chosen->mtok + add_mtok;
            chosen->mtok = next_mtok > cap_mtok ? cap_mtok : next_mtok;
        }
        chosen->last_ns = now_ns;
    }

    bool allowed = false;
    uint64_t rem_tokens = 0;
    uint64_t retry_after = 1;

    if (chosen->mtok >= RL_MTOK_ONE) {
        chosen->mtok -= RL_MTOK_ONE;
        allowed = true;
        rem_tokens = chosen->mtok / RL_MTOK_ONE;
        uint64_t deficit_mtok = cap_mtok > chosen->mtok ? (cap_mtok - chosen->mtok) : 0;
        retry_after = (deficit_mtok + (rps * RL_MTOK_ONE) - 1) / (rps * RL_MTOK_ONE);
        if (retry_after == 0) retry_after = 1;
    } else {
        uint64_t need_mtok = RL_MTOK_ONE - chosen->mtok;
        retry_after = (need_mtok + (rps * RL_MTOK_ONE) - 1) / (rps * RL_MTOK_ONE);
        if (retry_after == 0) retry_after = 1;
    }

    pthread_mutex_unlock(&shm->locks[lock_idx]);

    if (allowed) {
        rl_req_meta_t *meta = ctx->host->mem_alloc(r, sizeof *meta);
        if (meta) {
            meta->limit     = burst;
            meta->remaining = rem_tokens;
            meta->reset_sec = retry_after;
            ctx->host->local_set(r, ctx->mod_id, meta);
        }
        return SYZYGY_PASS;
    }

    int status = atomic_load_explicit(&shm->reject_status, memory_order_relaxed);
    char lim_s[32], reset_s[32], body[160];
    snprintf(lim_s, sizeof lim_s, "%llu", (unsigned long long)burst);
    snprintf(reset_s, sizeof reset_s, "%llu", (unsigned long long)retry_after);
    int bl = snprintf(body, sizeof body,
                      "{\"error\":\"too_many_requests\",\"retry_after\":%llu}\n",
                      (unsigned long long)retry_after);
    if (bl < 0) bl = 0;

    syzygy_resp_t *rs = ctx->host->resp_begin(r, status);
    ctx->host->resp_set_header(rs, "Content-Type", "application/json; charset=utf-8");
    ctx->host->resp_set_header(rs, "Retry-After", reset_s);
    ctx->host->resp_set_header(rs, "X-RateLimit-Limit", lim_s);
    ctx->host->resp_set_header(rs, "X-RateLimit-Remaining", "0");
    ctx->host->resp_set_header(rs, "X-RateLimit-Reset", reset_s);
    ctx->host->resp_send(rs, body, (size_t)bl);
    return SYZYGY_HANDLED;
}

static int rl_on_response_headers(void *vctx, syzygy_req_t *r, syzygy_resp_t *rs)
{
    rl_ctx_t *ctx = vctx;
    if (!ctx || !ctx->host || !rs) return SYZYGY_PASS;
    rl_req_meta_t *meta = ctx->host->local_get(r, ctx->mod_id);
    if (!meta) return SYZYGY_PASS;

    char lim_s[32], rem_s[32], rst_s[32];
    snprintf(lim_s, sizeof lim_s, "%llu", (unsigned long long)meta->limit);
    snprintf(rem_s, sizeof rem_s, "%llu", (unsigned long long)meta->remaining);
    snprintf(rst_s, sizeof rst_s, "%llu", (unsigned long long)meta->reset_sec);
    ctx->host->resp_set_header(rs, "X-RateLimit-Limit", lim_s);
    ctx->host->resp_set_header(rs, "X-RateLimit-Remaining", rem_s);
    ctx->host->resp_set_header(rs, "X-RateLimit-Reset", rst_s);
    return SYZYGY_PASS;
}

static const syzygy_module_v1_t ratelimit_v1_desc = {
    .magic               = SYZYGY_MODULE_MAGIC,
    .abi_version         = SYZYGY_ABI_V1,
    .ctx_size            = sizeof(rl_ctx_t),
    .name                = "ratelimit",
    .init                = rl_init,
    .shutdown            = rl_shutdown,
    .reload              = rl_reload,
    .on_request_headers  = rl_on_request_headers,
    .on_request_body     = NULL,
    .on_response_headers = rl_on_response_headers,
    .on_response_body    = NULL,
    .on_log              = NULL,
    .on_wakeup           = NULL,
};

const syzygy_module_v1_t *syzygy_module_register_v1(void)
{
    return &ratelimit_v1_desc;
}
