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
 * tsan_test.c - Deterministic ThreadSanitizer stress suite exercising
 * concurrent Syzygy subsystems:
 *   1. C11 atomic metrics counters + active_connections CAS + Prometheus render
 *   2. L1 LRU + L2 disk cache lookups, writes, prefix purges, and stats
 *   3. Proxy load balancers (RR, leastconn, sticky), health-check thread,
 *      and live proxy_reconfigure()
 *   4. Multi-producer / single-consumer ringbuf log transport
 *   5. Async subrequest pool (concurrent fast completions, cancellations,
 *      and timeout-vs-worker race verification)
 *   6. Native rate-limiting module (modules/ratelimit-tsan.so) token buckets
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "common.h"
#include "config.h"
#include "arena.h"
#include "cache.h"
#include "metrics.h"
#include "proxy.h"
#include "ringbuf.h"
#include "subrequester.h"
#include "syzygy_hooks.h"
#include <assert.h>
#include <dlfcn.h>
#include <poll.h>

cache_t   g_cache;
proxy_t   g_proxy;
ringbuf_t g_log_ring;

/* ---------- 1. Metrics concurrency ---------- */

static void *metrics_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    for (int i = 0; i < 2000; i++) {
        metrics_incr_conn(1);
        metrics_incr_request(200 + (i % 4) * 100, 128);
        atomic_fetch_add_explicit(&g_metrics->cache_hits, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_metrics->cache_misses, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_metrics->proxy_requests, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_metrics->tls_tickets_issued, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_metrics->tls_tickets_resumed, 1, memory_order_relaxed);
        if (tid == 0 && (i % 250) == 0) {
            size_t len = 0;
            char *s = metrics_render_prometheus(&len);
            assert(s != NULL && len > 0);
            free(s);
        }
        metrics_incr_conn(-1);
    }
    return NULL;
}

static void test_metrics_tsan(void)
{
    assert(metrics_init() == 0);
    pthread_t th[8];
    for (int i = 0; i < 8; i++)
        assert(pthread_create(&th[i], NULL, metrics_worker, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 8; i++)
        pthread_join(th[i], NULL);
    assert(atomic_load(&g_metrics->active_connections) == 0);
    assert(atomic_load(&g_metrics->requests_total) == 16000);
    metrics_shutdown();
    printf("[TSAN] metrics atomic concurrency OK\n");
}

/* ---------- 2. Cache (L1 + L2 disk + prefix purge) concurrency ---------- */

static void *cache_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    arena_t a;
    arena_init(&a);
    for (int i = 0; i < 300; i++) {
        char key[128];
        cache_make_key(key, sizeof key, "GET",
                       (i % 2 == 0) ? "/assets/app.js" : "/docs/readme.txt",
                       (tid % 2 == 0) ? "gzip" : "");
        const uint8_t payload[] = "cached-payload-bytes";
        if ((i % 3) == 0) {
            cache_put_ex(&g_cache, key, 200, "text/plain", "\"etag-1\"",
                         "public, max-age=30", (tid % 2 == 0),
                         payload, sizeof payload - 1, 30);
        } else if ((i % 17) == 0) {
            cache_purge_prefix(&g_cache, "/assets/");
        } else {
            cache_hit_t hit;
            if (cache_lookup_arena(&g_cache, key, &a, &hit)) {
                assert(hit.body_len == sizeof payload - 1);
            }
            arena_reset(&a);
        }
        size_t ce = 0, cb = 0;
        cache_stats(&g_cache, &ce, &cb);
    }
    arena_destroy(&a);
    return NULL;
}

static void test_cache_tsan(void)
{
    char ddir[] = "/tmp/syzygy_tsan_cache_XXXXXX";
    assert(mkdtemp(ddir) != NULL);
    assert(cache_init(&g_cache, 128, 8u << 20) == 0);
    assert(cache_set_disk_dir(&g_cache, ddir) == 0);

    pthread_t th[8];
    for (int i = 0; i < 8; i++)
        assert(pthread_create(&th[i], NULL, cache_worker, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 8; i++)
        pthread_join(th[i], NULL);

    cache_purge(&g_cache);
    cache_destroy(&g_cache);
    rmdir(ddir);
    printf("[TSAN] cache (L1 + L2 disk + prefix purge) concurrency OK\n");
}

/* ---------- 3. Mock HTTP upstream for proxy + subrequester ---------- */

typedef struct {
    int         lfd;
    uint16_t    port;
    atomic_bool stop;
} mock_srv_t;

static void *mock_srv_thread(void *arg)
{
    mock_srv_t *m = arg;
    while (!atomic_load_explicit(&m->stop, memory_order_acquire)) {
        struct pollfd pf = { .fd = m->lfd, .events = POLLIN };
        int pr = poll(&pf, 1, 50);
        if (pr <= 0) continue;
        int cfd = accept(m->lfd, NULL, NULL);
        if (cfd < 0) continue;
        char req[1024];
        ssize_t n = read(cfd, req, sizeof req - 1);
        if (n > 0) {
            req[n] = '\0';
            if (strstr(req, "/slow")) {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = 120000000L }; /* 120ms */
                nanosleep(&ts, NULL);
            }
            static const char resp[] =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                "Content-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)!write(cfd, resp, sizeof resp - 1);
        }
        close(cfd);
    }
    return NULL;
}

static void mock_srv_start(mock_srv_t *m, pthread_t *thr)
{
    memset(m, 0, sizeof *m);
    atomic_init(&m->stop, false);
    m->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(m->lfd >= 0);
    int one = 1;
    setsockopt(m->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sin = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = 0,
    };
    assert(bind(m->lfd, (struct sockaddr *)&sin, sizeof sin) == 0);
    assert(listen(m->lfd, 128) == 0);
    socklen_t sl = sizeof sin;
    assert(getsockname(m->lfd, (struct sockaddr *)&sin, &sl) == 0);
    m->port = ntohs(sin.sin_port);
    assert(pthread_create(thr, NULL, mock_srv_thread, m) == 0);
}

static void mock_srv_stop(mock_srv_t *m, pthread_t thr)
{
    atomic_store_explicit(&m->stop, true, memory_order_release);
    pthread_join(thr, NULL);
    close(m->lfd);
}

static void *proxy_worker(void *arg)
{
    int tid = (int)(intptr_t)arg;
    arena_t a;
    arena_init(&a);
    for (int i = 0; i < 40; i++) {
        if (tid == 0 && (i % 10) == 0) {
            proxy_set_lb(&g_proxy, (lb_algo_t)(i % 3), "mysid");
        }
        char *body = NULL;
        size_t blen = 0;
        char ct[64] = {0};
        char sc[160] = {0};
        uint16_t st = 0;
        proxy_do_ex(&g_proxy, &a, "/_test", "127.0.0.1", "mysid=0",
                    &body, &blen, ct, sc, sizeof sc, &st);
        arena_reset(&a);
    }
    arena_destroy(&a);
    return NULL;
}

static void test_proxy_tsan(mock_srv_t *m1, mock_srv_t *m2)
{
    assert(metrics_init() == 0);
    char spec[128];
    snprintf(spec, sizeof spec, "127.0.0.1:%u,127.0.0.1:%u", m1->port, m2->port);
    assert(proxy_init(&g_proxy, spec, 3, 1000) == 0);
    proxy_set_lb(&g_proxy, LB_LEASTCONN, "mysid");
    proxy_start_hc(&g_proxy);

    pthread_t th[6];
    for (int i = 0; i < 6; i++)
        assert(pthread_create(&th[i], NULL, proxy_worker, (void *)(intptr_t)i) == 0);

    /* Concurrent live reconfigure while workers and HC thread are active */
    char spec2[128];
    snprintf(spec2, sizeof spec2, "127.0.0.1:%u", m1->port);
    proxy_reconfigure(&g_proxy, spec2);
    proxy_reconfigure(&g_proxy, spec);

    for (int i = 0; i < 6; i++)
        pthread_join(th[i], NULL);

    proxy_stop_hc(&g_proxy);
    proxy_destroy(&g_proxy);
    metrics_shutdown();
    printf("[TSAN] proxy + healthcheck + live reconfigure concurrency OK\n");
}

/* ---------- 4. Ringbuf MPSC concurrency ---------- */

static void *ring_producer(void *arg)
{
    int tid = (int)(intptr_t)arg;
    char msg[64];
    int len = snprintf(msg, sizeof msg, "worker-%d-log-line\n", tid);
    for (int i = 0; i < 500; i++)
        ringbuf_write(&g_log_ring, msg, (size_t)len);
    return NULL;
}

static void test_ringbuf_tsan(void)
{
    assert(ringbuf_init(&g_log_ring, 65536) == 0);
    pthread_t th[6];
    for (int i = 0; i < 6; i++)
        assert(pthread_create(&th[i], NULL, ring_producer, (void *)(intptr_t)i) == 0);
    char drain[4096];
    for (int k = 0; k < 50; k++) {
        ringbuf_read(&g_log_ring, drain, sizeof drain);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000L };
        nanosleep(&ts, NULL);
    }
    for (int i = 0; i < 6; i++)
        pthread_join(th[i], NULL);
    while (ringbuf_read(&g_log_ring, drain, sizeof drain) > 0) {}
    ringbuf_destroy(&g_log_ring);
    printf("[TSAN] ringbuf MPSC concurrency OK\n");
}

/* ---------- 5. Subrequester timeout vs worker completion ---------- */

static atomic_int g_subreq_cbs;

static void subreq_done_cb(conn_t *c, int status,
                           const subreq_kv_t *hdrs, size_t nhdrs,
                           const uint8_t *body, size_t blen,
                           void *module_ctx, void *tag)
{
    (void)c; (void)hdrs; (void)nhdrs; (void)body; (void)blen;
    (void)module_ctx; (void)tag;
    assert(status == 200 || status == 504 || status == 502);
    atomic_fetch_add(&g_subreq_cbs, 1);
}

static void test_subrequester_tsan(mock_srv_t *m)
{
    atomic_init(&g_subreq_cbs, 0);
    conn_t dummy_conn;
    memset(&dummy_conn, 0, sizeof dummy_conn);
    assert(subrequester_init(4) == 0);

    for (int i = 0; i < 24; i++) {
        subrequest_t *sr = subrequest_new();
        assert(sr != NULL);
        snprintf(sr->method, sizeof sr->method, "GET");
        if (i % 3 == 0) {
            /* Deliberately trigger timeout (20ms budget vs 120ms /slow handler) */
            snprintf(sr->url, sizeof sr->url, "http://127.0.0.1:%u/slow", m->port);
            sr->timeout_ms = 20;
        } else {
            snprintf(sr->url, sizeof sr->url, "http://127.0.0.1:%u/fast", m->port);
            sr->timeout_ms = 1000;
        }
        sr->origin = &dummy_conn;
        sr->cb = subreq_done_cb;
        assert(subrequester_submit(sr) == 0);
        if (i % 7 == 0) subrequester_cancel(sr);
    }

    for (int tick = 0; tick < 40; tick++) {
        subrequester_drain(&g_subreq);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L }; /* 10ms */
        nanosleep(&ts, NULL);
    }
    subrequester_shutdown();
    assert(atomic_load(&g_subreq_cbs) > 0);
    printf("[TSAN] subrequester timeout/cancel/worker race verification OK\n");
}

/* ---------- 6. Native ratelimit module concurrency ---------- */

static void dummy_log(int lv, const char *fmt, ...) { (void)lv; (void)fmt; }
static int dummy_path(syzygy_req_t *r, const char **out, size_t *len)
{ (void)r; *out = "/api/v1/items"; *len = 13; return 0; }
static const char *dummy_addr(syzygy_req_t *r)
{ return ((intptr_t)r % 2 == 0) ? "10.0.0.1" : "10.0.0.2"; }
static const char *dummy_hdr(syzygy_req_t *r, const char *n) { (void)r; (void)n; return NULL; }
static syzygy_resp_t *dummy_resp_begin(syzygy_req_t *r, int c) { (void)c; return (syzygy_resp_t *)r; }
static void dummy_resp_hdr(syzygy_resp_t *rs, const char *n, const char *v) { (void)rs; (void)n; (void)v; }
static void dummy_resp_send(syzygy_resp_t *rs, const void *b, size_t l) { (void)rs; (void)b; (void)l; }
static void *dummy_alloc(syzygy_req_t *r, size_t sz) { (void)r; (void)sz; return NULL; }
static void dummy_local_set(syzygy_req_t *r, uint32_t id, void *p) { (void)r; (void)id; (void)p; }
static void *dummy_local_get(syzygy_req_t *r, uint32_t id) { (void)r; (void)id; return NULL; }
static uint64_t dummy_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    const syzygy_module_v1_t *mod;
    void                     *ctx;
} rl_thread_arg_t;

static void *rl_worker(void *arg)
{
    rl_thread_arg_t *a = arg;
    for (int i = 0; i < 500; i++) {
        syzygy_req_t *fake_req = (syzygy_req_t *)(intptr_t)(i + 1);
        int rc = a->mod->on_request_headers(a->ctx, fake_req);
        assert(rc == SYZYGY_PASS || rc == SYZYGY_HANDLED);
    }
    return NULL;
}

static void test_ratelimit_module_tsan(void)
{
    void *dl = dlopen("./modules/ratelimit-tsan.so", RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    const syzygy_module_v1_t *(*reg)(void) = dlsym(dl, "syzygy_module_register_v1");
    assert(reg != NULL);
    const syzygy_module_v1_t *mod = reg();
    assert(mod != NULL && mod->magic == SYZYGY_MODULE_MAGIC);

    syzygy_host_v1_t host;
    memset(&host, 0, sizeof host);
    host.host_abi       = SYZYGY_ABI_V1;
    host.server_version = "syzygy/tsan";
    host.log            = dummy_log;
    host.path           = dummy_path;
    host.remote_addr    = dummy_addr;
    host.header_get     = dummy_hdr;
    host.resp_begin     = dummy_resp_begin;
    host.resp_set_header= dummy_resp_hdr;
    host.resp_send      = dummy_resp_send;
    host.mem_alloc      = dummy_alloc;
    host.local_set      = dummy_local_set;
    host.local_get      = dummy_local_get;
    host.now_ns         = dummy_now_ns;

    void *ctx = NULL;
    const char *cfg = "rps=100,burst=50,key=ip,prefix=/api/";
    assert(mod->init(&ctx, cfg, strlen(cfg), &host, 0) == 0);

    rl_thread_arg_t targ = { .mod = mod, .ctx = ctx };
    pthread_t th[8];
    for (int i = 0; i < 8; i++)
        assert(pthread_create(&th[i], NULL, rl_worker, &targ) == 0);
    mod->reload(ctx, "rps=200,burst=80,key=ip,prefix=/api/", 35);
    for (int i = 0; i < 8; i++)
        pthread_join(th[i], NULL);

    mod->shutdown(ctx);
    dlclose(dl);
    printf("[TSAN] ratelimit module shared token-bucket concurrency OK\n");
}

int main(void)
{
    syzygy_install_signals();
    config_defaults(&g_cfg);

    test_metrics_tsan();
    test_cache_tsan();
    test_ringbuf_tsan();
    test_ratelimit_module_tsan();

    mock_srv_t m1, m2;
    pthread_t mt1, mt2;
    mock_srv_start(&m1, &mt1);
    mock_srv_start(&m2, &mt2);

    test_proxy_tsan(&m1, &m2);
    test_subrequester_tsan(&m1);

    mock_srv_stop(&m1, mt1);
    mock_srv_stop(&m2, mt2);

    printf("ALL TSAN CONCURRENCY TESTS PASSED\n");
    return 0;
}
