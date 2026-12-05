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
 * proxy.c - Reverse proxy with advanced load balancing:
 *   - weighted round-robin, least-connections, sticky cookie / IP hash
 *   - per-upstream circuit breaker (failures -> OPEN -> HALF_OPEN probe)
 *   - active health checks (background thread, HTTP GET hc_path)
 *   - runtime reconfiguration (add/remove upstreams without restart)
 */
#include "proxy.h"
#include "metrics.h"
#include "log.h"
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint64_t fnv1a(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++) { h ^= p[i]; h *= 1099511628211ULL; }
    return h;
}

static int parse_upstreams_into(upstream_t *dst, size_t cap, size_t *out_n,
                                const char *spec, int cb_threshold, int cb_recovery_ms)
{
    size_t n = 0;
    if (spec) {
        const char *s = spec;
        while (*s && n < cap) {
            const char *c = strchrnul(s, ',');
            size_t L = (size_t)(c - s);
            char tmp[256];
            if (L == 0) { s = (*c == ',') ? c + 1 : c; continue; }
            if (L >= sizeof tmp) return -1;
            memcpy(tmp, s, L);
            tmp[L] = '\0';
            char *col1 = strchr(tmp, ':');
            char *col2 = col1 ? strchr(col1 + 1, ':') : NULL;
            uint16_t port = 80;
            int weight = 1;
            if (col1) {
                *col1 = '\0';
                int pv = atoi(col1 + 1);
                if (pv <= 0 || pv > 65535) return -1;
                port = (uint16_t)pv;
                if (col2) {
                    *col2 = '\0';
                    weight = atoi(col2 + 1);
                    if (weight < 1) weight = 1;
                }
            }
            upstream_t *u = &dst[n++];
            memset(u, 0, sizeof *u);
            snprintf(u->host, sizeof u->host, "%s", tmp);
            u->port           = port;
            u->threshold      = cb_threshold > 0 ? cb_threshold : 5;
            u->recovery_ms    = cb_recovery_ms > 0 ? cb_recovery_ms : 5000;
            u->hc_interval_ms = 2000;
            snprintf(u->hc_path, sizeof u->hc_path, "/healthz");
            atomic_init(&u->state, CB_CLOSED);
            atomic_init(&u->failures, 0);
            atomic_init(&u->successes, 0);
            atomic_init(&u->opened_at_ms, 0);
            atomic_init(&u->in_flight, 0);
            atomic_init(&u->weight, weight);
            atomic_init(&u->healthy, 1);
            atomic_init(&u->last_hc_ns, 0);
            atomic_init(&u->last_rtt_us, 0);
            s = (*c == ',') ? c + 1 : c;
        }
    }
    *out_n = n;
    return 0;
}

int proxy_init(proxy_t *p, const char *spec, int cb_threshold, int cb_recovery_ms)
{
    memset(p, 0, sizeof *p);
    p->shm = mmap(NULL, sizeof *p->shm, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p->shm == MAP_FAILED) {
        p->shm = NULL;
        return -1;
    }
    memset(p->shm, 0, sizeof *p->shm);

    pthread_mutexattr_t mattr;
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(&p->shm->mtx, &mattr);
    pthread_mutexattr_destroy(&mattr);

    atomic_init(&p->hc_stop, 0);
    atomic_init(&p->shm->rr_idx, 0);
    atomic_init(&p->shm->reconfig_gen, 1);
    p->hc_running = false;
    p->shm->algo = (lb_algo_t)g_cfg.lb_algo;
    const char *ck = g_cfg.sticky_cookie[0] ? g_cfg.sticky_cookie
                                            : SYZYGY_DEFAULT_STICKY_COOKIE;
    size_t ckl = strnlen(ck, sizeof p->shm->sticky_cookie - 1);
    memcpy(p->shm->sticky_cookie, ck, ckl);
    p->shm->sticky_cookie[ckl] = '\0';

    p->cap = SYZYGY_PROXY_MAX_UPS;
    p->ups = p->shm->ups;
    if (parse_upstreams_into(p->ups, p->cap, &p->shm->nups, spec,
                             cb_threshold, cb_recovery_ms) < 0) {
        pthread_mutex_destroy(&p->shm->mtx);
        munmap(p->shm, sizeof *p->shm);
        p->shm = NULL;
        p->ups = NULL;
        return -1;
    }
    return 0;
}

static bool hc_probe(const char *host, uint16_t port, const char *hc_path,
                     long *rtt_us_out)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
    char ps[16];
    snprintf(ps, sizeof ps, "%u", port);
    int64_t t0 = now_ms();
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) {
        *rtt_us_out = 0;
        return false;
    }
    int fd = socket(res->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        *rtt_us_out = 0;
        return false;
    }
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    (void)rc;
    struct pollfd pf = { .fd = fd, .events = POLLOUT };
    bool ok = false;
    if (poll(&pf, 1, 1000) > 0) {
        int err = 0;
        socklen_t el = sizeof err;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (!err) {
            syzygy_set_nonblock(fd);
            char req[512];
            int n = snprintf(req, sizeof req,
                "GET %s HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\nUser-Agent: syzygy-hc/1.0\r\n\r\n",
                hc_path, host, port);
            if (n > 0 && (size_t)n < sizeof req)
                (void)!write(fd, req, (size_t)n);
            struct pollfd pr = { .fd = fd, .events = POLLIN };
            if (poll(&pr, 1, 1000) > 0) {
                char rb[128];
                ssize_t rd = read(fd, rb, sizeof rb - 1);
                if (rd >= 12 && rb[9] >= '1' && rb[9] <= '3') ok = true;
            }
        }
    }
    close(fd);
    freeaddrinfo(res);
    int64_t rtt = now_ms() - t0;
    *rtt_us_out = (long)(rtt * 1000);
    return ok;
}

static void *hc_thread(void *arg)
{
    proxy_t *p = (proxy_t *)arg;
    while (!atomic_load(&p->hc_stop)) {
        if (!p->shm) break;
        pthread_mutex_lock(&p->shm->mtx);
        size_t n = p->shm->nups;
        long gen = atomic_load(&p->shm->reconfig_gen);
        struct { char host[256]; uint16_t port; char path[128]; } snap[SYZYGY_PROXY_MAX_UPS];
        if (n > SYZYGY_PROXY_MAX_UPS) n = SYZYGY_PROXY_MAX_UPS;
        for (size_t i = 0; i < n; i++) {
            snprintf(snap[i].host, sizeof snap[i].host, "%s", p->ups[i].host);
            snap[i].port = p->ups[i].port;
            snprintf(snap[i].path, sizeof snap[i].path, "%s", p->ups[i].hc_path);
        }
        pthread_mutex_unlock(&p->shm->mtx);

        for (size_t i = 0; i < n && !atomic_load(&p->hc_stop); i++) {
            long rtt_us = 0;
            bool ok = hc_probe(snap[i].host, snap[i].port, snap[i].path, &rtt_us);
            pthread_mutex_lock(&p->shm->mtx);
            if (atomic_load(&p->shm->reconfig_gen) == gen && i < p->shm->nups) {
                atomic_store(&p->ups[i].last_rtt_us, rtt_us);
                atomic_store(&p->ups[i].healthy, ok ? 1 : 0);
                atomic_store(&p->ups[i].last_hc_ns, (long)now_ms());
            }
            pthread_mutex_unlock(&p->shm->mtx);
        }
        /* Sleep in small chunks so we respond to stop quickly */
        for (int i = 0; i < 20 && !atomic_load(&p->hc_stop); i++)
            usleep(100 * 1000);
    }
    return NULL;
}

int proxy_start_hc(proxy_t *p)
{
    atomic_store(&p->hc_stop, 0);
    if (pthread_create(&p->hc_thread, NULL, hc_thread, p) != 0)
        return -1;
    p->hc_running = true;
    return 0;
}

void proxy_stop_hc(proxy_t *p)
{
    atomic_store(&p->hc_stop, 1);
    if (p->hc_running) {
        pthread_join(p->hc_thread, NULL);
        p->hc_running = false;
    }
}

int proxy_set_lb(proxy_t *p, lb_algo_t algo, const char *cookie)
{
    if (!p->shm) return -1;
    pthread_mutex_lock(&p->shm->mtx);
    p->shm->algo = algo;
    if (cookie && cookie[0]) {
        size_t n = strnlen(cookie, sizeof p->shm->sticky_cookie - 1);
        memcpy(p->shm->sticky_cookie, cookie, n);
        p->shm->sticky_cookie[n] = '\0';
    }
    pthread_mutex_unlock(&p->shm->mtx);
    return 0;
}

void proxy_get_lb(proxy_t *p, lb_algo_t *algo_out, char *cookie_out, size_t cookie_cap)
{
    if (!p->shm) {
        if (algo_out) *algo_out = LB_RR;
        if (cookie_out && cookie_cap > 0) cookie_out[0] = '\0';
        return;
    }
    pthread_mutex_lock(&p->shm->mtx);
    if (algo_out) *algo_out = p->shm->algo;
    if (cookie_out && cookie_cap > 0) {
        size_t n = strnlen(p->shm->sticky_cookie, cookie_cap - 1);
        memcpy(cookie_out, p->shm->sticky_cookie, n);
        cookie_out[n] = '\0';
    }
    pthread_mutex_unlock(&p->shm->mtx);
}

int proxy_reconfigure(proxy_t *p, const char *spec)
{
    if (!p->shm) return -1;
    upstream_t tmp[SYZYGY_PROXY_MAX_UPS];
    size_t n = 0;
    if (parse_upstreams_into(tmp, SYZYGY_PROXY_MAX_UPS, &n, spec,
                             g_cfg.cb_threshold, g_cfg.cb_recovery_ms) < 0)
        return -1;

    pthread_mutex_lock(&p->shm->mtx);
    /* Update fixed-capacity array in place so concurrent in-flight callers
     * never observe a freed pointer. */
    for (size_t i = 0; i < n && i < p->cap; i++) {
        snprintf(p->ups[i].host, sizeof p->ups[i].host, "%s", tmp[i].host);
        p->ups[i].port           = tmp[i].port;
        p->ups[i].threshold      = tmp[i].threshold;
        p->ups[i].recovery_ms    = tmp[i].recovery_ms;
        p->ups[i].hc_interval_ms = tmp[i].hc_interval_ms;
        snprintf(p->ups[i].hc_path, sizeof p->ups[i].hc_path, "%s", tmp[i].hc_path);
        atomic_store(&p->ups[i].state, CB_CLOSED);
        atomic_store(&p->ups[i].failures, 0);
        atomic_store(&p->ups[i].successes, 0);
        atomic_store(&p->ups[i].opened_at_ms, 0);
        atomic_store(&p->ups[i].in_flight, 0);
        atomic_store(&p->ups[i].weight, atomic_load(&tmp[i].weight));
        atomic_store(&p->ups[i].healthy, 1);
        atomic_store(&p->ups[i].last_hc_ns, 0);
        atomic_store(&p->ups[i].last_rtt_us, 0);
    }
    p->shm->nups = n < p->cap ? n : p->cap;
    atomic_fetch_add(&p->shm->reconfig_gen, 1);
    pthread_mutex_unlock(&p->shm->mtx);
    return 0;
}

void proxy_destroy(proxy_t *p)
{
    proxy_stop_hc(p);
    if (p->shm) {
        munmap(p->shm, sizeof *p->shm);
        p->shm = NULL;
    }
    p->ups = NULL;
}

/* Extract the value of `cookie_name` from a Cookie header with strict
 * RFC 6265 token boundaries so e.g. "mysalid=x" never matches "salid". */
static bool find_cookie_value(const char *cookie_hdr, const char *cookie_name,
                              const char **val_out, size_t *vlen_out)
{
    if (!cookie_hdr || !cookie_name || !cookie_name[0]) return false;
    size_t nlen = strlen(cookie_name);
    const char *p = cookie_hdr;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (!*p) break;
        const char *semi = strchrnul(p, ';');
        const char *eq = memchr(p, '=', (size_t)(semi - p));
        if (eq) {
            size_t kl = (size_t)(eq - p);
            while (kl > 0 && (p[kl - 1] == ' ' || p[kl - 1] == '\t')) kl--;
            if (kl == nlen && memcmp(p, cookie_name, nlen) == 0) {
                const char *v = eq + 1;
                while (v < semi && (*v == ' ' || *v == '\t')) v++;
                size_t vl = (size_t)(semi - v);
                while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
                *val_out = v;
                *vlen_out = vl;
                return true;
            }
        }
        p = (*semi == ';') ? semi + 1 : semi;
    }
    return false;
}

static upstream_t *pick_upstream(proxy_t *p, const char *peer_ip, const char *cookie,
                                 char *set_cookie_out, size_t set_cookie_cap)
{
    if (set_cookie_out && set_cookie_cap > 0) set_cookie_out[0] = '\0';
    if (!p->shm) return NULL;

    pthread_mutex_lock(&p->shm->mtx);
    size_t n = p->shm->nups;
    if (n == 0) { pthread_mutex_unlock(&p->shm->mtx); return NULL; }

    /* Build candidate list of healthy + CB_CLOSED/HALF_OPEN */
    upstream_t *cands[SYZYGY_PROXY_MAX_UPS];
    size_t nc = 0;
    int total_weight = 0;
    for (size_t i = 0; i < n && nc < SYZYGY_PROXY_MAX_UPS; i++) {
        upstream_t *u = &p->ups[i];
        if (!atomic_load(&u->healthy)) continue;
        int st = atomic_load(&u->state);
        if (st == CB_OPEN) {
            if (now_ms() - atomic_load(&u->opened_at_ms) > u->recovery_ms) {
                atomic_store(&u->state, CB_HALF_OPEN);
                cands[nc++] = u;
                total_weight += atomic_load(&u->weight);
                continue;
            }
            continue;
        }
        cands[nc++] = u;
        total_weight += atomic_load(&u->weight);
    }
    if (nc == 0) { pthread_mutex_unlock(&p->shm->mtx); return NULL; }

    upstream_t *chosen = NULL;
    bool had_sticky_cookie = false;
    switch (p->shm->algo) {
    case LB_LEASTCONN: {
        int best = INT_MAX;
        size_t start = (size_t)atomic_fetch_add(&p->shm->rr_idx, 1) % nc;
        for (size_t k = 0; k < nc; k++) {
            upstream_t *cand = cands[(start + k) % nc];
            int ic = atomic_load(&cand->in_flight);
            if (ic < best) { best = ic; chosen = cand; }
        }
        break;
    }
    case LB_STICKY_COOKIE: {
        const char *cval = NULL;
        size_t cvlen = 0;
        if (find_cookie_value(cookie, p->shm->sticky_cookie, &cval, &cvlen) && cvlen > 0) {
            had_sticky_cookie = true;
            /* First check direct "host:port" affinity token; otherwise hash. */
            for (size_t i = 0; i < nc; i++) {
                char tag[280];
                int tl = snprintf(tag, sizeof tag, "%s:%u",
                                  cands[i]->host, cands[i]->port);
                if (tl > 0 && (size_t)tl == cvlen && memcmp(tag, cval, cvlen) == 0) {
                    chosen = cands[i];
                    break;
                }
            }
            if (!chosen) {
                uint64_t h = fnv1a(cval, cvlen);
                chosen = cands[h % nc];
            }
        }
        if (!chosen) goto rr_fallback;
        break;
    }
    case LB_STICKY_IP: {
        if (peer_ip && peer_ip[0]) {
            uint64_t h = fnv1a(peer_ip, strlen(peer_ip));
            chosen = cands[h % nc];
        } else {
            goto rr_fallback;
        }
        break;
    }
    case LB_RR:
    default:
    rr_fallback: {
        if (total_weight <= 0) total_weight = (int)nc;
        size_t pos = (size_t)atomic_fetch_add(&p->shm->rr_idx, 1) % (size_t)total_weight;
        for (size_t i = 0; i < nc; i++) {
            int w = atomic_load(&cands[i]->weight);
            if (pos < (size_t)w) { chosen = cands[i]; break; }
            pos -= (size_t)w;
        }
        if (!chosen) chosen = cands[0];
        break;
    }
    }

    if (p->shm->algo == LB_STICKY_COOKIE && !had_sticky_cookie &&
        chosen && set_cookie_out && set_cookie_cap > 0) {
        char sc_tmp[512];
        int scn = snprintf(sc_tmp, sizeof sc_tmp,
                           "%s=%s:%u; Path=/; HttpOnly; SameSite=Lax",
                           p->shm->sticky_cookie, chosen->host, chosen->port);
        if (scn > 0) {
            size_t copy = (size_t)scn < set_cookie_cap - 1 ? (size_t)scn : set_cookie_cap - 1;
            memcpy(set_cookie_out, sc_tmp, copy);
            set_cookie_out[copy] = '\0';
        }
    }

    atomic_fetch_add(&chosen->in_flight, 1);
    pthread_mutex_unlock(&p->shm->mtx);
    return chosen;
}

static void on_success(upstream_t *u)
{
    atomic_fetch_sub(&u->in_flight, 1);
    atomic_store(&u->failures, 0);
    atomic_fetch_add(&u->successes, 1);
    if (atomic_load(&u->state) == CB_HALF_OPEN)
        atomic_store(&u->state, CB_CLOSED);
}

static void on_failure(upstream_t *u)
{
    atomic_fetch_sub(&u->in_flight, 1);
    int f = atomic_fetch_add(&u->failures, 1) + 1;
    if (f >= u->threshold && atomic_load(&u->state) != CB_OPEN) {
        atomic_store(&u->state, CB_OPEN);
        atomic_store(&u->opened_at_ms, (long)now_ms());
        if (g_metrics)
            atomic_fetch_add_explicit(&g_metrics->cb_trips, 1, memory_order_relaxed);
    }
}

int proxy_do_ex(proxy_t *p, arena_t *a, const char *path,
                const char *peer_ip, const char *cookie,
                char **body_out, size_t *bodylen_out,
                char ct[static 64],
                char *set_cookie_out, size_t set_cookie_cap,
                uint16_t *status_out)
{
    upstream_t *u = pick_upstream(p, peer_ip, cookie, set_cookie_out, set_cookie_cap);
    if (!u) { *status_out = HTTP_503; return HTTP_503; }
    if (atomic_load(&u->state) == CB_OPEN) {
        atomic_fetch_sub(&u->in_flight, 1);
        *status_out = HTTP_503;
        return HTTP_503;
    }

    char host[256];
    pthread_mutex_lock(&p->shm->mtx);
    snprintf(host, sizeof host, "%s", u->host);
    uint16_t port = u->port;
    pthread_mutex_unlock(&p->shm->mtx);

    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
    char ps[16];
    snprintf(ps, sizeof ps, "%u", port);
    int gai = getaddrinfo(host, ps, &hints, &res);
    if (gai != 0 || !res) { on_failure(u); *status_out = HTTP_502; return HTTP_502; }

    int fd = socket(res->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { freeaddrinfo(res); on_failure(u); *status_out = HTTP_502; return HTTP_502; }
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    (void)rc;
    struct pollfd pf = { .fd = fd, .events = POLLOUT };
    if (poll(&pf, 1, 2000) <= 0) { close(fd); freeaddrinfo(res); on_failure(u); *status_out = HTTP_504; return HTTP_504; }
    int err = 0;
    socklen_t el = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
    if (err) { close(fd); freeaddrinfo(res); on_failure(u); *status_out = HTTP_502; return HTTP_502; }
    syzygy_set_nonblock(fd);

    size_t reqcap = strlen(path) + strlen(host) + 256;
    char *req = arena_alloc(a, reqcap);
    if (!req) { close(fd); freeaddrinfo(res); on_failure(u); *status_out = HTTP_502; return HTTP_502; }
    int n = snprintf(req, reqcap,
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\nAccept: */*\r\nUser-Agent: %s\r\n\r\n",
        path, host, port, SYZYGY_SERVER_NAME);
    if (n < 0 || (size_t)n >= reqcap) {
        close(fd);
        freeaddrinfo(res);
        on_failure(u);
        *status_out = HTTP_502;
        return HTTP_502;
    }
    ssize_t wr = write(fd, req, (size_t)n);
    (void)wr;

    size_t cap = 16384, len = 0;
    char *buf = arena_alloc(a, cap);
    if (!buf) { close(fd); freeaddrinfo(res); on_failure(u); *status_out = HTTP_502; return HTTP_502; }
    int status = HTTP_502;
    for (;;) {
        if (len >= cap - 1) break;
        ssize_t rd = read(fd, buf + len, cap - len - 1);
        if (rd > 0) len += (size_t)rd;
        else if (rd == 0) break;
        else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd pfr = { .fd = fd, .events = POLLIN };
            if (poll(&pfr, 1, 2000) <= 0) break;
            continue;
        }
        else break;
    }
    close(fd);
    freeaddrinfo(res);
    if (len == 0) { on_failure(u); *status_out = HTTP_502; return HTTP_502; }
    buf[len] = '\0';

    char *eoh = strstr(buf, "\r\n\r\n");
    if (eoh) {
        if (len > 12 && !memcmp(buf, "HTTP/1.", 7) && isdigit((unsigned char)buf[9]))
            status = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
        *eoh = '\0';
        char *ctp = strcasestr(buf, "content-type:");
        if (ctp) {
            ctp += 13;
            while (*ctp == ' ') ctp++;
            char *crlf = strstr(ctp, "\r\n");
            if (crlf) {
                size_t L = MIN((size_t)(crlf - ctp), (size_t)63);
                memcpy(ct, ctp, L);
                ct[L] = '\0';
            }
        }
        *eoh = '\r';
        char *body = eoh + 4;
        size_t blen = len - (size_t)(body - buf);
        char *out = arena_alloc(a, blen + 1);
        if (out) {
            memcpy(out, body, blen);
            out[blen] = '\0';
            *body_out = out;
            *bodylen_out = blen;
        }
    }
    if (status >= 500) on_failure(u);
    else if (status > 0) on_success(u);
    if (g_metrics) {
        atomic_fetch_add_explicit(&g_metrics->proxy_requests, 1, memory_order_relaxed);
        if (status >= 500)
            atomic_fetch_add_explicit(&g_metrics->proxy_errors, 1, memory_order_relaxed);
    }
    *status_out = (uint16_t)status;
    return status;
}

int proxy_do(proxy_t *p, arena_t *a, const char *path,
             const char *peer_ip, const char *cookie,
             char **body_out, size_t *bodylen_out,
             char ct[static 64], uint16_t *status_out)
{
    return proxy_do_ex(p, a, path, peer_ip, cookie, body_out, bodylen_out,
                       ct, NULL, 0, status_out);
}
