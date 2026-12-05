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
 * worker.c - Per-process epoll event loop. SO_REUSEPORT means each worker
 * process (forked from parent) has its own listener socket competing on
 * the same port, giving the kernel load distribution and eliminating
 * thundering-herd. Supports SIGHUP hot config/module/cache reload and
 * SIGQUIT/SIGWINCH graceful listener close + connection drain.
 */
#include "conn.h"
#include "config.h"
#include "tls.h"
#include "h2.h"
#include "path.h"
#include "response.h"
#include "metrics.h"
#include "log.h"
#include "cache.h"
#include "modapi.h"
#include "ringbuf.h"
#include "subrequester.h"
#include "proxy.h"
#include <sys/epoll.h>

extern cache_t g_cache;
extern ringbuf_t g_log_ring;
extern slab_t g_conn_slab;
extern syzygy_modlist_t *g_modlist;
extern int   g_lsock_http;
extern int   g_lsock_https;

static void conn_register(int epfd, conn_t *c)
{
    struct epoll_event ev = { .events = EPOLLIN | EPOLLRDHUP, .data.ptr = c };
    if (c->tls && !c->ssl_hs_done) ev.events |= EPOLLOUT;
    epoll_ctl(epfd, EPOLL_CTL_ADD, c->fd, &ev);
}

static void conn_modify(int epfd, conn_t *c)
{
    struct epoll_event ev;
    ev.data.ptr = c;
    ev.events = EPOLLRDHUP;
    if (c->tls && !c->ssl_hs_done) {
        if (c->tls_want_read)  ev.events |= EPOLLIN;
        if (c->tls_want_write) ev.events |= EPOLLOUT;
    } else {
        if (c->state == CONN_READING) ev.events |= EPOLLIN;
        if (c->state == CONN_WRITING) ev.events |= EPOLLOUT;
        if (c->state == CONN_H2) {
            ev.events |= EPOLLIN;
            if (c->whead != NULL || (c->h2 && nghttp2_session_want_write(c->h2)))
                ev.events |= EPOLLOUT;
        }
    }
    epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

static void conn_unregister(int epfd, conn_t *c)
{
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
}

static void accept_all(int epfd, int lsock, bool tls, int wid)
{
    if (lsock < 0) return;
    for (;;) {
        struct sockaddr_in sa;
        socklen_t sl = sizeof sa;
        int fd = accept4(lsock, (struct sockaddr *)&sa, &sl,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) break;
        if (g_metrics &&
            atomic_load_explicit(&g_metrics->active_connections, memory_order_relaxed) >= SYZYGY_MAX_CLIENTS) {
            close(fd);
            continue;
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        conn_t *c = conn_create(fd, tls, wid);
        if (!c) { close(fd); continue; }
        conn_register(epfd, c);
    }
}

static void drain_log(ringbuf_t *r, int outfd)
{
    (void)outfd;
    log_drain_to_backend(r);
}

static void worker_reload_config(int wid)
{
    if (g_cfg.config_path[0]) {
        syzygy_config_t next = g_cfg;
        char err[256] = {0};
        if (config_load_file(&next, g_cfg.config_path, err, sizeof err) == 0) {
            g_cfg.cache_default_ttl_sec = next.cache_default_ttl_sec;
            g_cfg.header_timeout_ms     = next.header_timeout_ms;
            g_cfg.idle_timeout_ms       = next.idle_timeout_ms;
            g_cfg.write_timeout_ms      = next.write_timeout_ms;
            g_cfg.drain_timeout_ms      = next.drain_timeout_ms;
            g_cfg.lb_algo               = next.lb_algo;
            g_cfg.cb_threshold          = next.cb_threshold;
            g_cfg.cb_recovery_ms        = next.cb_recovery_ms;
            memcpy(g_cfg.sticky_cookie, next.sticky_cookie, sizeof g_cfg.sticky_cookie);
            memcpy(g_cfg.proxy_prefix, next.proxy_prefix, sizeof g_cfg.proxy_prefix);
            if (g_cfg.enable_proxy) {
                proxy_set_lb(&g_proxy, (lb_algo_t)g_cfg.lb_algo, g_cfg.sticky_cookie);
                if (next.proxy_upstream[0] &&
                    strcmp(g_cfg.proxy_upstream, next.proxy_upstream) != 0) {
                    memcpy(g_cfg.proxy_upstream, next.proxy_upstream, sizeof g_cfg.proxy_upstream);
                    proxy_reconfigure(&g_proxy, g_cfg.proxy_upstream);
                }
            }
        } else {
            syzygy_log(LOG_WARN, "worker %d reload ignored invalid %s: %s",
                       wid, g_cfg.config_path, err);
        }
    }
    cache_purge(&g_cache);
    modapi_reload_all(g_modlist);
    syzygy_log(LOG_INFO, "worker %d reloaded config (cache purged)", wid);
}

static char g_subreq_sentinel;

extern void worker_fn(int wid, int fd_http, int fd_https);
void worker_fn(int wid, int fd_http, int fd_https)
{
    syzygy_log(LOG_INFO, "worker %d started (pid=%d)", wid, getpid());
    if (g_cfg.enable_proxy) proxy_start_hc(&g_proxy);
    if (g_cfg.https_port > 0) {
        if (!g_cfg.cert_path[0] || !g_cfg.key_path[0])
            syzygy_die("HTTPS enabled but -C/-K not provided");
        if (tls_worker_init() < 0) syzygy_die("TLS worker init failed");
    }
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) syzygy_die("epoll_create1: %s", strerror(errno));

    subrequester_init(2);

    struct epoll_event ev = { .events = EPOLLIN, .data.ptr = &fd_http };
    if (fd_http >= 0) epoll_ctl(epfd, EPOLL_CTL_ADD, fd_http, &ev);
    if (fd_https >= 0) {
        ev.data.ptr = &fd_https;
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd_https, &ev);
    }
    ev.events = EPOLLIN;
    ev.data.ptr = &g_subreq_sentinel;
    epoll_ctl(epfd, EPOLL_CTL_ADD, g_subreq.efd, &ev);

    struct epoll_event events[SYZYGY_EPOLL_EVENTS_MAX];
    bool draining = false;
    uint64_t drain_deadline_ns = 0;

    while (!g_shutdown) {
        if (g_reload) {
            g_reload = 0;
            worker_reload_config(wid);
        }
        if (g_logrotate) {
            g_logrotate = 0;
            if (g_cfg.log_path[0]) log_set_file(g_cfg.log_path);
            syzygy_log(LOG_INFO, "worker %d reopened log file", wid);
        }
        if (g_drain && !draining) {
            draining = true;
            uint32_t dms = g_cfg.drain_timeout_ms ? g_cfg.drain_timeout_ms : 5000;
            drain_deadline_ns = conn_now_ns() + (uint64_t)dms * 1000000ULL;

            if (fd_http >= 0) {
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd_http, NULL);
                close(fd_http);
                fd_http = -1;
                g_lsock_http = -1;
            }
            if (fd_https >= 0) {
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd_https, NULL);
                close(fd_https);
                fd_https = -1;
                g_lsock_https = -1;
            }

            conn_t *idle[64];
            int ni;
            while ((ni = conn_begin_drain(idle, 64)) > 0) {
                for (int k = 0; k < ni; k++) {
                    conn_unregister(epfd, idle[k]);
                    conn_destroy(idle[k]);
                }
                if (ni < 64) break;
            }

            /* Ensure any H2 GOAWAY queued during conn_begin_drain gets EPOLLOUT */
            conn_t *rem[64];
            int nr = conn_collect_all(rem, 64);
            for (int k = 0; k < nr; k++) conn_modify(epfd, rem[k]);

            syzygy_log(LOG_INFO, "worker %d draining (%zu active connections, budget %u ms)",
                       wid, conn_live_count(), dms);
            if (conn_live_count() == 0) break;
        }

        if (draining) {
            if (conn_live_count() == 0 || conn_now_ns() >= drain_deadline_ns)
                break;
        }

        int wait_ms = draining ? 50 : 1000;
        int n = epoll_wait(epfd, events, SYZYGY_EPOLL_EVENTS_MAX, wait_ms);
        drain_log(&g_log_ring, 2);

        if (g_cfg.header_timeout_ms || g_cfg.idle_timeout_ms || g_cfg.write_timeout_ms) {
            conn_t *expired[64];
            int ne;
            while ((ne = conn_collect_expired(expired, 64, conn_now_ns())) > 0) {
                for (int k = 0; k < ne; k++) {
                    syzygy_log(LOG_INFO, "worker %d: connection %d timed out",
                               wid, expired[k]->fd);
                    conn_unregister(epfd, expired[k]);
                    conn_destroy(expired[k]);
                }
                if (ne < 64) break;
            }
        }

        for (int i = 0; i < n; i++) {
            void *p = events[i].data.ptr;
            if (p == &fd_http) {
                accept_all(epfd, fd_http, false, wid);
            } else if (p == &fd_https) {
                accept_all(epfd, fd_https, true, wid);
            } else if (p == &g_subreq_sentinel) {
                subrequester_drain(&g_subreq);
            } else {
                conn_t *c = p;
                if (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                    conn_unregister(epfd, c);
                    conn_destroy(c);
                    continue;
                }
                if (events[i].events & EPOLLIN)  conn_on_readable(c);
                if (events[i].events & EPOLLOUT) conn_on_writable(c);
                if (c->want_close) {
                    conn_unregister(epfd, c);
                    conn_destroy(c);
                    continue;
                }
                conn_modify(epfd, c);
            }
        }
    }

    /* Cleanly close any remaining connections at shutdown/drain expiry */
    conn_t *left[64];
    int nl;
    while ((nl = conn_collect_all(left, 64)) > 0) {
        for (int k = 0; k < nl; k++) {
            conn_unregister(epfd, left[k]);
            conn_destroy(left[k]);
        }
    }

    if (fd_http >= 0)  close(fd_http);
    if (fd_https >= 0) close(fd_https);
    subrequester_shutdown();
    if (g_cfg.enable_proxy) proxy_stop_hc(&g_proxy);
    drain_log(&g_log_ring, 2);
    close(epfd);
    syzygy_log(LOG_INFO, "worker %d exiting", wid);
}
