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
 * conn.c - Per-connection FSM: create, reset, read, process, write.
 *
 * Async subrequest lifecycle:
 *   - Modules return SYZYGY_AGAIN after submitting a subrequest.
 *   - conn->state becomes CONN_SUBREQ_PENDING; we DO NOT parse, compact,
 *     or arena_reset while in this state (the rbuf still holds the
 *     unconsumed request, the arena still holds request data).
 *   - When the subrequest completes, the callback either:
 *       (a) builds a response and calls finalize_conn_response, or
 *       (b) calls serve_request_on_conn(c) to resume normal serving
 *           (skipping the request_headers phase via req_phase_done flag).
 *   - After the response is written (conn_flush returns OK/EOF) we
 *     compact/arena_reset/reset for keepalive.
 */
#include "conn.h"
#include "tls.h"
#include "h2.h"
#include "path.h"
#include "response.h"
#include "metrics.h"
#include "log.h"
#include "module.h"
#include "modapi.h"
#include "cache.h"
#include "proxy.h"
#include "syzygy_hooks.h"
#include "subrequester.h"
#include "admin.h"
#include "parser.h"
#include <sys/sendfile.h>
#include <fcntl.h>
#include <unistd.h>

extern syzygy_module_t *g_modules;
extern syzygy_modlist_t*g_modlist;
extern cache_t           g_cache;

extern slab_t            g_conn_slab;

static uint64_t ns_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

uint64_t conn_now_ns(void) { return ns_now(); }

/* ---------- live-connection registry (per worker process) ---------- */
static conn_t *g_all_conns;

static void conn_link(conn_t *c)
{
    c->all_next = g_all_conns;
    g_all_conns = c;
}

static void conn_unlink(conn_t *c)
{
    conn_t **pp = &g_all_conns;
    while (*pp) {
        if (*pp == c) { *pp = c->all_next; return; }
        pp = &(*pp)->all_next;
    }
}

/* Absolute deadline for the phase this connection is in, or 0 for "no
 * limit". Derived from the existing timestamps, so no extra state has to be
 * maintained at each transition:
 *
 *   TLS handshake in progress  -> header_timeout  from last_io_ns
 *   writing a response         -> write_timeout   from last_io_ns (updated on
 *                                 every successful write, so a slow-but-alive
 *                                 client is not killed)
 *   reading, bytes buffered    -> header_timeout  from req_start_ns, i.e. a
 *                                 whole-request budget: a client that drips
 *                                 one byte per second cannot extend it
 *   reading, nothing buffered  -> idle_timeout    from last_io_ns
 *   HTTP/2                     -> idle_timeout    from last_io_ns
 */
static uint64_t conn_deadline_ns(const conn_t *c)
{
    uint64_t base = c->last_io_ns;
    uint64_t ms   = 0;

    if (c->tls && !c->ssl_hs_done) {
        ms = g_cfg.header_timeout_ms;
    } else if (c->state == CONN_WRITING) {
        ms = g_cfg.write_timeout_ms;
    } else if (c->state == CONN_READING) {
        if (c->rbuf_len) {
            ms   = g_cfg.header_timeout_ms;
            base = c->req_start_ns ? c->req_start_ns : c->last_io_ns;
        } else {
            ms = g_cfg.idle_timeout_ms;
        }
    } else if (c->state == CONN_H2) {
        ms = g_cfg.idle_timeout_ms;
    } else if (c->state == CONN_SUBREQ_PENDING) {
        ms = g_cfg.header_timeout_ms;
    }
    return ms ? base + ms * 1000000ULL : 0;
}

int conn_collect_expired(conn_t **out, int max, uint64_t now_ns)
{
    int n = 0;
    for (conn_t *c = g_all_conns; c && n < max; c = c->all_next) {
        uint64_t dl = conn_deadline_ns(c);
        if (dl && now_ns >= dl) out[n++] = c;
    }
    return n;
}

int conn_begin_drain(conn_t **idle_out, int max)
{
    int n = 0;
    for (conn_t *c = g_all_conns; c; c = c->all_next) {
        c->keepalive = false;
        c->resp.keepalive = false;
        if (c->h2_active && c->h2) {
            int32_t last_sid = nghttp2_session_get_last_proc_stream_id(c->h2);
            nghttp2_submit_goaway(c->h2, NGHTTP2_FLAG_NONE, last_sid,
                                  NGHTTP2_NO_ERROR, NULL, 0);
            nghttp2_session_send(c->h2);
            if (!c->whead && !nghttp2_session_want_read(c->h2) &&
                !nghttp2_session_want_write(c->h2) && n < max) {
                idle_out[n++] = c;
            }
            continue;
        }
        if (c->state == CONN_READING && c->rbuf_len == 0 && !c->whead &&
            (!c->tls || c->ssl_hs_done)) {
            if (n < max) idle_out[n++] = c;
        }
    }
    return n;
}

int conn_collect_all(conn_t **out, int max)
{
    int n = 0;
    for (conn_t *c = g_all_conns; c && n < max; c = c->all_next)
        out[n++] = c;
    return n;
}

size_t conn_live_count(void)
{
    size_t n = 0;
    for (conn_t *c = g_all_conns; c; c = c->all_next) n++;
    return n;
}

conn_t *conn_create(int fd, bool tls, int worker_id)
{
    conn_t *c = slab_alloc(&g_conn_slab);
    if (!c) return NULL;
    memset(c, 0, sizeof *c);
    c->fd = fd; c->worker_id = worker_id; c->tls = tls;
    c->state = CONN_READING;
    c->mode = tls ? CONN_TLS : CONN_PLAIN;
    c->keepalive = true;
    c->rbuf_cap = SYZYGY_IOBUF_SZ;
    c->rbuf = mmap(NULL, c->rbuf_cap, PROT_READ|PROT_WRITE,
                   MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (c->rbuf == MAP_FAILED) { c->rbuf = NULL; slab_free(&g_conn_slab, c); return NULL; }
    syzygy_set_nonblock(fd);
    syzygy_set_cloexec(fd);

    struct sockaddr_in sa; socklen_t sl = sizeof sa;
    if (getpeername(fd, (struct sockaddr*)&sa, &sl) == 0) {
        inet_ntop(AF_INET, &sa.sin_addr, c->peer, sizeof c->peer);
        c->peer_port = ntohs(sa.sin_port);
    }
    arena_init(&c->arena);
    http_request_reset(&c->req);
    c->last_io_ns = ns_now();
    c->req_start_ns = c->last_io_ns;
    conn_link(c);
    metrics_incr_conn(+1);
    return c;
}

/* Close without destroying the response we just wrote.
 *
 * close() on a socket whose receive queue still holds unread bytes makes the
 * kernel send RST instead of FIN, and the peer may discard data it has not
 * read yet. Every error response we send (400/413/431/405) leaves the
 * request body unread, so without this the client sees "connection reset"
 * instead of the diagnostic (observed as H1-035/036/038/042).
 *
 * shutdown(SHUT_WR) tells the peer we are done, then we discard whatever is
 * still arriving for a bounded amount of data so that close() only ever
 * sends FIN. The bound keeps a hostile uploader from pinning the worker.
 */
static void conn_close_fd(int fd)
{
    shutdown(fd, SHUT_WR);
    char junk[4096];
    for (int i = 0; i < 32; i++) {          /* at most 128 KiB drained */
        ssize_t n = read(fd, junk, sizeof junk);
        if (n <= 0) break;                   /* EOF, EAGAIN or error */
    }
    close(fd);
}

void conn_destroy(conn_t *c)
{
    if (!c) return;
    conn_unlink(c);
    /* Cancel any in-flight async subrequest so its callback is dropped
     * and it frees itself. */
    if (c->pending_subreq) {
        subrequester_cancel(c->pending_subreq);
        c->pending_subreq = NULL;
    }
    if (c->ssl_ready) mbedtls_ssl_free(&c->ssl);
    if (c->h2_active) h2_session_destroy(c);
    if (c->rbuf) munmap(c->rbuf, c->rbuf_cap);
    if (c->fd >= 0) {
        if (c->tls) close(c->fd);            /* TLS: avoid record-layer RST games */
        else        conn_close_fd(c->fd);
    }
    arena_destroy(&c->arena);
    metrics_incr_conn(-1);
    slab_free(&g_conn_slab, c);
}

void conn_reset(conn_t *c)
{
    /* conn_reset is for per-request reuse (keepalive). It must only be
     * called when NO subrequest is pending. */
    if (c->pending_subreq) {
        subrequester_cancel(c->pending_subreq);
        c->pending_subreq = NULL;
    }
    if (c->ssl_ready) { mbedtls_ssl_free(&c->ssl); c->ssl_ready = false; c->ssl_hs_done = false; }
    if (c->h2_active) { h2_session_destroy(c); c->h2_active = false; }
    arena_reset(&c->arena);
    c->rbuf_len = c->rbuf_parsed = 0;
    c->whead = c->wtail = NULL;
    c->wqueued = c->wsent = 0;
    c->state = CONN_READING;
    http_request_reset(&c->req);
    c->keepalive = true;
    c->want_close = false;
    c->req_parsed = false;
    c->req_consumed = 0;
    c->subreq_deadline_ns = 0;
    c->last_io_ns = ns_now();
    c->req_start_ns = c->last_io_ns;
}

/* ---------- I/O ---------- */

static int conn_recv(conn_t *c)
{
    if (c->rbuf_len >= c->rbuf_cap) return SYZYGY_FULL;
    size_t space = c->rbuf_cap - c->rbuf_len;
    ssize_t n;
    if (c->tls && c->ssl_ready) {
        /* Even after H2 is negotiated over TLS (h2_active=true), the
         * wire is still TLS-encrypted. The mbedtls_ssl BIO is already
         * pointed at c->fd, so we MUST keep using mbedtls_ssl_read() to
         * produce plaintext for the H2 parser. The only time we use
         * plain read() for H2 is h2c upgrade (no TLS). */
        n = mbedtls_ssl_read(&c->ssl, c->rbuf + c->rbuf_len, space);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return SYZYGY_RC_AGAIN;
        if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return SYZYGY_EOF;
        if (n < 0) return SYZYGY_ERR;
    } else {
        n = read(c->fd, c->rbuf + c->rbuf_len, space);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return SYZYGY_RC_AGAIN;
        if (n == 0) return SYZYGY_EOF;
        if (n < 0) return SYZYGY_ERR;
    }
    c->rbuf_len += (size_t)n;
    c->last_io_ns = ns_now();
    if (g_metrics) g_metrics->bytes_recv += (uint64_t)n;
    return SYZYGY_OK;
}

/* Write as much of the queued slice chain as possible without blocking.
 * Does NOT free slices or reset per-request state — used by HTTP/2
 * where the connection is long-lived and slices are arena-owned.
 * Returns SYZYGY_OK (all flushed), SYZYGY_RC_AGAIN (would block), or
 * SYZYGY_ERR. */
static int conn_flush_h2(conn_t *c)
{
    if (!c->whead) return SYZYGY_OK;
    while (c->whead) {
        slice_t *s = c->whead;
        if (s->kind != SLICE_BUF) {
            /* H2 send callback always emits SLICE_BUF; file-send on H2
             * goes through drv_read chunked copies. Skip unexpected. */
            c->whead = s->next; c->wsent = 0; continue;
        }
        size_t off = c->wsent;
        ssize_t n;
        if (c->tls && c->ssl_ready) {
            n = mbedtls_ssl_write(&c->ssl, (const uint8_t*)s->base + off, s->len - off);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)
                return SYZYGY_RC_AGAIN;
            if (n < 0) {
                syzygy_log(LOG_ERR, "mbedtls_ssl_write returned %d", (int)n);
                return SYZYGY_ERR;
            }
        } else {
            n = write(c->fd, (const char*)s->base + off, s->len - off);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return SYZYGY_RC_AGAIN;
            if (n < 0) return SYZYGY_ERR;
        }
        c->wsent += (size_t)n;
        if (c->wsent < s->len) return SYZYGY_RC_AGAIN;
        c->whead = s->next;
        c->wsent = 0;
    }
    c->wtail = NULL; c->wqueued = 0;
    arena_reset(&c->arena);
    return SYZYGY_OK;
}

int conn_flush(conn_t *c)
{
    if (!c->whead) { c->state = CONN_READING; return SYZYGY_OK; }

    if (g_cfg.tcp_cork) { int one = 1; setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &one, sizeof one); }

    while (c->whead) {
        slice_t *s = c->whead;
        if (s->kind == SLICE_BUF) {
            size_t off = c->wsent;
            ssize_t n;
            if (c->tls && c->ssl_ready) {
                n = mbedtls_ssl_write(&c->ssl, (const uint8_t*)s->base + off, s->len - off);
                if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return SYZYGY_RC_AGAIN;
                if (n < 0) {
                    syzygy_log(LOG_ERR, "mbedtls_ssl_write2 returned %d", (int)n);
                    return SYZYGY_ERR;
                }
            } else {
                n = write(c->fd, (const char*)s->base + off, s->len - off);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return SYZYGY_RC_AGAIN;
                if (n < 0) return SYZYGY_ERR;
            }
            c->wsent += (size_t)n;
            c->last_io_ns = ns_now();   /* progress: reset the write timeout */
            if (c->wsent < s->len) return SYZYGY_RC_AGAIN;
        } else if (s->kind == SLICE_FILE) {
            off_t foff = s->file_off + (off_t)c->wsent;
            size_t left = s->len - c->wsent;
            ssize_t n = 0;
            /* On TLS connections we can NOT use sendfile(2) because the
             * file bytes would bypass mbedTLS and hit the TCP socket
             * unencrypted, corrupting the TLS record stream. Always
             * fall back to pread-into-buffer + mbedtls_ssl_write. On
             * plaintext connections we can use sendfile's zero-copy
             * path. */
            if (c->tls && c->ssl_ready) {
                char tmp[16384];
                size_t take = MIN(left, sizeof tmp);
                ssize_t rd = pread(s->fd, tmp, take, foff);
                if (rd <= 0) { close(s->fd); return SYZYGY_ERR; }
                int w = mbedtls_ssl_write(&c->ssl, (const uint8_t*)tmp, (size_t)rd);
                if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE)
                    return SYZYGY_RC_AGAIN;
                if (w < 0) { close(s->fd); return SYZYGY_ERR; }
                n = w;
            } else {
                n = sendfile(c->fd, s->fd, &foff, left);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return SYZYGY_RC_AGAIN;
                if (n < 0) {
                    char tmp[16384];
                    size_t take = MIN(left, sizeof tmp);
                    ssize_t rd = pread(s->fd, tmp, take, foff);
                    if (rd <= 0) { close(s->fd); return SYZYGY_ERR; }
                    ssize_t w = write(c->fd, tmp, (size_t)rd);
                    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return SYZYGY_RC_AGAIN;
                    if (w < 0) { close(s->fd); return SYZYGY_ERR; }
                    n = w;
                }
            }
            c->wsent += (size_t)n;
            c->last_io_ns = ns_now();   /* progress: reset the write timeout */
            if (c->wsent < s->len) return SYZYGY_RC_AGAIN;
            close(s->fd);
        }
        c->whead = s->next;
        c->wsent = 0;
    }
    c->wtail = NULL; c->wqueued = 0;

    if (g_cfg.tcp_cork) { int zero = 0; setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &zero, sizeof zero); }

    /* Response fully flushed. If an async subrequest was pending, the
     * sr was already freed in the callback via subrequest_free(). */
    c->pending_subreq = NULL;

    if (c->h2_active) {
        /* HTTP/2: keep connection open, do not reset arena or req state. */
        c->state = CONN_H2;
        return SYZYGY_OK;
    }

    if (c->keepalive && !c->want_close) {
        /* Compact rbuf past the just-served request and reset per-request
         * state, but leave any pipelined bytes in rbuf so we parse them. */
        if (c->req_consumed < c->rbuf_len)
            memmove(c->rbuf, c->rbuf + c->req_consumed, c->rbuf_len - c->req_consumed);
        c->rbuf_len -= c->req_consumed;
        arena_reset(&c->arena);
        http_request_reset(&c->req);
        memset(c->mod_local, 0, sizeof c->mod_local);
        c->req_parsed = false;
        c->req_consumed = 0;
        c->req_mod_done = false;
        c->subreq_deadline_ns = 0;
        c->state = CONN_READING;
        c->last_io_ns = ns_now();
        c->req_start_ns = c->last_io_ns;
        return SYZYGY_OK;
    }
    c->state = CONN_CLOSING;
    return SYZYGY_EOF;
}

/* ---------- Dispatch ---------- */

/* Build and queue an error response that closes the connection afterwards.
 * Every protocol error must reach the client: a bare close() leaves the
 * caller with "connection reset by peer" and no diagnostic (see S-04). */
static void conn_send_error(conn_t *c, http_status_t status, const char *msg)
{
    http_response_t *r = &c->resp;
    response_init(r, &c->arena, false /*head_only*/, false /*keepalive*/);
    c->keepalive = false;
    response_error(r, status, msg);
    if (g_modlist) modapi_run_response_headers(g_modlist, c);
    if (response_finalize_headers(r, c->tls) < 0) { c->want_close = true; return; }
    c->whead  = r->head;
    c->wtail  = r->tail;
    c->wqueued = r->write_total;
    c->wsent   = 0;
    c->state   = CONN_WRITING;
    metrics_incr_request(r->status, r->total_len);
}


static int serve_request(conn_t *c)
{
    return serve_request_on_conn(c);
}

int serve_request_on_conn(conn_t *c)
{
    http_request_t *req = &c->req;
    http_response_t *resp = &c->resp;

    /* v1 stable ABI modules run once per request. If a subrequest already
     * completed and called back to resume serving, skip the request
     * headers phase so we don't re-enter modules. */
    int mr = SYZYGY_PASS;
    if (g_modlist && !c->req_mod_done) {
        /* Clear any partial response state but do NOT memset the resp
         * struct to zero after resp_begin has been called (it would wipe
         * slices). Instead reset head/tail/len only. */
        c->resp.head = c->resp.tail = NULL;
        c->resp.extra_hdrs = NULL;
        c->resp.total_len = 0;
        c->resp.has_body = false;
        c->resp.status = 0;
        c->resp.content_type[0] = '\0';
        c->resp.etag[0] = '\0';
        c->resp.cache_control[0] = '\0';
        c->resp.set_cookie[0] = '\0';
        mr = modapi_run_request_headers(g_modlist, c);
        if (mr == 3 /* SYZYGY_AGAIN from module ABI */) {
            c->req_mod_done = true;
            return 0; /* CONN_SUBREQ_PENDING was set by module */
        }
        c->req_mod_done = true;
        if (mr == SYZYGY_HANDLED || mr == SYZYGY_DENY) {
            resp = &c->resp;
            resp->keepalive = (req->version == HTTP_VER_11 && !req->connection_close && !g_drain);
            resp->head_only = (req->method == HTTP_M_HEAD);
            c->keepalive = resp->keepalive;
            goto emit;
        }
    }

    response_init(resp, &c->arena, req->method == HTTP_M_HEAD,
                  req->version == HTTP_VER_11 && !req->connection_close && !g_drain);
    c->keepalive = resp->keepalive;

    /* Internal endpoints */
    if (g_cfg.enable_metrics &&
        req->path_len == strlen(SYZYGY_METRICS_PATH) &&
        memcmp(req->path, SYZYGY_METRICS_PATH, req->path_len) == 0) {
        size_t bl = 0; char *b = metrics_render_prometheus(&bl);
        response_set_status(resp, HTTP_200);
        response_set_content_type(resp, "text/plain; version=0.0.4");
        
        if (b && !resp->head_only) {
            
            char *safe_buf = arena_alloc(&c->arena, bl);
            if (safe_buf) {
                memcpy(safe_buf, b, bl); 
                response_add_buf(resp, safe_buf, bl); 
            }
        }
        
        resp->total_len = bl; resp->has_body = true;
        free(b);
        goto emit;
    }
    
    if (req->path_len == strlen(SYZYGY_HEALTHZ_PATH) &&
        memcmp(req->path, SYZYGY_HEALTHZ_PATH, req->path_len) == 0) {
        const char *b = "ok";
        response_set_status(resp, HTTP_200);
        response_set_content_type(resp, "text/plain");
        if (!resp->head_only) response_add_cstr(resp, b);
        resp->total_len = 2; resp->has_body = true;
        goto emit;
    }
    /* Dynamic admin API /_admin/... */
    if (req->path_len > 8 && memcmp(req->path, "/_admin/", 8) == 0) {
        if (admin_handle_request(c, req, resp) > 0) goto emit;
    }

    /* Legacy modules */
    if (g_modules && module_invoke(g_modules, c, resp) == 0) goto emit;

    /* Proxy */
    if (g_cfg.enable_proxy) {
        const char *pfx = g_cfg.proxy_prefix[0] ? g_cfg.proxy_prefix : "/_";
        size_t pfx_len = strlen(pfx);
        if (req->path_len >= pfx_len && memcmp(req->path, pfx, pfx_len) == 0) {
            char *body = NULL; size_t bl = 0; char ct[64] = "";
            char set_cookie[160] = "";
            char uri[SYZYGY_MAX_URI];
            size_t L = MIN(req->uri_len, sizeof uri - 1);
            memcpy(uri, req->uri, L); uri[L] = '\0';
            const char *cookie = NULL;
            char cookie_buf[512] = "";
            for (size_t i = 0; i < req->nheaders; i++) {
                if (req->headers[i].name_len == 6 &&
                    !strncasecmp(req->headers[i].name, "Cookie", 6)) {
                    size_t cl = MIN(req->headers[i].value_len, sizeof cookie_buf - 1);
                    memcpy(cookie_buf, req->headers[i].value, cl);
                    cookie_buf[cl] = '\0';
                    cookie = cookie_buf;
                    break;
                }
            }
            uint16_t st = 0;
            proxy_do_ex(&g_proxy, &c->arena, uri, c->peer, cookie,
                        &body, &bl, ct,
                        set_cookie, sizeof set_cookie, &st);
            response_set_status(resp, (http_status_t)st);
            response_set_content_type(resp, ct[0] ? ct : "text/plain");
            if (set_cookie[0]) response_set_cookie(resp, set_cookie);
            if (body && !resp->head_only) response_add_buf(resp, body, bl);
            resp->total_len = bl; resp->has_body = body != NULL;
            goto emit;
        }
    }

    /* Static-file handler: only the retrieval methods are meaningful here.
     * Anything else (DELETE, PUT, OPTIONS, or a POST that no module or
     * admin route claimed) used to fall through to the same code path as
     * GET and was answered with the file contents - a method-confusion bug
     * that turns "DELETE /x" into a successful read of /x (S-06). */
    if (req->method != HTTP_M_GET && req->method != HTTP_M_HEAD) {
        snprintf(resp->allow, sizeof resp->allow, "GET, HEAD, POST");
        response_error(resp, HTTP_405, "method not allowed");
        goto emit;
    }

    /* Fast path: check L1/L2 server cache before touching disk */
    bool req_no_store = false;
    bool req_bypass_cache = cache_request_bypasses(req, &req_no_store);
    char req_path_z[SYZYGY_MAX_URI];
    size_t rplen = MIN(req->path_len, sizeof req_path_z - 1);
    memcpy(req_path_z, req->path, rplen);
    req_path_z[rplen] = '\0';

    if (g_cfg.enable_cache && !req->has_range && !req_bypass_cache) {
        char ckey_try[SYZYGY_MAX_URI + 64];
        cache_hit_t chit;
        bool want_gz = g_cfg.gzip && client_accepts_gzip(req->accept_encoding);
        bool hit = false;
        if (want_gz) {
            cache_make_key(ckey_try, sizeof ckey_try, "GET", req_path_z, "gzip");
            hit = cache_lookup_arena(&g_cache, ckey_try, &c->arena, &chit);
        }
        if (!hit) {
            cache_make_key(ckey_try, sizeof ckey_try, "GET", req_path_z, "");
            hit = cache_lookup_arena(&g_cache, ckey_try, &c->arena, &chit);
        }
        if (hit) {
            if (g_metrics) atomic_fetch_add_explicit(&g_metrics->cache_hits, 1, memory_order_relaxed);
            response_set_etag(resp, chit.etag);
            if (chit.cache_control[0])
                response_set_cache_control(resp, chit.cache_control);
            if (req->has_if_none_match && chit.etag[0] &&
                etag_match(req->if_none_match, chit.etag)) {
                response_set_status(resp, HTTP_304);
                resp->has_body = false;
                resp->total_len = 0;
                goto emit;
            }
            response_set_status(resp, (http_status_t)chit.status);
            response_set_content_type(resp, chit.content_type);
            resp->gzipped = chit.gzipped;
            if (!resp->head_only && chit.body_len > 0)
                response_add_buf(resp, chit.body, chit.body_len);
            resp->total_len = chit.body_len;
            resp->has_body = true;
            goto emit;
        }
    }

    /* Static file from disk */
    char fs[SYZYGY_PATH_MAX];
    struct stat st; bool isdir = false;
    int fd = safe_open_path(g_cfg.www_dir, req->path, req->path_len,
                            fs, sizeof fs, &st, &isdir);
    if (fd >= 0) {
        if (isdir) {
            close(fd);
            response_error(resp, HTTP_403, "forbidden");
        } else {
            if (g_cfg.enable_cache && !req->has_range && g_metrics)
                atomic_fetch_add_explicit(&g_metrics->cache_misses, 1, memory_order_relaxed);

            cache_policy_t disk_pol;
            cache_read_disk_policy(g_cfg.www_dir, req->path, req->path_len,
                                   fs, &disk_pol);
            if (disk_pol.has_header && disk_pol.header_val[0])
                response_set_cache_control(resp, disk_pol.header_val);

            bool dogz = g_cfg.gzip && !req->has_range &&
                        client_accepts_gzip(req->accept_encoding) &&
                        st.st_size > SYZYGY_GZIP_MIN &&
                        (size_t)st.st_size <= SYZYGY_CACHE_MAX_BODY;

            bool can_cache = g_cfg.enable_cache && !req->has_range &&
                             !req_no_store &&
                             (size_t)st.st_size <= SYZYGY_CACHE_MAX_BODY &&
                             !disk_pol.no_store && !disk_pol.is_private &&
                             !disk_pol.no_cache &&
                             !(disk_pol.has_max_age && disk_pol.max_age_sec == 0);
            uint32_t ttl_sec = disk_pol.has_max_age
                ? disk_pol.max_age_sec
                : (g_cfg.cache_default_ttl_sec ? g_cfg.cache_default_ttl_sec : SYZYGY_CACHE_TTL_SEC);

            if ((can_cache || dogz) && !req->has_range &&
                (size_t)st.st_size <= SYZYGY_CACHE_MAX_BODY) {
                char etag[64];
                etag_for(&st, etag, sizeof etag);
                response_set_etag(resp, etag);
                if (req->has_if_none_match && etag_match(req->if_none_match, etag)) {
                    close(fd);
                    response_set_status(resp, HTTP_304);
                    resp->has_body = false;
                    resp->total_len = 0;
                    goto emit;
                }

                size_t raw_len = (size_t)st.st_size;
                uint8_t *raw = arena_alloc(&c->arena, raw_len ? raw_len : 1);
                ssize_t rd = (raw && raw_len > 0) ? pread(fd, raw, raw_len, 0) : 0;
                if (raw && (raw_len == 0 || (size_t)rd == raw_len)) {
                    close(fd);
                    const char *ct = content_type_for(fs, strlen(fs));
                    response_set_content_type(resp, ct);
                    response_set_status(resp, HTTP_200);

                    const uint8_t *out_buf = raw;
                    size_t out_len = raw_len;
                    bool is_gz = false;
                    if (dogz && raw_len > 0) {
                        uint8_t *gz = NULL;
                        size_t gzlen = 0;
                        if (gzip_compress(raw, raw_len, &gz, &gzlen) == 0 && gz) {
                            uint8_t *agz = arena_alloc(&c->arena, gzlen ? gzlen : 1);
                            if (agz) {
                                memcpy(agz, gz, gzlen);
                                out_buf = agz;
                                out_len = gzlen;
                                is_gz = true;
                            }
                            free(gz);
                        }
                    }
                    resp->gzipped = is_gz;
                    if (!resp->head_only && out_len > 0)
                        response_add_buf(resp, out_buf, out_len);
                    resp->total_len = out_len;
                    resp->has_body = true;

                    if (can_cache && ttl_sec > 0) {
                        char ckey[SYZYGY_MAX_URI + 64];
                        cache_make_key(ckey, sizeof ckey, "GET",
                                       req_path_z, is_gz ? "gzip" : "");
                        cache_put_ex(&g_cache, ckey, HTTP_200, ct, etag,
                                     disk_pol.has_header ? disk_pol.header_val : NULL,
                                     is_gz, out_buf, out_len, ttl_sec);
                    }
                } else {
                    if (response_serve_file(resp, fd, fs, &st, false, req) < 0) return -1;
                }
            } else {
                if (response_serve_file(resp, fd, fs, &st, false, req) < 0) return -1;
            }
        }
    } else {
        response_error(resp, HTTP_404, "not found");
    }

emit:
    if (g_modlist) modapi_run_response_headers(g_modlist, c);
    if (response_finalize_headers(resp, c->tls) < 0) return -1;

    c->whead = resp->head; c->wtail = resp->tail;
    c->wqueued = resp->write_total; c->wsent = 0;
    c->state = CONN_WRITING;

    uint64_t dur = (ns_now() - c->req_start_ns) / 1000;
    log_emit(LOG_INFO, c->worker_id, c->peer, http_method_str(req->method),
             req->uri, resp->status, resp->total_len, dur);
    metrics_incr_request(resp->status, resp->total_len);
    return 0;
}

int finalize_conn_response(conn_t *c)
{
    http_response_t *resp = &c->resp;
    if (g_modlist) modapi_run_response_headers(g_modlist, c);
    if (response_finalize_headers(resp, c->tls) < 0) return -1;
    c->whead = resp->head; c->wtail = resp->tail;
    c->wqueued = resp->write_total; c->wsent = 0;
    c->state = CONN_WRITING;

    uint64_t dur = (ns_now() - c->req_start_ns) / 1000;
    log_emit(LOG_INFO, c->worker_id, c->peer, http_method_str(c->req.method),
             c->req.uri, resp->status, resp->total_len, dur);
    metrics_incr_request(resp->status, resp->total_len);
    return 0;
}

/* ---------- Event loop hooks ---------- */

void conn_on_readable(conn_t *c)
{
    if (c->h2_active) {
        c->state = CONN_H2;
        for (;;) {
            int rc = conn_recv(c);
            if (rc == SYZYGY_RC_AGAIN) break;
            if (rc == SYZYGY_EOF || rc == SYZYGY_ERR) { c->want_close = true; return; }
            size_t n = c->rbuf_len - c->rbuf_parsed;
            if (n == 0) break;
            if (h2_feed(c, c->rbuf + c->rbuf_parsed, n) < 0) {
                c->want_close = true; return;
            }
            c->rbuf_len = c->rbuf_parsed = 0;
        }
        /* Always try to push outgoing bytes whenever we get IN, since
         * responses (SETTINGS ack, HEADERS, DATA) may have just been
         * queued by nghttp2_session_send. */
        if (c->whead) {
            int fr = conn_flush_h2(c);
            if (fr == SYZYGY_ERR) { c->want_close = true; return; }
        }
        return;
    }
    if (c->tls && !c->ssl_hs_done) {
        int hr = tls_handshake(c);
        if (hr == SYZYGY_RC_AGAIN) return;
        if (hr == SYZYGY_ERR) { c->want_close = true; return; }
        if (c->h2_active) {
            /* h2_session_init queued the server connection preface
             * (SETTINGS frame) via send_callback. Flush it now before
             * processing client frames, otherwise the peer sees
             * "expected SETTINGS" errors. */
            if (c->whead) {
                int fr = conn_flush_h2(c);
                if (fr == SYZYGY_ERR) { c->want_close = true; return; }
            }
            conn_on_readable(c);
            return;
        }
        /* For HTTP/1.1 over TLS, handshake just completed; fall through
         * into the normal read/parse loop below to receive and serve
         * the request on this same epoll callback. */
    }

    /* If we are waiting for an async subrequest, do NOT read new data
     * or touch the parse state. The rbuf still holds the unconsumed
     * request. We also don't want to buffer unbounded data - just
     * stop recv until we return to READING. */
    if (c->state == CONN_SUBREQ_PENDING) return;

    for (;;) {
        int rc = conn_recv(c);
        if (rc == SYZYGY_RC_AGAIN) {
            /* Nothing new from the socket, but a previous write may have
             * left pipelined requests in the buffer. Only stop when there
             * is genuinely nothing left to parse (C-01). */
            if (c->rbuf_len == 0) break;
        } else if (rc == SYZYGY_EOF) { c->want_close = true; return; }
        else if (rc == SYZYGY_ERR) { c->want_close = true; return; }
        if (rc == SYZYGY_FULL) {       /* header block exceeded the rbuf */
            conn_send_error(c, HTTP_431, "request header fields too large");
            break;
        }

        size_t consumed = 0;
        int pr;
        if (c->req_parsed) {
            /* A prior async resume re-entered serving without re-parsing
             * (request was already in c->req). Skip to serve. */
            pr = SYZYGY_OK;
            consumed = c->req_consumed;
        } else {
            pr = http_request_parse(&c->req, (const char*)c->rbuf, c->rbuf_len, &consumed);
            if (pr == SYZYGY_OK && c->req.body_kind != SYZYGY_BODY_NONE) {
                /* Body collection compacts rbuf. Keep header views stable for
                 * authentication modules and admin routing until request reset. */
                for (size_t i = 0; i < c->req.nheaders; i++) {
                    http_header_t *h = &c->req.headers[i];
                    const char *name = arena_strndup(&c->arena, h->name, h->name_len);
                    const char *value = arena_strndup(&c->arena, h->value, h->value_len);
                    if (!name || !value) { c->want_close = true; return; }
                    h->name = name; h->value = value;
                }
            }
        }
        if (pr == SYZYGY_RC_AGAIN) break;  /* need more bytes */
        if (pr == SYZYGY_ERR)  {           /* malformed request line/headers */
            conn_send_error(c, HTTP_400, "bad request");
            break;
        }

        c->req_parsed = true;
        c->req_consumed = consumed;
        c->req_start_ns = ns_now();
        c->req_mod_done = false;

        /* Ambiguous message framing: reject before anything acts on the
         * request. Continuing here is what turns "the proxy and I disagree
         * about Content-Length" into request smuggling (S-03). */
        if (c->req.framing_error) {
            conn_send_error(c, (http_status_t)c->req.framing_error,
                            c->req.framing_error == 413
                                ? "payload too large"
                                : "invalid message framing");
            break;
        }

        /* 501 Not Implemented for unknown/unsupported HTTP methods.
         * The parser leaves method == HTTP_M_UNKNOWN rather than
         * silently rewriting to GET (which would be a policy bypass).
         * We build the response through the normal init/error/finalize
         * pipeline but inline here to keep the flow simple. */
        if (c->req.method == HTTP_M_UNKNOWN) {
            http_response_t *r2 = &c->resp;
            response_init(r2, &c->arena, false /*head_only*/,
                          c->req.version == HTTP_VER_11 && !c->req.connection_close);
            c->keepalive = r2->keepalive;
            response_error(r2, HTTP_501, "method not implemented");
            if (g_modlist) modapi_run_response_headers(g_modlist, c);
            if (response_finalize_headers(r2, c->tls) < 0) { c->want_close = true; return; }
            c->whead = r2->head; c->wtail = r2->tail;
            c->wqueued = r2->write_total; c->wsent = 0;
            c->state = CONN_WRITING;
            metrics_incr_request(r2->status, r2->total_len);
            if (consumed < c->rbuf_len)
                memmove(c->rbuf, c->rbuf + consumed, c->rbuf_len - consumed);
            c->rbuf_len -= consumed;
            break;
        }

        /* ---------- Request body collection ----------
         * If this request declares a body (Content-Length or chunked),
         * drain bytes from rbuf until the body is complete BEFORE
         * calling serve_request(). If we don't yet have enough bytes,
         * return to epoll and wait for more reads. Body is bounded by
         * SYZYGY_MAX_REQ_BODY (1 MiB); overflow -> 413. */
        if (c->req.body_kind != SYZYGY_BODY_NONE) {
            bool body_done = false;
            size_t after_hdrs = consumed; /* start of body */
            size_t avail = c->rbuf_len - after_hdrs;
            /* Content-Length: 0 means the message ends at the header block;
             * without this the server waited for body bytes that can never
             * arrive (a request with an empty body simply hung). */
            if (c->req.body_kind == SYZYGY_BODY_CL && c->req.content_length == 0)
                body_done = true;
            if (avail) {
                if (c->req.body_kind == SYZYGY_BODY_CL) {
                    size_t have = c->req.body_len;
                    size_t need = c->req.content_length;
                    if (have < need) {
                        size_t take = need - have;
                        if (take > avail) take = avail;
                        if (http_request_body_append(&c->req, (const char*)((const char*)(c->rbuf + after_hdrs)), take) < 0) {
                            conn_send_error(c, HTTP_413, "payload too large");
                            break;
                        }
                        after_hdrs += take;
                    }
                    if (c->req.body_len == c->req.content_length) {
                        body_done = true;
                    }
                } else {
                    /* chunked */
                    size_t ch_consumed = 0;
                    bool ch_done = false;
                    int cr = http_request_chunked_feed(&c->req,
                                (const char*)((const char*)(c->rbuf + after_hdrs)), avail, &ch_consumed, &ch_done);
                    if (cr < 0) {
                        conn_send_error(c, HTTP_400, "bad chunked encoding");
                        break;
                    }
                    after_hdrs += ch_consumed;
                    if (ch_done) body_done = true;
                }
            }
            /* Update req_consumed to advance past body bytes we already
             * absorbed. If body isn't done, we need more data; compact
             * and keep reading. */
            c->req_consumed = after_hdrs;
            if (!body_done) {
                /* If content-length is already fully satisfied we're done
                 * (the check above sets body_done). Otherwise we need
                 * more bytes from the network. Compact the rbuf so
                 * unconsumed body bytes are at the front. */
                if (after_hdrs < c->rbuf_len)
                    memmove(c->rbuf, (const char*)((const char*)(c->rbuf + after_hdrs)), c->rbuf_len - after_hdrs);
                c->rbuf_len -= after_hdrs;
                /* Offsets are relative to the compacted buffer on the next
                 * read. Retaining the old offset underflows avail and can
                 * make body collection read beyond the received bytes. */
                c->req_consumed = 0;
                /* Avoid keeping a huge parsed flag while waiting for body */
                if (c->rbuf_len == 0) c->rbuf_parsed = 0;
                break;
            }
        }

        if (serve_request(c) < 0) { c->want_close = true; return; }

        /* If serve_request transitioned to CONN_SUBREQ_PENDING we must
         * NOT compact/reset the rbuf or arena. Break out and wait for
         * the subrequest to complete. */
        if (c->state == CONN_SUBREQ_PENDING) break;

        /* Request fully served; per-request cleanup happens in conn_flush
         * after write completes. But if there is no response body queued
         * (e.g. error path that set want_close), just reset now. */
        if (!c->whead) {
            if (consumed < c->rbuf_len)
                memmove(c->rbuf, c->rbuf + consumed, c->rbuf_len - consumed);
            c->rbuf_len -= consumed;
            arena_reset(&c->arena);
            http_request_reset(&c->req);
            memset(c->mod_local, 0, sizeof c->mod_local);
            c->req_parsed = false;
            c->req_consumed = 0;
            c->req_mod_done = false;
        }
        /* If the response is already queued, let the write path run first:
         * destroying the connection here is what made "Connection: close",
         * HTTP/1.0 and every error response return zero bytes (S-04). */
        if (!c->keepalive && !c->whead) { c->want_close = true; return; }
        if (c->state != CONN_READING) break; /* WRITING */
    }
}

void conn_on_writable(conn_t *c)
{
    if (c->tls && !c->ssl_hs_done) {
        int hr = tls_handshake(c);
        if (hr == SYZYGY_RC_AGAIN) return;
        if (hr == SYZYGY_ERR) { c->want_close = true; return; }
        if (c->h2_active) {
            if (c->whead) {
                int fr = conn_flush_h2(c);
                if (fr == SYZYGY_ERR) { c->want_close = true; return; }
            }
        }
        conn_on_readable(c);
        return;
    }

    if (c->h2_active) {
        c->state = CONN_H2;
        h2_flush(c);
        int rc = conn_flush_h2(c);
        if (rc == SYZYGY_ERR) c->want_close = true;
        return;
    }
    int rc = conn_flush(c);
    if (rc == SYZYGY_ERR || rc == SYZYGY_EOF) { c->want_close = true; return; }
    /* The response is out and the connection stays open. If the client
     * pipelined further requests they are already in rbuf - serve them now
     * instead of waiting for the next readable event, which may never come
     * (the client is waiting for the response, not sending anything). */
    if (c->state == CONN_READING && c->rbuf_len > 0)
        conn_on_readable(c);
}
