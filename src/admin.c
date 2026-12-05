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
 * admin.c - Runtime reconfiguration API. All endpoints return JSON and
 * are protected by a shared-secret Bearer token when configured.
 *
 * Timing-side-channel hardening: bearer-token comparison runs in
 * constant time over a fixed-size (128-byte) window and never leaks
 * the configured token length via early-exit memcmp.
 */
#include "admin.h"
#include "config.h"
#include "proxy.h"
#include "cache.h"
#include "metrics.h"
#include "response.h"
#include "log.h"
#include <ctype.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

extern cache_t g_cache;

static bool proxy_initialized(void)
{
    return g_cfg.enable_proxy && g_proxy.shm != NULL;
}

static char g_admin_token[128] = {0};

static bool ct_token_equal(const char *p, size_t pl)
{
    const size_t cap = sizeof g_admin_token;
    const size_t tlen = strnlen(g_admin_token, cap);
    unsigned diff = (unsigned)(pl ^ tlen);
    for (size_t i = 0; i < cap; i++) {
        unsigned char a = (i < pl) ? (unsigned char)p[i] : 0u;
        unsigned char b = (i < tlen) ? (unsigned char)g_admin_token[i] : 0u;
        if (diff) a ^= 0x55u;
        diff |= (unsigned)(a ^ b);
    }
    __asm__ volatile("" : "+r"(diff));
    return diff == 0u;
}

void admin_init(const char *token)
{
    if (token && token[0]) {
        size_t L = strlen(token);
        if (L >= sizeof g_admin_token) L = sizeof g_admin_token - 1;
        memcpy(g_admin_token, token, L);
        memset(g_admin_token + L, 0, sizeof g_admin_token - L);
    }
}

static bool admin_authed(http_request_t *req)
{
    if (!g_admin_token[0]) return false;
    for (size_t i = 0; i < req->nheaders; i++) {
        if (req->headers[i].name_len == 13 &&
            !strncasecmp(req->headers[i].name, "Authorization", 13)) {
            const char *v = req->headers[i].value;
            size_t vl = req->headers[i].value_len;
            const char *p = v;
            size_t pl = vl;
            if (pl > 7 && !strncasecmp(p, "Bearer ", 7)) { p += 7; pl -= 7; }
            while (pl && (*p == ' ')) { p++; pl--; }
            if (ct_token_equal(p, pl)) return true;
        }
    }
    return false;
}

static void json_response(http_response_t *resp, int code, const char *json)
{
    size_t len = strlen(json);
    response_set_status(resp, (http_status_t)code);
    response_set_content_type(resp, "application/json");
    if (!resp->head_only && len > 0) {
        char *dup = arena_strndup(resp->arena, json, len);
        if (dup) response_add_buf(resp, dup, len);
        resp->has_body = true;
    }
    resp->total_len = len;
}

static ssize_t read_body(conn_t *c, char *out, size_t cap)
{
    if (!c->req.body) {
        const char *h = (const char *)memmem(c->rbuf, c->rbuf_len, "\r\n\r\n", 4);
        if (!h) { out[0] = '\0'; return 0; }
        h += 4;
        size_t bl = c->rbuf_len - (size_t)(h - (const char *)c->rbuf);
        if (bl >= cap) bl = cap - 1;
        memcpy(out, h, bl);
        out[bl] = '\0';
        return (ssize_t)bl;
    }
    size_t bl = c->req.body_len;
    if (bl >= cap) bl = cap - 1;
    memcpy(out, c->req.body, bl);
    out[bl] = '\0';
    return (ssize_t)bl;
}

static int hex_val(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode_n(const char *src, size_t slen, char *dst, size_t dcap)
{
    size_t di = 0;
    for (size_t i = 0; i < slen && di + 1 < dcap; i++) {
        if (src[i] == '%' && i + 2 < slen) {
            int hi = hex_val((unsigned char)src[i + 1]);
            int lo = hex_val((unsigned char)src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                char ch = (char)((hi << 4) | lo);
                if (ch != '\0' && ch != '\r' && ch != '\n')
                    dst[di++] = ch;
                i += 2;
                continue;
            }
        }
        dst[di++] = (src[i] == '+') ? ' ' : src[i];
    }
    dst[di] = '\0';
}

static bool query_param(const http_request_t *req, const char *key,
                        char *out, size_t cap)
{
    out[0] = '\0';
    if (!req->query || req->query_len == 0) return false;
    size_t klen = strlen(key);
    const char *p = req->query;
    const char *end = req->query + req->query_len;
    while (p < end) {
        const char *amp = memchr(p, '&', (size_t)(end - p));
        const char *seg_end = amp ? amp : end;
        const char *eq = memchr(p, '=', (size_t)(seg_end - p));
        if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
            url_decode_n(eq + 1, (size_t)(seg_end - (eq + 1)), out, cap);
            return out[0] != '\0';
        }
        p = amp ? amp + 1 : end;
    }
    return false;
}

static bool extract_json_str(const char *body, const char *field,
                             char *out, size_t cap)
{
    out[0] = '\0';
    char pat[64];
    int pn = snprintf(pat, sizeof pat, "\"%s\"", field);
    if (pn <= 0 || (size_t)pn >= sizeof pat) return false;
    const char *p = strstr(body, pat);
    if (!p) return false;
    p += pn;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return *p == '"' && i > 0;
}

static void json_escape(const char *src, char *dst, size_t cap)
{
    size_t di = 0;
    for (size_t i = 0; src && src[i] && di + 2 < cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            dst[di++] = '\\';
            dst[di++] = (char)ch;
        } else if (ch >= 0x20 && ch < 0x7f) {
            dst[di++] = (char)ch;
        }
    }
    dst[di] = '\0';
}

static bool extract_purge_prefix(conn_t *c, const http_request_t *req,
                                 const char *subpath, size_t sublen,
                                 char *prefix_out, size_t cap)
{
    prefix_out[0] = '\0';

    /* 1. Subpath `/_admin/cache-purge/<prefix>` */
    if (sublen > 12 && memcmp(subpath, "cache-purge/", 12) == 0) {
        size_t rlen = sublen - 11; /* includes leading '/' */
        size_t copy = MIN(rlen, cap - 1);
        memcpy(prefix_out, subpath + 11, copy);
        prefix_out[copy] = '\0';
        return prefix_out[0] == '/';
    }

    /* 2. Query parameter `?prefix=/...` */
    if (query_param(req, "prefix", prefix_out, cap)) {
        return prefix_out[0] == '/';
    }

    /* 3. Request header `X-Purge-Prefix: /...` */
    for (size_t i = 0; i < req->nheaders; i++) {
        if (req->headers[i].name_len == 14 &&
            !strncasecmp(req->headers[i].name, "X-Purge-Prefix", 14)) {
            size_t vl = MIN(req->headers[i].value_len, cap - 1);
            memcpy(prefix_out, req->headers[i].value, vl);
            prefix_out[vl] = '\0';
            if (prefix_out[0] == '/') return true;
            prefix_out[0] = '\0';
        }
    }

    /* 4. Body: `/...`, `prefix=/...`, or `{"prefix":"/..."}` */
    char body[512];
    ssize_t bl = read_body(c, body, sizeof body);
    if (bl <= 0) return false;

    char *s = body;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t sl = strlen(s);
    while (sl > 0 && (s[sl - 1] == ' ' || s[sl - 1] == '\t' ||
                      s[sl - 1] == '\r' || s[sl - 1] == '\n')) {
        s[--sl] = '\0';
    }
    if (sl == 0) return false;

    if (s[0] == '/') {
        snprintf(prefix_out, cap, "%s", s);
        return true;
    }
    if (strncmp(s, "prefix=", 7) == 0) {
        url_decode_n(s + 7, sl - 7, prefix_out, cap);
        if (prefix_out[0] == '/') return true;
        prefix_out[0] = '\0';
        return false;
    }
    if (s[0] == '{' && extract_json_str(s, "prefix", prefix_out, cap)) {
        if (prefix_out[0] == '/') return true;
        prefix_out[0] = '\0';
    }
    return false;
}

int admin_handle_request(conn_t *c, http_request_t *req, http_response_t *resp)
{
    if (!req->path || req->path_len < 8 ||
        memcmp(req->path, "/_admin/", 8) != 0) return 0;

    if (!g_admin_token[0]) {
        json_response(resp, 403,
            "{\"error\":\"admin API disabled\","
            "\"detail\":\"no admin token configured; start the server with "
            "-A <token> to enable /_admin/*\"}\n");
        return 1;
    }

    if (!admin_authed(req)) {
        json_response(resp, 401, "{\"error\":\"unauthorized\"}\n");
        return 1;
    }

    const char *p = req->path + 8;
    size_t pl = req->path_len - 8;

    /* GET /_admin/dashboard - tiny HTML dashboard */
    if (req->method == HTTP_M_GET && pl == 9 && memcmp(p, "dashboard", 9) == 0) {
        const char *html =
            "<!doctype html><html><head><meta charset=utf-8>"
            "<title>syzygy</title>"
            "<style>body{font:14px/1.4 system-ui,sans-serif;margin:24px;color:#222}"
            "h1{font-size:18px}table{border-collapse:collapse;margin-top:12px}"
            "td,th{border:1px solid #ddd;padding:4px 10px;text-align:left}"
            "th{background:#f4f4f4}.k{font-family:monospace}</style></head><body>"
            "<h1>syzygy live</h1>"
            "<p><a href='/metrics'>/metrics (Prometheus)</a> &middot; "
            "<a href='/_admin/health'>upstream health</a> &middot; "
            "<a href='/_admin/config'>config (JSON)</a></p>"
            "<table id=tbl><thead><tr><th>metric</th><th>value</th></tr></thead><tbody>";
        size_t hl = strlen(html);
        char mid[2048];
        size_t mo = 0;
        uint64_t up = 0;
        uint64_t rq = 0, bytes = 0, ca = 0, ac = 0, ch = 0, cm = 0, pr = 0, pe = 0;
        if (g_metrics) {
            up = (uint64_t)(time(NULL) - g_metrics->start_time);
            rq = atomic_load_explicit(&g_metrics->requests_total, memory_order_relaxed);
            bytes = atomic_load_explicit(&g_metrics->bytes_sent, memory_order_relaxed);
            ca = atomic_load_explicit(&g_metrics->connections_accepted, memory_order_relaxed);
            ac = atomic_load_explicit(&g_metrics->active_connections, memory_order_relaxed);
            ch = atomic_load_explicit(&g_metrics->cache_hits, memory_order_relaxed);
            cm = atomic_load_explicit(&g_metrics->cache_misses, memory_order_relaxed);
            pr = atomic_load_explicit(&g_metrics->proxy_requests, memory_order_relaxed);
            pe = atomic_load_explicit(&g_metrics->proxy_errors, memory_order_relaxed);
        }
        size_t ce = 0, cb = 0;
        cache_stats(&g_cache, &ce, &cb);
        mo += (size_t)snprintf(mid + mo, sizeof mid - mo,
            "<tr><td class=k>uptime_s</td><td>%llu</td></tr>"
            "<tr><td class=k>requests_total</td><td>%llu</td></tr>"
            "<tr><td class=k>bytes_sent</td><td>%llu</td></tr>"
            "<tr><td class=k>connections_accepted</td><td>%llu</td></tr>"
            "<tr><td class=k>active_connections</td><td>%llu</td></tr>"
            "<tr><td class=k>cache_hits/misses</td><td>%llu / %llu</td></tr>"
            "<tr><td class=k>cache_entries/bytes</td><td>%zu / %zu</td></tr>"
            "<tr><td class=k>upstreams (healthy/total)</td><td>",
            (unsigned long long)up, (unsigned long long)rq,
            (unsigned long long)bytes, (unsigned long long)ca,
            (unsigned long long)ac, (unsigned long long)ch, (unsigned long long)cm,
            ce, cb);
        if (proxy_initialized()) {
            pthread_mutex_lock(&g_proxy.shm->mtx);
            size_t healthy = 0;
            for (size_t i = 0; i < g_proxy.shm->nups; i++)
                if (atomic_load(&g_proxy.ups[i].healthy)) healthy++;
            mo += (size_t)snprintf(mid + mo, sizeof mid - mo, "%zu / %zu</td></tr>",
                                   healthy, g_proxy.shm->nups);
            pthread_mutex_unlock(&g_proxy.shm->mtx);
            mo += (size_t)snprintf(mid + mo, sizeof mid - mo,
                "<tr><td class=k>proxy_requests/errors</td><td>%llu / %llu</td></tr>",
                (unsigned long long)pr, (unsigned long long)pe);
        } else {
            mo += (size_t)snprintf(mid + mo, sizeof mid - mo, "n/a (no -P)</td></tr>");
        }
        const char *tail = "</tbody></table>"
            "<script>setTimeout(()=>location.reload(),2000);</script>"
            "</body></html>";
        size_t tl = strlen(tail);
        response_set_status(resp, HTTP_200);
        response_set_content_type(resp, "text/html; charset=utf-8");
        char *mid_dup = arena_strndup(resp->arena, mid, mo);
        if (mid_dup) {
            response_add_buf(resp, html, hl);
            response_add_buf(resp, mid_dup, mo);
            response_add_buf(resp, tail, tl);
            resp->has_body = true;
            resp->total_len = hl + mo + tl;
        }
        return 1;
    }

    /* GET /_admin/config (and alias /_admin/status) */
    if (req->method == HTTP_M_GET && pl == 6 &&
        (memcmp(p, "config", 6) == 0 || memcmp(p, "status", 6) == 0)) {
        char b[1024];
        size_t ce = 0, cb = 0;
        cache_stats(&g_cache, &ce, &cb);
        if (proxy_initialized()) {
            lb_algo_t algo = LB_RR;
            char cookie[64] = {0};
            proxy_get_lb(&g_proxy, &algo, cookie, sizeof cookie);
            pthread_mutex_lock(&g_proxy.shm->mtx);
            size_t nups = g_proxy.shm->nups;
            pthread_mutex_unlock(&g_proxy.shm->mtx);
            snprintf(b, sizeof b,
                "{\"upstreams\":%zu,\"lb_algo\":%d,\"lb_policy\":\"%s\","
                "\"sticky_cookie\":\"%s\",\"cache_entries\":%zu,"
                "\"cache_bytes\":%zu,\"cache_disk\":%s,\"reconfig_gen\":%ld}\n",
                nups, (int)algo, config_lb_policy_name((int)algo), cookie,
                ce, cb, g_cache.disk_enabled ? "true" : "false",
                (long)atomic_load(&g_proxy.shm->reconfig_gen));
        } else {
            snprintf(b, sizeof b,
                "{\"upstreams\":0,\"lb_algo\":%d,\"lb_policy\":\"%s\","
                "\"sticky_cookie\":\"%s\",\"cache_entries\":%zu,"
                "\"cache_bytes\":%zu,\"cache_disk\":%s,"
                "\"reconfig_gen\":0,\"proxy\":\"disabled\"}\n",
                g_cfg.lb_algo, config_lb_policy_name(g_cfg.lb_algo),
                g_cfg.sticky_cookie, ce, cb,
                g_cache.disk_enabled ? "true" : "false");
        }
        json_response(resp, 200, b);
        return 1;
    }

    /* GET /_admin/health (and alias /_admin/upstreams) */
    if (req->method == HTTP_M_GET &&
        ((pl == 6 && memcmp(p, "health", 6) == 0) ||
         (pl == 9 && memcmp(p, "upstreams", 9) == 0))) {
        char b[4096];
        size_t off = 0;
        if (proxy_initialized()) {
            pthread_mutex_lock(&g_proxy.shm->mtx);
            lb_algo_t algo = g_proxy.shm->algo;
            off += (size_t)snprintf(b + off, sizeof b - off,
                "{\"lb_policy\":\"%s\",\"sticky_cookie\":\"%s\",\"upstreams\":[",
                config_lb_policy_name((int)algo), g_proxy.shm->sticky_cookie);
            for (size_t i = 0; i < g_proxy.shm->nups; i++) {
                upstream_t *u = &g_proxy.ups[i];
                off += (size_t)snprintf(b + off, sizeof b - off,
                    "%s{\"host\":\"%s\",\"port\":%u,\"healthy\":%d,\"state\":%d,\"rtt_ms\":%ld,\"in_flight\":%d}",
                    i ? "," : "", u->host, u->port,
                    atomic_load(&u->healthy), atomic_load(&u->state),
                    atomic_load(&u->last_rtt_us) / 1000,
                    atomic_load(&u->in_flight));
            }
            pthread_mutex_unlock(&g_proxy.shm->mtx);
        } else {
            off += (size_t)snprintf(b + off, sizeof b - off,
                "{\"lb_policy\":\"%s\",\"sticky_cookie\":\"%s\",\"upstreams\":[",
                config_lb_policy_name(g_cfg.lb_algo), g_cfg.sticky_cookie);
        }
        off += (size_t)snprintf(b + off, sizeof b - off, "]}\n");
        json_response(resp, 200, b);
        return 1;
    }

    /* GET/POST /_admin/lb - inspect or update load-balancing policy & cookie */
    if (pl == 2 && memcmp(p, "lb", 2) == 0) {
        if (!proxy_initialized()) {
            json_response(resp, 409, "{\"error\":\"proxy disabled (no -P)\"}\n");
            return 1;
        }
        if (req->method == HTTP_M_POST) {
            char pol_str[64] = {0}, cookie_str[64] = {0}, body[256] = {0};
            query_param(req, "policy", pol_str, sizeof pol_str);
            query_param(req, "cookie", cookie_str, sizeof cookie_str);
            if (read_body(c, body, sizeof body) > 0) {
                if (!pol_str[0]) extract_json_str(body, "policy", pol_str, sizeof pol_str);
                if (!cookie_str[0]) extract_json_str(body, "sticky_cookie", cookie_str, sizeof cookie_str);
                if (!pol_str[0] && body[0] != '{') {
                    char *s = body;
                    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
                    size_t sl = strlen(s);
                    while (sl > 0 && isspace((unsigned char)s[sl - 1])) s[--sl] = '\0';
                    size_t cpl = MIN(sl, sizeof pol_str - 1);
                    memcpy(pol_str, s, cpl);
                    pol_str[cpl] = '\0';
                }
            }
            lb_algo_t cur_algo = LB_RR;
            char cur_cookie[64] = {0};
            proxy_get_lb(&g_proxy, &cur_algo, cur_cookie, sizeof cur_cookie);
            int next_algo = (int)cur_algo;
            if (pol_str[0]) {
                if (config_parse_lb_policy(pol_str, &next_algo, cur_cookie, sizeof cur_cookie) < 0) {
                    json_response(resp, 400, "{\"error\":\"invalid lb policy\"}\n");
                    return 1;
                }
            }
            if (cookie_str[0]) {
                if (!config_valid_cookie_name(cookie_str)) {
                    json_response(resp, 400, "{\"error\":\"invalid sticky cookie name\"}\n");
                    return 1;
                }
                size_t cl = MIN(strlen(cookie_str), sizeof cur_cookie - 1);
                memcpy(cur_cookie, cookie_str, cl);
                cur_cookie[cl] = '\0';
            }
            proxy_set_lb(&g_proxy, (lb_algo_t)next_algo, cur_cookie);
            g_cfg.lb_algo = next_algo;
            size_t gcl = MIN(strlen(cur_cookie), sizeof g_cfg.sticky_cookie - 1);
            memcpy(g_cfg.sticky_cookie, cur_cookie, gcl);
            g_cfg.sticky_cookie[gcl] = '\0';
        }
        if (req->method == HTTP_M_GET || req->method == HTTP_M_POST) {
            char b[256], cookie[64] = {0};
            lb_algo_t algo = LB_RR;
            proxy_get_lb(&g_proxy, &algo, cookie, sizeof cookie);
            snprintf(b, sizeof b, "{\"ok\":true,\"lb_policy\":\"%s\",\"sticky_cookie\":\"%s\"}\n",
                     config_lb_policy_name((int)algo), cookie);
            json_response(resp, 200, b);
            return 1;
        }
    }

    /* POST /_admin/up - take upstream up. Body: host:port */
    if (req->method == HTTP_M_POST && pl == 2 && memcmp(p, "up", 2) == 0) {
        char bb[256];
        if (!proxy_initialized()) {
            json_response(resp, 409, "{\"error\":\"proxy disabled (no -P)\"}\n");
            return 1;
        }
        ssize_t n = read_body(c, bb, sizeof bb);
        if (n <= 0) { json_response(resp, 400, "{\"error\":\"missing body\"}\n"); return 1; }
        char host[256] = ""; int port = 0;
        if (sscanf(bb, "%255[^:]:%d", host, &port) != 2 || port <= 0 || port > 65535) {
            json_response(resp, 400, "{\"error\":\"expected host:port\"}\n"); return 1;
        }
        pthread_mutex_lock(&g_proxy.shm->mtx);
        bool ok = false;
        for (size_t i = 0; i < g_proxy.shm->nups; i++) {
            if (strcmp(g_proxy.ups[i].host, host) == 0 && g_proxy.ups[i].port == (uint16_t)port) {
                atomic_store(&g_proxy.ups[i].healthy, true);
                ok = true; break;
            }
        }
        pthread_mutex_unlock(&g_proxy.shm->mtx);
        if (ok) json_response(resp, 200, "{\"ok\":true}\n");
        else    json_response(resp, 404, "{\"error\":\"upstream not found\"}\n");
        return 1;
    }

    /* POST /_admin/down */
    if (req->method == HTTP_M_POST && pl == 4 && memcmp(p, "down", 4) == 0) {
        char bb[256];
        if (!proxy_initialized()) {
            json_response(resp, 409, "{\"error\":\"proxy disabled (no -P)\"}\n");
            return 1;
        }
        ssize_t n = read_body(c, bb, sizeof bb);
        if (n <= 0) { json_response(resp, 400, "{\"error\":\"missing body\"}\n"); return 1; }
        char host[256] = ""; int port = 0;
        if (sscanf(bb, "%255[^:]:%d", host, &port) != 2 || port <= 0 || port > 65535) {
            json_response(resp, 400, "{\"error\":\"expected host:port\"}\n"); return 1;
        }
        pthread_mutex_lock(&g_proxy.shm->mtx);
        bool ok = false;
        for (size_t i = 0; i < g_proxy.shm->nups; i++) {
            if (strcmp(g_proxy.ups[i].host, host) == 0 && g_proxy.ups[i].port == (uint16_t)port) {
                atomic_store(&g_proxy.ups[i].healthy, false);
                ok = true; break;
            }
        }
        pthread_mutex_unlock(&g_proxy.shm->mtx);
        if (ok) json_response(resp, 200, "{\"ok\":true}\n");
        else    json_response(resp, 404, "{\"error\":\"upstream not found\"}\n");
        return 1;
    }

    /* POST or DELETE /_admin/cache-purge (supports full purge or purge-by-prefix) */
    if ((req->method == HTTP_M_POST || req->method == HTTP_M_DELETE) &&
        ((pl == 11 && memcmp(p, "cache-purge", 11) == 0) ||
         (pl > 12 && memcmp(p, "cache-purge/", 12) == 0))) {
        char prefix[512];
        if (extract_purge_prefix(c, req, p, pl, prefix, sizeof prefix)) {
            size_t removed = cache_purge_prefix(&g_cache, prefix);
            char esc[512], resp_buf[768];
            json_escape(prefix, esc, sizeof esc);
            snprintf(resp_buf, sizeof resp_buf,
                     "{\"ok\":true,\"purged\":\"prefix\",\"prefix\":\"%s\",\"removed\":%zu}\n",
                     esc, removed);
            json_response(resp, 200, resp_buf);
        } else {
            cache_purge(&g_cache);
            json_response(resp, 200, "{\"ok\":true,\"purged\":\"all\"}\n");
        }
        return 1;
    }

    return 0;
}
