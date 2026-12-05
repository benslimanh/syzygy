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
 * config.c - Parser for syzygy.conf (key = value format) and shared
 * configuration validation helpers.
 */
#include "config.h"
#include "proxy.h"

static bool copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return false;
    if (!src) { dst[0] = '\0'; return true; }
    size_t len = strlen(src);
    if (len >= cap) return false;
    memcpy(dst, src, len + 1);
    return true;
}

void config_defaults(syzygy_config_t *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->http_port               = 8080;
    cfg->https_port              = 8443;
    copy_str(cfg->www_dir, sizeof cfg->www_dir, SYZYGY_DEFAULT_WWW_DIR);
    copy_str(cfg->user, sizeof cfg->user, SYZYGY_DEFAULT_USER);
    cfg->num_workers             = 0;
    cfg->tcp_cork                = true;
    cfg->gzip                    = true;
    cfg->enable_cache            = true;
    cfg->enable_metrics          = true;
    cfg->lb_algo                 = LB_RR;
    copy_str(cfg->sticky_cookie, sizeof cfg->sticky_cookie, SYZYGY_DEFAULT_STICKY_COOKIE);
    copy_str(cfg->proxy_prefix, sizeof cfg->proxy_prefix, "/_");
    cfg->cb_threshold            = 5;
    cfg->cb_recovery_ms          = 5000;
    cfg->cache_max_mb            = 256;
    cfg->cache_default_ttl_sec   = SYZYGY_CACHE_TTL_SEC;
    cfg->tls13_only              = false;
    cfg->tls_ticket_lifetime_sec = SYZYGY_DEFAULT_TICKET_SEC;
    cfg->header_timeout_ms       = 10000;
    cfg->idle_timeout_ms         = 75000;
    cfg->write_timeout_ms        = 30000;
    cfg->drain_timeout_ms        = SYZYGY_DEFAULT_DRAIN_MS;
}

bool config_valid_cookie_name(const char *name)
{
    if (!name || !name[0]) return false;
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++, len++) {
        if (len >= 63) return false;
        if (*p <= 0x20 || *p >= 0x7f) return false;
        if (strchr("()<>@,;:\\\"/[]?={}", (int)*p) != NULL) return false;
    }
    return len > 0;
}

int config_parse_lb_policy(const char *spec, int *algo_out,
                           char *cookie_out, size_t cookie_cap)
{
    if (!spec || !spec[0] || !algo_out) return -1;

    char name[64];
    const char *colon = strchr(spec, ':');
    size_t nlen = colon ? (size_t)(colon - spec) : strlen(spec);
    if (nlen == 0 || nlen >= sizeof name) return -1;
    memcpy(name, spec, nlen);
    name[nlen] = '\0';

    if (!strcasecmp(name, "rr") || !strcasecmp(name, "round_robin") ||
        !strcasecmp(name, "round-robin")) {
        *algo_out = LB_RR;
    } else if (!strcasecmp(name, "leastconn") || !strcasecmp(name, "least_conn") ||
               !strcasecmp(name, "least-conn")) {
        *algo_out = LB_LEASTCONN;
    } else if (!strcasecmp(name, "sticky") || !strcasecmp(name, "sticky_cookie") ||
               !strcasecmp(name, "sticky-cookie")) {
        *algo_out = LB_STICKY_COOKIE;
    } else if (!strcasecmp(name, "sticky_ip") || !strcasecmp(name, "sticky-ip") ||
               !strcasecmp(name, "ip_hash") || !strcasecmp(name, "ip-hash") ||
               !strcasecmp(name, "ip")) {
        *algo_out = LB_STICKY_IP;
    } else {
        return -1;
    }

    if (colon && colon[1]) {
        if (*algo_out != LB_STICKY_COOKIE) return -1;
        if (!config_valid_cookie_name(colon + 1)) return -1;
        if (cookie_out && cookie_cap > 0 && !copy_str(cookie_out, cookie_cap, colon + 1))
            return -1;
    }
    return 0;
}

const char *config_lb_policy_name(int algo)
{
    switch ((lb_algo_t)algo) {
        case LB_RR:            return "rr";
        case LB_LEASTCONN:     return "leastconn";
        case LB_STICKY_COOKIE: return "sticky";
        case LB_STICKY_IP:     return "sticky_ip";
        default:               return "rr";
    }
}

int config_add_v1module(syzygy_config_t *cfg, const char *spec)
{
    if (!cfg || !spec || !spec[0]) return -1;
    if (cfg->nv1modules >= 16) return -1;
    const char *colon = strchr(spec, ':');
    if (colon) {
        size_t pl = (size_t)(colon - spec);
        if (pl == 0 || pl >= SYZYGY_PATH_MAX) return -1;
        if (!copy_str(cfg->v1modcfg[cfg->nv1modules], sizeof cfg->v1modcfg[0], colon + 1))
            return -1;
        memcpy(cfg->v1modules[cfg->nv1modules], spec, pl);
        cfg->v1modules[cfg->nv1modules][pl] = '\0';
    } else {
        if (!copy_str(cfg->v1modules[cfg->nv1modules], SYZYGY_PATH_MAX, spec))
            return -1;
        cfg->v1modcfg[cfg->nv1modules][0] = '\0';
    }
    cfg->nv1modules++;
    return 0;
}

static bool parse_bool(const char *v, bool *out)
{
    if (!strcasecmp(v, "1") || !strcasecmp(v, "true") ||
        !strcasecmp(v, "yes") || !strcasecmp(v, "on")) {
        *out = true;
        return true;
    }
    if (!strcasecmp(v, "0") || !strcasecmp(v, "false") ||
        !strcasecmp(v, "no") || !strcasecmp(v, "off")) {
        *out = false;
        return true;
    }
    return false;
}

static bool parse_long_range(const char *v, long lo, long hi, long *out)
{
    if (!v || !*v) return false;
    char *end = NULL;
    errno = 0;
    long n = strtol(v, &end, 10);
    if (errno != 0 || end == v || *end != '\0') return false;
    if (n < lo || n > hi) return false;
    *out = n;
    return true;
}

static void set_err(char *errbuf, size_t errcap, int lineno,
                    const char *fmt, ...) SYZYGY_PRINTF(4, 5);
static void set_err(char *errbuf, size_t errcap, int lineno,
                    const char *fmt, ...)
{
    if (!errbuf || errcap == 0) return;
    char msg[512];
    int off = 0;
    if (lineno > 0)
        off = snprintf(msg, sizeof msg, "line %d: ", lineno);
    if (off < 0) off = 0;
    if ((size_t)off < sizeof msg) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(msg + off, sizeof msg - (size_t)off, fmt, ap);
        va_end(ap);
    }
    size_t n = strnlen(msg, errcap - 1);
    memcpy(errbuf, msg, n);
    errbuf[n] = '\0';
}

static int apply_str_field(char *dst, size_t cap, const char *key, const char *val,
                           int lineno, char *errbuf, size_t errcap)
{
    if (!copy_str(dst, cap, val)) {
        set_err(errbuf, errcap, lineno, "value for '%s' exceeds maximum length (%zu)",
                key, cap - 1);
        return -1;
    }
    return 0;
}

static int apply_kv(syzygy_config_t *cfg, const char *key, const char *val,
                    int lineno, char *errbuf, size_t errcap)
{
    long lv = 0;
    bool bv = false;

    if (!strcasecmp(key, "http_port") || !strcasecmp(key, "port")) {
        if (!parse_long_range(val, 0, 65535, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid http_port '%s'", val);
            return -1;
        }
        cfg->http_port = (uint16_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "https_port") || !strcasecmp(key, "tls_port")) {
        if (!parse_long_range(val, 0, 65535, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid https_port '%s'", val);
            return -1;
        }
        cfg->https_port = (uint16_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "cert_path") || !strcasecmp(key, "tls_cert"))
        return apply_str_field(cfg->cert_path, sizeof cfg->cert_path, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "key_path") || !strcasecmp(key, "tls_key"))
        return apply_str_field(cfg->key_path, sizeof cfg->key_path, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "tls13_only")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for tls13_only '%s'", val);
            return -1;
        }
        cfg->tls13_only = bv;
        return 0;
    }
    if (!strcasecmp(key, "tls_ciphers"))
        return apply_str_field(cfg->tls_ciphers, sizeof cfg->tls_ciphers, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "tls_ciphersuites"))
        return apply_str_field(cfg->tls_ciphersuites, sizeof cfg->tls_ciphersuites, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "tls_ticket_key") || !strcasecmp(key, "tls_ticket_key_path"))
        return apply_str_field(cfg->tls_ticket_key_path, sizeof cfg->tls_ticket_key_path, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "tls_ticket_lifetime") || !strcasecmp(key, "tls_ticket_lifetime_sec")) {
        if (!parse_long_range(val, 1, 604799, &lv)) {
            set_err(errbuf, errcap, lineno,
                    "tls_ticket_lifetime must be 1..604799 seconds (got '%s')", val);
            return -1;
        }
        cfg->tls_ticket_lifetime_sec = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "www_dir") || !strcasecmp(key, "root"))
        return apply_str_field(cfg->www_dir, sizeof cfg->www_dir, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "user"))
        return apply_str_field(cfg->user, sizeof cfg->user, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "chroot_dir"))
        return apply_str_field(cfg->chroot_dir, sizeof cfg->chroot_dir, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "workers") || !strcasecmp(key, "num_workers")) {
        if (!parse_long_range(val, 0, 256, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid workers '%s' (0..256)", val);
            return -1;
        }
        cfg->num_workers = (int)lv;
        return 0;
    }
    if (!strcasecmp(key, "daemonize")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for daemonize '%s'", val);
            return -1;
        }
        cfg->daemonize = bv;
        return 0;
    }
    if (!strcasecmp(key, "pid_file") || !strcasecmp(key, "pid_path"))
        return apply_str_field(cfg->pid_path, sizeof cfg->pid_path, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "tcp_cork")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for tcp_cork '%s'", val);
            return -1;
        }
        cfg->tcp_cork = bv;
        return 0;
    }
    if (!strcasecmp(key, "gzip")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for gzip '%s'", val);
            return -1;
        }
        cfg->gzip = bv;
        return 0;
    }
    if (!strcasecmp(key, "enable_cache")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for enable_cache '%s'", val);
            return -1;
        }
        cfg->enable_cache = bv;
        return 0;
    }
    if (!strcasecmp(key, "cache_max_mb")) {
        if (!parse_long_range(val, 1, 65536, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid cache_max_mb '%s'", val);
            return -1;
        }
        cfg->cache_max_mb = (size_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "cache_disk_dir") || !strcasecmp(key, "cache_dir"))
        return apply_str_field(cfg->cache_disk_dir, sizeof cfg->cache_disk_dir, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "cache_default_ttl") || !strcasecmp(key, "cache_ttl_sec") ||
        !strcasecmp(key, "cache_ttl")) {
        if (!parse_long_range(val, 0, 31536000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid cache_ttl_sec '%s'", val);
            return -1;
        }
        cfg->cache_default_ttl_sec = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "enable_metrics")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for enable_metrics '%s'", val);
            return -1;
        }
        cfg->enable_metrics = bv;
        return 0;
    }
    if (!strcasecmp(key, "enable_proxy")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for enable_proxy '%s'", val);
            return -1;
        }
        cfg->enable_proxy = bv;
        return 0;
    }
    if (!strcasecmp(key, "proxy_upstreams") || !strcasecmp(key, "upstreams") ||
        !strcasecmp(key, "proxy_upstream")) {
        if (apply_str_field(cfg->proxy_upstream, sizeof cfg->proxy_upstream, key, val, lineno, errbuf, errcap) < 0)
            return -1;
        cfg->enable_proxy = (val[0] != '\0');
        return 0;
    }
    if (!strcasecmp(key, "proxy_prefix")) {
        if (val[0] != '/') {
            set_err(errbuf, errcap, lineno, "proxy_prefix must start with '/'");
            return -1;
        }
        return apply_str_field(cfg->proxy_prefix, sizeof cfg->proxy_prefix, key, val, lineno, errbuf, errcap);
    }
    if (!strcasecmp(key, "lb_policy") || !strcasecmp(key, "lb_algo")) {
        if (config_parse_lb_policy(val, &cfg->lb_algo,
                                   cfg->sticky_cookie, sizeof cfg->sticky_cookie) < 0) {
            set_err(errbuf, errcap, lineno,
                    "invalid lb_policy '%s' (expected rr|leastconn|sticky|sticky_ip)", val);
            return -1;
        }
        return 0;
    }
    if (!strcasecmp(key, "sticky_cookie")) {
        if (!config_valid_cookie_name(val)) {
            set_err(errbuf, errcap, lineno, "invalid sticky_cookie name '%s'", val);
            return -1;
        }
        return apply_str_field(cfg->sticky_cookie, sizeof cfg->sticky_cookie, key, val, lineno, errbuf, errcap);
    }
    if (!strcasecmp(key, "cb_threshold")) {
        if (!parse_long_range(val, 1, 10000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid cb_threshold '%s'", val);
            return -1;
        }
        cfg->cb_threshold = (int)lv;
        return 0;
    }
    if (!strcasecmp(key, "cb_recovery_ms")) {
        if (!parse_long_range(val, 1, 3600000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid cb_recovery_ms '%s'", val);
            return -1;
        }
        cfg->cb_recovery_ms = (int)lv;
        return 0;
    }
    if (!strcasecmp(key, "admin_token"))
        return apply_str_field(cfg->admin_token, sizeof cfg->admin_token, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "log_path") || !strcasecmp(key, "log_file"))
        return apply_str_field(cfg->log_path, sizeof cfg->log_path, key, val, lineno, errbuf, errcap);
    if (!strcasecmp(key, "log_syslog")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for log_syslog '%s'", val);
            return -1;
        }
        cfg->log_syslog = bv;
        return 0;
    }
    if (!strcasecmp(key, "log_json") || !strcasecmp(key, "json_log")) {
        if (!parse_bool(val, &bv)) {
            set_err(errbuf, errcap, lineno, "invalid boolean for log_json '%s'", val);
            return -1;
        }
        cfg->log_json = bv;
        return 0;
    }
    if (!strcasecmp(key, "header_timeout_ms")) {
        if (!parse_long_range(val, 0, 3600000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid header_timeout_ms '%s'", val);
            return -1;
        }
        cfg->header_timeout_ms = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "idle_timeout_ms")) {
        if (!parse_long_range(val, 0, 86400000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid idle_timeout_ms '%s'", val);
            return -1;
        }
        cfg->idle_timeout_ms = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "write_timeout_ms")) {
        if (!parse_long_range(val, 0, 3600000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid write_timeout_ms '%s'", val);
            return -1;
        }
        cfg->write_timeout_ms = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "drain_timeout_ms")) {
        if (!parse_long_range(val, 0, 3600000, &lv)) {
            set_err(errbuf, errcap, lineno, "invalid drain_timeout_ms '%s'", val);
            return -1;
        }
        cfg->drain_timeout_ms = (uint32_t)lv;
        return 0;
    }
    if (!strcasecmp(key, "module")) {
        if (cfg->nmodules >= 16) {
            set_err(errbuf, errcap, lineno, "too many legacy modules (max 16)");
            return -1;
        }
        if (apply_str_field(cfg->modules[cfg->nmodules], SYZYGY_PATH_MAX, key, val, lineno, errbuf, errcap) < 0)
            return -1;
        cfg->nmodules++;
        return 0;
    }
    if (!strcasecmp(key, "v1module") || !strcasecmp(key, "v1_module")) {
        if (config_add_v1module(cfg, val) < 0) {
            set_err(errbuf, errcap, lineno, "invalid or excess v1module '%s'", val);
            return -1;
        }
        return 0;
    }

    set_err(errbuf, errcap, lineno, "unknown configuration directive '%s'", key);
    return -1;
}

int config_parse_string(syzygy_config_t *cfg, const char *text,
                        char *errbuf, size_t errcap)
{
    if (!cfg || !text) return -1;
    if (errbuf && errcap > 0) errbuf[0] = '\0';

    const char *cur = text;
    int lineno = 0;

    while (*cur) {
        lineno++;
        const char *eol = strchrnul(cur, '\n');
        size_t len = (size_t)(eol - cur);
        if (len > 0 && cur[len - 1] == '\r') len--;

        if (len >= SYZYGY_PATH_MAX + 512) {
            set_err(errbuf, errcap, lineno, "configuration line too long");
            return -1;
        }

        char line[SYZYGY_PATH_MAX + 512];
        memcpy(line, cur, len);
        line[len] = '\0';
        cur = (*eol == '\n') ? eol + 1 : eol;

        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#' || *p == ';') continue;

        char *key = p;
        while (*p && *p != '=' && *p != ' ' && *p != '\t') p++;
        char *key_end = p;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '=') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
        } else if (p == key_end) {
            set_err(errbuf, errcap, lineno, "missing value for '%s'", key);
            return -1;
        }
        *key_end = '\0';

        char val[SYZYGY_PATH_MAX + 256];
        size_t vo = 0;
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            while (*p && *p != q && vo + 1 < sizeof val) {
                if (q == '"' && *p == '\\' && p[1]) p++;
                val[vo++] = *p++;
            }
            if (*p != q) {
                set_err(errbuf, errcap, lineno, "unterminated quote for '%s'", key);
                return -1;
            }
            p++;
            while (*p == ' ' || *p == '\t') p++;
            if (*p != '\0' && *p != '#' && *p != ';') {
                set_err(errbuf, errcap, lineno, "unexpected trailing characters after quoted value");
                return -1;
            }
        } else {
            while (*p && vo + 1 < sizeof val) {
                if ((*p == '#' || *p == ';') &&
                    (p == key_end + 1 || p[-1] == ' ' || p[-1] == '\t')) {
                    break;
                }
                val[vo++] = *p++;
            }
            while (vo > 0 && (val[vo - 1] == ' ' || val[vo - 1] == '\t')) vo--;
        }
        val[vo] = '\0';

        if (apply_kv(cfg, key, val, lineno, errbuf, errcap) < 0)
            return -1;
    }
    return 0;
}

int config_load_file(syzygy_config_t *cfg, const char *path,
                     char *errbuf, size_t errcap)
{
    if (!cfg || !path || !path[0]) {
        set_err(errbuf, errcap, 0, "empty config file path");
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        set_err(errbuf, errcap, 0, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        set_err(errbuf, errcap, 0, "%s is not a regular file", path);
        return -1;
    }
    if (st.st_size > (1L << 20)) {
        close(fd);
        set_err(errbuf, errcap, 0, "%s exceeds 1 MiB limit", path);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) {
        close(fd);
        set_err(errbuf, errcap, 0, "out of memory reading %s", path);
        return -1;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            set_err(errbuf, errcap, 0, "read %s: %s", path, strerror(errno));
            return -1;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';

    int rc = config_parse_string(cfg, buf, errbuf, errcap);
    free(buf);
    if (rc == 0)
        copy_str(cfg->config_path, sizeof cfg->config_path, path);
    return rc;
}
