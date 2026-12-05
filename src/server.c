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
 * server.c - Entry point for the HTTP/1.1 + HTTP/2 server (./syzygy).
 * Loads syzygy.conf + CLI overrides, initialises subsystems, creates or
 * inherits listening sockets, forks worker pool, and supervises SIGHUP
 * reloads, SIGUSR1 log rotation, SIGUSR2 zero-downtime hot binary upgrade,
 * and SIGQUIT/SIGWINCH graceful worker draining.
 */
#include "common.h"
#include "config.h"
#include "tls.h"
#include "arena.h"
#include "cache.h"
#include "metrics.h"
#include "log.h"
#include "module.h"
#include "modapi.h"
#include "proxy.h"
#include "ringbuf.h"
#include "conn.h"
#include "admin.h"
#include <syslog.h>
#include <getopt.h>

extern void worker_fn(int wid, int fd_http, int fd_https);

slab_t            g_conn_slab;
cache_t           g_cache;
proxy_t           g_proxy;
ringbuf_t         g_log_ring;
syzygy_module_t  *g_modules = NULL;
syzygy_modlist_t *g_modlist = NULL;
int               g_lsock_http = -1;
int               g_lsock_https = -1;

static void usage(const char *argv0)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -f, --config <path>          config file (default ./syzygy.conf if present)\n"
        "      --no-config              ignore ./syzygy.conf\n"
        "  -p <port>                    HTTP port (default 8080)\n"
        "  -T <port>                    HTTPS port (default 8443, disabled if 0)\n"
        "  -C <cert>                    TLS cert file (PEM)\n"
        "  -K <key>                     TLS key file (PEM)\n"
        "  -3                           TLS 1.3-only (reject TLS 1.2)\n"
        "  -o <ciphers>                 TLS cipher list override\n"
        "      --ciphersuites <list>    TLS 1.3 ciphersuites override\n"
        "      --tls-ticket-key <path>  shared 32/48/80-byte TLS session ticket key\n"
        "      --tls-ticket-lifetime <s> TLS session ticket lifetime (default 86400)\n"
        "  -r <dir>                     Document root (default ./www)\n"
        "  -u <user>                    unprivileged user (default nobody)\n"
        "  -w <n>                       worker count (0 = cpu count)\n"
        "  -c                           disable TCP_CORK\n"
        "  -m <module.so>               load legacy dlopen module (repeatable)\n"
        "  -M <mod.so[:cfg]>            load v1 stable-ABI module (repeatable)\n"
        "  -P <upstreams>               enable reverse proxy with comma-sep upstreams\n"
        "  -LB, --lb <rr|leastconn|sticky> load-balancing policy (default rr)\n"
        "      --sticky-cookie <name>   sticky session cookie name (default salid)\n"
        "      --proxy-prefix <prefix>  URI prefix routed to upstreams (default /_)\n"
        "      --cache-dir <dir>        enable disk-backed L2 cache tier\n"
        "      --cache-ttl <sec>        default cache TTL in seconds (default 60)\n"
        "      --no-cache               disable server cache\n"
        "      --pid-file <path>        write master PID file (rotated on SIGUSR2)\n"
        "      --drain-timeout <ms>     worker drain budget on SIGQUIT/SIGUSR2 (default 5000)\n"
        "  -l <path>                    log file path (for logrotate; SIGUSR1 reopens)\n"
        "  -S                           log to syslog (LOG_DAEMON)\n"
        "  -Z                           disable gzip\n"
        "  -j                           JSON log format\n"
        "  -d                           daemonise\n"
        "  -A <token>                   admin bearer token (/_admin/*)\n"
        "      --header-timeout <ms>    request header timeout (default 10000)\n"
        "      --idle-timeout <ms>      keep-alive idle timeout (default 75000)\n"
        "      --write-timeout <ms>     response write timeout (default 30000)\n"
        "  -h, --help                   this help\n",
        argv0);
}

static void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strnlen(src, cap - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void resolve_exe_path(const char *argv0, char *out, size_t cap)
{
    if (argv0 && strchr(argv0, '/')) {
        if (realpath(argv0, out)) return;
        if (argv0[0] == '/') {
            copy_cstr(out, cap, argv0);
            return;
        }
        char cwd[SYZYGY_PATH_MAX];
        if (getcwd(cwd, sizeof cwd)) {
            char comb[SYZYGY_PATH_MAX * 2];
            int n = snprintf(comb, sizeof comb, "%s/%s", cwd, argv0);
            if (n > 0) copy_cstr(out, cap, comb);
            return;
        }
    }
    ssize_t rl = readlink("/proc/self/exe", out, cap - 1);
    if (rl > 0) {
        out[rl] = '\0';
        char *del = strstr(out, " (deleted)");
        if (del) *del = '\0';
        return;
    }
    copy_cstr(out, cap, argv0 ? argv0 : "./syzygy");
}

static bool pid_file_matches(const char *path, pid_t pid)
{
    if (!path || !path[0]) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return false;
    return (pid_t)atoi(buf) == pid;
}

static void write_pid_file(const char *path, pid_t pid)
{
    if (!path || !path[0]) return;
    char tmp[SYZYGY_PATH_MAX + 32];
    snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)pid);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[32];
    int n = snprintf(buf, sizeof buf, "%d\n", (int)pid);
    if (n > 0) (void)!write(fd, buf, (size_t)n);
    close(fd);
    if (rename(tmp, path) < 0) unlink(tmp);
}

static int parse_inherited_fds(const char *spec, int *ls_http, int *ls_https, int max_nw)
{
    if (!spec || !spec[0]) return 0;
    int count = 0;
    const char *p = spec;
    while (*p && count < max_nw) {
        char *ep = NULL;
        long hfd = strtol(p, &ep, 10);
        if (ep == p || *ep != ':') break;
        p = ep + 1;
        long sfd = strtol(p, &ep, 10);
        if (ep == p) break;
        ls_http[count]  = (int)hfd;
        ls_https[count] = (int)sfd;
        if (ls_http[count] >= 0)  syzygy_set_cloexec(ls_http[count]);
        if (ls_https[count] >= 0) syzygy_set_cloexec(ls_https[count]);
        count++;
        if (*ep == ',') p = ep + 1;
        else break;
    }
    return count;
}

static pid_t spawn_worker(int slot, int nw, int *ls_http, int *ls_https)
{
    pid_t pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        for (int j = 0; j < nw; j++) {
            if (j != slot) {
                if (ls_http[j] >= 0)  close(ls_http[j]);
                if (ls_https[j] >= 0) close(ls_https[j]);
            }
        }
        g_lsock_http  = ls_http[slot];
        g_lsock_https = ls_https[slot];
        worker_fn(slot, g_lsock_http, g_lsock_https);
        _exit(0);
    }
    return pid;
}

static void master_reload(int nw, pid_t *children, int *ls_http, int *ls_https)
{
    if (g_cfg.config_path[0]) {
        syzygy_config_t next = g_cfg;
        char err[256] = {0};
        if (config_load_file(&next, g_cfg.config_path, err, sizeof err) == 0) {
            g_cfg.cache_default_ttl_sec    = next.cache_default_ttl_sec;
            g_cfg.header_timeout_ms        = next.header_timeout_ms;
            g_cfg.idle_timeout_ms          = next.idle_timeout_ms;
            g_cfg.write_timeout_ms         = next.write_timeout_ms;
            g_cfg.drain_timeout_ms         = next.drain_timeout_ms;
            g_cfg.tls_ticket_lifetime_sec  = next.tls_ticket_lifetime_sec;
            g_cfg.lb_algo                  = next.lb_algo;
            g_cfg.cb_threshold             = next.cb_threshold;
            g_cfg.cb_recovery_ms           = next.cb_recovery_ms;
            memcpy(g_cfg.sticky_cookie, next.sticky_cookie, sizeof g_cfg.sticky_cookie);
            memcpy(g_cfg.proxy_prefix, next.proxy_prefix, sizeof g_cfg.proxy_prefix);
            memcpy(g_cfg.tls_ticket_key_path, next.tls_ticket_key_path, sizeof g_cfg.tls_ticket_key_path);
            if (g_cfg.enable_proxy) {
                proxy_set_lb(&g_proxy, (lb_algo_t)g_cfg.lb_algo, g_cfg.sticky_cookie);
                if (next.proxy_upstream[0] &&
                    strcmp(g_cfg.proxy_upstream, next.proxy_upstream) != 0) {
                    memcpy(g_cfg.proxy_upstream, next.proxy_upstream, sizeof g_cfg.proxy_upstream);
                    proxy_reconfigure(&g_proxy, g_cfg.proxy_upstream);
                }
            }
        } else {
            syzygy_log(LOG_WARN, "SIGHUP: keeping current config (%s)", err);
        }
    }
    if (g_cfg.https_port > 0) {
        tls_reload_tickets();
    }
    for (int i = 0; i < nw; i++) {
        if (children[i] > 0) {
            kill(children[i], SIGHUP);
        } else if (ls_http[i] >= 0) {
            pid_t np = spawn_worker(i, nw, ls_http, ls_https);
            if (np > 0) children[i] = np;
        }
    }
    if (g_cfg.pid_path[0]) {
        char oldbin[SYZYGY_PATH_MAX + 16];
        snprintf(oldbin, sizeof oldbin, "%s.oldbin", g_cfg.pid_path);
        if (pid_file_matches(oldbin, getpid())) {
            write_pid_file(g_cfg.pid_path, getpid());
            unlink(oldbin);
        }
    }
}

int main(int argc, char **argv)
{
    char saved_exe[SYZYGY_PATH_MAX];
    resolve_exe_path(argc > 0 ? argv[0] : NULL, saved_exe, sizeof saved_exe);

    /* Preserve original argv for SIGUSR2 execv, and build a normalized argv
     * that rewrites `-LB` -> `--lb` for getopt_long. */
    char **orig_argv = calloc((size_t)argc + 1, sizeof(char *));
    char **norm_argv = calloc((size_t)argc + 1, sizeof(char *));
    char **heap_args = calloc((size_t)argc + 1, sizeof(char *));
    int nheap_args = 0;
    if (!orig_argv || !norm_argv || !heap_args) syzygy_die("out of memory");

    const char *explicit_cfg = NULL;
    bool no_config = false;
    for (int i = 0; i < argc; i++) {
        orig_argv[i] = argv[i];
        if (strcmp(argv[i], "-LB") == 0) {
            norm_argv[i] = (char *)"--lb";
        } else if (strncmp(argv[i], "-LB=", 4) == 0) {
            size_t vlen = strlen(argv[i] + 4);
            char *na = malloc(vlen + 6);
            if (!na) syzygy_die("out of memory");
            memcpy(na, "--lb=", 5);
            memcpy(na + 5, argv[i] + 4, vlen + 1);
            heap_args[nheap_args++] = na;
            norm_argv[i] = na;
        } else {
            norm_argv[i] = argv[i];
        }

        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            free(orig_argv); free(norm_argv);
            for (int k = 0; k < nheap_args; k++) free(heap_args[k]);
            free(heap_args);
            return 0;
        }
        if (strcmp(argv[i], "--no-config") == 0) {
            no_config = true;
        } else if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc) {
            explicit_cfg = argv[i + 1];
        } else if (strncmp(argv[i], "--config=", 9) == 0) {
            explicit_cfg = argv[i] + 9;
        }
    }

    config_defaults(&g_cfg);

    /* Load config file BEFORE CLI getopt_long so CLI flags always override */
    if (!no_config) {
        char cfg_err[256] = {0};
        if (explicit_cfg) {
            if (config_load_file(&g_cfg, explicit_cfg, cfg_err, sizeof cfg_err) < 0)
                syzygy_die("%s", cfg_err);
        } else if (access(SYZYGY_DEFAULT_CONF_PATH, R_OK) == 0) {
            if (config_load_file(&g_cfg, SYZYGY_DEFAULT_CONF_PATH, cfg_err, sizeof cfg_err) < 0)
                syzygy_die("%s", cfg_err);
        }
    }

    static const struct option longopts[] = {
        {"config",              required_argument, 0, 'f'},
        {"no-config",           no_argument,       0, 1000},
        {"header-timeout",      required_argument, 0, 1001},
        {"idle-timeout",        required_argument, 0, 1002},
        {"write-timeout",       required_argument, 0, 1003},
        {"lb",                  required_argument, 0, 1004},
        {"sticky-cookie",       required_argument, 0, 1005},
        {"proxy-prefix",        required_argument, 0, 1006},
        {"cache-dir",           required_argument, 0, 1007},
        {"cache-ttl",           required_argument, 0, 1008},
        {"no-cache",            no_argument,       0, 1009},
        {"tls-ticket-key",      required_argument, 0, 1010},
        {"tls-ticket-lifetime", required_argument, 0, 1011},
        {"pid-file",            required_argument, 0, 1012},
        {"drain-timeout",       required_argument, 0, 1013},
        {"ciphersuites",        required_argument, 0, 1014},
        {"help",                no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    bool cli_cleared_modules = false;
    bool cli_cleared_v1modules = false;
    optind = 1;
    int opt;
    while ((opt = getopt_long(argc, norm_argv, "f:p:T:C:K:r:u:w:m:M:P:l:S3o:ZcjhdA:",
                              longopts, NULL)) != -1) {
        switch (opt) {
            case 'f':
            case 1000:
                /* Already handled in pre-pass */
                break;
            case 1001: {
                long v = strtol(optarg, NULL, 10);
                if (v < 0 || v > 3600000) syzygy_die("--header-timeout out of range");
                g_cfg.header_timeout_ms = (uint32_t)v;
                break;
            }
            case 1002: {
                long v = strtol(optarg, NULL, 10);
                if (v < 0 || v > 86400000) syzygy_die("--idle-timeout out of range");
                g_cfg.idle_timeout_ms = (uint32_t)v;
                break;
            }
            case 1003: {
                long v = strtol(optarg, NULL, 10);
                if (v < 0 || v > 3600000) syzygy_die("--write-timeout out of range");
                g_cfg.write_timeout_ms = (uint32_t)v;
                break;
            }
            case 1004:
                if (config_parse_lb_policy(optarg, &g_cfg.lb_algo,
                                           g_cfg.sticky_cookie, sizeof g_cfg.sticky_cookie) < 0)
                    syzygy_die("invalid -LB/--lb policy '%s' (expected rr|leastconn|sticky|sticky_ip)", optarg);
                break;
            case 1005:
                if (!config_valid_cookie_name(optarg))
                    syzygy_die("invalid --sticky-cookie name '%s'", optarg);
                copy_cstr(g_cfg.sticky_cookie, sizeof g_cfg.sticky_cookie, optarg);
                break;
            case 1006:
                if (optarg[0] != '/')
                    syzygy_die("--proxy-prefix must start with '/'");
                copy_cstr(g_cfg.proxy_prefix, sizeof g_cfg.proxy_prefix, optarg);
                break;
            case 1007:
                copy_cstr(g_cfg.cache_disk_dir, sizeof g_cfg.cache_disk_dir, optarg);
                break;
            case 1008: {
                long v = strtol(optarg, NULL, 10);
                if (v < 0 || v > 31536000) syzygy_die("--cache-ttl out of range");
                g_cfg.cache_default_ttl_sec = (uint32_t)v;
                break;
            }
            case 1009:
                g_cfg.enable_cache = false;
                break;
            case 1010:
                copy_cstr(g_cfg.tls_ticket_key_path, sizeof g_cfg.tls_ticket_key_path, optarg);
                break;
            case 1011: {
                long v = strtol(optarg, NULL, 10);
                if (v < 1 || v > 604800) syzygy_die("--tls-ticket-lifetime out of range");
                g_cfg.tls_ticket_lifetime_sec = (uint32_t)v;
                break;
            }
            case 1012:
                snprintf(g_cfg.pid_path, sizeof g_cfg.pid_path, "%s", optarg);
                break;
            case 1013: {
                long v = strtol(optarg, NULL, 10);
                if (v < 0 || v > 3600000) syzygy_die("--drain-timeout out of range");
                g_cfg.drain_timeout_ms = (uint32_t)v;
                break;
            }
            case 1014:
                snprintf(g_cfg.tls_ciphersuites, sizeof g_cfg.tls_ciphersuites, "%s", optarg);
                break;
            case 'p': g_cfg.http_port  = (uint16_t)atoi(optarg); break;
            case 'T': g_cfg.https_port = (uint16_t)atoi(optarg); break;
            case 'C': snprintf(g_cfg.cert_path, sizeof g_cfg.cert_path, "%s", optarg); break;
            case 'K': snprintf(g_cfg.key_path,  sizeof g_cfg.key_path,  "%s", optarg); break;
            case 'r': snprintf(g_cfg.www_dir,   sizeof g_cfg.www_dir,   "%s", optarg); break;
            case 'u': snprintf(g_cfg.user,      sizeof g_cfg.user,      "%s", optarg); break;
            case 'w': g_cfg.num_workers = atoi(optarg); break;
            case 'c': g_cfg.tcp_cork = false; break;
            case 'Z': g_cfg.gzip = false; break;
            case 'j': g_cfg.log_json = true; break;
            case 'd': g_cfg.daemonize = true; break;
            case 'm':
                if (!cli_cleared_modules) { g_cfg.nmodules = 0; cli_cleared_modules = true; }
                if (g_cfg.nmodules < 16)
                    copy_cstr(g_cfg.modules[g_cfg.nmodules++], SYZYGY_PATH_MAX, optarg);
                break;
            case 'M':
                if (!cli_cleared_v1modules) { g_cfg.nv1modules = 0; cli_cleared_v1modules = true; }
                config_add_v1module(&g_cfg, optarg);
                break;
            case 'P':
                g_cfg.enable_proxy = true;
                copy_cstr(g_cfg.proxy_upstream, sizeof g_cfg.proxy_upstream, optarg);
                break;
            case 'A':
                copy_cstr(g_cfg.admin_token, sizeof g_cfg.admin_token, optarg);
                break;
            case 'l':
                copy_cstr(g_cfg.log_path, sizeof g_cfg.log_path, optarg);
                break;
            case 'S':
                g_cfg.log_syslog = true;
                break;
            case '3':
                g_cfg.tls13_only = true;
                break;
            case 'o':
                copy_cstr(g_cfg.tls_ciphers, sizeof g_cfg.tls_ciphers, optarg);
                break;
            default:
                usage(argv[0]);
                return 1;
        }
    }

    if (g_cfg.log_json) log_set_json(true);
    syzygy_install_signals();

    /* Check if we are a hot-upgraded master inheriting listener sockets */
    const char *upg_env = getenv("SYZYGY_UPGRADE_FDS");
    char upg_spec[4096] = {0};
    if (upg_env && upg_env[0]) {
        snprintf(upg_spec, sizeof upg_spec, "%s", upg_env);
        unsetenv("SYZYGY_UPGRADE_FDS");
    }
    pid_t old_master_pid = 0;
    const char *old_pid_env = getenv("SYZYGY_OLD_MASTER_PID");
    if (old_pid_env && old_pid_env[0]) {
        old_master_pid = (pid_t)atoi(old_pid_env);
        unsetenv("SYZYGY_OLD_MASTER_PID");
    }

    if (g_cfg.daemonize && !upg_spec[0] && daemon(1, 0) < 0)
        syzygy_die("daemon: %s", strerror(errno));

    if (metrics_init() < 0) syzygy_die("metrics init failed");
    if (ringbuf_init(&g_log_ring, SYZYGY_RING_SZ) < 0) syzygy_die("ring init failed");

    if (g_cfg.log_syslog) log_set_syslog("syzygy", LOG_DAEMON);
    if (g_cfg.log_path[0]) log_set_file(g_cfg.log_path);
    log_init_async(-1, &g_log_ring);

    slab_init(&g_conn_slab, sizeof(conn_t), 128);

    if (g_cfg.enable_cache) {
        if (cache_init(&g_cache, SYZYGY_CACHE_ENTRIES, (size_t)g_cfg.cache_max_mb << 20) < 0)
            syzygy_die("cache init failed");
        if (g_cfg.cache_disk_dir[0] &&
            cache_set_disk_dir(&g_cache, g_cfg.cache_disk_dir) < 0)
            syzygy_die("cannot initialise cache_disk_dir '%s'", g_cfg.cache_disk_dir);
    }

    if (g_cfg.enable_proxy) {
        if (proxy_init(&g_proxy, g_cfg.proxy_upstream, g_cfg.cb_threshold,
                       g_cfg.cb_recovery_ms) < 0)
            syzygy_die("proxy init failed");
        proxy_set_lb(&g_proxy, (lb_algo_t)g_cfg.lb_algo, g_cfg.sticky_cookie);
    }

    admin_init(g_cfg.admin_token[0] ? g_cfg.admin_token : getenv("SYZYGY_ADMIN_TOKEN"));

    modapi_shared_init();

    for (int i = 0; i < g_cfg.nmodules; i++) {
        if (module_load(&g_modules, g_cfg.modules[i]) < 0)
            syzygy_die("cannot load legacy module %s", g_cfg.modules[i]);
    }
    for (int i = 0; i < g_cfg.nv1modules; i++) {
        if (modapi_load(&g_modlist, g_cfg.v1modules[i],
                        g_cfg.v1modcfg[i], strlen(g_cfg.v1modcfg[i])) < 0)
            syzygy_die("cannot load v1 module %s", g_cfg.v1modules[i]);
    }

    if (g_cfg.https_port > 0) {
        if (!g_cfg.cert_path[0] || !g_cfg.key_path[0])
            syzygy_die("HTTPS enabled but -C/-K not provided");
        if (tls_init(g_cfg.cert_path, g_cfg.key_path, g_cfg.tls13_only,
                     g_cfg.tls_ciphers[0] ? g_cfg.tls_ciphers : NULL,
                     g_cfg.tls_ciphersuites[0] ? g_cfg.tls_ciphersuites : NULL) < 0)
            syzygy_die("TLS init failed");
    }

    int nw = g_cfg.num_workers > 0 ? g_cfg.num_workers : (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (nw < 1) nw = 1;
    if (nw > 256) nw = 256;

    int ls_http[256], ls_https[256];
    for (int i = 0; i < 256; i++) ls_http[i] = ls_https[i] = -1;

    int inherited = parse_inherited_fds(upg_spec, ls_http, ls_https, 256);
    for (int i = nw; i < inherited; i++) {
        if (ls_http[i] >= 0)  { close(ls_http[i]);  ls_http[i] = -1; }
        if (ls_https[i] >= 0) { close(ls_https[i]); ls_https[i] = -1; }
    }
    for (int i = inherited; i < nw; i++) {
        ls_http[i] = syzygy_listen_tcp(g_cfg.http_port, true);
        if (ls_http[i] < 0) syzygy_die("listen http: %s", strerror(errno));
        if (g_cfg.https_port > 0) {
            ls_https[i] = syzygy_listen_tcp(g_cfg.https_port, true);
            if (ls_https[i] < 0) syzygy_die("listen https: %s", strerror(errno));
        } else {
            ls_https[i] = -1;
        }
    }

    write_pid_file(g_cfg.pid_path, getpid());

    syzygy_log(LOG_NOTICE, "%s starting (v%s) http=%u https=%u workers=%d root=%s%s",
               SYZYGY_SERVER_NAME, SYZYGY_VERSION,
               g_cfg.http_port, g_cfg.https_port, nw, g_cfg.www_dir,
               inherited > 0 ? " [hot-upgraded]" : "");

    syzygy_drop_privileges(g_cfg.user, g_cfg.chroot_dir[0] ? g_cfg.chroot_dir : NULL);

    pid_t children[256] = {0};
    for (int i = 0; i < nw; i++) {
        pid_t pid = spawn_worker(i, nw, ls_http, ls_https);
        if (pid < 0) syzygy_die("fork: %s", strerror(errno));
        children[i] = pid;
    }

    /* If spawned via SIGUSR2 hot upgrade, ask old master to gracefully drain
     * unless manual nginx-style handoff (SYZYGY_UPGRADE_MANUAL=1) was requested. */
    if (old_master_pid > 0) {
        const char *manual = getenv("SYZYGY_UPGRADE_MANUAL");
        if (!manual || strcmp(manual, "1") != 0) {
            syzygy_log(LOG_NOTICE, "new master ready (pid=%d); signalling old master %d to drain",
                       (int)getpid(), (int)old_master_pid);
            kill(old_master_pid, SIGQUIT);
        }
    }

    pid_t upgrade_child_pid = 0;
    bool draining_to_exit = false;
    bool workers_quiesced = false;

    while (!g_shutdown) {
        if (g_reload) {
            g_reload = 0;
            workers_quiesced = false;
            syzygy_log(LOG_NOTICE, "parent received SIGHUP; reloading config and signalling workers");
            master_reload(nw, children, ls_http, ls_https);
        }

        if (g_logrotate) {
            g_logrotate = 0;
            syzygy_log(LOG_NOTICE, "received SIGUSR1; reopening log file");
            if (g_cfg.log_path[0]) log_set_file(g_cfg.log_path);
            for (int i = 0; i < nw; i++) {
                if (children[i] > 0) kill(children[i], SIGUSR1);
            }
        }

        if (g_upgrade) {
            g_upgrade = 0;
            if (upgrade_child_pid > 0) {
                syzygy_log(LOG_WARN, "SIGUSR2 ignored: upgrade master pid=%d already running",
                           (int)upgrade_child_pid);
            } else {
                char oldbin_pid[SYZYGY_PATH_MAX + 16] = {0};
                if (g_cfg.pid_path[0]) {
                    snprintf(oldbin_pid, sizeof oldbin_pid, "%s.oldbin", g_cfg.pid_path);
                    rename(g_cfg.pid_path, oldbin_pid);
                }

                char fds_env[4096];
                size_t off = 0;
                for (int i = 0; i < nw; i++) {
                    off += (size_t)snprintf(fds_env + off, sizeof fds_env - off,
                                            "%s%d:%d", i ? "," : "", ls_http[i], ls_https[i]);
                }
                char old_pid_str[32];
                snprintf(old_pid_str, sizeof old_pid_str, "%d", (int)getpid());

                syzygy_log(LOG_NOTICE, "received SIGUSR2; spawning upgraded master (%s)", saved_exe);
                pid_t upg = fork();
                if (upg == 0) {
                    for (int i = 0; i < nw; i++) {
                        if (ls_http[i] >= 0)  syzygy_clear_cloexec(ls_http[i]);
                        if (ls_https[i] >= 0) syzygy_clear_cloexec(ls_https[i]);
                    }
                    setenv("SYZYGY_UPGRADE_FDS", fds_env, 1);
                    setenv("SYZYGY_OLD_MASTER_PID", old_pid_str, 1);
                    sigset_t empty;
                    sigemptyset(&empty);
                    sigprocmask(SIG_SETMASK, &empty, NULL);
                    execv(saved_exe, orig_argv);
                    syzygy_log(LOG_ERR, "SIGUSR2 execv(%s) failed: %s", saved_exe, strerror(errno));
                    _exit(127);
                } else if (upg > 0) {
                    upgrade_child_pid = upg;
                } else {
                    syzygy_log(LOG_ERR, "SIGUSR2 fork failed: %s", strerror(errno));
                    if (oldbin_pid[0]) rename(oldbin_pid, g_cfg.pid_path);
                }
            }
        }

        if (g_drain) {
            int mode = g_drain;
            g_drain = 0;
            workers_quiesced = true;
            if (mode == 1) {
                /* SIGQUIT: graceful drain of workers + exit master */
                draining_to_exit = true;
                for (int i = 0; i < nw; i++) {
                    if (ls_http[i] >= 0)  { close(ls_http[i]);  ls_http[i] = -1; }
                    if (ls_https[i] >= 0) { close(ls_https[i]); ls_https[i] = -1; }
                }
                syzygy_log(LOG_NOTICE, "received SIGQUIT; draining workers gracefully");
            } else {
                /* SIGWINCH: graceful drain of workers while keeping master for rollback */
                syzygy_log(LOG_NOTICE, "received SIGWINCH; draining old workers");
            }
            for (int i = 0; i < nw; i++) {
                if (children[i] > 0) kill(children[i], SIGQUIT);
            }
        }

        for (;;) {
            int st = 0;
            pid_t p = waitpid(-1, &st, WNOHANG);
            if (p <= 0) break;

            if (p == upgrade_child_pid) {
                upgrade_child_pid = 0;
                if (!draining_to_exit) {
                    syzygy_log(LOG_ERR, "upgraded master (pid=%d) exited early (status=%d); rolling back",
                               (int)p, st);
                    if (g_cfg.pid_path[0]) {
                        char oldbin[SYZYGY_PATH_MAX + 16];
                        snprintf(oldbin, sizeof oldbin, "%s.oldbin", g_cfg.pid_path);
                        rename(oldbin, g_cfg.pid_path);
                    }
                    if (workers_quiesced) {
                        workers_quiesced = false;
                        master_reload(nw, children, ls_http, ls_https);
                    }
                }
                continue;
            }

            int slot = -1;
            for (int i = 0; i < nw; i++) {
                if (children[i] == p) { slot = i; break; }
            }
            if (slot >= 0) {
                children[slot] = 0;
                if (!g_shutdown && !draining_to_exit && !workers_quiesced) {
                    syzygy_log(LOG_WARN, "worker pid=%d exited unexpectedly; respawning", (int)p);
                    if (ls_http[slot] < 0)
                        ls_http[slot] = syzygy_listen_tcp(g_cfg.http_port, true);
                    if (g_cfg.https_port > 0 && ls_https[slot] < 0)
                        ls_https[slot] = syzygy_listen_tcp(g_cfg.https_port, true);
                    pid_t np = spawn_worker(slot, nw, ls_http, ls_https);
                    if (np > 0) children[slot] = np;
                }
            }
        }

        if (draining_to_exit) {
            int alive = 0;
            for (int i = 0; i < nw; i++) if (children[i] > 0) alive++;
            if (alive == 0) break;
        }

        struct timespec slp = { .tv_sec = 0, .tv_nsec = 50000000L }; /* 50ms */
        nanosleep(&slp, NULL);
    }

    /* Immediate shutdown path (SIGTERM/SIGINT): terminate remaining workers */
    for (int i = 0; i < nw; i++) {
        if (children[i] > 0) kill(children[i], SIGTERM);
    }
    for (int i = 0; i < nw; i++) {
        if (children[i] > 0) waitpid(children[i], NULL, 0);
    }
    for (int i = 0; i < nw; i++) {
        if (ls_http[i] >= 0)  close(ls_http[i]);
        if (ls_https[i] >= 0) close(ls_https[i]);
    }

    if (g_cfg.pid_path[0]) {
        char oldbin[SYZYGY_PATH_MAX + 16];
        snprintf(oldbin, sizeof oldbin, "%s.oldbin", g_cfg.pid_path);
        if (pid_file_matches(oldbin, getpid()))
            unlink(oldbin);
        if (pid_file_matches(g_cfg.pid_path, getpid()))
            unlink(g_cfg.pid_path);
    }

    syzygy_log(LOG_NOTICE, "shutting down");

    module_unload_all(g_modules);
    modapi_unload_all(g_modlist);
    modapi_shared_shutdown();
    if (g_cfg.enable_cache) cache_destroy(&g_cache);
    if (g_cfg.enable_proxy) proxy_destroy(&g_proxy);
    if (g_cfg.https_port) tls_shutdown();
    ringbuf_destroy(&g_log_ring);
    slab_destroy(&g_conn_slab);
    metrics_shutdown();

    for (int k = 0; k < nheap_args; k++) free(heap_args[k]);
    free(heap_args);
    free(norm_argv);
    free(orig_argv);
    return 0;
}
