# syzygy

syzygy is a compact, hardened HTTP/1.1, HTTP/2, TLS 1.2/1.3, static-file, and
reverse-proxy server written in C11. It uses a pre-fork `SO_REUSEPORT` worker
architecture with per-connection arenas, vendored mbedTLS, nghttp2 framing,
cross-worker shared memory state, and a versioned native module ABI.

## Build

Prerequisites on Debian 13 (trixie) / Ubuntu 24.04:

```bash
sudo apt-get install -y build-essential clang zlib1g-dev libnghttp2-dev \
    libssl-dev libmodsecurity-dev nghttp2-client
```

Initialize the pinned mbedTLS v3.6.7 submodule once, then build:

```bash
git submodule update --init --recursive
make -C mbedtls CFLAGS="-O2 -fPIC" lib
make -j4 all mod
```

Key `Makefile` targets:
- `make test` — unit & TOCTOU path-confinement tests (`tests/parser_test`)
- `make mod` — build all v1/legacy `.so` modules (`ratelimit.so`, `hello.so`, `jwt_auth.so`, `modsec_real.so`, `extauthz_opa.so`, `proxy_wasm.so`)
- `make tsan` — ThreadSanitizer concurrency unit suite + live multi-worker server smoke test
- `make fuzz` — libFuzzer + ASan/UBSan harnesses (`fuzz/parser_fuzz` and `fuzz/http_fuzz`)
- `make bench` — automated nginx/HAProxy comparison + `wrk`/`ab`/`k6` module benchmarks
- `make hardening-check` — fail-closed ELF security check (PIE, full RELRO, NX, stack protector, CET, no banned libc symbols)
- `make repro` — bit-for-bit build reproducibility check across distinct build paths

## Run

Syzygy loads `./syzygy.conf` automatically if present, or `-f <path>` when
specified (`--no-config` disables config file loading; CLI flags always
override config-file directives).

```bash
make certs
./syzygy -f syzygy.conf
# or purely via CLI flags:
./syzygy --no-config -p 8080 -T 8443 -C certs/cert.pem -K certs/key.pem -r ./www -w 0 -3
```

## Features

- **HTTP/1.1 & HTTP/2:** Keep-alive, pipelining, chunked transfer decoding, 1 MiB body cap (`413`), strict RFC 9110/9112 framing, and ALPN-negotiated HTTP/2 over TLS via nghttp2.
- **Cross-worker TLS Session Resumption:** Shared `MAP_SHARED` session ticket store + optional external `--tls-ticket-key <path>` (64-byte raw or 128-hex-char STEK, rotatable live on `SIGHUP`) for stateless resumption across all `SO_REUSEPORT` workers.
- **Static Serving & Two-Tier Cache:** TOCTOU-safe `openat2`/`O_NOFOLLOW` path confinement, ETag / `304`, byte ranges (`206`), pre-compressed/dynamic gzip, per-file `.headers` / per-directory `_headers` `Cache-Control` rules, L1 in-memory LRU cache, and optional L2 persistent disk cache (`--cache-dir`).
- **Reverse Proxy & Load Balancing:** Weighted round-robin (`-LB rr`), cross-worker least-connections (`-LB leastconn`), sticky affinity (`-LB sticky` with configurable `--sticky-cookie <name>` and client-IP fallback), active health checks, per-upstream circuit breakers, and live reconfiguration.
- **Zero-Downtime Hot Upgrade & Reload:** `SIGHUP` reloads config, TLS ticket keys, upstreams, cache, and modules; `SIGUSR2` spawns a new master binary inheriting all listening sockets (`<pid>.oldbin`), `SIGQUIT` drains workers gracefully within `--drain-timeout`, and `SIGWINCH` drains workers while keeping the old master alive for instant rollback.
- **Native Module ABI v1:** First-class plugins over plain HTTP/1.1 and HTTPS — see [docs/MODULES.md](docs/MODULES.md).

## CLI Options

```
-f <conf>               path to syzygy.conf (default ./syzygy.conf if present)
--no-config             ignore default ./syzygy.conf
-p <port>               HTTP port (default 8080, 0 disables plain HTTP)
-T <port>               HTTPS port (default 8443, 0 disables HTTPS)
-C <cert>               TLS certificate (PEM)
-K <key>                TLS private key (PEM)
--tls-ticket-key <file> TLS session ticket key file (rotated on SIGHUP)
-3                      TLS 1.3 only
-o <ciphers>            override TLS cipher list
-r <dir>                document root (default ./www)
--cache-dir <dir>       optional L2 persistent disk cache directory
--cache-ttl <sec>       default static cache TTL in seconds (default 60)
-u <user>               privilege-drop target user when started as root
-w <n>                  worker processes (0 = one per CPU core)
--pid-file <path>       master PID file (used for SIGUSR2 .oldbin rotation)
--drain-timeout <ms>    graceful worker drain timeout (default 10000)
-c                      disable TCP_CORK
-m <module.so>          load legacy module (repeatable)
-M <mod.so[:cfg]>       load v1 ABI module in registration order (repeatable)
-P <upstreams>          reverse proxy upstreams (host:port[:weight],...)
-LB <rr|leastconn|sticky> load-balancing policy (default rr)
--sticky-cookie <name>  cookie name for sticky LB (default salid)
-l <path>               log file (SIGUSR1 reopens)
-S                      also log to syslog
-Z                      disable gzip compression
-j                      structured JSON logs
-d                      daemonize
-A <token>              Bearer token enabling /_admin/*
--header-timeout <ms>   request header read timeout (default 10000)
--idle-timeout <ms>     keep-alive idle timeout (default 75000)
--write-timeout <ms>    response write timeout (default 30000)
```

### Signals

| Signal | Action |
|---|---|
| `SIGHUP` | Reload `syzygy.conf`, TLS ticket keys, upstreams/LB policy, modules, and purge cache |
| `SIGUSR1` | Reopen log file (`-l`) for `logrotate` |
| `SIGUSR2` | Zero-downtime binary upgrade (`execv` new master inheriting listener FDs; writes `<pid>.oldbin`) |
| `SIGQUIT` | Graceful drain of active connections (`--drain-timeout`), then exit |
| `SIGWINCH` | Drain worker processes only while keeping master alive for rollback |
| `SIGTERM` / `SIGINT` | Immediate clean shutdown |

## Modules

See **[docs/MODULES.md](docs/MODULES.md)** for the full module authoring guide
covering `include/syzygy_hooks.h`, host helpers, memory lifetimes, and
walkthroughs of `modules/hello.c` and `modules/ratelimit.c`.

Built-in modules (`make mod`):
- `modules/ratelimit.so` — Cross-worker `MAP_SHARED` token-bucket rate limiter over plain HTTP/1.1 and HTTPS (`rps=`, `burst=`, `key=ip|header:<Name>`, `prefix=`), emitting `X-RateLimit-*` and `429 Retry-After`.
- `modules/jwt_auth.so` — Bearer JWT authentication (HS256/384/512, RS256/384/512, ES256/384/512, `iss`, `exp`, `nbf`, `skip_path=`).
- `modules/modsec_real.so` — OWASP ModSecurity v3 (`libmodsecurity`) WAF engine.
- `modules/extauthz_opa.so` — Non-blocking Open Policy Agent (`ext_authz`) callouts via async subrequests.
- `modules/proxy_wasm.so` — Proxy-Wasm filter host (requires `WASMRT` at build time).
- `modules/hello.so` — Minimal sample module answering `/_hello`.

## Admin API

Enable with `-A <token>` (or `admin_token` in `syzygy.conf`) and pass
`Authorization: Bearer <token>`:

| Method | Path | Description |
|---|---|---|
| `GET` | `/_admin/config`, `/_admin/status` | Active configuration, LB policy, sticky cookie, and cache stats as JSON |
| `GET` | `/_admin/health`, `/_admin/upstreams` | Shared cross-worker upstream health, active connections, and latency EWMA |
| `GET` | `/_admin/dashboard` | Self-contained HTML status page |
| `POST` | `/_admin/lb?policy=rr\|leastconn\|sticky[&cookie=...]` | Switch load-balancing policy and sticky cookie live across all workers |
| `POST` | `/_admin/up`, `/_admin/down` | Mark an upstream (`host:port` body) healthy or unhealthy across all workers |
| `POST` | `/_admin/cache-purge[?prefix=/path/]` | Purge full L1/L2 cache or invalidate matching URL prefix across all workers |

## Testing & Fuzzing

```bash
bash scripts/ci/test.sh            # unit, ops, H1/H2/TLS compat (81), regression, security, ELF hardening
make tsan                          # ThreadSanitizer unit + live multi-worker smoke suite
bash scripts/ci/sanitizers.sh      # OSS-Fuzz build + libFuzzer (parser_fuzz & http_fuzz) + ASan/UBSan soak
bash tests/fuzz/run_campaign.sh    # coverage-guided fuzzing campaign with fuzz/http.dict
```

OSS-Fuzz packaging lives in [`infra/oss-fuzz/`](infra/oss-fuzz/) and
[`fuzz/oss-fuzz-build.sh`](fuzz/oss-fuzz-build.sh).

## Performance

Reproducible loopback benchmarks at HEAD (automated via `make bench`):
- **[bench/RESULTS.md](bench/RESULTS.md)** (`syzygy` vs `nginx` vs `haproxy` on 2 vCPU, `h2load`):
  - HTTP/1.1 keep-alive: **99.5k req/s** (`11 MiB` peak RSS)
  - HTTP/1.1 over TLS 1.3: **72.6k req/s** (`13 MiB` peak RSS)
  - HTTP/2 over TLS 1.3 (20 streams/conn): **61.3k req/s** (`14 MiB` peak RSS, 0 errors, no stalls)
- **[BENCHMARKS.md](BENCHMARKS.md)** (`wrk`, `ab`, `k6/loadtest.js`, and module overhead):
  - Static `/ok.txt`: **111.4k req/s** (`wrk`) · **13.9k req/s** mixed `k6` (`p95 = 9.75 ms`, `0%` errors)
  - With `ratelimit.so`: **97.5k req/s** · With `jwt_auth.so`: **73.1k req/s** · With `modsec_real.so`: **22.0k req/s**

## Known Limitations

- `/_admin/*` endpoints are served on HTTP/1.1 connections (`curl --http1.1`) and return `404` on HTTP/2 connections.
- Module hooks (`-M` / `-m`) execute on the HTTP/1.1 / HTTPS-H1 pipeline; when modules are loaded, ALPN advertises `http/1.1` only so module policies cannot be bypassed over HTTP/2.

## License

MIT, see [LICENSE](LICENSE).
