# Writing Syzygy Modules (`syzygy_hooks.h` ABI v1)

Syzygy supports dynamically loaded C/C++ shared-object plugins (`.so`) via a
frozen, versioned Plain-Old-Data (POD) binary interface defined in
[`include/syzygy_hooks.h`](../include/syzygy_hooks.h).

Modules are loaded at startup via `-M path/to/module.so[:config]` on the CLI
or `v1module = path/to/module.so[:config]` in `syzygy.conf`, and execute in
exact registration order.

> **Protocol safety note:** When any module (`-M` or legacy `-m`) is loaded,
> Syzygy automatically restricts TLS ALPN to `http/1.1` so authentication,
> WAF, and rate-limiting hooks cannot be bypassed over HTTP/2.

---

## 1. Design Principles & Safety Rules

1. **Frozen v1 ABI (`SYZYGY_ABI_V1 = 1`):**
   Modules export `syzygy_module_register_v1(void)` returning a pointer to a
   `static const syzygy_module_v1_t` descriptor with
   `magic = SYZYGY_MODULE_MAGIC` (`0x53414c53`).
2. **No `dlsym` back-references into the server:**
   Modules receive a `const syzygy_host_v1_t *host` vtable in `init()` and call
   all server helpers through function pointers. Never call `exit()` or
   `abort()` from module code.
3. **Pre-fork worker model:**
   `init()` runs in the master process before workers `fork()`.
   - Process-private allocations (`calloc`/`malloc`) are duplicated copy-on-write
     into each worker.
   - State that must be coherent across all workers (such as token buckets or
     counters) should either use `host->shared_incr` / `host->shared_get` /
     `host->shared_set` or allocate an anonymous `mmap(..., MAP_SHARED | MAP_ANONYMOUS, ...)`
     region during `init()` before `fork()`.
4. **Non-blocking event loop:**
   Worker threads run a single-threaded `epoll` loop per process. Hooks must
   never block on synchronous network I/O; use `host->http_call()` +
   `SYZYGY_AGAIN` / `on_wakeup()` for external authorization or callouts.

---

## 2. Module Descriptor & Lifecycle

```c
typedef struct syzygy_module_v1 {
    uint32_t      magic;          /* SYZYGY_MODULE_MAGIC */
    uint32_t      abi_version;    /* SYZYGY_ABI_V1 */
    size_t        ctx_size;       /* optional auto-allocated context bytes */
    const char   *name;           /* static ASCII identifier */

    /* process lifecycle */
    int  (*init)(void **ctxp, const char *cfg, size_t cfglen,
                 const syzygy_host_v1_t *host, uint32_t module_id);
    void (*shutdown)(void *ctx);
    int  (*reload)(void *ctx, const char *cfg, size_t cfglen);

    /* per-request pipeline */
    int  (*on_request_headers)(void *ctx, syzygy_req_t *r);
    int  (*on_request_body)(void *ctx, syzygy_req_t *r,
                            const uint8_t *data, size_t len, int last);
    int  (*on_response_headers)(void *ctx, syzygy_req_t *r, syzygy_resp_t *rs);
    int  (*on_response_body)(void *ctx, syzygy_req_t *r, syzygy_resp_t *rs,
                             uint8_t **buf, size_t *len, int last);
    void (*on_log)(void *ctx, syzygy_req_t *r, syzygy_resp_t *rs);
    int  (*on_wakeup)(void *ctx, syzygy_req_t *r, void *tag, int status);
} syzygy_module_v1_t;
```

### Lifecycle Hooks

| Callback | When it runs | Return contract |
|---|---|---|
| `init(ctxp, cfg, cfglen, host, module_id)` | Once at startup (before worker `fork()`) | `0` on success; non-zero aborts startup cleanly |
| `reload(ctx, cfg, cfglen)` | In each worker upon `SIGHUP` | `0` on success; non-zero logs a reload warning |
| `shutdown(ctx)` | On worker/master exit | `void` (release `mmap`/heap/TLS resources) |

### Per-Request Return Codes

| Constant | Value | Meaning |
|---|---:|---|
| `SYZYGY_PASS` | `0` | Continue to the next module (or static/proxy handler) |
| `SYZYGY_HANDLED` | `1` | Module built a complete response via `resp_begin`/`resp_send`; stop pipeline |
| `SYZYGY_DENY` | `2` | Reject request (emits `403 Forbidden` unless the module already set a custom status/body via `resp_begin`) |
| `SYZYGY_AGAIN` | `3` | Suspend request awaiting async `http_call` / `resume`; resumes in `on_wakeup` |

---

## 3. Host Vtable Reference (`syzygy_host_v1_t`)

### Logging & Time
- `host->log(level, fmt, ...)` — Structured server log (`SYZYGY_LOG_ERR`, `SYZYGY_LOG_WARN`, `SYZYGY_LOG_INFO`, `SYZYGY_LOG_DEBUG`).
- `host->now_ns()` — Monotonic clock timestamp in nanoseconds (`CLOCK_MONOTONIC`).

### Request Inspection & Mutation
- `host->method(r)` — NUL-terminated HTTP method (`"GET"`, `"POST"`, ...).
- `host->path(r, &ptr, &len)` / `host->query(r, &ptr, &len)` / `host->authority(r, &ptr, &len)` — Borrowed slice and byte length (`0` on success). **Note:** Slices are length-delimited; do not assume NUL termination beyond `len`.
- `host->scheme(r)` — `"http"` or `"https"`.
- `host->remote_addr(r)` / `host->remote_port(r)` — Client peer IP string and TCP port.
- `host->header_get(r, "Authorization")` — Case-insensitive request header lookup (returns NUL-terminated value or `NULL`).
- `host->header_count(r)` / `host->header_idx(r, i)` — Iterate all parsed `syzygy_kv_t` headers.
- `host->set_path(r, p, plen)` / `host->set_header(r, name, val)` / `host->add_header(r, name, val)` / `host->remove_header(r, name)` — Rewrite request path or headers before upstream proxying or static lookup.

### Response Construction & Header Injection
- `syzygy_resp_t *rs = host->resp_begin(r, status_code)` — Initialize a direct module response (e.g. `200`, `401`, `429`).
- `host->resp_set_status(rs, code)` — Override HTTP status code.
- `host->resp_set_header(rs, name, val)` — Append/override response headers (including `Content-Type`, `Cache-Control`, `Set-Cookie`, `Retry-After`, `X-RateLimit-*`). During `on_request_headers`, passing `NULL` for `rs` attaches headers to the pending connection response so downstream static/proxy responses inherit them!
- `host->resp_send(rs, buf, len)` / `host->resp_send_str(rs, str)` — Copy response payload into the per-request arena (safe with stack buffers).

### Per-Request Arena & Module-Local Slots
- `host->mem_alloc(r, size)` / `host->mem_strdup(r, s)` — Fast bump-pointer allocation automatically reclaimed when the HTTP request completes.
- `host->local_set(r, module_id, ptr)` / `host->local_get(r, module_id)` — Store per-request state between `on_request_headers`, `on_response_headers`, and `on_log` using the `module_id` passed to `init()`.

### Cross-Worker Shared Dictionary & Async Subrequests
- `host->shared_incr(scope, key, delta, initial, ttl_sec)` / `host->shared_get(...)` / `host->shared_set(...)` — Built-in `MAP_SHARED` key/value store with TTL expiry across worker processes.
- `host->http_call(r, method, url, hdrs, nhdrs, body, blen, timeout_ms, cb, tag)` — Asynchronous non-blocking HTTP/1.1 callout on a background subrequester thread pool; invokes `cb` and `on_wakeup` on the worker loop.

---

## 4. Walkthrough 1: Minimal Module (`modules/hello.c`)

[`modules/hello.c`](../modules/hello.c) demonstrates intercepting `GET /_hello`
while letting all other paths pass through untouched:

```c
#define _GNU_SOURCE
#include "../include/syzygy_hooks.h"
#include <stdio.h>
#include <string.h>

static const syzygy_host_v1_t *H;
static char g_greeting[128] = "hello from syzygy module";

static int hello_init(void **ctxp, const char *cfg, size_t cfglen,
                      const syzygy_host_v1_t *host, uint32_t module_id)
{
    (void)ctxp; (void)module_id;
    H = host;
    if (cfg && cfglen > 0) {
        size_t n = cfglen < sizeof(g_greeting) - 1 ? cfglen : sizeof(g_greeting) - 1;
        memcpy(g_greeting, cfg, n);
        g_greeting[n] = '\0';
    }
    H->log(SYZYGY_LOG_INFO, "hello module initialized (%s)", g_greeting);
    return 0;
}

static int hello_on_headers(void *ctx, syzygy_req_t *r)
{
    (void)ctx;
    const char *path = NULL;
    size_t path_len = 0;
    if (H->path(r, &path, &path_len) != 0)
        return SYZYGY_PASS;
    if (path_len != 7 || memcmp(path, "/_hello", 7) != 0)
        return SYZYGY_PASS;

    char body[256];
    int n = snprintf(body, sizeof body, "{\"message\":\"%s\"}\n", g_greeting);
    syzygy_resp_t *rs = H->resp_begin(r, 200);
    H->resp_set_header(rs, "Content-Type", "application/json");
    H->resp_send(rs, body, (size_t)n);
    return SYZYGY_HANDLED;
}

static const syzygy_module_v1_t hello_mod = {
    .magic              = SYZYGY_MODULE_MAGIC,
    .abi_version        = SYZYGY_ABI_V1,
    .name               = "hello",
    .init               = hello_init,
    .on_request_headers = hello_on_headers,
};

const syzygy_module_v1_t *syzygy_module_register_v1(void)
{
    return &hello_mod;
}
```

### Build & Run
```bash
cc -std=c11 -O2 -fPIC -shared -Iinclude -o modules/hello.so modules/hello.c -ldl
./syzygy --no-config -p 8080 -T 0 -r ./www -M "modules/hello.so:bonjour"
curl http://127.0.0.1:8080/_hello
```

---

## 5. Walkthrough 2: Production Cross-Worker Rate Limiter (`modules/ratelimit.c`)

[`modules/ratelimit.c`](../modules/ratelimit.c) shows how to build a high-speed
(~97k req/s) multi-process edge module over plain HTTP/1.1 and HTTPS:

1. **Configuration parsing in `init()`:**
   Parses comma-separated `rps=<float>,burst=<uint>,key=ip|header:<Name>,prefix=<path>,buckets=<pow2>`.
2. **`MAP_SHARED` hash table before `fork()`:**
   Allocates an open-addressed table of 64-byte token buckets via
   `mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0)`
   protected by 64 striped `atomic_flag` spinlocks so all `SO_REUSEPORT` worker
   processes enforce a single global burst/rate quota per client key without
   syscalls on the hot path.
3. **Monotonic token refill:**
   Uses `H->now_ns()` (`CLOCK_MONOTONIC`) to replenish fractional millitokens
   accurately across idle intervals.
4. **RFC-compliant headers & `429 Too Many Requests`:**
   - Allowed requests call `H->resp_set_header(NULL, "X-RateLimit-Limit", ...)`
     and `H->resp_set_header(NULL, "X-RateLimit-Remaining", ...)` and return
     `SYZYGY_PASS` so downstream modules (`hello.so`, static files, or reverse
     proxy) serve the response with rate-limit headers attached.
   - Exhausted buckets call `H->resp_begin(r, 429)`, attach `Retry-After` and
     `X-RateLimit-Remaining: 0`, send a JSON error payload, and return
     `SYZYGY_HANDLED`.
5. **Live `SIGHUP` reload:**
   Implements `reload()` so `rps`, `burst`, and `prefix` update dynamically on
   `SIGHUP` while preserving the shared memory mapping.

### Chaining Multiple Modules
Because Syzygy preserves `-M` / `module` registration order, placing
`ratelimit.so` first protects every module and upstream behind it:

```bash
./syzygy --no-config -p 8080 -T 0 -w 4 -r ./www \
    -M "modules/ratelimit.so:rps=20,burst=40,key=ip,prefix=/_hello" \
    -M "modules/hello.so"
```

---

## 6. Testing Your Module

1. **Protocol & bypass regression:** `python3 tests/regression/module_protocol.py`
2. **Cross-worker integration:** `python3 tests/regression/new_features.py`
3. **ThreadSanitizer verification:** Compile with `-fsanitize=thread -fPIC -shared` and run `make tsan` (`tests/tsan_test` + `scripts/ci/tsan_smoke.sh`).
