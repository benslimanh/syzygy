# Benchmarks (2026-12-04, HEAD)

Loopback measurements on Intel(R) Xeon(R) Processor @ 2.60GHz (2 vCPU, Debian 13 trixie),
running `./syzygy --no-config -p 18080 -T 0 -r ./www -w 2 -l /dev/null`
built with the standard hardened flags (`-O2`, PIE, full RELRO, `-D_FORTIFY_SOURCE=3`,
`-fstack-protector-strong`, `-fcf-protection=full`).

For the three-way HTTP/1.1, TLS 1.3, and HTTP/2 comparison against nginx and HAProxy,
see [bench/RESULTS.md](bench/RESULTS.md). Both suites are automated via `make bench`
(`bench/run_bench.py` + `bench/run_suite.py`, raw data in `bench/results.json` and
`bench/suite_results.json`).

## 1. Static Serving (No Modules)

### 1.1 `wrk` (6 s, 2 threads, 50 keep-alive connections)

| Endpoint | Req/s | Throughput | p50 | p90 | p99 |
|---|---:|---:|---:|---:|---:|
| `/ok.txt` (3 B, L1 cache hit) | 111,420 | 43.35MB | 411.00us | 2.04ms | 4.76ms |
| `/payload_1k.bin` (1.4 KiB) | 106,046 | 181.53MB | 432.00us | 2.23ms | 4.83ms |

### 1.2 `ab` (25,000 requests, 100 concurrent connections, no keep-alive)

```
Complete requests:  25,000
Failed requests:    0
Requests/sec:       22,461
```

### 1.3 Grafana `k6` (`k6/loadtest.js`, 50 VUs, 10s, mixed endpoints)

```
status 200 ........... 100.00%  (139,281 requests)
http_req_failed ...... 0.00%   (threshold: < 0.1%)
http_req_duration .... avg=3.52ms  p(95)=9.75ms  max=42.69ms  (threshold: p(95) < 50ms)
http_reqs ............ 139,281  (13,925 req/s)
data_received ........ 711.8 MiB
```

## 2. Module Pipeline Overhead (`wrk`, `/ok.txt`, keep-alive)

| Configuration | Req/s | Throughput | p50 | p90 | p99 | Relative to Baseline |
|---|---:|---:|---:|---:|---:|---:|
| Static baseline (no modules) | 111,420 | 43.35MB | 411.00us | 2.04ms | 4.76ms | 100.0% |
| `-M modules/ratelimit.so` (cross-worker `MAP_SHARED` token bucket) | 97,485 | 45.37MB | 450.00us | 2.70ms | 6.47ms | 87.5% |
| `-M modules/jwt_auth.so` (HS256 HMAC + `iss` + `exp` check) | 73,080 | 28.44MB | 664.00us | 0.92ms | 6.24ms | 65.6% |
| `-M modules/modsec_real.so` (libmodsecurity 3.0.14 SQLi/XSS WAF) | 22,010 | 8.56MB | 2.08ms | 2.98ms | 10.05ms | 19.8% |

## 3. Reproducing Everything Automatically

```bash
make -j4 all mod certs
make bench   # runs bench/run_bench.py (nginx/haproxy/h2load) + bench/run_suite.py (wrk/ab/k6/modules)
```
