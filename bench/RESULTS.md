# syzygy vs nginx vs HAProxy — reproducible benchmark

Generated: 2026-12-04 18:56 UTC

* Host: Intel(R) Xeon(R) Processor @ 2.60GHz, 2 vCPU, Debian 13 (trixie), loopback
* Load generator: h2load 1.64.0
* CPU pinning: server tree on CPU 1, h2load on CPU 0
* 3 measured repetitions of 8s per cell; median reported; 2s warm-up discarded
* Workers: 2 everywhere. TLS 1.3 only, same RSA-2048 self-signed cert.
* Body: `ok\n` (3 bytes). syzygy and nginx read it from disk; HAProxy synthesises it with `http-request return`.

## Results

### HTTP/1.1 cleartext, keep-alive

| Protocol | Server | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | CPU µs/req | Peak RSS (MiB) | Errors |
|---|---|---|---|---|---|---|---|---|
| h1-plain | syzygy | 99546 | 0.24 | 0.74 | 8.41 | 10 | 11 | 0 |
| h1-plain | nginx | 45225 | 0.73 | 5.42 | 8.64 | 22 | 28 | 0 |
| h1-plain | haproxy | 104739 | 0.40 | 0.57 | 6.77 | 9 | 36 | 0 |

syzygy / nginx throughput ratio: **2.20x**

### HTTP/1.1 over TLS 1.3, keep-alive

| Protocol | Server | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | CPU µs/req | Peak RSS (MiB) | Errors |
|---|---|---|---|---|---|---|---|---|
| h1-tls | syzygy | 72586 | 0.62 | 0.92 | 2.19 | 14 | 13 | 0 |
| h1-tls | nginx | 44469 | 0.86 | 5.46 | 6.88 | 22 | 40 | 0 |
| h1-tls | haproxy | 73626 | 0.34 | 0.90 | 8.48 | 13 | 40 | 0 |

syzygy / nginx throughput ratio: **1.63x**

### HTTP/2 over TLS 1.3, 20 streams/conn

| Protocol | Server | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | CPU µs/req | Peak RSS (MiB) | Errors |
|---|---|---|---|---|---|---|---|---|
| h2-tls | syzygy | 61339 | 7.51 | 15.36 | 19.34 | 16 | 14 | 0 |
| h2-tls | nginx | 77208 | 6.22 | 7.44 | 10.89 | 13 | 40 | 0 |
| h2-tls | haproxy | 113938 | 2.61 | 11.32 | 15.05 | 9 | 68 | 0 |

syzygy / nginx throughput ratio: **0.79x**

## How to reproduce

```bash
make -j2                                  # syzygy (release build)
sudo apt-get install nginx haproxy nghttp2-client
python3 bench/run_bench.py --reps 3 --secs 8
```

Raw per-run data (all repetitions, not just medians) is in `bench/results.json`.

## Notes on HEAD vs earlier baseline

* **HTTP/2 over TLS 1.3 no longer stalls and keeps RSS flat.** Earlier builds stalled on
  duration-bounded `h2load -D` runs and reached ~144 MiB peak RSS per worker due to
  connection-arena retention across multiplexed HTTP/2 streams. Stream-scoped cleanup,
  post-flush arena reset, and proper `EPOLLOUT` write re-arming resolved both issues.
* **L1 static cache fast-path.** Small cacheable static responses (`/ok.txt`) are served
  directly from the in-memory L1 cache after warm-up, eliminating per-request `open`/`fstat`
  overhead while honoring `Cache-Control` and ETag/304 semantics.

## Threats to validity

* **Shared cloud VM.** 2 vCPU with noisy neighbours; use the ratios, not the absolutes.
* **HAProxy is not a file server.** It returns a constant string while syzygy (on cold miss)
  and nginx read from disk.
* **HTTP/1.1 is keep-alive with 1 in-flight request per connection (`-m 1`).** Pipelining is
  supported at HEAD (`tests/compat` verifies pipelined batches), but `-m 1` is used across
  all three servers for standard non-pipelined HTTP/1.1 keep-alive comparison.
* **Module & k6 benchmarks.** Measured automatically by `bench/run_suite.py` (`make bench`)
  and reported in `BENCHMARKS.md`.

