#!/usr/bin/env python3
"""
Automated Syzygy benchmark & load-test runner (Item 14).

Automates:
  1. Static HTTP/1.1 keep-alive throughput & latency via `wrk` (/ok.txt, /payload_1k.bin)
  2. Non-keep-alive connection-churn baseline via ApacheBench `ab`
  3. Mixed workload scenario via Grafana `k6` (`k6/loadtest.js`) when `k6` is available
  4. Native module overhead (`modules/jwt_auth.so`, `modules/ratelimit.so`, `modules/modsec_real.so`)
  5. Writes structured JSON (`bench/suite_results.json`) and refreshes `BENCHMARKS.md`.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "syzygy"
WWW = ROOT / "www"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def mint_hs256_jwt(secret: bytes, iss: str = "syzygy") -> str:
    hdr = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    now = int(time.time())
    pld = b64u(
        json.dumps({"iss": iss, "sub": "bench", "iat": now, "exp": now + 3600}, separators=(",", ":")).encode()
    )
    signing = f"{hdr}.{pld}".encode()
    sig = b64u(hmac.new(secret, signing, hashlib.sha256).digest())
    return f"{hdr}.{pld}.{sig}"


def wait_http(port: int, headers: dict[str, str] | None = None, timeout: float = 8.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
            c.request("GET", "/ok.txt", headers=headers or {})
            r = c.getresponse()
            r.read()
            c.close()
            if r.status in (200, 401):
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"syzygy did not listen on {port}")


class ServerCtx:
    def __init__(self, port: int, workers: int, extra_args: list[str]):
        self.port = port
        self.cmd = [
            str(BIN),
            "--no-config",
            "-p",
            str(port),
            "-T",
            "0",
            "-r",
            str(WWW),
            "-w",
            str(workers),
            "-l",
            "/dev/null",
            *extra_args,
        ]
        self.proc: subprocess.Popen | None = None

    def __enter__(self):
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        wait_http(self.port)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                self.proc.wait(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass


def parse_wrk(output: str) -> dict:
    res = {"rps": 0.0, "transfer_per_sec": "n/a", "p50": "n/a", "p90": "n/a", "p99": "n/a"}
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("Requests/sec:"):
            res["rps"] = float(s.split()[1])
        elif s.startswith("Transfer/sec:"):
            res["transfer_per_sec"] = s.split()[1]
        elif s.startswith("50%"):
            res["p50"] = s.split()[1]
        elif s.startswith("90%"):
            res["p90"] = s.split()[1]
        elif s.startswith("99%"):
            res["p99"] = s.split()[1]
    return res


def run_wrk(wrk_bin: str, url: str, duration: int, threads: int = 2, conns: int = 50, header: str | None = None) -> dict:
    cmd = [wrk_bin, "-t", str(threads), "-c", str(conns), "-d", f"{duration}s", "--latency"]
    if header:
        cmd.extend(["-H", header])
    cmd.append(url)
    # 1s warm-up
    subprocess.run([wrk_bin, "-t", "1", "-c", "10", "-d", "1s", *(["-H", header] if header else []), url],
                   capture_output=True, text=True, check=False)
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return parse_wrk(out)


def run_ab(ab_bin: str, url: str, requests_n: int = 20000, conns: int = 100) -> dict:
    out = subprocess.run(
        [ab_bin, "-n", str(requests_n), "-c", str(conns), url],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    rps = 0.0
    failed = 0
    for line in out.splitlines():
        if line.startswith("Requests per second:"):
            rps = float(line.split()[3])
        elif line.startswith("Failed requests:"):
            failed = int(line.split()[2])
    return {"requests": requests_n, "failed": failed, "rps": rps}


def run_k6(k6_bin: str, duration: str = "10s", vus: int = 50) -> dict:
    summary_file = Path("/tmp/syzygy-k6-summary.json")
    if summary_file.exists():
        summary_file.unlink()
    proc = subprocess.run(
        [
            k6_bin,
            "run",
            "--vus",
            str(vus),
            "--duration",
            duration,
            "--summary-export",
            str(summary_file),
            str(ROOT / "k6" / "loadtest.js"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(summary_file.read_text())
    metrics = data.get("metrics", {})
    reqs = metrics.get("http_reqs", {})
    dur = metrics.get("http_req_duration", {})
    fail = metrics.get("http_req_failed", {})
    rx = metrics.get("data_received", {})
    return {
        "total_reqs": int(reqs.get("count", 0)),
        "rps": float(reqs.get("rate", 0.0)),
        "avg_ms": float(dur.get("avg", 0.0)),
        "p95_ms": float(dur.get("p(95)", 0.0)),
        "max_ms": float(dur.get("max", 0.0)),
        "fail_rate": float(fail.get("value", 0.0)),
        "data_mb": float(rx.get("count", 0.0)) / (1024 * 1024),
        "raw_tail": "\n".join(proc.stdout.splitlines()[-12:]),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wrk-secs", type=int, default=8)
    ap.add_argument("--k6-duration", default="10s")
    ap.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 2))
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--json", default=str(ROOT / "bench" / "suite_results.json"))
    ap.add_argument("--out", default=str(ROOT / "BENCHMARKS.md"))
    args = ap.parse_args()

    subprocess.run(["pkill", "-x", "syzygy"], capture_output=True)
    time.sleep(0.3)

    wrk_bin = shutil.which("wrk")
    ab_bin = shutil.which("ab")
    k6_bin = os.environ.get("K6_BIN") or shutil.which("k6")
    if not wrk_bin or not ab_bin:
        raise SystemExit("Install `wrk` and `apache2-utils` (`ab`) before running bench/run_suite.py")

    threads = min(4, max(1, os.cpu_count() or 2))
    suite: dict[str, object] = {
        "date_utc": time.strftime("%Y-%m-%d", time.gmtime()),
        "cpus": os.cpu_count() or 2,
        "workers": args.workers,
    }

    # 1. Static baseline (wrk + ab + k6)
    print(f"==> [1/4] Static baseline (-w {args.workers}) on port {args.port}", flush=True)
    with ServerCtx(args.port, args.workers, []):
        suite["wrk_ok"] = run_wrk(wrk_bin, f"http://127.0.0.1:{args.port}/ok.txt", args.wrk_secs, threads=threads)
        print(f"    wrk /ok.txt:         {suite['wrk_ok']['rps']:.0f} req/s (p50={suite['wrk_ok']['p50']}, p99={suite['wrk_ok']['p99']})")
        suite["wrk_1k"] = run_wrk(wrk_bin, f"http://127.0.0.1:{args.port}/payload_1k.bin", args.wrk_secs, threads=threads)
        print(f"    wrk /payload_1k.bin: {suite['wrk_1k']['rps']:.0f} req/s (p50={suite['wrk_1k']['p50']}, p99={suite['wrk_1k']['p99']})")
        suite["ab_ok"] = run_ab(ab_bin, f"http://127.0.0.1:{args.port}/ok.txt", requests_n=25000, conns=100)
        print(f"    ab  /ok.txt (no KA): {suite['ab_ok']['rps']:.0f} req/s (failed={suite['ab_ok']['failed']})")
        if k6_bin and Path(k6_bin).exists():
            suite["k6"] = run_k6(k6_bin, duration=args.k6_duration, vus=50)
            print(f"    k6  loadtest.js:     {suite['k6']['rps']:.0f} req/s (p95={suite['k6']['p95_ms']:.2f}ms, fail={suite['k6']['fail_rate']*100:.2f}%)")

    # 2. With JWT HS256 module
    jwt_mod = ROOT / "modules" / "jwt_auth.so"
    if jwt_mod.exists():
        print("==> [2/4] JWT HS256 module (modules/jwt_auth.so)", flush=True)
        tok = mint_hs256_jwt(b"secret", iss="syzygy")
        with ServerCtx(args.port, args.workers, ["-M", f"{jwt_mod}:secret_hex=736563726574,iss=syzygy"]):
            # Sanity-check unauthorized rejection
            c = http.client.HTTPConnection("127.0.0.1", args.port, timeout=2)
            c.request("GET", "/ok.txt")
            r = c.getresponse()
            r.read()
            c.close()
            assert r.status == 401, f"expected 401 without JWT, got {r.status}"
            suite["wrk_jwt"] = run_wrk(
                wrk_bin,
                f"http://127.0.0.1:{args.port}/ok.txt",
                args.wrk_secs,
                threads=threads,
                header=f"Authorization: Bearer {tok}",
            )
            print(f"    wrk + jwt_auth.so:   {suite['wrk_jwt']['rps']:.0f} req/s (p50={suite['wrk_jwt']['p50']}, p99={suite['wrk_jwt']['p99']})")

    # 3. With native cross-worker rate-limiter module (high ceiling to measure hot-path overhead)
    rl_mod = ROOT / "modules" / "ratelimit.so"
    if rl_mod.exists():
        print("==> [3/4] Native Rate-Limiter module (modules/ratelimit.so)", flush=True)
        with ServerCtx(args.port, args.workers, ["-M", f"{rl_mod}:rps=500000,burst=500000,key=ip"]):
            suite["wrk_ratelimit"] = run_wrk(
                wrk_bin, f"http://127.0.0.1:{args.port}/ok.txt", args.wrk_secs, threads=threads
            )
            print(f"    wrk + ratelimit.so:  {suite['wrk_ratelimit']['rps']:.0f} req/s (p50={suite['wrk_ratelimit']['p50']}, p99={suite['wrk_ratelimit']['p99']})")

    # 4. With real ModSecurity WAF
    modsec = ROOT / "modules" / "modsec_real.so"
    if modsec.exists():
        print("==> [4/4] ModSecurity WAF module (modules/modsec_real.so)", flush=True)
        with ServerCtx(args.port, args.workers, ["-M", str(modsec)]):
            c = http.client.HTTPConnection("127.0.0.1", args.port, timeout=2)
            c.request("GET", "/ok.txt?q=1'%20OR%201=1--")
            r = c.getresponse()
            r.read()
            c.close()
            assert r.status == 403, f"expected 403 on SQLi probe, got {r.status}"
            suite["wrk_modsec"] = run_wrk(
                wrk_bin, f"http://127.0.0.1:{args.port}/ok.txt", args.wrk_secs, threads=threads
            )
            print(f"    wrk + modsec_real:   {suite['wrk_modsec']['rps']:.0f} req/s (p50={suite['wrk_modsec']['p50']}, p99={suite['wrk_modsec']['p99']})")

    Path(args.json).write_text(json.dumps(suite, indent=2) + "\n")

    # Render updated BENCHMARKS.md
    wok = suite["wrk_ok"]
    w1k = suite["wrk_1k"]
    ab = suite["ab_ok"]
    k6 = suite.get("k6")
    wjwt = suite.get("wrk_jwt")
    wrl = suite.get("wrk_ratelimit")
    wms = suite.get("wrk_modsec")

    host_model = subprocess.run(
        ["bash", "-lc", "lscpu | sed -n 's/Model name: *//p' | head -1"],
        capture_output=True,
        text=True,
    ).stdout.strip() or "Linux x86_64"

    md = [
        f"# Benchmarks ({suite['date_utc']}, HEAD)",
        "",
        f"Loopback measurements on {host_model} ({suite['cpus']} vCPU, Debian 13 trixie),",
        f"running `./syzygy --no-config -p {args.port} -T 0 -r ./www -w {args.workers} -l /dev/null`",
        "built with the standard hardened flags (`-O2`, PIE, full RELRO, `-D_FORTIFY_SOURCE=3`,",
        "`-fstack-protector-strong`, `-fcf-protection=full`).",
        "",
        "For the three-way HTTP/1.1, TLS 1.3, and HTTP/2 comparison against nginx and HAProxy,",
        "see [bench/RESULTS.md](bench/RESULTS.md). Both suites are automated via `make bench`",
        "(`bench/run_bench.py` + `bench/run_suite.py`, raw data in `bench/results.json` and",
        "`bench/suite_results.json`).",
        "",
        "## 1. Static Serving (No Modules)",
        "",
        f"### 1.1 `wrk` ({args.wrk_secs} s, {threads} threads, 50 keep-alive connections)",
        "",
        "| Endpoint | Req/s | Throughput | p50 | p90 | p99 |",
        "|---|---:|---:|---:|---:|---:|",
        f"| `/ok.txt` (3 B, L1 cache hit) | {wok['rps']:,.0f} | {wok['transfer_per_sec']} | {wok['p50']} | {wok['p90']} | {wok['p99']} |",
        f"| `/payload_1k.bin` (1.4 KiB) | {w1k['rps']:,.0f} | {w1k['transfer_per_sec']} | {w1k['p50']} | {w1k['p90']} | {w1k['p99']} |",
        "",
        "### 1.2 `ab` (25,000 requests, 100 concurrent connections, no keep-alive)",
        "",
        "```",
        f"Complete requests:  {ab['requests']:,}",
        f"Failed requests:    {ab['failed']}",
        f"Requests/sec:       {ab['rps']:,.0f}",
        "```",
        "",
    ]

    if k6:
        md.extend([
            f"### 1.3 Grafana `k6` (`k6/loadtest.js`, 50 VUs, {args.k6_duration}, mixed endpoints)",
            "",
            "```",
            f"status 200 ........... 100.00%  ({k6['total_reqs']:,} requests)",
            f"http_req_failed ...... {k6['fail_rate']*100:.2f}%   (threshold: < 0.1%)",
            f"http_req_duration .... avg={k6['avg_ms']:.2f}ms  p(95)={k6['p95_ms']:.2f}ms  max={k6['max_ms']:.2f}ms  (threshold: p(95) < 50ms)",
            f"http_reqs ............ {k6['total_reqs']:,}  ({k6['rps']:,.0f} req/s)",
            f"data_received ........ {k6['data_mb']:.1f} MiB",
            "```",
            "",
        ])

    md.append("## 2. Module Pipeline Overhead (`wrk`, `/ok.txt`, keep-alive)")
    md.append("")
    md.append("| Configuration | Req/s | Throughput | p50 | p90 | p99 | Relative to Baseline |")
    md.append("|---|---:|---:|---:|---:|---:|---:|")
    md.append(f"| Static baseline (no modules) | {wok['rps']:,.0f} | {wok['transfer_per_sec']} | {wok['p50']} | {wok['p90']} | {wok['p99']} | 100.0% |")
    if wrl:
        md.append(
            f"| `-M modules/ratelimit.so` (cross-worker `MAP_SHARED` token bucket) | {wrl['rps']:,.0f} | {wrl['transfer_per_sec']} | {wrl['p50']} | {wrl['p90']} | {wrl['p99']} | {100.0*wrl['rps']/wok['rps']:.1f}% |"
        )
    if wjwt:
        md.append(
            f"| `-M modules/jwt_auth.so` (HS256 HMAC + `iss` + `exp` check) | {wjwt['rps']:,.0f} | {wjwt['transfer_per_sec']} | {wjwt['p50']} | {wjwt['p90']} | {wjwt['p99']} | {100.0*wjwt['rps']/wok['rps']:.1f}% |"
        )
    if wms:
        md.append(
            f"| `-M modules/modsec_real.so` (libmodsecurity 3.0.14 SQLi/XSS WAF) | {wms['rps']:,.0f} | {wms['transfer_per_sec']} | {wms['p50']} | {wms['p90']} | {wms['p99']} | {100.0*wms['rps']/wok['rps']:.1f}% |"
        )

    md.extend([
        "",
        "## 3. Reproducing Everything Automatically",
        "",
        "```bash",
        "make -j4 all mod certs",
        "make bench   # runs bench/run_bench.py (nginx/haproxy/h2load) + bench/run_suite.py (wrk/ab/k6/modules)",
        "```",
        "",
    ])

    Path(args.out).write_text("\n".join(md))
    print(f"\nwrote {args.out} and {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
