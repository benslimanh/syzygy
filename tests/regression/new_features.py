#!/usr/bin/env python3
"""
Integration & regression suite for Syzygy roadmap items 5-10 & 15:
  - Item 5: syzygy.conf loading, validation, CLI overrides, and --no-config
  - Item 6: -LB (rr, leastconn, sticky) + configurable sticky cookie + /_admin/lb
  - Item 7: Zero-downtime SIGUSR2 binary upgrade, SIGWINCH rollback, and SIGHUP reload
  - Item 8: Cross-worker TLS session ticket resumption (shared ring + --tls-ticket-key)
  - Item 9: Disk Cache-Control policies, prefix /_admin/cache-purge, L2 disk cache tier
  - Item 10 & 15: Native plain-H1 cross-worker rate limiting (modules/ratelimit.so) + hello.so
"""
from __future__ import annotations

import concurrent.futures
import http.client
import http.server
import json
import os
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "syzygy"
CERTS_CERT = ROOT / "certs" / "cert.pem"
CERTS_KEY = ROOT / "certs" / "key.pem"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, timeout: float = 5.0, tls: bool = False) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if tls:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=0.5, context=ctx)
            else:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise TimeoutError(f"server on port {port} did not become ready within {timeout}s")


def http_req(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, hdrs, data


def read_pid_safe(path: Path) -> int | None:
    try:
        txt = path.read_text().strip()
        return int(txt) if txt else None
    except (OSError, ValueError):
        return None


class QuietThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


def start_mock_upstream(name: str, slow_event: threading.Event | None = None, delay_s: float = 0.0):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if "slow" in self.path:
                if slow_event is not None:
                    slow_event.set()
                if delay_s > 0:
                    time.sleep(delay_s)
            payload = f"upstream={name} path={self.path}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                self.wfile.write(payload)
            except BrokenPipeError:
                pass

        def log_message(self, *args):
            pass

    srv = QuietThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


class SyzygyRoadmapTests(unittest.TestCase):
    proc: subprocess.Popen | None = None

    def _stop_proc(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
            if self.proc.stderr:
                self.proc.stderr.close()
            self.proc = None

    def tearDown(self):
        self._stop_proc()

    # ------------------------------------------------------------------
    # Item 5: Config file support + CLI overrides
    # ------------------------------------------------------------------
    def test_05_config_file_and_cli_overrides(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            www = td_path / "www"
            www.mkdir()
            (www / "hello.txt").write_text("from-conf-root\n")

            p_conf = free_port()
            p_cli = free_port()
            conf = td_path / "custom.conf"
            conf.write_text(
                f"http_port = {p_conf}\n"
                f"https_port = 0\n"
                f"www_dir = \"{www}\"\n"
                f"workers = 2\n"
                f"lb_policy = leastconn\n"
                f"sticky_cookie = conf_cookie\n"
                f"admin_token = conf-secret-token\n"
                f"cache_default_ttl = 90\n"
            )

            # 1. Config file values apply cleanly
            self.proc = subprocess.Popen(
                [str(BIN), "-f", str(conf)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_ready(p_conf)
            st, _, body = http_req(p_conf, "GET", "/hello.txt")
            self.assertEqual(st, 200)
            self.assertEqual(body, b"from-conf-root\n")

            st, _, body = http_req(
                p_conf, "GET", "/_admin/status", {"Authorization": "Bearer conf-secret-token"}
            )
            self.assertEqual(st, 200)
            meta = json.loads(body.decode())
            self.assertEqual(meta["lb_policy"], "leastconn")
            self.assertEqual(meta["sticky_cookie"], "conf_cookie")
            self._stop_proc()

            # 2. CLI flags override config file settings
            self.proc = subprocess.Popen(
                [
                    str(BIN),
                    "-f",
                    str(conf),
                    "-p",
                    str(p_cli),
                    "-LB",
                    "sticky",
                    "--sticky-cookie",
                    "cli_cookie",
                    "-A",
                    "cli-override-token",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_ready(p_cli)
            st, _, _ = http_req(
                p_cli, "GET", "/_admin/status", {"Authorization": "Bearer conf-secret-token"}
            )
            self.assertEqual(st, 401)
            st, _, body = http_req(
                p_cli, "GET", "/_admin/status", {"Authorization": "Bearer cli-override-token"}
            )
            self.assertEqual(st, 200)
            meta = json.loads(body.decode())
            self.assertEqual(meta["lb_policy"], "sticky")
            self.assertEqual(meta["sticky_cookie"], "cli_cookie")
            self._stop_proc()

            # 3. Invalid config fails fast with non-zero exit
            bad_conf = td_path / "bad.conf"
            bad_conf.write_text("unknown_directive = 123\n")
            res = subprocess.run([str(BIN), "-f", str(bad_conf)], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("unknown", res.stderr.lower())

    # ------------------------------------------------------------------
    # Item 6: Proxy LB policies (-LB rr|leastconn|sticky) & custom cookie
    # ------------------------------------------------------------------
    def test_06_proxy_lb_policies_and_custom_sticky_cookie(self):
        slow_entered = threading.Event()
        srv1, up1 = start_mock_upstream("B1", slow_event=slow_entered, delay_s=0.6)
        srv2, up2 = start_mock_upstream("B2", delay_s=0.0)
        try:
            port = free_port()
            token = "lb-admin-token"
            self.proc = subprocess.Popen(
                [
                    str(BIN),
                    "--no-config",
                    "-p",
                    str(port),
                    "-T",
                    "0",
                    "-w",
                    "6",
                    "-r",
                    str(ROOT / "www"),
                    "-P",
                    f"127.0.0.1:{up1},127.0.0.1:{up2}",
                    "-LB",
                    "leastconn",
                    "--sticky-cookie",
                    "syz_affinity",
                    "-A",
                    token,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_ready(port)

            # 1. Least-connections across 4 workers:
            # Pin one request onto B1 via sticky? No — first switch to sticky to pin a slow
            # request directly onto B1, or fire until slow_entered is set, then switch/test!
            # Even simpler: under leastconn with RR tie-breaker, the 1st or 2nd slow request
            # enters B1 and sets slow_entered!
            slow_futures = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                slow_futures.append(pool.submit(http_req, port, "GET", "/_slow1"))
                if not slow_entered.wait(timeout=0.15):
                    slow_futures.append(pool.submit(http_req, port, "GET", "/_slow2"))
                    self.assertTrue(slow_entered.wait(timeout=0.5))

                # Now B1 definitely has in_flight >= 1 while B2 has in_flight == 0!
                # Stagger 10 fast requests by 10ms across the 6 workers so B2.in_flight
                # stays 0 while B1 is occupied.
                fast_futs = []
                for i in range(10):
                    fast_futs.append(pool.submit(http_req, port, "GET", f"/_fast{i}"))
                    time.sleep(0.01)
                b2_count = 0
                for f in fast_futs:
                    st, _, body = f.result(timeout=3)
                    self.assertEqual(st, 200)
                    if b"upstream=B2" in body:
                        b2_count += 1
                for sf in slow_futures:
                    sf.result(timeout=3)

            self.assertGreaterEqual(
                b2_count, 7, f"leastconn should route requests to idle B2 (got {b2_count}/10)"
            )

            # 2. Switch live to sticky policy with custom cookie via /_admin/lb
            st, _, body = http_req(
                port,
                "POST",
                "/_admin/lb?policy=sticky&cookie=my_route_id",
                {"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(st, 200)
            info = json.loads(body.decode())
            self.assertEqual(info["lb_policy"], "sticky")
            self.assertEqual(info["sticky_cookie"], "my_route_id")

            # First request without cookie gets Set-Cookie: my_route_id=... (NOT hardcoded salid)
            st, hdrs, _ = http_req(port, "GET", "/_whoami")
            self.assertEqual(st, 200)
            sc = hdrs.get("set-cookie", "")
            self.assertTrue(sc.startswith("my_route_id="), f"expected my_route_id cookie, got {sc!r}")
            self.assertNotIn("salid=", sc)

            # Pin specifically to B2 via custom cookie across all 4 workers
            pin_cookie = f"my_route_id=127.0.0.1:{up2}"
            for _ in range(10):
                st, hdrs2, b = http_req(port, "GET", "/_sticky", {"Cookie": pin_cookie})
                self.assertEqual(st, 200)
                self.assertIn(b"upstream=B2", b)
                self.assertNotIn("set-cookie", hdrs2)
        finally:
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

    # ------------------------------------------------------------------
    # Item 7: Zero-downtime SIGUSR2 hot upgrade + SIGWINCH rollback + SIGHUP
    # ------------------------------------------------------------------
    def test_07_zero_downtime_sigusr2_upgrade_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            exe_copy = td_path / "syzygy"
            shutil.copy2(BIN, exe_copy)
            pid_file = td_path / "syzygy.pid"
            oldbin_file = td_path / "syzygy.pid.oldbin"
            port = free_port()

            env_manual = os.environ.copy()
            env_manual["SYZYGY_UPGRADE_MANUAL"] = "1"
            master1 = subprocess.Popen(
                [
                    str(exe_copy),
                    "--no-config",
                    "-p",
                    str(port),
                    "-T",
                    "0",
                    "-w",
                    "2",
                    "-r",
                    str(ROOT / "www"),
                    "--pid-file",
                    str(pid_file),
                    "--drain-timeout",
                    "2000",
                ],
                env=env_manual,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.proc = master1
            wait_ready(port)

            old_pid = None
            for _ in range(40):
                old_pid = read_pid_safe(pid_file)
                if old_pid is not None:
                    break
                time.sleep(0.05)
            self.assertEqual(old_pid, master1.pid)

            stop_load = threading.Event()
            errors: list[str] = []
            served = [0]

            def load_loop():
                while not stop_load.is_set():
                    try:
                        st, _, _ = http_req(port, "GET", "/healthz")
                        if st != 200:
                            errors.append(f"unexpected status {st}")
                        else:
                            served[0] += 1
                    except Exception as exc:
                        errors.append(repr(exc))
                    time.sleep(0.008)

            lg = threading.Thread(target=load_loop, daemon=True)
            lg.start()

            new_pid = 0
            try:
                # 1. SIGHUP reload under load
                os.kill(old_pid, signal.SIGHUP)
                time.sleep(0.15)

                # 2. SIGUSR2 manual upgrade + SIGWINCH worker drain + rollback test
                os.kill(old_pid, signal.SIGUSR2)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    ob = read_pid_safe(oldbin_file)
                    cand = read_pid_safe(pid_file)
                    if ob == old_pid and cand is not None and cand != old_pid:
                        new_pid = cand
                        break
                    time.sleep(0.05)
                self.assertNotEqual(new_pid, 0, "new master did not write pid_file on SIGUSR2")

                # Drain old master's workers via SIGWINCH (old master stays alive for rollback)
                os.kill(old_pid, signal.SIGWINCH)
                time.sleep(0.25)

                # Rollback: re-spawn old master's workers via SIGHUP, then retire new master via SIGQUIT
                os.kill(old_pid, signal.SIGHUP)
                time.sleep(0.15)
                os.kill(new_pid, signal.SIGQUIT)
                for _ in range(40):
                    try:
                        os.kill(new_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        break
                new_pid = 0

                # 3. Full SIGUSR2 upgrade cutover (retire old master via SIGQUIT)
                os.kill(old_pid, signal.SIGUSR2)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    cand = read_pid_safe(pid_file)
                    if cand is not None and cand != old_pid:
                        new_pid = cand
                        break
                    time.sleep(0.05)
                self.assertNotEqual(new_pid, 0)
                os.kill(old_pid, signal.SIGQUIT)
                master1.wait(timeout=4)
                self.proc = None
                time.sleep(0.2)
            finally:
                stop_load.set()
                lg.join(timeout=2)
                if new_pid > 0:
                    try:
                        os.kill(new_pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    for _ in range(40):
                        try:
                            os.kill(new_pid, 0)
                            time.sleep(0.05)
                        except ProcessLookupError:
                            break

            self.assertGreater(served[0], 25)
            self.assertEqual(errors, [], f"zero-downtime upgrade dropped requests: {errors[:5]}")

    # ------------------------------------------------------------------
    # Item 8: Cross-worker TLS session resumption (4 workers, key file + shmem)
    # ------------------------------------------------------------------
    def test_08_cross_worker_tls_session_resumption(self):
        for use_key_file in (True, False):
            with tempfile.TemporaryDirectory() as td:
                h1_port = free_port()
                tls_port = free_port()
                cmd = [
                    str(BIN),
                    "--no-config",
                    "-p",
                    str(h1_port),
                    "-T",
                    str(tls_port),
                    "-C",
                    str(CERTS_CERT),
                    "-K",
                    str(CERTS_KEY),
                    "-w",
                    "4",
                    "-r",
                    str(ROOT / "www"),
                ]
                if use_key_file:
                    key_file = Path(td) / "ticket.key"
                    key_file.write_text(
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
                    )
                    cmd.extend(["--tls-ticket-key", str(key_file)])

                self.proc = subprocess.Popen(
                    cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                wait_ready(tls_port, tls=True)

                ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx12.check_hostname = False
                ctx12.verify_mode = ssl.CERT_NONE
                ctx12.maximum_version = ssl.TLSVersion.TLSv1_2

                saved_sess = None
                reused_12 = 0
                for i in range(16):
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=3.0) as raw:
                        with ctx12.wrap_socket(
                            raw, server_hostname="localhost", session=saved_sess
                        ) as s:
                            s.sendall(
                                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                            )
                            resp = s.recv(4096)
                            self.assertIn(b"200 OK", resp)
                            if i == 0:
                                saved_sess = s.session
                            elif s.session_reused:
                                reused_12 += 1

                self.assertGreaterEqual(
                    reused_12,
                    12,
                    f"cross-worker TLS resumption failed (use_key_file={use_key_file}): {reused_12}/15",
                )

                st, _, mbody = http_req(h1_port, "GET", "/metrics")
                self.assertEqual(st, 200)
                mtext = mbody.decode()
                self.assertIn("syzygy_tls_tickets_issued ", mtext)
                self.assertIn("syzygy_tls_tickets_resumed ", mtext)
                resumed_metric = 0
                for line in mtext.splitlines():
                    if line.startswith("syzygy_tls_tickets_resumed "):
                        resumed_metric = int(line.split()[1])
                self.assertGreaterEqual(resumed_metric, 12)
                self._stop_proc()

    # ------------------------------------------------------------------
    # Item 9: Disk Cache-Control, prefix purge, and L2 disk cache tier
    # ------------------------------------------------------------------
    def test_09_cache_control_prefix_purge_and_disk_tier(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            www = td_path / "www"
            (www / "assets").mkdir(parents=True)
            (www / "docs").mkdir(parents=True)
            disk_cache = td_path / "l2cache"
            disk_cache.mkdir()

            (www / "assets" / "app.js").write_text("console.log('v1');\n")
            (www / "assets" / "app.js.headers").write_text("Cache-Control: public, max-age=300\n")
            (www / "docs" / "guide.txt").write_text("guide-v1\n")
            (www / "secret.txt").write_text("secret-v1\n")
            (www / "secret.txt.headers").write_text("Cache-Control: no-store\n")

            port = free_port()
            token = "cache-admin-token"
            cmd = [
                str(BIN),
                "--no-config",
                "-p",
                str(port),
                "-T",
                "0",
                "-w",
                "2",
                "-r",
                str(www),
                "--cache-dir",
                str(disk_cache),
                "-A",
                token,
            ]
            self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_ready(port)

            st, hdrs, body = http_req(port, "GET", "/assets/app.js")
            self.assertEqual(st, 200)
            self.assertEqual(body, b"console.log('v1');\n")
            self.assertEqual(hdrs.get("cache-control"), "public, max-age=300")

            st, _, body = http_req(port, "GET", "/docs/guide.txt")
            self.assertEqual(st, 200)
            self.assertEqual(body, b"guide-v1\n")

            syzc_files = list(disk_cache.glob("*.syzc"))
            self.assertGreaterEqual(len(syzc_files), 2)

            st, hdrs, body = http_req(port, "GET", "/secret.txt")
            self.assertEqual(body, b"secret-v1\n")
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            (www / "secret.txt").write_text("secret-v2\n")
            st, _, body = http_req(port, "GET", "/secret.txt")
            self.assertEqual(body, b"secret-v2\n")

            (www / "assets" / "app.js").write_text("console.log('v2');\n")
            (www / "docs" / "guide.txt").write_text("guide-v2\n")
            self._stop_proc()

            self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait_ready(port)

            st, hdrs, body = http_req(port, "GET", "/assets/app.js")
            self.assertEqual(body, b"console.log('v1');\n")
            self.assertEqual(hdrs.get("cache-control"), "public, max-age=300")
            st, _, body = http_req(port, "GET", "/docs/guide.txt")
            self.assertEqual(body, b"guide-v1\n")

            st, _, pbody = http_req(
                port,
                "POST",
                "/_admin/cache-purge?prefix=/assets/",
                {"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(st, 200)
            pdata = json.loads(pbody.decode())
            self.assertEqual(pdata["prefix"], "/assets/")

            for _ in range(6):
                st, _, body = http_req(port, "GET", "/assets/app.js")
                self.assertEqual(body, b"console.log('v2');\n")
                st, _, gbody = http_req(port, "GET", "/docs/guide.txt")
                self.assertEqual(gbody, b"guide-v1\n")

    # ------------------------------------------------------------------
    # Item 10 & 15: Native plain-H1 cross-worker rate limiting + hello.so
    # ------------------------------------------------------------------
    def test_10_native_plain_h1_ratelimit_and_hello_module(self):
        port = free_port()
        rl_mod = ROOT / "modules" / "ratelimit.so"
        hello_mod = ROOT / "modules" / "hello.so"
        self.proc = subprocess.Popen(
            [
                str(BIN),
                "--no-config",
                "-p",
                str(port),
                "-T",
                "0",
                "-w",
                "4",
                "-r",
                str(ROOT / "www"),
                "-M",
                f"{rl_mod}:rps=1,burst=4,key=ip,prefix=/_hello",
                "-M",
                str(hello_mod),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_ready(port)

        for _ in range(10):
            st, _, _ = http_req(port, "GET", "/healthz")
            self.assertEqual(st, 200)

        ok_cnt = 0
        limited_cnt = 0
        saw_rl_headers = False
        saw_retry_after = False
        for _ in range(10):
            st, hdrs, body = http_req(port, "GET", "/_hello")
            if st == 200:
                ok_cnt += 1
                self.assertIn(b"hello", body.lower())
                if "x-ratelimit-limit" in hdrs and "x-ratelimit-remaining" in hdrs:
                    saw_rl_headers = True
            elif st == 429:
                limited_cnt += 1
                if "retry-after" in hdrs:
                    saw_retry_after = True
            else:
                self.fail(f"unexpected status {st}")

        self.assertEqual(ok_cnt, 4, f"expected exact burst=4 allowed across 4 workers, got {ok_cnt}")
        self.assertEqual(limited_cnt, 6)
        self.assertTrue(saw_rl_headers)
        self.assertTrue(saw_retry_after)


if __name__ == "__main__":
    unittest.main(verbosity=2)
