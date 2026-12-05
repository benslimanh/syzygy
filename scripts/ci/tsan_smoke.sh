#!/usr/bin/env bash
# Live HTTP/1.1 + proxy + admin + SIGHUP smoke test under ThreadSanitizer.
set -euo pipefail
cd "$(dirname "$0")/../.."

TSAN_BIN="${1:-./syzygy-tsan}"
RL_MOD="${2:-./modules/ratelimit-tsan.so}"
PORT="${TSAN_SMOKE_PORT:-18991}"
UP_PORT="${TSAN_UP_PORT:-18992}"
TOKEN="tsan-secret-token-0123456789"
LOG_FILE="$(mktemp)"
CACHE_DIR="$(mktemp -d)"
UP_PID=""
SRV_PID=""

cleanup() {
    if [[ -n "$SRV_PID" ]]; then
        kill -TERM "$SRV_PID" 2>/dev/null || true
    fi
    if [[ -n "$UP_PID" ]]; then
        kill -TERM "$UP_PID" 2>/dev/null || true
    fi
    wait "$SRV_PID" 2>/dev/null || true
    wait "$UP_PID"  2>/dev/null || true
    rm -rf "$CACHE_DIR" "$LOG_FILE"
}
trap cleanup EXIT

# Tiny Python upstream for proxy + healthcheck thread under TSAN
python3 -c '
import http.server, socketserver, sys
port = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a): pass
class QuietServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    def handle_error(self, request, client_address):
        pass
with QuietServer(("127.0.0.1", port), H) as s:
    s.serve_forever()
' "$UP_PORT" &
UP_PID=$!
sleep 0.3

TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
    "$TSAN_BIN" --no-config -p "$PORT" -T 0 -r ./www -w 2 \
    -P "127.0.0.1:${UP_PORT}" -LB leastconn --sticky-cookie syz_sid \
    --cache-dir "$CACHE_DIR" -A "$TOKEN" \
    -M "${RL_MOD}:rps=500,burst=500,key=ip" >"$LOG_FILE" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

# Drive concurrent HTTP requests across static, proxy, metrics, and admin endpoints
CLIENT_PIDS=()
for _ in $(seq 1 8); do
    (
        for _ in $(seq 1 25); do
            curl -sf "http://127.0.0.1:${PORT}/index.html" >/dev/null
            curl -sf "http://127.0.0.1:${PORT}/_echo" >/dev/null
            curl -sf "http://127.0.0.1:${PORT}/metrics" >/dev/null
        done
    ) &
    CLIENT_PIDS+=("$!")
done
curl -sf -X POST -H "Authorization: Bearer ${TOKEN}" \
    "http://127.0.0.1:${PORT}/_admin/cache-purge?prefix=/" >/dev/null
kill -HUP "$SRV_PID"
for cpid in "${CLIENT_PIDS[@]}"; do
    wait "$cpid" 2>/dev/null || true
done

kill -TERM "$SRV_PID"
wait "$SRV_PID"
SRV_PID=""

if grep -q "ThreadSanitizer:" "$LOG_FILE"; then
    cat "$LOG_FILE" >&2
    echo "FAIL: ThreadSanitizer reported warnings during live server run" >&2
    exit 1
fi
echo "[TSAN] live server smoke test passed with 0 ThreadSanitizer warnings"
