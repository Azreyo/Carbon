#!/bin/sh
# Starts ./server on a scratch port with the repo's www/ directory, runs the
# smoke tests against it, then shuts the server down. Usage: tests/run_tests.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${CARBON_TEST_PORT:-18080}"
RUN_DIR="$(mktemp -d)"
trap 'kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; rm -rf "$RUN_DIR"' EXIT

mkdir -p "$RUN_DIR/log" "$RUN_DIR/www/subdir"
cp "$ROOT"/www/* "$RUN_DIR/www/"
# A file larger than any socket buffer, for the early-close test
head -c 8388608 /dev/urandom > "$RUN_DIR/www/large.bin"
# Symlink pointing outside the web root must not be served
ln -s "$ROOT/server.conf" "$RUN_DIR/www/escape.conf"

cat > "$RUN_DIR/server.conf" <<EOF
running = true
port = $PORT
use_https = false
enable_http2 = false
enable_websocket = true
server_name = 127.0.0.1
max_threads = 4
max_connections = 1024
log_file = log/server.log
log_mode = classic
www_path = www
EOF

cd "$RUN_DIR"
"$ROOT/server" server.conf > server.out 2>&1 &
SERVER_PID=$!

# Wait for the listener
for _ in $(seq 1 50); do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $PORT), timeout=1).close()" 2>/dev/null; then break; fi
    sleep 0.1
done

status=0
python3 "$ROOT/tests/smoke_test.py" 127.0.0.1 "$PORT" || status=$?

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[FAIL] server process died during the tests"
    tail -20 server.out
    status=1
fi

# Graceful shutdown must finish promptly
kill -TERM "$SERVER_PID"
for _ in $(seq 1 100); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 0.1
done
if kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[FAIL] server did not exit within 10s of SIGTERM"
    kill -KILL "$SERVER_PID"
    status=1
else
    echo "[PASS] server exits cleanly on SIGTERM"
fi

if grep -q 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|runtime error' server.out; then
    echo "[FAIL] sanitizer reported errors:"
    grep -A8 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|runtime error' server.out | head -60
    status=1
fi

exit $status
