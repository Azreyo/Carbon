#!/bin/sh
# Starts the server on a scratch port with the repo's www/ directory, runs the
# smoke tests (or, with "stress", the load test) against it, then shuts the
# server down. Usage: tests/run_tests.sh [smoke|stress]
#
# CARBON_TEST_WRAPPER runs the server under another program, for example
#   CARBON_TEST_WRAPPER="valgrind --leak-check=full" tests/run_tests.sh
# CARBON_STRESS_ARGS is passed on to tests/stress_test.py.
set -eu

MODE="${1:-smoke}"
WRAPPER="${CARBON_TEST_WRAPPER:-}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# CARBON_SERVER selects the binary under test (default: the release build;
# tests/rust_tests.sh builds it and the mods first)
SERVER="${CARBON_SERVER:-$ROOT/target/release/carbon}"
PORT="${CARBON_TEST_PORT:-18080}"
BACKEND_PORT="${CARBON_TEST_BACKEND_PORT:-18081}"
RUN_DIR="$(mktemp -d)"
SERVER_PID=""
BACKEND_PID=""
trap 'for p in "$SERVER_PID" "$BACKEND_PID"; do if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; done; rm -rf "$RUN_DIR"' EXIT

mkdir -p "$RUN_DIR/log" "$RUN_DIR/www/subdir"
cp "$ROOT"/www/* "$RUN_DIR/www/"
# A file larger than any socket buffer, for the early-close test
head -c 8388608 /dev/urandom > "$RUN_DIR/www/large.bin"
# A directory index and a file name with a character that needs no escaping
echo "subdir index" > "$RUN_DIR/www/subdir/index.html"
echo "plus" > "$RUN_DIR/www/a+b.txt"
# Symlink pointing outside the web root must not be served
ln -s "$ROOT/server.conf" "$RUN_DIR/www/escape.conf"
# Hidden files are not served, except below /.well-known/
mkdir -p "$RUN_DIR/www/.git" "$RUN_DIR/www/.well-known/acme-challenge"
echo "HIDDEN" > "$RUN_DIR/www/.env"
echo "HIDDEN" > "$RUN_DIR/www/.git/config"
echo "token" > "$RUN_DIR/www/.well-known/acme-challenge/token"
# A file dated after the year 9999, which no HTTP date can name. Only where
# the file system keeps such a date (tmpfs does, ext4 does not).
echo "far" > "$RUN_DIR/www/future.txt"
if ! touch -d @253402300800 "$RUN_DIR/www/future.txt" 2>/dev/null \
    || [ "$(stat -c %Y "$RUN_DIR/www/future.txt")" != 253402300800 ]; then
    rm -f "$RUN_DIR/www/future.txt"
fi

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
proxy_pass = /proxy/ http://127.0.0.1:$BACKEND_PORT/
proxy_pass = /dead/ http://127.0.0.1:$((BACKEND_PORT + 1))/
proxy_timeout = 2
proxy_max_body = 65536
EOF

# WebSocket messages are answered by a mod. Without CARBON_EXTRA_CONF that is
# the echo mod on every path; with it, the named file is appended instead.
if [ -n "${CARBON_EXTRA_CONF:-}" ]; then
    cat "$CARBON_EXTRA_CONF" >> "$RUN_DIR/server.conf"
else
    cat >> "$RUN_DIR/server.conf" <<EOF
mod = ws_echo $ROOT/mods/target/wasm32-unknown-unknown/release/ws_echo.wasm
mod_allow = ws_echo ws
ws_route = / ws_echo
EOF
fi

cd "$RUN_DIR"
# Backend for the reverse-proxy checks (BACKEND_PORT + 1 stays unused: the 502 test)
python3 "$ROOT/tests/proxy_backend.py" "$BACKEND_PORT" > backend.out 2>&1 &
BACKEND_PID=$!
for _ in $(seq 1 50); do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $BACKEND_PORT), timeout=1).close()" 2>/dev/null; then break; fi
    sleep 0.1
done

# Started with the limit of open files a login shell gives (1024 or less),
# which is too low for max_connections = 1024: the server has to raise it.
# The subshell becomes the server, so $! is the server.
# shellcheck disable=SC2086  # the wrapper is a command line, split on purpose
( ulimit -Sn 512 2>/dev/null; exec $WRAPPER "$SERVER" server.conf ) > server.out 2>&1 &
SERVER_PID=$!

# Wait for the listener (a server under valgrind takes several seconds)
for _ in $(seq 1 300); do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $PORT), timeout=1).close()" 2>/dev/null; then break; fi
    sleep 0.1
done

status=0
# 1024 connections with two descriptors each, and 64 besides
open_files="$(awk '/^Max open files/ { print $4 }' "/proc/$SERVER_PID/limits" 2>/dev/null)"
if [ -z "$WRAPPER" ] && [ "$(ulimit -Hn)" != unlimited ] && [ "$(ulimit -Hn)" -ge 2112 ]; then
    if [ "${open_files:-0}" = unlimited ] || [ "${open_files:-0}" -ge 2112 ]; then
        echo "[PASS] the limit of open files is raised to what max_connections needs"
    else
        echo "[FAIL] the limit of open files is raised to what max_connections needs -- $open_files"
        status=1
    fi
fi
if [ "$MODE" = stress ]; then
    # Memory use is only meaningful for a plain build: sanitizers and valgrind
    # keep freed memory in quarantine.
    if [ -n "$WRAPPER" ] || grep -q "__asan_init\|__tsan_init" "$SERVER"; then
        RSS_ARGS="--max-rss-growth-mb 0"
    else
        RSS_ARGS=""
    fi
    # shellcheck disable=SC2086
    python3 "$ROOT/tests/stress_test.py" 127.0.0.1 "$PORT" --pid "$SERVER_PID" \
        $RSS_ARGS ${CARBON_STRESS_ARGS:-} || status=$?
else
    python3 "$ROOT/tests/smoke_test.py" 127.0.0.1 "$PORT" || status=$?
    python3 "$ROOT/tests/slow_client_test.py" 127.0.0.1 "$PORT" || status=$?
fi

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[FAIL] server process died during the tests"
    tail -20 server.out
    status=1
fi

# Graceful shutdown must finish promptly
kill -TERM "$SERVER_PID"
for _ in $(seq 1 "$([ -n "$WRAPPER" ] && echo 600 || echo 100)"); do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 0.1
done
if kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[FAIL] server did not exit in time after SIGTERM"
    kill -KILL "$SERVER_PID"
    status=1
else
    echo "[PASS] server exits cleanly on SIGTERM"
fi

if grep -q 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|WARNING: ThreadSanitizer\|runtime error' server.out; then
    echo "[FAIL] sanitizer reported errors:"
    grep -A8 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|WARNING: ThreadSanitizer\|runtime error' server.out | head -60
    status=1
fi

# valgrind: any error, including a definite leak, counts
grep 'ERROR SUMMARY' server.out || true
if grep -q 'ERROR SUMMARY: [1-9]' server.out; then
    echo "[FAIL] valgrind reported errors:"
    grep -v '^\[' server.out | head -80
    status=1
fi

exit $status
