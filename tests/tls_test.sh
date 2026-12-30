#!/bin/sh
# HTTPS / HTTP/2 / WSS smoke tests. Generates a throwaway self-signed
# certificate, starts the server with TLS on scratch ports and exercises it with
# curl and python. Usage: tests/tls_test.sh
# CARBON_TEST_WRAPPER runs the server under another program, such as valgrind.
set -eu

WRAPPER="${CARBON_TEST_WRAPPER:-}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# CARBON_SERVER selects the binary under test (default: the release build;
# tests/rust_tests.sh builds it and the mods first)
SERVER="${CARBON_SERVER:-$ROOT/target/release/carbon}"
HTTP_PORT="${CARBON_TEST_PORT:-18080}"
HTTPS_PORT="${CARBON_TEST_HTTPS_PORT:-18443}"
RUN_DIR="$(mktemp -d)"
BACKEND_PORT="${CARBON_TEST_BACKEND_PORT:-18081}"
SERVER_PID=""
BACKEND_PID=""
trap 'for p in "$SERVER_PID" "$BACKEND_PID"; do if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; done; rm -rf "$RUN_DIR"' EXIT

mkdir -p "$RUN_DIR/log" "$RUN_DIR/www" "$RUN_DIR/ssl"
cp "$ROOT"/www/* "$RUN_DIR/www/"
head -c 3000000 /dev/urandom > "$RUN_DIR/www/large.bin"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$RUN_DIR/ssl/key.pem" -out "$RUN_DIR/ssl/cert.pem" \
    -subj /CN=localhost -days 1 >/dev/null 2>&1

cat > "$RUN_DIR/server.conf" <<EOF
running = true
port = $HTTP_PORT
https_port = $HTTPS_PORT
use_https = true
enable_http2 = true
enable_websocket = true
server_name = 127.0.0.1
max_threads = 4
log_file = log/server.log
log_mode = classic
www_path = www
ssl_cert_path = ssl/cert.pem
ssl_key_path = ssl/key.pem
proxy_pass = /proxy/ http://127.0.0.1:$BACKEND_PORT/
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
python3 "$ROOT/tests/proxy_backend.py" "$BACKEND_PORT" > backend.out 2>&1 &
BACKEND_PID=$!
for _ in $(seq 1 50); do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $BACKEND_PORT), timeout=1).close()" 2>/dev/null; then break; fi
    sleep 0.1
done
# shellcheck disable=SC2086  # the wrapper is a command line, split on purpose
$WRAPPER "$SERVER" server.conf > server.out 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 300); do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $HTTPS_PORT), timeout=1).close()" 2>/dev/null; then break; fi
    sleep 0.1
done

status=0
check() {
    name="$1"; expected="$2"; actual="$3"
    if [ "$expected" = "$actual" ]; then
        echo "[PASS] $name"
    else
        echo "[FAIL] $name -- expected '$expected', got '$actual'"
        status=1
    fi
}

BASE="https://127.0.0.1:$HTTPS_PORT"
C="curl -sk --max-time 20"

check "HTTP/2 GET" "200 2" "$($C --http2 -o /dev/null -w '%{http_code} %{http_version}' $BASE/index.html)"
check "HTTP/2 body matches file" "$(md5sum < www/index.html)" "$($C --http2 $BASE/index.html | md5sum)"
check "HTTP/2 3MB body matches" "$(md5sum < www/large.bin)" "$($C --http2 $BASE/large.bin | md5sum)"
check "HTTP/2 HEAD" "200 0" "$($C --http2 -I -o /dev/null -w '%{http_code} %{size_download}' $BASE/index.html)"
check "HTTP/2 404" "404" "$($C --http2 -o /dev/null -w '%{http_code}' $BASE/missing.html)"
check "HTTP/2 traversal blocked" "403" "$($C --http2 -o /dev/null -w '%{http_code}' --path-as-is $BASE/../server.conf)"
check "HTTP/2 query string ignored" "200" "$($C --http2 -o /dev/null -w '%{http_code}' "$BASE/index.html?x=1")"
check "HTTP/2 POST rejected" "405" "$($C --http2 -o /dev/null -w '%{http_code}' -d abc $BASE/index.html)"
check "HTTP/2 reuses connection" "1 0" "$($C --http2 -o /dev/null -o /dev/null -w '%{num_connects} ' $BASE/index.html $BASE/index.html | sed 's/ $//')"

check "HTTP/1.1 over TLS" "200 1.1" "$($C --http1.1 -o /dev/null -w '%{http_code} %{http_version}' $BASE/index.html)"
check "HTTP/1.1 TLS keep-alive reuse" "1 0" "$($C --http1.1 -o /dev/null -o /dev/null -w '%{num_connects} ' $BASE/index.html $BASE/index.html | sed 's/ $//')"
check "HTTP/1.1 TLS gzip" "gzip" "$($C --http1.1 -H 'Accept-Encoding: gzip' -o /dev/null -w '%{content_type}\n' -D - $BASE/index.html | grep -i '^content-encoding' | tr -d '\r' | awk '{print $2}')"
check "HTTP/1.1 TLS 3MB body" "$(md5sum < www/large.bin)" "$($C --http1.1 $BASE/large.bin | md5sum)"

check "plain HTTP redirects to HTTPS and keeps the query string" \
    "301 https://127.0.0.1:$HTTPS_PORT/index.html?x=1" \
    "$(curl -s --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$HTTP_PORT/index.html?x=1")"
check "redirect goes to the host the client asked for" "301 https://example.test:$HTTPS_PORT/a" \
    "$(curl -s --max-time 10 -o /dev/null -H 'Host: example.test:1234' -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$HTTP_PORT/a")"
check "redirect ignores a malformed Host header" "301 https://127.0.0.1:$HTTPS_PORT/a" \
    "$(curl -s --max-time 10 -o /dev/null -H 'Host: evil.test/x?' -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$HTTP_PORT/a")"
check "WebSocket upgrade over plain HTTP is redirected too" "301" \
    "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "http://127.0.0.1:$HTTP_PORT/")"
check "HTTP/2 response has a Date header" "1" \
    "$($C --http2 -o /dev/null -D - $BASE/index.html | grep -ci '^date: .* GMT')"

# Reverse proxy over TLS: HTTP/1.1 is proxied; HTTP/2 requests for a proxied
# path are refused with HTTP_1_1_REQUIRED, so curl either retries over HTTP/1.1
# (pong) or reports a stream error. Only a hang or a wrong body fails.
check "proxy over HTTPS (HTTP/1.1)" "pong" "$($C --http1.1 $BASE/proxy/ping)"
H2_PROXY="$(curl -sk --max-time 10 --http2 $BASE/proxy/ping 2>&1; echo " rc=$?")"
case "$H2_PROXY" in
    pong*rc=0) h2_ok=ok ;;
    *rc=28) h2_ok="timeout" ;;
    *rc=92*|*HTTP_1_1_REQUIRED*|*"stream"*|*rc=16*) h2_ok=ok ;;
    *) h2_ok="unexpected: $H2_PROXY" ;;
esac
check "proxy over HTTP/2 falls back or is refused, never hangs" "ok" "$h2_ok"

# Idle TCP connections to the TLS port (no ClientHello) must not block the pool
python3 - "$HTTPS_PORT" <<'EOF' &
import socket, sys, time
port = int(sys.argv[1])
socks = [socket.create_connection(("127.0.0.1", port)) for _ in range(20)]
time.sleep(25)
EOF
IDLE_PID=$!
sleep 0.5
check "served while 20 idle TLS connections are open" "200" "$($C --max-time 25 --http2 -o /dev/null -w '%{http_code}' $BASE/index.html)"
kill $IDLE_PID 2>/dev/null || true

# Idle HTTP/2 connections must not occupy workers: open more of them than the
# server has workers, check that a new request is served at once, then use
# every idle connection for a request.
python3 - "$HTTPS_PORT" > h2_idle.out 2>&1 <<'EOF' &
import socket, ssl, sys, time
port = int(sys.argv[1])
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2"])
conns = []
for _ in range(12):
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5))
    assert s.selected_alpn_protocol() == "h2"
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
    conns.append(s)
time.sleep(3)
ok = 0
for s in conns:
    # HEADERS, END_STREAM|END_HEADERS, stream 1: GET https://localhost/ (HPACK static table)
    s.sendall(b"\x00\x00\x0e\x01\x05\x00\x00\x00\x01\x82\x84\x87\x41\x09localhost")
    buf = b""
    done = False
    while not done:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
        while len(buf) >= 9:
            length = int.from_bytes(buf[:3], "big")
            if len(buf) < 9 + length:
                break
            ftype, stream = buf[3], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            payload, buf = buf[9:9 + length], buf[9 + length:]
            if ftype == 1 and stream == 1:
                ok += payload[:1] == b"\x88"  # :status 200
                done = True
                break
print("ok" if ok == len(conns) else f"{ok}/{len(conns)}")
EOF
H2_IDLE_PID=$!
sleep 1
check "served at once while 12 idle HTTP/2 connections are open" "200" "$($C --max-time 2 --http1.1 -o /dev/null -w '%{http_code}' $BASE/index.html)"
wait $H2_IDLE_PID || true
check "idle HTTP/2 connections still serve requests" "ok" "$(tail -1 h2_idle.out)"

# Slow clients over TLS must not occupy workers either
python3 "$ROOT/tests/slow_client_test.py" 127.0.0.1 "$HTTPS_PORT" --tls || status=1

# Secure WebSocket echo
WSS_RESULT="$(python3 - "$HTTPS_PORT" <<'EOF'
import socket, ssl, os, base64, sys
port = int(sys.argv[1])
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5))
key = base64.b64encode(os.urandom(16)).decode()
s.sendall(f"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
head = b""
while b"\r\n\r\n" not in head:
    head += s.recv(4096)
if not head.startswith(b"HTTP/1.1 101"):
    print("no-101"); sys.exit()
msg = b"x" * 60000  # needs the 16-bit length form and spans several TLS records
mask = os.urandom(4)
frame = bytes([0x82, 0x80 | 126]) + len(msg).to_bytes(2, "big") + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg))
s.sendall(frame)
reply = b""
while len(reply) < 4 + len(msg):
    chunk = s.recv(65536)
    if not chunk:
        break
    reply += chunk
print("ok" if reply[:4] == bytes([0x82, 126]) + len(msg).to_bytes(2, "big") and reply[4:] == msg else f"bad {len(reply)}")
EOF
)"
check "WSS 60KB binary echo" "ok" "$WSS_RESULT"

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "[FAIL] server died during TLS tests"
    tail -20 server.out
    status=1
fi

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
SERVER_PID=""

if grep -q 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|WARNING: ThreadSanitizer\|runtime error' server.out; then
    echo "[FAIL] sanitizer reported errors:"
    grep -A5 'ERROR: AddressSanitizer\|ERROR: LeakSanitizer\|WARNING: ThreadSanitizer\|runtime error' server.out | head -40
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
