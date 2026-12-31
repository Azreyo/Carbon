#!/bin/bash
# Black-box tests of the mod host: builds the kernel and the mods, starts the
# server with them on a scratch port and runs tests/mod_test.py, then checks
# that bad mods stop the server from starting, then HTTPS and HTTP/2.
# Usage: tests/mod_test.sh
#
# CARBON_SERVER selects a binary that is already built. CARBON_TEST_KEEP=1
# keeps the temporary directory with the configs and server logs.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${CARBON_TEST_PORT:-18080}"
HTTPS_PORT="${CARBON_TEST_HTTPS_PORT:-18443}"
WASM="$ROOT/mods/target/wasm32-unknown-unknown/release"
SERVER="${CARBON_SERVER:-}"
if [ -z "$SERVER" ]; then
    (cd "$ROOT" && cargo build -p carbon) || exit 1
    SERVER="${CARGO_TARGET_DIR:-$ROOT/target}/debug/carbon"
fi

RUN_DIR="$(mktemp -d)"
SERVER_PID=""
stop_server() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
        SERVER_PID=""
    fi
}
cleanup() {
    stop_server
    if [ -n "${CARBON_TEST_KEEP:-}" ]; then
        echo "kept: $RUN_DIR"
    else
        rm -rf "$RUN_DIR"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

status=0
pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; status=1; }
check() { # name expected actual
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 -- expected '$2', got '$3'"; fi
}

# --- build the mods ----------------------------------------------------------
(cd "$ROOT/mods" && cargo build --release) || exit 1

# --- web root and configuration ----------------------------------------------
mkdir -p "$RUN_DIR/log" "$RUN_DIR/ssl" "$RUN_DIR/www/site" "$RUN_DIR/www/subdir"
cp "$ROOT"/www/* "$RUN_DIR/www/"
echo "<html><body>mod test page</body></html>" > "$RUN_DIR/www/site/page.html"
echo "mod test data" > "$RUN_DIR/www/site/data.txt"
mkdir -p "$RUN_DIR/www/site/private"
echo "GUARDED" > "$RUN_DIR/www/site/private/secret.txt"
# Outside the web root, and a symlink that points to it
echo "TOPSECRET" > "$RUN_DIR/secret.txt"
ln -s ../secret.txt "$RUN_DIR/www/escape.txt"

# mod NAME WASM [ROUTE]
mod() {
    echo "mod = $1 $WASM/$2.wasm"
    echo "mod_route = ${3:-/$1} $1"
}

base_config() {
    cat <<CONF
port = $PORT
server_name = 127.0.0.1
log_file = log/server.log
log_mode = classic
www_path = www
max_connections = 1024
CONF
}

{
    base_config
    echo "use_https = false"
    echo "enable_http2 = false"
    echo "mod_cpu_ms = 50"
    echo "mod_max_body = 64K"
    echo "enable_websocket = true"
    # WebSocket connections under /ws are events of the mod, requests are requests
    mod ws t_ws
    echo "mod_allow = ws ws,log"
    echo "ws_route = /ws ws"
    echo "mod_max_response = ws 64K"
    mod wsecho ws_echo
    echo "mod_allow = wsecho ws"
    echo "ws_route = /wsecho wsecho"
    # A small buffer budget: one address may hold 128K of it
    mod wstight ws_echo
    echo "mod_allow = wstight ws"
    echo "ws_route = /wstight wstight"
    echo "mod_max_response = wstight 128K"
    echo "mod_buffer_limit = wstight 256K"
    mod headers headers /site
    # A mod that answers by itself, nested in the route of one that declines
    mod guard t_echo /site/private
    mod echo t_echo
    mod trap t_trap
    mod breaker t_trap
    mod badret t_badret
    mod spin t_spin
    for n in 1 2 3 4; do
        mod "spin$n" t_spin
        echo "mod_cpu_ms = spin$n 500"
        echo "mod_instances = spin$n 4"
    done
    mod spin_host t_spin
    mod spin_scan t_spin
    echo "mod_memory_limit = spin_scan 64M"
    echo "mod_cpu_ms = spin_scan 200"
    for n in 1 2 3 4 5 6; do
        mod "hog$n" t_hog
        echo "mod_memory_limit = hog$n 4M"
        # 250 000 small allocations take longer than the default budget
        echo "mod_cpu_ms = hog$n 5000"
    done
    mod leak t_leak
    mod leakwarn t_leak
    echo "mod_leak_action = leakwarn warn"
    mod sawtooth t_sawtooth
    echo "mod_memory_limit = leak 1M"
    echo "mod_memory_limit = leakwarn 1M"
    # The sawtooth's cache and size classes need more than 1M
    echo "mod_memory_limit = sawtooth 2M"
    for name in leak leakwarn sawtooth; do
        echo "mod_instances = $name 1"
        echo "mod_max_requests = $name 0"
    done
    mod badptr t_badptr
    echo "mod_allow = badptr log,static"
    mod inject t_inject
    echo "mod_allow = inject log"
    echo "mod_max_response = inject 8M"
    # Two bodies of mod_max_body do not fit in this budget
    mod tight t_echo
    echo "mod_max_response = tight 96K"
    echo "mod_buffer_limit = tight 100K"
    mod file t_file
    echo "mod_allow = file static"
    # Key-value data: every mod has a store of its own, this one's is small
    mod kv t_kv
    echo "mod_allow = kv kv"
    echo "mod_instances = kv 4"
    mod kvsmall t_kv
    echo "mod_allow = kvsmall kv"
    echo "mod_kv_limit = kvsmall 64K"
    mod counter counter /count
    echo "mod_allow = counter kv"
} > "$RUN_DIR/mods.conf"

cd "$RUN_DIR" || exit 1

port_open() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# start_server CONFIG PORT OUTPUT
start_server() {
    if port_open "$2"; then
        echo "[FAIL] port $2 is already in use"
        exit 1
    fi
    "$SERVER" "$1" > "$3" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 600); do
        port_open "$2" && return 0
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.1
    done
    echo "[FAIL] server did not start"
    tail -20 "$3"
    exit 1
}

# stop_and_check NAME
stop_and_check() {
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        fail "$1: server process died during the tests"
    fi
    kill -TERM "$SERVER_PID" 2>/dev/null
    for _ in $(seq 1 100); do
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        fail "$1: server exits on SIGTERM"
        kill -KILL "$SERVER_PID"
    else
        pass "$1: server exits on SIGTERM"
    fi
    wait "$SERVER_PID" 2>/dev/null
    SERVER_PID=""
}

# --- HTTP/1.1 ----------------------------------------------------------------
start_server mods.conf "$PORT" server.out
python3 "$ROOT/tests/mod_test.py" 127.0.0.1 "$PORT" --log "$RUN_DIR/server.out" \
    --pid "$SERVER_PID" || status=1
stop_and_check "http"

# --- mods that must stop the server from starting ----------------------------
# refused NAME WASM REASON [MORE CONFIG]: the output must name the mod and say why
refused() {
    { base_config; mod "$1" x /x | sed "s|$WASM/x.wasm|$2|"; printf '%b' "${4:-}"; } > refused.conf
    timeout 10 "$SERVER" refused.conf > refused.out 2>&1
    local code=$?
    if [ "$code" -ne 0 ] && [ "$code" -ne 124 ] && grep -F "mod '$1'" refused.out | grep -qF "$3"; then
        pass "startup refused: $1 ($3)"
    else
        fail "startup refused: $1 ($3) -- exit $code: $(tail -3 refused.out)"
    fi
}

echo "this is not WebAssembly" > notwasm.wasm
refused nogrant "$WASM/t_nogrant.wasm" "imports carbon_v1::log without permission"
refused nostatic "$WASM/t_file.wasm" "imports carbon_v1::resp_file without permission"
refused badimport "$WASM/t_badimport.wasm" "imports env::system"
refused badabi "$WASM/t_badabi.wasm" "mod ABI version 2"
refused noexport "$WASM/t_noexport.wasm" "does not export the function carbon_on_request"
refused notwasm "$RUN_DIR/notwasm.wasm" "not a WebAssembly binary"
refused kvnogrant "$WASM/t_kv.wasm" "without permission; grant it with \"mod_allow = kvnogrant kv\""
refused wsnogrant "$WASM/t_ws.wasm" "imports carbon_v1::ws_send without permission" \
    "mod_allow = wsnogrant log\n"
refused wsnohandler "$WASM/t_echo.wasm" "is on a ws_route but does not export carbon_on_ws_message" \
    "mod_allow = wsnohandler ws\nws_route = /x wsnohandler\n"

# The SDK side of capabilities: a mod that logs nothing must not need the grant
{ base_config; mod plain headers /x; } > plain.conf
timeout 3 "$SERVER" plain.conf > plain.out 2>&1
if [ $? -eq 124 ]; then
    pass "a mod that never logs starts without the log grant"
else
    fail "a mod that never logs starts without the log grant -- $(grep -F "mod 'plain'" plain.out)"
fi

# --- the kernel's own sandbox ------------------------------------------------
# What it does to the process is tested by "cargo test --test sandbox". Here:
# the switch. The main run above had it on, which is the default.
{ base_config; echo "sandbox = off"; } > nosandbox.conf
timeout 3 "$SERVER" nosandbox.conf > nosandbox.out 2>&1
if [ $? -eq 124 ] && grep -qF "Sandbox off" nosandbox.out; then
    pass "sandbox = off starts and says so"
else
    fail "sandbox = off starts and says so -- $(tail -2 nosandbox.out)"
fi
{ base_config; echo "sandbox = of"; } > badsandbox.conf
timeout 3 "$SERVER" badsandbox.conf > badsandbox.out 2>&1
if [ $? -eq 1 ] && grep -qF "must be on, off or required" badsandbox.out; then
    pass "a mistyped sandbox value refuses the start"
else
    fail "a mistyped sandbox value refuses the start -- $(tail -2 badsandbox.out)"
fi

# --- HTTPS and HTTP/2 --------------------------------------------------------
openssl req -x509 -newkey rsa:2048 -nodes -keyout ssl/key.pem -out ssl/cert.pem \
    -subj /CN=localhost -days 1 >/dev/null 2>&1
{
    base_config
    echo "use_https = true"
    echo "enable_http2 = true"
    echo "https_port = $HTTPS_PORT"
    echo "ssl_cert_path = ssl/cert.pem"
    echo "ssl_key_path = ssl/key.pem"
    echo "mod_max_body = 64K"
    mod headers headers /site
    # A mod that answers by itself, nested in the route of one that declines
    mod guard t_echo /site/private
    mod echo t_echo
    mod trap t_trap
} > tls.conf

start_server tls.conf "$HTTPS_PORT" tls.out
BASE="https://127.0.0.1:$HTTPS_PORT"
h2() { curl -sk --http2 --max-time 10 "$@"; }

check "h2: POST to a mod" "200 2" \
    "$(h2 -o echo.body -w '%{http_code} %{http_version}' -H 'X-Test: over h2' -d 'h2 body' "$BASE/echo?a=1")"
check "h2: the mod saw method, query, header and body" \
    "method=POST query=a=1 header=over h2 body_len=7 h2 body" \
    "$(grep -E '^(method|query|header|body_len)=|^h2 body' echo.body | tr '\n' ' ' | sed 's/ $//')"
check "h2: HEAD to a mod" "200 2 0" \
    "$(h2 -I -o /dev/null -w '%{http_code} %{http_version} %{size_download}' "$BASE/echo")"
check "h2: body over mod_max_body" "413" \
    "$(head -c 65537 /dev/zero | h2 -o /dev/null -w '%{http_code}' --data-binary @- "$BASE/echo")"
check "h2: headers mod serves the page" "200 2" \
    "$(h2 -D page.head -o page.body -w '%{http_code} %{http_version}' "$BASE/site/page.html")"
check "h2: page body matches the file" "$(md5sum < www/site/page.html)" "$(md5sum < page.body)"
check "h2: X-Served-By is added" "x-served-by: carbon" \
    "$(grep -i '^x-served-by' page.head | tr -d '\r')"
check "h2: Cache-Control is replaced, not duplicated" "cache-control: no-store" \
    "$(grep -i '^cache-control' page.head | tr -d '\r')"
check "h2: a crashing mod answers 500" "500 2" \
    "$(h2 -o /dev/null -w '%{http_code} %{http_version}' "$BASE/trap?panic")"
check "h2: and the next request works" "200 2" \
    "$(h2 -o /dev/null -w '%{http_code} %{http_version}' "$BASE/trap")"
check "https: HTTP/1.1 to a mod" "200 1.1" \
    "$(curl -sk --http1.1 --max-time 10 -o /dev/null -w '%{http_code} %{http_version}' "$BASE/echo")"
check "https: plain HTTP to a mod is redirected" "301" \
    "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/echo")"
stop_and_check "https"

echo
if [ "$status" -eq 0 ]; then echo "mod tests passed"; else echo "mod tests FAILED"; fi
echo "total run time: ${SECONDS} s"
exit "$status"
