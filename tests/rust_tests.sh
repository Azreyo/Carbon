#!/usr/bin/env bash
# Runs the black-box suites against the Rust kernel: the suites the C server
# passes (run_tests.sh, tls_test.sh), then the mod suite.
#
# Usage: tests/rust_tests.sh [stress]
#   stress   also run the load test (tests/run_tests.sh stress)
# CARBON_PROFILE=debug tests the debug build. Ports as in the other scripts.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROFILE="${CARBON_PROFILE:-release}"
FLAG=""
[ "$PROFILE" = release ] && FLAG="--release"

# shellcheck disable=SC2086  # an empty flag must vanish
(cd "$ROOT" && cargo build -p carbon $FLAG) || exit 1
(cd "$ROOT/mods" && cargo build --release) || exit 1

export CARBON_SERVER="$ROOT/target/$PROFILE/carbon"
EXTRA="$(mktemp)"
trap 'rm -f "$EXTRA"' EXIT
# The C server echoes WebSocket messages itself. In the Rust kernel that is a
# mod, on every path like the C server has it.
cat > "$EXTRA" <<CONF
mod = ws_echo $ROOT/mods/target/wasm32-unknown-unknown/release/ws_echo.wasm
mod_allow = ws_echo ws
ws_route = / ws_echo
CONF
export CARBON_EXTRA_CONF="$EXTRA"

status=0
run() {
    echo "=== $*"
    "$@" || status=1
}
run "$ROOT/tests/run_tests.sh"
run "$ROOT/tests/tls_test.sh"
if [ "${1:-}" = stress ]; then
    run "$ROOT/tests/run_tests.sh" stress
fi
unset CARBON_EXTRA_CONF
run "$ROOT/tests/mod_test.sh"

echo
if [ "$status" -eq 0 ]; then echo "all Rust kernel suites passed"; else echo "Rust kernel suites FAILED"; fi
exit "$status"
