#!/usr/bin/env bash
# Builds the server and the mods, then runs the black-box suites against
# them: run_tests.sh, tls_test.sh, the mod suite and the backend group suite.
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
run "$ROOT/tests/mod_test.sh"
run "$ROOT/tests/lb_test.py"
run "$ROOT/tests/cluster_test.py"
run "$ROOT/tests/timeout_test.py"

echo
if [ "$status" -eq 0 ]; then echo "all suites passed"; else echo "suites FAILED"; fi
exit "$status"
