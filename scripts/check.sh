#!/bin/sh
# The one place this repository's checks are defined. The commit hook and CI call it.
# Usage: ./scripts/check.sh [--fast]    --fast skips the tests.
set -eu
cd "$(dirname "$0")/.."

# cairo: .
(
    scarb fmt --check
    scarb lint --test --deny-warnings
    scarb build
    # scarb only warns when a class is too big for Starknet; fail instead.
    python3 -I scripts/check-class-sizes.py target/dev
)

if [ "${1:-}" = "--fast" ]; then
    exit 0
fi

# cairo: .
(
    out=$(mktemp)
    status=0
    snforge test >"$out" 2>&1 || status=$?
    cat "$out"
    [ "$status" -eq 0 ] || exit "$status"
    # The tool exits 0 when it finds no tests, so a suite can disappear silently.
    grep -Eq 'Tests: [1-9][0-9]* passed' "$out" || { echo "check: no test ran" >&2; exit 1; }
    rm -f "$out"
)
