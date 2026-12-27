#!/bin/sh
# Every check a change must pass. CI runs this same file.
# --negative also proves that each property detects its broken version.
# --history also undoes each recorded past fix and expects a test to notice.
set -eu
cd "$(dirname "$0")/.."

negative=
history=
for arg in "$@"; do
    case "$arg" in
        --negative) negative=--negative ;;
        --history) history=1 ;;
        *) echo "usage: scripts/check.sh [--negative] [--history]" >&2; exit 2 ;;
    esac
done

# GitHub Actions uses the Cargo that its runner comes with.
case "${GITHUB_ACTIONS:+any }$(cargo -V)" in
    any*|*huacnlee/cargo*) ;;
    *) echo "expected huacnlee/cargo, got $(cargo -V)" >&2; exit 1 ;;
esac

# An ignored test is a benchmark or reads this Mac. A regression test must run.
ignored=$(grep -rhA3 '^ *#\[ignore' src tests | sed -n 's/.*fn \([a-z0-9_]*\).*/\1/p' \
    | grep -Ev '^(benchmark|live)_' || true)
if [ -n "$ignored" ]; then
    printf 'ignored tests that are neither benchmark_ nor live_:\n%s\n' "$ignored" >&2
    exit 1
fi

cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
python3 verification/history.py --check
python3 verification/check.py $negative
[ -z "$history" ] || python3 verification/history.py
