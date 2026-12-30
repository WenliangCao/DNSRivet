#!/bin/sh
# Run the same checks locally and in CI. --negative and --history share
# one clean baseline, a scratch copy and a final validation of that copy.
set -eu
cd "$(dirname "$0")/.."
python3 -B verification/test_integrity.py
swift scripts/check-macos-dns.swift self-test
exec python3 -B verification/check.py --suite "$@"
