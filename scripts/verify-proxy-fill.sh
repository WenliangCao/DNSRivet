#!/bin/sh
set -eu
exec python3 "$(dirname "$0")/../verification/check.py" "$@"
