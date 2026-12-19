#!/bin/sh
set -eu

case "$(cargo -V)" in
  *huacnlee/cargo*) ;;
  *) echo "this repository requires huacnlee/cargo" >&2; exit 97 ;;
esac

# These are executable properties over the production Cache, resolver, and
# TCP parser. The filter intentionally includes every verify_* trace.
cargo test --locked --bin dnsrivet verify_
