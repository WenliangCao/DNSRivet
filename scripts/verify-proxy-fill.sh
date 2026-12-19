#!/bin/sh
set -eu

case "$(cargo -V)" in
  *huacnlee/cargo*) ;;
  *) echo "this repository requires huacnlee/cargo" >&2; exit 97 ;;
esac

# These are executable properties over the production cache, resolver, wire,
# upstream, encrypted-slot, and restoration code. Keep the expected list here
# so a renamed or accidentally filtered property cannot silently disappear.
expected='
proxy::cache::tests::verify_fill_lifetimes
proxy::tests::verify_duplicate_reuse_requires_a_cacheable_reply
proxy::tests::verify_waiter_rechecks_route_after_fill_or_timeout
proxy::tests::verify_buffered_query_boundaries
proxy::tests::verify_interleaved_tcp_reads
wire::tests::verify_suffix_boundaries
upstream::legacy::tests::verify_udp_transactions
upstream::bootstrap::tests::verify_candidate_order
upstream::encrypted::tests::verify_connection_generations
upstream::encrypted::tests::verify_probe_ownership
upstream::encrypted::tests::verify_cooldown_route
osdns::macos::tests::verify_restore_inventories
'

if ! output=$(cargo test --locked --bin dnsrivet verify_ -- --nocapture 2>&1); then
  printf '%s\n' "$output" >&2
  exit 1
fi
printf '%s\n' "$output"
for property in $expected; do
  printf '%s\n' "$output" | grep -F "test $property ... ok" >/dev/null || {
    echo "verification property did not run or pass: $property" >&2
    exit 1
  }
done
