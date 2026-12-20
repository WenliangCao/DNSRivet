---
name: verify-dnsrivet-cache
description: "Use when changing cache state, request coalescing or TTL arithmetic in src/proxy/cache.rs and src/wire.rs."
---

# Verify cache ownership and answer lifetime

Run `scripts/verify-proxy-fill.sh proxy/cache --negative` from the repo root.
Run the Z3 command in [verification/README.md](../../../verification/README.md) too.

* `verify_fill_lifetimes` checks Cache::begin_fill and Fill::drop. For three clients
  mapped to two keys, 90 legal enter/drop orders times eight assignments give
  720 traces. Pending-map cardinality matches live owners and each subscribed
  receiver closes with its specific leader. Forgetting removal strands the
  first follower after cancellation. The property covers the mutex operations,
  not queries forwarded independently after the grace period.
* `verify_route_cache` checks Cache::store, get_into_at, invalidate and evict.
  A two-slot LRU with three names, one split rule, successes and failures has
  36 start states including conservative dirty flags. For all 576 single-step
  transitions compare order and contents against a list. A cached SERVFAIL
  misclassified as route-independent survives a network change.
* `verify_cache_age` checks 7,986 three-read traces on the real cache with
  two ordinary records and OPT. Six TTLs and eleven gaps per step straddle
  expiry and whole-second boundaries. A hit at expiry must miss and leave
  output untouched. Resetting aged_at to a fractional instant extends TTLs.
  The arithmetic proof in verification/invariants.py uses monotone nanoseconds,
  normalized TTLs, an insertion cap of 86,400 seconds, and no clock overflow.
  It proves the induction step and composition of saturating age adjustments.
  Compare the formula with get_into_at and wire::adjust_ttls on every change.
  Z3 does not interpret Rust, classify records, or prove the clock monotone.

## Maintenance

Last checked against `572208d` on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in verification/check.py together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
