---
name: verify-dnsrivet-cache
description: "Use when changing cache state, ArenaLru, request coalescing or TTL arithmetic in src/proxy/cache.rs and src/wire.rs."
---

# Verify cache ownership and answer lifetime

Run `scripts/verify-proxy-fill.sh proxy/cache --negative` from the repo root.
Run the Z3 command in [verification/README.md](../../../verification/README.md) too.

* `verify_fill_lifetimes` checks `Cache::begin_fill` and `Fill::drop`. For three clients
  mapped to two keys, 90 legal enter/drop orders times eight assignments give
  720 traces. Pending-map cardinality matches live owners and each subscribed
  receiver closes with its specific leader. Forgetting removal strands the
  first follower after cancellation. The property covers the mutex operations,
  not queries forwarded independently after the grace period.
* `verify_route_cache` checks `Cache::store`, `get_into_at`, `invalidate` and `evict`.
  A two-slot `ArenaLru` with three names, one split rule, successes and failures has
  36 start states including conservative dirty flags. For all 576 single-step
  transitions compare order and contents against a list. A cached SERVFAIL
  misclassified as route-independent survives a network change.
* `verify_cache_age` checks 7,986 three-read traces on the real cache with
  two ordinary records and OPT using precomputed TTL offsets (`age_ttl_offsets`).
  Six TTLs and eleven gaps per step straddle expiry and whole-second boundaries.
  A hit at expiry must miss and leave output untouched. Resetting `aged_at` to
  a fractional instant extends TTLs.
  The arithmetic proof in `verification/invariants.py` uses monotone nanoseconds,
  normalized TTLs, an insertion cap of 86,400 seconds, and no clock overflow.
  It proves the induction step and composition of saturating age adjustments.
  Compare the formula with `get_into_at` and `wire::age_ttl_offsets` on every change.
  Z3 does not interpret Rust, classify records, or prove the clock monotone.
* `verify_cached_udp_truncation` compares `get_into_at` via `cached_reply` with
  the normalized full answer and `wire::truncate_to`. The 1,200 combinations
  cover two names, five EDNS/DO/OPT states, six answer counts, ten advertised
  sizes and both transports. An exact-size answer must remain complete.
  A comparison using `>=` would force an unnecessary TCP retry. This fixture
  uses cacheable A answers, with a single plain question and no EDNS options.
* `verify_arena_lru` checks `ArenaLru` against an independent MRU-ordered `Vec`
  model across 2,187 exhaustive 3-step operation sequences on capacities 1..=3
  plus wrap-around collision chains in a 16-bucket open-addressing table.
  After every step it asserts forward MRU-to-LRU and reverse LRU-to-MRU list
  links, freelist partition conservation, and full key reachability. Disabling
  backward-shift deletion breaks wrap-around key lookup.
  `backward_shift_deletion` (16-bit bitvectors across power-of-2 table masks
  $2^4..2^{15}$) and `arena_lru_conservation` in `verification/invariants.py`
  prove the cyclic shift predicate and the $\le 50\%$ load-factor empty-slot
  termination invariant.

## Maintenance

Last checked against 83dbd99 on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in `verification/check.py` together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
