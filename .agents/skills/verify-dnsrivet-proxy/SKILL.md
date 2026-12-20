---
name: verify-dnsrivet-proxy
description: "Use when changing TCP framing, concurrency limits, route changes and duplicate handling in src/proxy/mod.rs."
---

# Verify TCP framing and duplicate handling

Run `scripts/verify-proxy-fill.sh proxy/mod --negative` from the repo root.
Run `python3 verification/invariants.py` for the TCP permit conservation proof too.

* `verify_buffered_query_boundaries` checks `buffered_query` for all 65,536
  lengths, both QR values, and short, exact and surplus buffers. Misreading a
  partial or response frame can desynchronize the next request.
* `verify_interleaved_tcp_reads` exercises `read_more` and `serve_tcp` with one
  outstanding miss and every possible prefix of the next frame. Dropping the
  compaction step in `read_more` loses partial frame bytes when an outstanding
  reply completes. Both replies and the returned global permit are checked on loopback.
* `verify_tcp_write_timeout` uses a paused clock with every short-write cut
  for a miss, two inline answers and both together in `write_all_timed`. A
  single write can silently discard the second half of a frame. The test
  requires an exact prefix, connection timeout and return of all three permits.
* `verify_tcp_miss_batching_and_permits` verifies `write_completed_misses`
  coalescing and global permit backpressure (`need_permit_for_miss` /
  `reserved_permit`). Releasing permits before `write_all_timed` finishes
  violates slow-client backpressure; the test asserts permits remain held
  while the sink is blocked and that all three pipelined misses complete under
  a 1-permit global semaphore without losing buffered frames.
  `tcp_permit_conservation` in `verification/invariants.py` proves inductive
  conservation across spawn, batched writes, and permit release.
* `verify_duplicate_reuse_requires_a_cacheable_reply` and
  `verify_waiter_rechecks_route_after_fill_or_timeout` exercise `Miss::forward`
  and `cached_reply`. Two case variants share only a stored answer. Disabled
  caches and zero TTLs force independent lookups. A changed split generation
  or scoped route while waiting must prevent reuse, both on leader drop and
  timeout. Otherwise a private query can receive a stale public answer.

The integration cases exercise one connection or resolver in selected Tokio
schedules. They assume the current-thread runtime and fair polling. They do
not bound runtime latency or quantify over arbitrary scheduling.

## Maintenance

Last checked against 83dbd99 on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in `verification/check.py` together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
