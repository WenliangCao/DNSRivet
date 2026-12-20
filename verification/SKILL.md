---
name: verify-dnsrivet-proxy-state
description: Run when changing DNSRivet cache fill coalescing, TCP frame parsing, suffix routing, or bounded request ownership.
---

# DNSRivet proxy state verification

## Target and harm

The target is src/proxy/cache.rs Cache::begin_fill and Fill::drop, plus
src/proxy/mod.rs read_query, buffered_query, tcp_conn, and route-aware Miss::forward, plus src/wire.rs suffix matching, src/upstream/legacy.rs connected UDP transactions, and src/upstream/encrypted.rs Slot and Pioneer state. A violation can
let two upstream requests fill one cache key, leave a waiter asleep after its
leader is cancelled, reuse a response under a new route, or consume a partial TCP frame as a complete DNS query. A mismatch in suffix
matching can route a DNS-SD name to the wrong resolver, and a reused UDP
transaction can accept a response for a different request.

## Check

Run this from the repository root.

    scripts/verify-proxy-fill.sh

The script checks the cargo toolchain identity, runs the verify_* tests in the
production binary, and checks every expected property name. Pass

    --negative

to compile each listed production mutation in a source copy and require its
corresponding property to fail. The current run is intentionally independent
of the ordinary example tests.

## What the executable checks cover

* proxy::cache::tests::verify_fill_lifetimes calls Cache::begin_fill and drops
  the real Fill guards for every 720 legal orderings of three clients entering
  and leaving, across every assignment of those clients to two keys. It
  asserts one leader per key, exact pending-map cardinality, and closure of
  every follower receiver when its leader drops.
* proxy::cache::tests::verify_route_cache and verify_cache_age exhaust LRU
  replacement, route-dependence classification, expiry boundaries, and
  whole-second TTL aging against independent state oracles.
* proxy::tests::verify_duplicate_reuse_requires_a_cacheable_reply runs the real
  resolver with two case variants and checks that only a cacheable answer is
  reused. Zero-TTL, disabled-cache, and normal-cache cases are included.
* proxy::tests::verify_waiter_rechecks_route_after_fill_or_timeout changes the
  route or generation while a follower waits and checks that the follower
  returns SERVFAIL instead of using an answer from the old route.
* proxy::tests::verify_buffered_query_boundaries exhausts all 65,536 TCP length
  fields, both QR values, and short, exact, and surplus buffers against
  buffered_query.
* proxy::tests::verify_interleaved_tcp_reads sends every prefix of a second
  frame while the first request is in flight and checks that the real TCP loop
  returns complete replies and releases its permit.
* proxy::tests::verify_tcp_write_timeout checks every short write cut for both
  an outstanding miss and inline answers, and requires the connection to close
  with all permits returned.
* wire::tests::verify_suffix_boundaries exhausts 4,665 generated label trees
  across the scan/binary-search crossover, case folding, compressed names,
  non-UTF-8 bytes, and literal dots, and compares production matchers with an
  independent whole-label oracle.
* wire::tests::verify_question_comparison and verify_key_fields exhaust wire
  field mutations, compressed-name encodings, case folding, and binary QTYPE
  or QCLASS comparisons.
* upstream::legacy::tests::verify_udp_transactions exercises IPv4 and IPv6,
  default and interface-bound sockets, reversed reply order, unique source
  ports, and client-ID restoration.
* upstream::bootstrap::tests::verify_candidate_order exhausts 21,845 short
  address lists and checks IPv4 preference, stable within-family order, and
  removal of every repeated address, including non-adjacent repeats.
* upstream::bootstrap::tests::verify_bootstrap_snapshots and verify_bootstrap_reset
  check shared immutable address snapshots and cancellation fencing across
  old-network replies and failures.
* upstream::encrypted::tests::verify_connection_generations exhausts 46,656 six-step slot traces, while verify_probe_ownership exhausts 46,656 probe claim and release traces. verify_cooldown_route checks all four due or not-due and moved or stable route cases.
* osdns::macos::tests::verify_restore_inventories enumerates five service
  inventories before, during, and after restoration, four write or location
  faults, and checks that the real restore_at function either removes a fully
  verified backup or retains the original bytes.

## Scope and assumptions

This is bounded model checking by exhaustive execution of production Rust
functions. It covers two cache keys, three clients, one TCP connection, one
global permit, five service inventories, 19 production properties, 46,656 slot
traces, 46,656 probe traces, and a maximum DNS frame of 4,096 bytes. Tokio's
scheduler is used by the integration properties, with paused time where a
deadline matters. The tests do not prove arbitrary client counts,
arbitrary route-table sizes, the operating system socket implementation,
upstream transport internals, or memory safety beyond Rust's compiler checks.
No Kani, Verus, Loom, or TLC binary is present in this repository, so an
unbounded theorem is not claimed.

## Negative check and maintenance

The check must be able to fail. In a detached worktree, replace the call that
removes self.key from the pending map in Fill::drop with a held lock that does
not mutate the map. The real production run then fails
verify_fill_lifetimes and verify_waiter_rechecks_route_after_fill_or_timeout
because the pending entry survives leader release. Restore the line, remove
the detached worktree, and rerun the script before committing. The
2026-12-19 negative run produced those two counterexamples.

The coverage was last synchronized with commit 5d29800. If a change touches
the listed functions, rerun the script, inspect the state space and bounds,
and move this commit reference forward only after the coverage still describes
the code. Read this file before modifying the verification itself.
