---
name: verify-dnsrivet-upstream
description: "Use when changing upstream UDP exchanges, bootstrap refreshes, encrypted connection leases, DoT multiplexing or probe ownership."
---

# Verify upstream identity and recovery

From the repo root run the affected commands below.

    scripts/verify-proxy-fill.sh upstream/mod --negative
    scripts/verify-proxy-fill.sh upstream/legacy --negative
    scripts/verify-proxy-fill.sh upstream/bootstrap --negative
    scripts/verify-proxy-fill.sh upstream/encrypted --negative
    scripts/verify-proxy-fill.sh upstream/encrypted/dot --negative

* In `src/upstream/mod.rs`, `verify_saturated_dispatch` checks `Manager::new`,
  `wire::validate_encrypted_query`, `forward_answer` and `forward_split` with
  no available configured attempts. For one to four upstreams enumerate all 30
  encrypted masks. Cross each default and explicit choice with three queries
  and two transports, giving 768 cases. Encrypted preflight must still return
  local errors. Valid queries fail closed without contacting system DNS.
  Misclassifying a mixed list as plaintext loses the local error.
* In `src/upstream/mod.rs`, `verify_request_storage` covers plain and encrypted
  requests over four padding lengths and two origins (standalone and framed).
  The 16 traces check that `share_query` retains the original `Bytes` backing
  storage without deep-copying and that the surviving attempt reads the same
  bytes after the caller drops its handle.
* In `src/upstream/legacy.rs`, `verify_udp_transactions` runs `exchange_udp`
  with two outstanding questions on IPv4 and IPv6, with and without lo0
  binding, in both reply orders. Source ports must differ and IDs must return
  to their clients. A missing ID rewrite breaks transaction association. The
  separate `verify_udp_payload` property checks every byte after the randomized
  ID for 4,063 EDNS lengths on IPv4 loopback. Skipping one byte in the second
  slice must fail the check.
* In `src/upstream/bootstrap.rs`, `verify_candidate_order` checks 21,846
  lists of up to seven addresses over four choices plus a 48-entry list that
  crosses the large-answer deduplication path. Preserve order within each
  family and remove interleaved repeats so dial budgets stay available.
  `verify_bootstrap_snapshots` checks `Bootstrap::resolve` across three stack
  choices, case variants and replacements. A shared result must stay immutable.
  `verify_bootstrap_reset` checks `Bootstrap::reset` with an old success or
  failure sent immediately before or after reset. A stale result could
  repopulate addresses or delay the next lookup on the new network.
* In `src/upstream/encrypted.rs`, `verify_connection_generations` runs 46,656
  six-action `Slot` traces. Failing an old lease must leave its successor
  usable with unchanged backoff. `verify_probe_ownership` checks 46,656
  claim/drop traces for two `Pioneer` guards and two generations. A missing
  release prevents a later probe. `verify_cooldown_route` covers due/stable,
  due/moved and the two not-due cases of `Channel::acquire` on a cooling
  channel. A lost route check can block recovery.
* In `src/upstream/encrypted/dot.rs`, `verify_dot_mux` exhaustively checks
  46,656 six-step `Mux` traces (allocate, complete, cancel, close) plus
  `u16::MAX` wrap-around collision avoidance. Overwriting an active ID drops
  an in-flight caller. `dot_mux_pigeonhole` in `verification/invariants.py`
  proves that scanning `0..=u16::MAX` covers all 65,536 IDs bijectively with
  a guaranteed free slot whenever `active < max_active <= 512`.

These are whole-operation interleavings, consistent with the single-threaded
runtime. They exclude weak memory, generation wrap, all orderings of kernel
packet delivery, TLS implementation internals and remote resolvers.

## Maintenance

Last checked against 83dbd99 on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in `verification/check.py` together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
