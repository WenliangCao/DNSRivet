---
name: verify-dnsrivet-doh
description: "Use when changing DoH response collection, HTTP Age handling or direct H2/H3 framing in src/upstream/encrypted/doh.rs."
---

# Verify encrypted HTTP response aging and body bounds

Run `scripts/verify-proxy-fill.sh upstream/encrypted/doh --negative` from the
repository root. Run `python3 verification/invariants.py` for the arithmetic
models as well.

* `verify_http_age` calls `check_response_headers`, `append_bounded`, and
  `finalize_body` on direct raw wire bodies without full DNS message tree
  parsing. It enumerates positive A replies, NODATA and NXDOMAIN replies with
  a CNAME, eight TTL boundary values, four `SOA.MINIMUM` values where
  applicable and ten `Age` values including a duplicate header, values beyond
  `u32` and `u64::MAX`. The 720 combinations compare every rewritten wire TTL
  byte with an independently constructed expected packet, then check the cache
  TTL after all records and the ten-minute negative cap.
* The response fixture includes an additional ordinary A record and an OPT
  record whose flags resemble a TTL. This catches accidental rewriting of an
  unrelated record or EDNS flags. The first `Age` header must win and aging
  must saturate at zero. A removed `cap_negative_ttl` operation is a registered
  negative control and fails the property.
* `negative_cache` and `doh_body_bounds` in `verification/invariants.py` check
  (1) the arithmetic relationship between normalized SOA TTL, `SOA.MINIMUM`,
  other-record TTL, HTTP `Age` and the ten-minute cap, and (2) that
  `append_bounded` + `finalize_body` enforce `12 <= len <= 65535` regardless
  of whether `Content-Length` is present. Z3 checks satisfiable premises and
  emits counterexamples for both broken equations. The models do not prove the
  Rust HTTP/2 or HTTP/3 framing crates, which real loopback tests in
  `src/upstream/encrypted/doh_tests.rs` exercise.

## Maintenance

Last checked against 83dbd99 on macOS with huacnlee/cargo 0.103.0-3.
If the response pipeline changes, replay the failing trace on the unmodified
production code. Keep the wire oracle independent of the implementation. If
behavior intentionally changes, update the fixture, the production mutation in
`verification/check.py`, the bounds and this guide together. Advance this
reference only after rerunning both positive and negative commands.
