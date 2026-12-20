---
name: verify-dnsrivet-doh
description: "Use when changing DoH response collection, HTTP Age handling or encrypted DNS parser settings in src/upstream/encrypted/doh.rs."
---

# Verify encrypted HTTP response aging

Run scripts/verify-proxy-fill.sh upstream/encrypted/doh --negative from the
repository root. Run python3 verification/invariants.py for the arithmetic
model as well.

* verify_http_age calls the production response function with real HTTP header
  parsing and a streaming body. It enumerates positive A replies, NODATA and
  NXDOMAIN replies with a CNAME, eight TTL boundary values, four SOA.MINIMUM
  values where applicable and ten Age values including a duplicate header,
  values beyond u32 and u64::MAX. The 720 combinations compare every rewritten
  wire TTL byte with an independently constructed expected packet, then check
  the cache TTL after all records and the ten-minute negative cap.
* The response fixture includes an additional ordinary A record and an OPT
  record whose flags resemble a TTL. This catches accidental rewriting of an
  unrelated record or EDNS flags. The first Age header must win and aging must
  saturate at zero. A removed cap_negative_ttl operation is a registered
  negative control and fails the property.
* negative_cache in verification/invariants.py checks the arithmetic
  relationship between normalized SOA TTL, SOA.MINIMUM, other-record TTL, HTTP
  Age and the ten-minute cap. Z3 checks satisfiable premises and emits a
  counterexample when SOA.MINIMUM is applied only after aging the SOA.
  With MINIMUM 600, TTL 900 and Age 1, the broken result is still reusable
  599 seconds later. The correct result has expired. The model does not prove the Rust
  parser or stream implementation, which the 720 production-code combinations
  exercise.

## Maintenance

Last checked against 358085e on macOS with
huacnlee/cargo 0.103.0-3. If the response pipeline changes, replay the failing
trace on the unmodified production code. Keep the wire oracle independent of
the implementation. If behavior intentionally changes, update the fixture,
the production mutation in verification/check.py, the bounds and this guide
together. Advance this reference only after rerunning both positive and
negative commands.
