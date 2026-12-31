---
name: verify-dnsrivet-wire
description: "Use when changing DNS keys, question parsing, wire suffix tables, TTL offsets or encrypted query validation in src/wire.rs."
---

# Verify DNS identity and routing

Run `scripts/verify-proxy-fill.sh wire --negative` from the repo root.
Run `python3 verification/invariants.py` for the label-boundary SMT proof too.

* `verify_key_fields` enumerates each 16-bit ID, QTYPE, QCLASS, EDNS size and
  flag field independently in `parse_query_meta` on one fixed name. Only
  ASCII label letters fold. Lowercasing a binary type byte can serve the
  wrong RRset. Payload size belongs to the client, outside the cache key.
* `verify_question_comparison` compares `questions_match` with expanded names
  plus binary fields for 11,264 comparisons and truncated inputs. It changes
  every byte after the header of one uncompressed question, on either or both
  sides. Ignoring the final four fields accepts the wrong question.
  Both paths share `walk_name`, so a common decoder error can evade this check.
* `verify_suffix_boundaries` compares `match_domain_suffix`, `match_key_suffix`,
  and `match_suffix` with a label-by-label oracle on 4,665 cases. The six
  labels include raw `0xff` and literal dots. Check depths 0 to 4 and rule
  counts 1, 8 and 9. A missed whole-label boundary can route a private name to an unrelated resolver.
* `verify_suffix_table` exhaustively checks `SuffixTable::match_key`,
  `match_qname`, and `match_query` across 6,220 cases covering empty, small
  linear (`<= 8`), hashed (`> 8`), duplicate rules (lowest index wins), literal
  dots inside labels, and non-UTF-8 octets. Shifting the
  256-bit `len_mask` off by one breaks both linear and hashed matches.
  `wire_suffix_label_boundary` in `verification/invariants.py` proves that
  explicit wire label length octets separate literal dots from multi-label
  boundaries by construction.
* `verify_ttl_offset_aging` compares `age_ttl_offsets` (using offsets from
  `cache_policy`) byte-for-byte against full wire re-parsing (`adjust_ttls`)
  across 84 combinations covering inline (`<= 8` RRs) and overflow (`> 8` RRs)
  storage, OPT flag preservation, negative SOA replies, SERVFAIL, and boundary
  elapsed durations including `u32::MAX`.
* `verify_encrypted_query_validation` checks `validate_encrypted_query`
  against an independent FORMERR(1)/NOTIMP(4)/Ok oracle across 1,197 cases
  covering QR, OPCODE, QD/AN/NS/AR counts, empty/padded/malformed-TLV/non-root/
  duplicate OPTs, non-OPT additional records, TSIG, trailing garbage, and every
  proper truncation prefix. Rules must already be sorted by `suffix_order`.
  Arbitrary malformed packets and all possible rule tables remain outside
  these bounds.
* `verification/wire_kani.rs` proves with Kani that `walk_name`, `parse_rr` and
  `parse_query_meta` never panic within its byte bounds. Rerun it on a server
  after changing them or their loops. See `verification/README.md`.

## Maintenance

Last checked against 84ff2c3 on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in `verification/check.py` together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
