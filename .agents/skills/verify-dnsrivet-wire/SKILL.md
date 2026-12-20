---
name: verify-dnsrivet-wire
description: "Use when changing DNS keys, compressed questions or suffix selection in src/wire.rs."
---

# Verify DNS identity and routing

Run `scripts/verify-proxy-fill.sh wire --negative` from the repo root.

* `verify_key_fields` enumerates each 16-bit ID, QTYPE, QCLASS, EDNS size and
  flag field independently in parse_query_meta on one fixed name. Only
  ASCII label letters fold. Lowercasing a binary type byte can serve the
  wrong RRset. Payload size belongs to the client, outside the cache key.
* `verify_question_comparison` compares questions_match with expanded names
  plus binary fields for 75,776 comparisons and truncated inputs. It changes
  every byte after the header in three encodings of one name, on either or
  both sides. Ignoring the final four fields accepts the wrong question.
  Both paths share walk_name, so a common decoder error can evade this check.
* `verify_suffix_boundaries` compares match_domain_suffix and match_key_suffix
  with a label-by-label oracle on 4,665 cases. The six labels include raw
  0xff and literal dots. Check depths 0 to 4, rule counts 1, 8 and 9,
  and compression at each label. A missed whole-label boundary can route a
  private name to an unrelated resolver. Rules must already be sorted by
  suffix_order. Arbitrary malformed packets and all possible rule tables
  remain outside this bound.

## Maintenance

Last checked against `572208d` on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in verification/check.py together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
