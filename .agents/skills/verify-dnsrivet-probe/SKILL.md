---
name: verify-dnsrivet-probe
description: "Use when changing readiness probes, answer classification, aliases or takeover checks in src/probe.rs."
---

# Verify listener readiness

Run `scripts/verify-proxy-fill.sh probe --negative` at the repository root.
An incorrect readiness signal can enable DNS takeover with no usable answer.

`verify_alias_conflicts` calls `check_response` on real wire messages. It
checks all 41,371 ordered lists of zero to four answers from 14 choices.
For each of three owners the choices are an IN A and aliases to each owner.
There is also a distinct second A at the question owner and a CH A at the
third owner. Independently compute the set of reachable names by union for
three rounds. Require a reachable IN A and no owner with distinct alias
targets or both an A and an alias. Equal aliases and multiple addresses agree.

Without the conflict check, an A after a CNAME can replace it in the map and
make the probe succeed. This generalizes the order bug in 8a7d121. The scope
is a matching, complete NOERROR reply. Other RR types, transport, transaction
IDs, deadlines and restart rollback are left to integration tests.

## Maintenance

Last checked against `e63743a` with huacnlee/cargo 0.103.0-3 on macOS.
Replay the failing sequence by its length and base-14 index. Check the
independent reachability result and the wire message before changing the
oracle. Keep a real counterexample. Advance the revision only after reviewing
the production diff and rerunning both the positive and broken variants in
verification/check.py.
