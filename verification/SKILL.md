---
name: verify-dnsrivet
description: Use when changing DNSRivet cache, proxy, wire, upstream, readiness probes or macOS restoration code.
---

# DNSRivet formal verification index

Use the subsystem guide that matches the production file you changed. The
guides are registered under .agents/skills/verify-dnsrivet-* and each contains
its own command, property, bound, counterexample and maintenance record.

Install Z3 as described in [README.md](README.md) and run the complete suite
from the repository root.

    scripts/verify-proxy-fill.sh
    scripts/verify-proxy-fill.sh --negative
    python3 verification/invariants.py

Read verification/README.md for the subsystem matrix and assumptions. The
runner executes production Rust functions, checks all registered property names, and
compiles every listed production mutation in the negative run. `verification/invariants.py`
adds seven standalone arithmetic and bitvector model checks with satisfiable
negative controls; they are not mechanically linked to Rust code.

The checks are bounded. They do not prove arbitrary client counts, weak memory,
all kernel schedules, TLS internals, operating system behavior, or the
monotonic clock implementation. Advance a guide's sync commit only after the
positive and negative checks have been rerun against the changed code.
