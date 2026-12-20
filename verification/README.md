# DNSRivet verification

Run these checks on macOS with Python 3.11 or later and the locked Rust
dependencies. The runner verifies huacnlee/cargo before every Cargo test.
The Python dependency is only needed for the arithmetic proof. Install it
in a virtual environment. The recorded solver version is Z3 4.15.4.

    scripts/verify-proxy-fill.sh
    scripts/verify-proxy-fill.sh --negative
    python3 -m pip install 'z3-solver~=4.15.4'
    python3 verification/invariants.py

The fast command runs the named Rust properties. The second also applies each
mutation to an isolated source copy under the Git directory. A compiler error,
a missing name or a mutant that passes fails the run. A final pass checks
the restored sources. The runner removes its source copy and retains Cargo's
output. No privileged networking or system DNS changes are required.

| Subsystem guide | Argument for an individual run | Main bounds |
| --- | --- | --- |
| [Cache](../.agents/skills/verify-dnsrivet-cache/SKILL.md) | proxy/cache | 720 ownership traces, 576 transitions, 7,986 timing traces, 1,200 reply comparisons |
| [Proxy](../.agents/skills/verify-dnsrivet-proxy/SKILL.md) | proxy/mod | 65,536 length fields and every cut of selected frames |
| [DNS](../.agents/skills/verify-dnsrivet-wire/SKILL.md) | wire | 75,776 question comparisons, 4,665 route cases |
| [Probe](../.agents/skills/verify-dnsrivet-probe/SKILL.md) | probe | 41,371 ordered A/CNAME replies |
| [Admission](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/mod | 768 saturated dispatches and 16 storage traces |
| [UDP](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/legacy | Two questions, two address families, two binding modes, shared immutable query storage and vectored payload bytes |
| [Bootstrap](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/bootstrap | 21,846 candidate lists and four reset schedules |
| [Connections](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/encrypted | 46,656 slot traces and 46,656 probe traces |
| [DoH](../.agents/skills/verify-dnsrivet-doh/SKILL.md) | upstream/encrypted/doh | 720 HTTP Age and negative-cache wire combinations |
| [Restore](../.agents/skills/verify-dnsrivet-restore/SKILL.md) | osdns/macos | 500 inventory and fault combinations |

The state enumerators execute production Rust functions. Socket, Tokio and
file tests cover selected schedules. The four Z3 checks use mathematical
integers, check satisfiability of the premises and produce a witness against
each broken equation. They do not verify the Rust translation automatically.

Follow [Lauren Tan's workflow](https://github.com/cursor/plugins/blob/main/pstack/skills/create-formal-verification-skill/SKILL.md)
when changing these checks. Each guide records the last code revision it was
checked against. Use the pstack `/maintain-formal-verification-skill` workflow
if code and verification have diverged.
