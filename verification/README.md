# DNSRivet verification

Local checks require macOS, huacnlee/cargo, Python 3.11+ and the Swift command line
tools. GitHub Actions uses the runner's Cargo. Pull requests run the negative
controls, Z3 and the base-branch retention check. The weekly run and the release
build script use `--negative --history` to replay all registered mutations.

    scripts/check.sh
    scripts/check.sh --negative
    scripts/check.sh --negative --history
    python3 -m pip install 'z3-solver==4.15.4'
    python3 -IB verification/invariants.py
    python3 -IB verification/preserve.py origin/main

The first command checks the verifier, offline Swift snapshot comparisons, formatting,
Clippy, all locked Rust targets and the foreground executable. It checks the executed
names against the regression ledger and property controls. `--negative` reverses each
property's production decision in a private copy inside the Git directory. `--history`
adds the recorded historical mutations to that run. Run a single
history edit with `python3 -B verification/history.py bad-a-length`. Run the properties
alone with `scripts/verify-proxy-fill.sh` or append `wire --negative` for one area.

## Observable contract

The [regression ledger](regressions.tsv) records a stable ID, area, issue numbers,
expected behavior and current executable witnesses. Each row describes one obligation.
An implementation can replace a witness when its architecture changes. Keep the input,
observable outcome and failure behavior. The [packet corpus](corpus.jsonl) stores
hexadecimal client queries, upstream replies, an optional expected first delivery,
whether a second query hits, and byte offsets of ordinary TTLs that may age together.

| Area | Decisions and failure semantics |
| --- | --- |
| CONFIG, FILES | Validate the whole candidate before publication. Concurrent exclusive creation has one winner. Keep previous bytes on failure before replacement. A failed parent sync after publication warns. Keep private files private. |
| SERVICE, RESTORE | Hold lifecycle ownership through validation, launch, probe, backup, per-service writes, read-back and marker creation. Roll back every attempted write, including applied errors. Restore in the saved location by stable identity and verify ordered DNS including scope. Retain the backup and serving process on uncertainty. Restart verifies the replacement and any rollback. |
| NETWORK, ROUTE | Fence asynchronous results across route, link and resolver changes. Retry current discovery after 1, 2, 5 and then 30 seconds. Manual longest whole-label suffix wins over discovered routes. An unavailable private destination fails locally. |
| WIRE, ANSWER | Match transaction, opcode, question fields and case-folded labels. Keep literal dots inside labels. Require complete, relevant records, valid address widths and unambiguous ownership for cache admission. Preserve transaction-specific data. |
| CACHE | Match query flags and EDNS semantics. Age ordinary TTLs in whole seconds including sleep. Expire on the shortest record and apply SOA limits to negatives. Only a default positive can go stale within grace. A flush fences earlier fills and allows current-route delivery. |
| DISPATCH, BOOT | Automatic system fallback requires an enabled policy, a completed failure at every selected upstream and no eligible cached reply. A DNS reply blocks that path. Explicit system rules work independently. Reuse a final SERVFAIL for one second only with unanimous reusable failures. Deduplicate addresses in family order. Equivalent aliases take the shortest normalized TTL. |
| PROXY, TRANSPORT, HTTP | Bound frames, bodies and in-flight work. Hold permits through writes. Associate out-of-order replies with the right caller. Retry truncated upstream UDP for TCP clients. Preserve healthy shared connections through individual stream errors. Apply HTTP Age before caching. |
| CONTROL, BUILD | Count each delivered response once. Keep endpoints and peer text out of diagnostics. Respect control socket ownership, response bounds and shutdown cleanup. Check artifact identity, version, slices, stripping and package failure paths. |

Run the portable part against a replacement executable with the same CLI and control
protocol. It starts an unprivileged foreground process and three local UDP/TCP peers.
It observes the chosen peer, exact wire bytes, cache behavior, counters, file modes and
shutdown. The suffix and LRU oracles use label tuples and insertion order. On failure
replay the reported seed and step count with the same Python version.

    python3 -IB verification/foreground.py /path/to/dnsrivet --seed 20261230 --steps 8192

## Audit and enforcement

At `b957cb6` the audit reviewed 363 non-merge commits and 37 closed issues. The
ledger maps the behavioral cases, including all 33 behavioral issues. Seven former
exceptions survived the original suite. Tests now observe parent sync, candidate
comparison work, UDP retry yielding, the Darwin sleep clock, stale scans and probes,
and watchdog publication. A contended lock is released by a helper so a blocking
implementation produces an observable incorrect result. The paired A and AAAA examples
became a declared-length × payload-width property retaining the original mismatch.
The question comparison oracle decodes labels independently. Real loopback handshakes,
private SystemConfiguration preferences and deterministic service failures remain
separate evidence for behavior that the public executable cannot induce reliably.

Only a completed failure from a designated witness counts. Compilation errors, missing
or ambiguous tests, abnormal exits, timeouts and surviving mutations fail the gate.
CI compares the candidate against the base branch's retention checker when available.
Keep historical mutation and property IDs, packet cases and regression obligations.
Source edits in `history.py` and `check.py` are specific to this implementation.
Update their anchors and rerun the corresponding negative controls when moving code.

Z3 checks satisfiable premises, the negated claim and a deliberately wrong alternative.
It models TTL arithmetic, ring deletion, label boundaries, permit conservation,
terminal upstream outcomes and recovery under command interruption. The recovery model
assumes stable service identity, durable completed writes and a supervised process.
Rust traces and fault injection exercise the matching implementation decisions.

[Kani](https://github.com/model-checking/kani) checks the shipped parser in `src/wire.rs`
instead of a model of it. For every input within the bound, `walk_name`, `parse_rr`
and `parse_query_meta` neither panic nor index out of range, and the reported end
stays inside the message. The release build aborts on a panic, so one such packet
would stop DNS for the whole Mac.

| Proof | Bound | Time | Peak memory |
| --- | --- | --- | --- |
| `walk_name_safe` | 0 to 512 bytes, any start | 21 s | 0.8 GB |
| `parse_rr_safe` | 0 to 512 bytes, any offset | 29 s | 1.0 GB |
| `parse_query_meta_safe` | 0 to 80 bytes, names past the 64-byte inline key | 2 min | 3.3 GB |

Measured with Kani 0.69.0 on a 4-core arm64 Linux server. Loop invariants cover any
number of iterations, but do not prove termination. Longer packets, other parsers,
correct answers and async code are outside these proofs. They run by hand, not in CI.
`walk_name` runs with an empty visitor, so `read_name` is not covered. Run them on a
server under a memory limit: larger bounds and `--concrete-playback` passed 5 GB. Work
on a copy, since Kani writes its output next to the source. `kani setup` installs its
own toolchain and also updates rustup itself.

    RUSTFLAGS='--edition=2024 --check-cfg=cfg(test)' \
    kani src/wire.rs -Z unstable-options -Z loop-contracts --harness-timeout 600s \
        --harness walk_name_safe --cbmc-args --object-bits 10

A failure counts only when it names a failed check. `CBMC failed` or a timeout says
nothing about the code.

For live LaunchDaemon, sleep, and system DNS checks see the separate
[disposable Mac procedure](../scripts/macos-lifecycle.md).

## Rust adapters and bounds

| Subsystem guide | Argument for an individual run | Main bounds |
| --- | --- | --- |
| [Cache](../.agents/skills/verify-dnsrivet-cache/SKILL.md) | proxy/cache | 720 ownership traces, 576 transitions, 7,986 timing traces, 1,200 reply comparisons, 2,187 ArenaLru sequences + wrap-around collisions |
| [Proxy](../.agents/skills/verify-dnsrivet-proxy/SKILL.md) | proxy/mod | 65,536 length fields, every short-read/write cut, batched miss-write permit retention |
| [DNS](../.agents/skills/verify-dnsrivet-wire/SKILL.md) | wire | 35,328 question comparisons, 4,665 route cases, 6,220 SuffixTable cases, 84 TTL offset aging cases, 1,197 encrypted query validation cases |
| [Probe](../.agents/skills/verify-dnsrivet-probe/SKILL.md) | probe | 41,371 ordered A/CNAME replies, 27,931 replies read by the probe, bootstrap and cache |
| [Admission](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/mod | 768 saturated dispatches, 16 storage traces and 5,440 terminal histories |
| [UDP](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/legacy | Two questions, two address families, two binding modes, shared immutable query storage and vectored payload bytes |
| [Bootstrap](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/bootstrap | 21,846 candidate lists and four reset schedules |
| [Connections](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/encrypted | 46,656 slot traces and 46,656 probe traces |
| [DoH](../.agents/skills/verify-dnsrivet-doh/SKILL.md) | upstream/encrypted/doh | 720 HTTP Age and negative-cache wire combinations |
| [DoT](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/encrypted/dot | 46,656 ID multiplexer traces + u16 wrap-around collision check |
| [DoQ](../.agents/skills/verify-dnsrivet-upstream/SKILL.md) | upstream/encrypted/doq | Loopback short-response `STOP_SENDING(0x2)` check and single-connection reuse |
| [Restore](../.agents/skills/verify-dnsrivet-restore/SKILL.md) | osdns/macos | 500 inventory and fault combinations |
