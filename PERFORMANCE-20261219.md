# DNSRivet performance and verification record

This record compares the optimization branch with its starting point. It is kept with the code so a reviewer can reproduce the numbers instead of relying on a single headline metric.

## Reproduction

- Baseline: `a2f37e8fa94d5e54bebd6549195b6dc039bde62e` (the parent of this work)
- Candidate: `8b58a90a4b6583a3fa987849f0e4079a6a46b0c6`
- Host: Apple MacBook Air M5, arm64, macOS 27.4
- Toolchain: `cargo 1.102.0 ... (huacnlee/cargo 0.103.0-3)`
- Workload: loopback DNS responder, 12,000 queries per case, five alternating process runs, one and 32 concurrent clients.

Build both binaries and run the comparison from the repository root.

```sh
cargo build --release --locked
python3 scripts/benchmark-local.py \
  --binary baseline=/path/to/baseline \
  --binary candidate=/path/to/candidate \
  --mode cached tcp-cached pipeline legacy1 legacy2 \
  --concurrency 1 32 --queries 12000 --samples 5 \
  --json comparison.json
```

The table reports the median of the five process runs. CPU is daemon CPU time per query. RSS is the resident set size observed while the load was active.

| Case | Baseline QPS | Candidate QPS | QPS change | Baseline p99 (us) | Candidate p99 (us) | Candidate CPU (us/query) | Candidate RSS (KiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cached UDP, 32 clients | 120,964 | 121,640 | +0.6% | 287.17 | 284.62 | 9.57 | 6,608 |
| Cached TCP, 32 clients | 155,925 | 162,208 | +4.0% | 226.75 | 213.04 | 7.87 | 6,912 |
| Pipelined TCP, 32 clients | 504,308 | 871,315 | +72.8% | 3,809.08 | 1,057.21 | 3.54 | 7,040 |
| Legacy UDP, 1 client | 9,335 | 10,062 | +7.8% | 142.25 | 136.92 | 38.45 | 6,592 |
| Legacy UDP, 32 clients | 12,496 | 14,853 | +18.9% | 4,001.92 | 4,110.79 | 60.67 | 6,992 |
| Two legacy upstreams, 1 client | 8,522 | 10,010 | +17.5% | 175.50 | 134.12 | 39.11 | 6,624 |
| Two legacy upstreams, 32 clients | 23,192 | 17,686 | -23.7% | 2,478.38 | 4,933.62 | 52.30 | 7,088 |

The 32-client two-upstream case has high scheduling variance on this single-threaded loopback host. It is recorded as a regression until a wider run establishes otherwise. The optimization does not claim a universal speedup or the requested 100x target.

A duplicate-wave stress case used 128 clients and 4,096 queries with five alternating runs. The baseline forwarded 4,096 upstream requests. The candidate forwarded 32 requests because duplicate fills are coalesced. Candidate median throughput was 8,383 QPS versus 7,789 QPS, CPU was 26.52 versus 54.41 us/query, and RSS was 7,312 versus 7,920 KiB. The 128x reduction is an upstream request count property of that duplicate workload, not a claim that every DNS query is 128 times faster.

Release microbenchmarks on the candidate measured cache hit metadata at 53.9 ns for a short query and 256.0 ns for a long query. A warm bootstrap hit measured 72.7 ns for 64 addresses. These are component measurements and are not end to end service latency.

## Correctness and formal checks

The final run passed 290 ordinary tests, 16 bounded production-code properties, three Z3 inductive properties with negative controls, and clippy with warnings denied. The bounded properties cover cache fill ownership and TTL aging, TCP frame boundaries and partial writes, route suffix matching, UDP transaction identity, bootstrap reset publication, candidate ordering, and macOS DNS restoration. Run the production properties with `scripts/verify-proxy-fill.sh` and the arithmetic checks with `PYTHONPATH=.git/perf-20261219/solver python3 verification/invariants.py`.

The formal checks are bounded exhaustive executions of real Rust functions. They do not prove arbitrary client counts, route-table sizes, operating-system socket behavior, encrypted transport internals, or memory safety beyond Rust compiler guarantees.
