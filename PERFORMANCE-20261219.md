# DNSRivet performance and verification record

This record compares the optimization branch with its starting point. It is kept with the code so a reviewer can reproduce the numbers instead of relying on a single headline metric.

## Reproduction

- Baseline: `a2f37e8fa94d5e54bebd6549195b6dc039bde62e` (the parent of this work)
- Candidate: `8038ffb`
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
| Legacy UDP, 1 client | 9,304 | 9,968 | +7.1% | 150.42 | 136.46 | 38.49 | 6,656 |
| Legacy UDP, 32 clients | 13,501 | 18,024 | +33.5% | 4,382.75 | 5,093.75 | 46.60 | 6,800 |
| Two legacy upstreams, 1 client | 8,881 | 10,387 | +17.0% | 170.92 | 132.83 | 36.16 | 6,656 |
| Two legacy upstreams, 32 clients | 17,075 | 12,044 | -29.5% | 3,403.92 | 5,105.50 | 61.87 | 6,816 |

The 32-client two-upstream case has high scheduling variance on this single-threaded loopback host. It is recorded as a regression until a wider run establishes otherwise. The optimization does not claim a universal speedup or the requested 100x target.

A duplicate-wave stress case used 128 clients and 4,096 queries with five alternating runs. The baseline forwarded 4,096 upstream requests. The candidate forwarded 32 requests because duplicate fills are coalesced. Candidate median throughput was 8,383 QPS versus 7,789 QPS, CPU was 26.52 versus 54.41 us/query, and RSS was 7,312 versus 7,920 KiB. The 128x reduction is an upstream request count property of that duplicate workload, not a claim that every DNS query is 128 times faster.

With 128 and 512 independent requests held at the local responder, candidate RSS grew 480 KiB and 1,888 KiB, versus 1,056 KiB and 4,208 KiB for the baseline. The benchmark mode is `inflight` in `scripts/benchmark-local.py` and does not count a request until its reply is released.

Release microbenchmarks on the candidate measured cache hit metadata at 53.9 ns for a short query and 256.0 ns for a long query. A warm bootstrap hit measured 72.7 ns for 64 addresses. These are component measurements and are not end to end service latency. The encrypted failover benchmark also measured 3.3 us for a normal in-memory failover and 2.1 us when the first channel was already in cooldown after the route lookup was deferred.

## Correctness and formal checks

The final run passed 290 ordinary tests, 16 bounded production-code properties, three Z3 inductive properties with negative controls, and clippy with warnings denied. The bounded properties cover cache fill ownership and TTL aging, TCP frame boundaries and partial writes, route suffix matching, UDP transaction identity, bootstrap reset publication, candidate ordering, and macOS DNS restoration. Run the production properties with `scripts/verify-proxy-fill.sh` and the arithmetic checks with `PYTHONPATH=.git/perf-20261219/solver python3 verification/invariants.py`.

The formal checks are bounded exhaustive executions of real Rust functions. They do not prove arbitrary client counts, route-table sizes, operating-system socket behavior, encrypted transport internals, or memory safety beyond Rust compiler guarantees.
