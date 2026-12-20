# DNSRivet performance and verification record

This record keeps measured results for the optimization branch. Each table comes
from a checked-in command and reports a median over repeated process runs.

## End to end loopback comparison

The baseline binary is commit a2f37e8. The runtime candidate is commit 7d2fddb.
It contains the production hot-path changes, vectored UDP payloads and shared
immutable query storage. The benchmark tooling is in later commits and does not
change the release binary. Measurements ran on an Apple MacBook Air M5, arm64,
macOS 27.4, with huacnlee/cargo 0.103.0-3. The Python responder ran on loopback.
Binary order alternated in seven process runs. Each process sent 12,000 queries.

    cargo build --release --locked
    python3 scripts/benchmark-local.py \\
      --binary baseline=/path/to/baseline \\
      --binary candidate=/path/to/candidate \\
      --mode cached tcp-cached pipeline legacy1 legacy2 \\
      --concurrency 1 32 --queries 12000 --samples 7 \\
      --json comparison.json

CPU is daemon CPU time per query, including startup and shutdown amortized over
the workload. RSS is resident memory during the load. Values below are the
medians from .git/perf-20261219/final-comparison.json.

| Case | Baseline QPS | Candidate QPS | Change | Baseline p99 us | Candidate p99 us | Candidate CPU us/query | Candidate RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cached UDP, 1 client | 25,255 | 25,556 | +1.2% | 44.79 | 44.62 | 12.177 | 6,720 |
| Cached UDP, 32 clients | 120,778 | 121,280 | +0.4% | 288.17 | 285.21 | 9.625 | 6,720 |
| Cached TCP, 1 client | 28,530 | 29,701 | +4.1% | 41.96 | 41.25 | 11.769 | 6,656 |
| Cached TCP, 32 clients | 155,670 | 161,803 | +3.9% | 227.46 | 213.38 | 7.853 | 6,896 |
| Pipelined TCP, 1 client | 248,057 | 504,465 | +103.4% | 133.00 | 71.83 | 3.554 | 6,704 |
| Pipelined TCP, 32 clients | 505,917 | 858,510 | +69.7% | 3,923.42 | 1,099.54 | 3.545 | 7,024 |
| Legacy UDP, 1 client | 9,304 | 9,969 | +7.1% | 144.46 | 141.17 | 38.298 | 6,608 |
| Legacy UDP, 32 clients | 13,862 | 16,726 | +20.7% | 4,248.96 | 4,458.42 | 55.357 | 6,720 |
| Two legacy upstreams, 1 client | 9,160 | 9,882 | +7.9% | 138.33 | 134.75 | 38.883 | 6,688 |
| Two legacy upstreams, 32 clients | 17,811 | 17,911 | +0.6% | 4,701.92 | 3,465.62 | 53.503 | 6,816 |

The legacy 32-client rows have high scheduler variance. Their p99 and throughput
move between runs because each query creates a real upstream socket. The table
keeps the complete seven-run sample and does not select a favorable run. The
largest stable end to end gain is the pipelined TCP workload, where one writer
owns ordering and batches already buffered cache hits.

A closed-loop UDP sender removes the asyncio task and timer cost from the client
load generator. It is useful for separating daemon work from client scheduling.
The command is

    python3 scripts/benchmark-local.py \\
      --binary baseline=/path/to/baseline \\
      --binary candidate=/path/to/candidate \\
      --mode window --concurrency 1 32 128 \\
      --queries 40000 --samples 5 --json window.json

| Held UDP window | Baseline QPS | Candidate QPS | Change | Baseline p99 us | Candidate p99 us |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 53,181 | 56,291 | +5.8% | 25.04 | 24.46 |
| 32 | 212,908 | 212,514 | -0.2% | 161.08 | 162.25 |
| 128 | 212,260 | 212,186 | -0.0% | 627.96 | 627.46 |

## Memory and admission measurements

The inflight mode holds exactly N independent requests at one upstream
responder. inflight2 configures two eligible legacy upstream entries. Five
runs per row gave these RSS growth medians.

| Mode | Held requests | Baseline growth KiB | Candidate growth KiB | Reduction |
| --- | ---: | ---: | ---: | ---: |
| inflight | 128 | 1,056 | 416 | 60.6% |
| inflight | 512 | 4,288 | 1,616 | 62.3% |
| inflight2 | 128 | 1,312 | 688 | 47.6% |
| inflight2 | 512 | 5,264 | 2,640 | 49.8% |

The same cases with a 4,050-byte EDNS Padding option exercise 4,096-byte DNS
queries.

| Mode | Held requests | Baseline growth KiB | Candidate growth KiB | Reduction |
| --- | ---: | ---: | ---: | ---: |
| inflight | 128 | 2,032 | 944 | 53.5% |
| inflight | 512 | 8,288 | 3,632 | 56.2% |
| inflight2 | 128 | 2,832 | 1,200 | 57.6% |
| inflight2 | 512 | 11,344 | 4,640 | 59.1% |

The benchmark generates and validates the padding option. It does not imply
that normal production queries allocate 4,096 bytes.

The UDP change randomizes only a two-byte transaction ID and sends it with the
original payload through two UDP iovecs. A pending query no longer retains a
full cloned datagram solely for retransmission. The response matcher and retry
use the same two-byte ID and original question bytes. The detached upstream
attempts now hold a shared Bytes handle, so parallel legacy and encrypted
attempts do not duplicate the immutable wire payload. The existing UDP property
checks IPv4, IPv6, scoped and unscoped sockets, reply order, every padded length
from the EDNS fixture through 4,096 bytes, and all payload bytes.

A duplicate-wave stress case used 128 clients and 4,096 cold names. The baseline
sent 4,096 upstream requests. The candidate sent 32 because one bounded fill
owner serves each duplicate wave. This is an upstream request-count property. It
is not a claim that every DNS query is 128 times faster.

The saturated admission microbenchmark held every attempt permit. Seven local
samples after f8b1ba2 measured the following medians. The same admission code is
in 7d2fddb. The call returns locally and sends no packet.

| Configured upstreams | Before | After | Change |
| ---: | ---: | ---: | ---: |
| 1 | 11.3 | 5.1 | -54.9% |
| 2 | 90.1 | 4.8 | -94.7% |
| 32 | 96.1 | 4.9 | -94.9% |
| 512 | 225.8 | 5.5 | -97.6% |

The improvement moves the permit check before request ownership and parses an
encrypted query only when a local error must be returned. The 1-upstream path
still executes its normal attempt when capacity exists.

The route source probe uses UDP connect without a send. Median time fell from
20.7 to 12.4 us for IPv4 and from 50.2 to 28.4 us for IPv6. The encrypted
cooldown fallback fell from 24.7 to 2.1 us by avoiding route probing while a
channel is already cooling down. Component values do not represent public DNS
latency.

## Correctness and formal checks

The complete Rust run passes 289 ordinary main tests, 13 ignored benchmarks,
7 packaging tests and 9 private integration tests. The verification runner
passes 23 production properties. Every property has an independent negative
control. The full negative run changes one production operation at a time in an
isolated source copy and all 23 mutations fail. Three Z3 arithmetic properties
also pass with satisfiable negative controls.

Run the checks from the repository root.

    scripts/verify-proxy-fill.sh
    scripts/verify-proxy-fill.sh --negative
    python3 verification/invariants.py

The properties execute production Rust functions over bounded state spaces.
They cover cache fill ownership and expiry, route-dependent eviction, TCP frame
boundaries and partial writes, DNS key and suffix boundaries, UDP transaction
identity, shared immutable query storage and every tested vectored payload
length, bootstrap ordering and reset publication, encrypted connection
generations and cooldown route checks, saturated mixed transport admission,
41,371 readiness probe answer sequences and macOS DNS restoration. The project
skills under .agents/skills/verify-dnsrivet-* state each bound and counterexample.

The checks do not prove arbitrary client counts, weak memory, every kernel packet
schedule, TLS internals, power loss, operating system updates or the clock
implementation. Z3 proves the arithmetic model and does not automatically
translate Rust. Rust's compiler and ownership rules provide the separate
memory-safety guarantee. The network protocol behavior and wire format remain
unchanged, but this branch does not expose a separate library crate for external
Rust API compatibility.

## Rejected experiments

Changing the release profile to opt-level 3, consuming the encrypted message on
the first attempt, adding a second semaphore permit, duplicating the DNS wire
decoder and changing Tokio's current-thread event interval to 8, 16 or 32 were
measured. The event-interval grid was noisy and included a 26% two-upstream
throughput regression. Those changes are not retained. The branch makes no
universal 100x speed claim. It records the actual workload-specific gains and
regressions above.
