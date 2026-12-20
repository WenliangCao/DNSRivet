# DNSRivet performance and verification record

This record keeps measured results for the optimization branch. Each table comes
from a checked-in command and reports a median over repeated process runs.

## End to end loopback comparison

The baseline binary is commit a2f37e8. The initial comparison uses 7d2fddb.
It contains the production hot-path changes, vectored UDP payloads and shared
immutable query storage. The separate truncation series uses 9db5da9. Measurements ran on an Apple MacBook Air M5, arm64,
macOS 27.4, with huacnlee/cargo 0.103.0-3. The Python responder ran on loopback.
Binary order alternated in seven process runs. Each process sent 12,000 queries.

    cargo -V | grep -F huacnlee/cargo && cargo build --release --locked
    python3 scripts/benchmark-local.py \
      --binary baseline=/path/to/baseline \
      --binary candidate=/path/to/candidate \
      --mode cached tcp-cached pipeline legacy1 legacy2 \
      --concurrency 1 32 --queries 12000 --samples 7 \
      --json comparison.json

CPU is daemon CPU time per query, including startup and shutdown amortized over
the workload. RSS is sampled just after the load, before daemon shutdown.
The [521 process observations](verification/loopback.csv) include the primary
comparison below and an earlier independent repeat. The TCP test uses batches
of up to 32 requests per persistent connection. Latency starts at the batch
write and ends with each complete answer. Calculate each column separately
within a series, mode, concurrency and binary. For example, to reproduce the
32-client pipeline results from both runs, execute

    python3 - <<'PY'
    import csv, statistics
    rows = list(csv.DictReader(open('verification/loopback.csv')))
    for series in ('repeat', 'primary'):
        for binary in ('baseline', 'candidate'):
            group = [r for r in rows if r['series'] == series and r['binary'] == binary
                     and r['mode'] == 'pipeline' and r['concurrency'] == '32']
            assert len(group) == 7
            for metric in ('qps', 'p99_us', 'cpu_us_per_query', 'rss_kib'):
                print(series, binary, metric, statistics.median(float(r[metric]) for r in group))
    PY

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

    python3 scripts/benchmark-local.py \
      --binary baseline=/path/to/baseline \
      --binary candidate=/path/to/candidate \
      --mode window cached --concurrency 1 32 128 \
      --queries 40000 --samples 5 --json window.json

| Held UDP window | Baseline QPS | Candidate QPS | Change | Baseline p99 us | Candidate p99 us |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 53,181 | 56,291 | +5.8% | 25.04 | 24.46 |
| 32 | 212,908 | 212,514 | -0.2% | 161.08 | 162.25 |
| 128 | 212,260 | 212,186 | -0.03% | 627.96 | 627.46 |

### Large cached answers sent to 512-byte UDP clients

The `truncated` mode warms the cache with a 4,031-byte answer through a 4,096-byte
EDNS query, then sends the same key with a 512-byte EDNS limit. The candidate
constructs the TC reply from the normalized question and a minimal OPT instead
of copying and scanning all 250 records. The command below produced 81 process
observations, with order alternating across nine samples.

    python3 scripts/benchmark-local.py \
      --binary candidate=/path/to/9db5da9 \
      --binary baseline=/path/to/a2f37e8 \
      --binary prior=/path/to/7d2fddb \
      --mode truncated --concurrency 1 32 128 \
      --queries 60000 --samples 9 --json truncated-all.json

| Clients | Baseline QPS | Candidate QPS | Change | Baseline p99 us | Candidate p99 us | Candidate CPU us/query |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 59,943 | 55,776 | -7.0% | 26.50 | 23.96 | 7.801 |
| 32 | 167,042 | 215,675 | +29.1% | 205.62 | 159.58 | 5.281 |
| 128 | 166,326 | 215,586 | +29.6% | 831.21 | 620.67 | 5.278 |

The single-client row is slower in this fixed-window loopback run and is retained as
measured. At 32 and 128 clients the candidate reduces p99 by 22% and 25% respectively.
CPU per query drops by about 20%. Median RSS grows by 32 and 48 KiB. The prior
candidate rows are in the CSV to isolate this change from the earlier branch.

Run the in-process benchmark on b3d7ddf and 9db5da9 with seven samples of 20,000 iterations.

    cargo -V | grep -F huacnlee/cargo && cargo test --release --locked --bin dnsrivet benchmark_cached_reply -- --ignored --nocapture --test-threads 1

For 250 records and a 512-byte UDP limit, the median changed from 99.3 to 43.6
ns without EDNS and from 1,121.8 to 45.3 ns with EDNS. Full TCP replies still copy the packet. With EDNS,
the TCP medians were 82.3 and 84.4 ns. A bounded property compares the direct path
against `wire::truncate_to` for 1,200 combinations and includes the exact-limit
boundary.

## Memory and admission measurements

Use the same two --binary arguments with each of the following argument lists.

    --mode inflight inflight2 --concurrency 128 512 --samples 5
    --mode inflight inflight2 --concurrency 128 512 --samples 5 --padding 4050
    --mode burst --concurrency 32 128 --queries 4096 --samples 5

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

A duplicate-wave stress case used 32 cold names in sequence, each requested
by 128 clients while the responder delayed each reply by 10 ms. The 4,096
queries generated 4,096 upstream requests on the baseline and 32 on the
candidate. Throughput rose from 7,624 to 8,236 QPS and daemon CPU fell from
56.824 to 26.681 µs/query. The 128× reduction applies to upstream traffic
under this specific load. Filling is best effort with a 50 ms wait bound.
An uncacheable response or a timeout can lead to independent requests.

The saturated admission microbenchmark held every attempt permit. Seven local
samples after f8b1ba2 measured the following medians. The same admission code is
in 7d2fddb. The call returns locally and sends no packet.

| Configured upstreams | Before (ns) | After (ns) | Change |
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

### Bootstrap candidate deduplication

Bootstrap answers are ordered as IPv4 first and deduplicated before dial
attempts are scheduled. The original implementation searched the compacted
prefix for every address. A release in-process benchmark now keeps that
allocation-free path for small lists and switches to a hash set after 16
distinct addresses when the input has more than 32 entries. Each row is the
median of seven passes. The benchmark clones the input for every iteration and
does not include network I/O.

    cargo -V | grep -F huacnlee/cargo && \
      cargo test --release --locked --bin dnsrivet benchmark_candidate_order \
        -- --ignored --nocapture --test-threads 1

| Input | Previous median | Candidate median | Change |
| --- | ---: | ---: | ---: |
| 128 distinct addresses | 11.06 us | 3.09 us | -72.0% |
| 1,024 distinct addresses | 585.27 us | 22.81 us | -96.1% |
| 4,096 distinct addresses | 9.52 ms | 93.12 us | -99.0% |
| 4,096 entries, 4 distinct addresses | 29.36 us | 28.97 us | -1.3% |
| 2 distinct addresses | 23.8 ns | 25.2 ns | +5.9% |

The 4,096-entry result is a helper-level result rather than an end-to-end DNS
latency claim. The long-list path allocates one bounded hash table, while the
common short-list path keeps its previous allocation behavior. The property
runner checks first-occurrence order across 21,845 small lists and an additional
48-entry list that crosses the switch point. The negative control changes the
family sort and is detected by the same production test.

### Suspended task state

The forwarding-size test also measures the compiler layout of the futures that
hold an upstream request while it is waiting. The refactor keeps bootstrap
resolution and connection setup in a boxed cold-dial future, and lets internal
UDP callers use the exchange future directly. The public query_udp entry point
keeps its two-argument API. In the debug test build, the forwarding future fell
from 1,600 to 1,416 bytes and its upstream attempt from 1,352 to 1,168 bytes.
The borrowed forwarding state fell from 2,344 to 2,160 bytes. These are task
state sizes, rather than a claim about total process RSS. The paired 128/512
in-flight RSS run was within run-to-run noise for one upstream and varied in
both directions, so no daemon RSS reduction is claimed from this change alone.

## Correctness and formal checks

The final validation run passed 291 unit tests, 7 configuration tests and 9
packaging tests. The default run skips the ignored benchmarks and a read-only
live macOS check. The verification runner passes 25 production properties.
Every property has an independent negative control. The full negative run
changes one production operation at a time in an isolated source copy and all
25 mutations fail. Four Z3 arithmetic properties also pass with satisfiable
negative controls.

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
41,371 readiness probe answer sequences, direct cached UDP truncation for 1,200
combinations, and macOS DNS restoration. The project
skills under .agents/skills/verify-dnsrivet-* state each bound and counterexample.

The checks do not prove arbitrary client counts, weak memory, every kernel packet
schedule, TLS internals, power loss, operating system updates or the clock
implementation. Z3 proves the arithmetic model and does not automatically
translate Rust. Rust's compiler and ownership rules provide the separate
memory-safety guarantee. The CLI, configuration format and listener limits are unchanged.
The release binary grew from 3,163,760 to 3,229,552 bytes on this host. The
extra 49 KiB comes from compiling Hickory's DNS parser at opt-level 3 while the
daemon and TLS code stay at the size-optimized level. This was measured because
the parser is on every encrypted response path.

## Encrypted response parsing

Hickory's DNS response parser is compiled at opt-level 3 in the release
profile. A paired benchmark uses the real TLS and HTTP/2 or HTTP/3 loopback
servers already used by the encrypted tests. Each row is the median of three
independent seven-sample runs. The short response has no stable change, while
the 48 KiB response has a repeatable improvement.

    cargo -V | grep -F huacnlee/cargo && \
      cargo test --release --locked --bin dnsrivet benchmark_doh_ \
        -- --ignored --nocapture --test-threads 1

To reproduce the size-optimized dependency baseline, add
--config 'profile.release.package.hickory-proto.opt-level="z"' after
cargo test.

| Path and response size | Hickory opt z | Hickory opt 3 | Change |
| --- | ---: | ---: | ---: |
| HTTP/2 loopback, 45 bytes | 37.23 us | 36.70 us | -1.4% |
| HTTP/3 loopback, 45 bytes | 47.05 us | 48.24 us | +2.5% |
| Parser, 48,044 bytes | 150.1 us | 108.8 us | -27.5% |
| HTTP/2 loopback, 48,060 bytes | 234.8 us | 193.2 us | -17.7% |
| HTTP/3 loopback, 48,060 bytes | 373.2 us | 332.8 us | -10.8% |

The HTTP figures include TLS and Hickory parsing on warm loopback connections.
Public resolver latency was outside this experiment. Size level s was 139.2 us for the parser and
221.3 us for HTTP/2. Speed levels 2 and 3 had the same 3,229,552-byte binary,
with similar large-packet times. Level 3 was retained for the repeated runs.
Compiling hickory-net at opt-level 3 added another 49 KiB and did not improve
the parser, so it was rejected. The raw rows are in
[verification/doh.csv](verification/doh.csv).

## Rejected experiments

Changing the entire release profile to opt-level 3, consuming the encrypted
message on the first attempt, adding a second semaphore permit, duplicating the
DNS wire decoder and changing Tokio's current-thread event interval to 8, 16 or
32 were measured. The event-interval grid was noisy and included a 26%
two-upstream throughput regression. The package-specific Hickory parser setting
is retained because its encrypted response gain was repeatable. The other
changes are not retained. The branch makes no universal 100x speed claim. It
records the actual workload-specific gains and regressions above.
