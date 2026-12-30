# DNSRivet

> Compact encrypted DNS forwarding for macOS 11 or later.

English | [中文](#中文)

DNSRivet is a small, single-process DNS daemon written in Rust. It accepts
local UDP and TCP queries, forwards them over encrypted transports, and keeps
the hot path deliberately narrow.

**Platform status: macOS only.** DNSRivet is not a cross-platform DNS client.
Its service lifecycle and system DNS integration are built specifically for
macOS and `launchd`.

One binary. One runtime thread. No telemetry or remote control plane. An optional
local Unix socket exposes aggregate counters and can flush the runtime cache.
Enable it for foreground runs with `--control-socket PATH` or
`[service].control_socket`. In foreground mode, pass that same path with
`--socket PATH` to `dnsrivet stats [--json]` and `dnsrivet cache flush`. Managed
service commands use `/Library/Application Support/DNSRivet/control.sock` by default.
Only root can open that socket, so run them with `sudo`.

## Core

- DoH, DoH3, DoT, DoQ, and conventional UDP/TCP upstreams
- Persistent multiplexed encrypted connections
- Post-quantum hybrid TLS key exchange (X25519MLKEM768) via aws-lc-rs, with classical fallback
- Ordered failover with hedging, per-upstream timeouts, and exponential reconnect backoff
- Split-DNS suffix routing to `system`, a named upstream, or a direct `IP[:PORT]` resolver (`[split_dns]` / `--split-dns`)
- Optional system DNS fallback when no configured upstream answers (`system_fallback`, on by default)
- Bootstrap resolution that bypasses the system resolver to prevent loops
- Local UDP and pipelined TCP listeners with bounded concurrency
- 4,096-entry LRU cache by default, with wire-level TTL aging
- RFC 2308 negative caching and EDNS-aware UDP truncation
- Transactional system DNS takeover and restoration
- Native `launchd` service management
- One-line CLI configuration backed by the same TOML validation path

## 0.5.0 preview

Available as a [preview build](#preview-builds). Changes since 0.4.3:

- Replace the DNS transport libraries with built-in DoH, DoH3, DoT and DoQ
  clients, and offer post-quantum hybrid TLS key exchange.
- Add `dnsrivet stats`, `cache flush`, `config explain` and `doctor`.
- React to network changes through macOS kernel events, and retry in-flight
  encrypted queries when the route changes.
- Dial IPv4 and IPv6 addresses with staggered starts, and adapt the hedge delay
  on warm upstreams.
- When no configured upstream responds, answer from cache entries for up to
  300 seconds after they expire (`serve_stale_ttl`, `0` disables this).
- Set `system_fallback = false` under `[service]` to return `SERVFAIL` when no
  upstream answers and no cached reply is usable. The default is `true`.
  Explicit `system` split rules still apply.
- Add opt-in `vpn_split_dns`, `nat64_discovery` and `split_negative_ttl`.
- Cache only replies that answer their question.
- Restore the previous configuration after a failed `restart --config` even if
  launchd refused to register the new one. Reject an invalid configuration
  before replacing the installed executable.
- Notice DNS settings that another program changes while the takeover is being
  checked. Such a change used to stay until the next change of network settings.
- Match the real parent suffix of DNS-SD names containing literal dots, including
  during VPN route changes and cache invalidation.
- Expire a cached reply with its shortest ordinary record in any section.
  Responses carrying EDNS options are used only for the current exchange.
- Deduct HTTP `Age` from DoH and DoH3 replies before answering the client.
  Return HTTP/2 flow-control credit as frames arrive so concurrent large
  replies can finish on a shared connection.
- Cache a final SERVFAIL for one second when every upstream selected for
  the query returns a complete, reusable SERVFAIL.
- Serve UDP cache hits even with all 512 forwarding slots occupied when
  the socket can send immediately. Blocked sends still need a slot.
- Require a complete matching A answer before takeover, verify DNS writes, and
  keep recovery data when a restore cannot be verified. See the
  [macOS lifecycle checks](scripts/macos-lifecycle.md).
- Track macOS network locations and services by ID in new backups. A renamed
  service keeps its original DNS settings. A replacement gets its own snapshot.

## 0.4.3 changes

- Add `[split_dns]` and `--split-dns SUFFIX=TARGET` to route matching domain
  suffixes to `system`, one configured upstream, or a direct `IP[:PORT]`
  resolver; `system` and direct answers bypass the shared cache
- Redial encrypted upstreams whose idle connection was closed by the peer,
  instead of failing every query on that channel until restart
- When the attempt budget is exhausted, answer SERVFAIL instead of falling back
  to plaintext system DNS; system fallback has its own 64-attempt budget, and
  a stalled upstream keeps at most one losing hedge probe per connection
- Give each legacy upstream address its own share of the timeout, and fail
  over to the next bootstrap server on SERVFAIL, REFUSED, or a failed address
  family
- Cap each client TCP connection at 32 in-flight queries and close it after a
  failed or timed-out write, so a partial frame is never followed by another
- Do not cache empty referrals or non-zero EDNS extended RCODEs
- Leave the watchdog's slow cadence once DNS settings are stable again; read
  every DHCPv4 and DHCPv6 DNS server, and retry briefly while DHCP completes
- Keep the takeover in place when the daemon fails during `restart`; open log
  files with `O_NOFOLLOW`
- Reject port 0, all-numeric final hostname labels, and IPv6 literals in DoH
  or DoH3 URLs (they never worked; use a hostname with `bootstrap_ip`)
- When an Intel Homebrew install already owns `/usr/local/bin/dnsrivet`, the
  PKG installer says to run `brew uninstall dnsrivet` first

Run `dnsrivet config check` before upgrading; configurations rejected by the
new validation must be fixed first. The PKG restarts a loaded service
automatically; after a Homebrew upgrade, run `sudo dnsrivet restart`.
Installations older than 0.4.2 still need the one-time `sudo dnsrivet stop`
and `sudo dnsrivet start` described in the v0.4.2 release notes. See the
[complete release notes](https://github.com/WenliangCao/DNSRivet/releases/tag/v0.4.3)
for changes, verification, and compatibility details.

0.4.2 hardened failover, network-change recovery, caching, and service
lifecycle handling; 0.4.1 added sleep recovery; 0.4.0 moved encrypted
transports to patched Hickory releases.

## Runtime profile

The release profile is optimized for size with LTO, a single codegen unit,
symbol stripping, and abort-on-panic behavior. `opt-level = "z"` also builds
aws-lc in its size-optimized mode, which slows only elliptic-curve operations
during TLS handshakes (tens to a few hundred microseconds per handshake).

| Measurement | Observed value |
| --- | ---: |
| Stripped arm64 binary | 3,095,976 bytes (2.95 MiB) |
| Stripped x86_64 binary | 3,749,464 bytes (3.58 MiB) |
| RSS after a fresh DoH3 connection | 4,864 KiB |
| RSS after 240 queries | 5,312 KiB |
| Tokio runtime threads | 1 |
| Cached UDP latency, p50 / p95 | 0.087 / 0.112 ms |
| Unique DoH3 latency, p50 / p95 | 8.72 / 9.92 ms |

Binary sizes and RSS were measured on 2026-12-11; binary sizes are before
Developer ID signing. Latency measurements were taken on Apple Silicon with macOS 27.0 using 200 cached queries and 40
unique queries against a public DoH3 endpoint. These numbers describe one
development machine and network path; they are not universal guarantees.

### Repeatable local performance checks

See the [loopback measurements](PERFORMANCE-20261219.md) for runtime comparisons,
memory usage, regressions and raw samples. The [verification guide](verification/README.md)
lists the bounded checks and their assumptions.

Compare two release binaries without changing system DNS or using public resolvers:

```bash
python3 scripts/benchmark-local.py \
  --binary before=/path/to/before/dnsrivet \
  --binary after=target/release/dnsrivet \
  --queries 30000 --samples 3 --concurrency 1 32 \
  --json target/benchmark.json
```

This measures cached UDP and one-/two-upstream legacy forwarding, alternating
binary order. Add `--mode tcp-cached` to measure persistent TCP cache hits.
Use `--mode truncated` to measure a large cached answer with a 512-byte UDP limit.
It reports p50/p95/p99, throughput, daemon CPU time per query, and RSS.
The Python load generator and OS scheduling can limit throughput; compare repeated
runs on the same machine rather than treating these as maximum-capacity results.
CPU time includes startup and shutdown, amortized over the query count.

Focused in-process checks:

```bash
cargo test --release benchmark_cache_hits -- --ignored --nocapture
cargo test --release benchmark_wire_validation -- --ignored --nocapture
cargo test --release benchmark_encrypted_dispatch -- --ignored --nocapture
```

The encrypted benchmark measures warm local dispatch, not TLS or network latency.
The cache benchmark measures repeated hits; TTL aging happens once per elapsed
whole second per entry, retaining its original expiration deadline.

## Build

Requirements: macOS 11 or later and stable Rust.

```bash
git clone https://github.com/WenliangCao/DNSRivet.git
cd DNSRivet
cargo test --all-targets --all-features
cargo build --release
./target/release/dnsrivet version
```

## Install

DNSRivet supports two alternative installation methods. Do not combine them
on the same machine.

### Signed macOS package

Download `DNSRivet-*.pkg` from the
[latest release](https://github.com/WenliangCao/DNSRivet/releases/latest) and
open it in Finder. The signed and notarized installer places the universal
Apple Silicon/Intel binary on the system, but deliberately does not choose an
upstream or take over DNS. Configure and start it explicitly:

```bash
sudo dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
```

Installing a newer PKG restarts an already running DNSRivet service while
preserving its configuration and DNS backup. If the restart or DNS probe fails
(for example while offline), installation succeeds and prints recovery commands.

### Preview builds

Preview versions such as `0.5.0-preview.3` are marked **Pre-release** on the
[releases page](https://github.com/WenliangCao/DNSRivet/releases). They are
signed and notarized like stable versions, but have had less testing. The
"latest release" link and Homebrew always stay on the stable version.

Before you return from 0.5.0 to 0.4.3, run `sudo dnsrivet stop` with the preview
version and confirm that it succeeds. Version 0.4.3 cannot restore a DNS backup
that 0.5.0 created.

### Homebrew

```bash
brew install dnsrivet/tap/dnsrivet
sudo dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
```

The tap installs the signed universal binary from the GitHub release. If Homebrew
refuses to load a non-official tap, trust it first with
`brew trust --tap dnsrivet/tap`.

After an upgrade, explicitly load the new binary into the system service:

```bash
brew upgrade dnsrivet
sudo dnsrivet restart
```

Before removing the formula, restore system DNS and remove the launchd service:

```bash
sudo dnsrivet uninstall
brew uninstall dnsrivet
```

## Run in the foreground

For a one-line test, pass the listener and one or more ordered upstreams directly:

```bash
./target/release/dnsrivet run \
  --listen 127.0.0.1:5354 \
  --upstream 'doh3=https://resolver.example/profile'
```

Each upstream uses `TYPE=ENDPOINT`; repeat `--upstream` to define failover order.
The accepted types are `doh`, `doh3`, `dot`, `doq`, and `legacy`. Add `--split-dns
SUFFIX=TARGET` (repeatable) to route matching domain suffixes to `system`, a
configured upstream name or `upstream.N`, or a direct `IP[:PORT]`:

```bash
./target/release/dnsrivet run \
  --listen 127.0.0.1:5354 \
  --upstream 'doh3=https://resolver.example/profile' \
  --split-dns 'corp.internal=10.0.0.53' \
  --split-dns 'home.arpa=system'
```

To keep the configuration as TOML, generate and validate it from the same CLI
options:

```bash
./target/release/dnsrivet config init \
  --upstream 'doh3=https://resolver.example/profile'
./target/release/dnsrivet config check --config dnsrivet.toml
./target/release/dnsrivet config explain git.corp.internal --config dnsrivet.toml
```

`config explain DOMAIN` shows the matched suffix, destination, transport, cache
eligibility and fallback policy without sending a query or printing endpoint URLs.

`config init` refuses to replace an existing file unless `--force` is present.
Generated files use mode `0600`.

Copy the example and set the listener port to `5354` when testing without root:

```bash
cp example.config.toml dnsrivet.toml
./target/release/dnsrivet run --config dnsrivet.toml
dig @127.0.0.1 -p 5354 example.com A
dig @127.0.0.1 -p 5354 +tcp example.com AAAA
```

`run` never changes system DNS settings. Without `--config`, DNSRivet checks:

1. `./dnsrivet.toml`
2. `/Library/Application Support/DNSRivet/config.toml`

## Diagnostics

`dnsrivet doctor` reads the installed configuration. Use
`dnsrivet doctor --config dnsrivet.toml` for a local file. It reports launchd
and takeover state, IPv4/IPv6 routes, system fallback candidates, listener
overlap, VPN rule conflicts and NAT64 availability. Run with `sudo` to inspect
a root-only installed configuration.

The command sends `example.com A` directly to each configured upstream in
order, including private upstreams, with a five-second maximum per probe.
A successful probe requires an A record for the queried name or the end of
its CNAME chain. Hostname bootstrap still applies. It never uses failover or changes macOS
settings. Unreadable configuration, a failed probe, or a confirmed takeover
problem yields a nonzero exit. Optional network capabilities are informational.

## Install as a macOS service

Service mode requires a loopback listener on port 53, normally
`127.0.0.1:53`. Replace the documentation-only upstream endpoints in the
example configuration before starting the service.

```bash
sudo ./target/release/dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
dnsrivet status
sudo dnsrivet restart
sudo dnsrivet stop
sudo dnsrivet uninstall
```

`start` validates the configuration and ports, installs the binary and config,
loads `io.github.wenliangcao.dnsrivet` through `launchd`, probes the local DNS
listener, then backs up and replaces DNS settings for each active network
service. The listener must return a complete `example.com A` reply with an
IN/A record for the name or the end of its CNAME chain. A matching truncated
UDP reply triggers a TCP retry to the same listener within the original probe
deadline. Both the listener probe and `doctor` reject conflicting A and CNAME
records or multiple CNAME targets for one name. A system fallback can satisfy
the listener probe. Use `doctor` to test each configured upstream directly.
Before marking takeover active, DNSRivet reads back every attempted service.
If a write, verification, or marker creation fails, it tries to restore each
attempted service, including one whose write reported an error. The watchdog
also reads back settings after correcting drift.

The first successful `start` installs a stable command at
`/usr/local/bin/dnsrivet` unless that command is already the package-manager
entry which invoked DNSRivet. It never replaces an unrelated path, and removes
the link only if DNSRivet owns it.

Installed state lives under `/Library/Application Support/DNSRivet/`. The DNS
backup is written atomically with mode `0600`; without that backup, DNSRivet
will not guess how to rewrite existing DNS settings. Service commands use the
installed configuration, explicit `--config`, or CLI options; they never import
`./dnsrivet.toml` implicitly. Logs are written to `/var/log/dnsrivet.log` with mode
`0640`. Connection messages are debug-only; dependency logs are limited to errors.
The service permits 4,096 file descriptors, at most 64 client TCP connections,
and up to 32 concurrent in-flight queries per TCP connection.

When upgrading an older installation, run `sudo dnsrivet stop` followed by
`sudo dnsrivet start` once to load the new launchd resource limits, startup
recovery environment, and version 3 DNS backup. `restart` keeps the existing
backup. Versions 1 and 2 still match services by name and check the location
name only when recorded. Avoid renaming or replacing services while using
those backups. Before downgrading, run `sudo dnsrivet stop` with the newer
binary and confirm success. Older releases cannot restore version 3 backups.

Logs are not automatically rotated. To rotate without leaving a running process
writing into a renamed file, stop the service, archive its log, then start it:

```bash
sudo dnsrivet stop
sudo mv /var/log/dnsrivet.log /var/log/dnsrivet.log.previous
sudo dnsrivet start
```

For a service startup error (invalid configuration, logger or listener failure),
the managed daemon attempts to restore the original DNS before exiting. This
cannot run if the binary is missing or blocked, or if macOS Safe Mode does not
launch it. First try `sudo dnsrivet stop`. If the binary cannot run, list services
with `networksetup -listallnetworkservices`; for a service that normally uses
DHCP DNS, restore automatic DNS with `sudo networksetup -setdnsservers "Wi-Fi" Empty`.
For static DNS, restore the known addresses from the backup instead.

New backups record the macOS network location ID and the ID of each managed
service. Stop DNSRivet before switching locations. If already switched, return
to the original location and stop there. The watchdog and restoration reject
a different location even if it has the same name. A renamed service is
restored under its current name. Reusing a name does not transfer the previous
service's DNS to its replacement. Avoid editing services during a DNS update.
`networksetup` takes names, so the ID checks before and after each write
cannot make the operation atomic with changes by other tools.

`start`, `stop`, `restart`, and `uninstall` are serialized across processes.
`stop` restores DNS and disables the job while preserving the installed binary,
configuration, and property list. Both rollback and `stop` check the ordered
DNS list or automatic setting of each remaining backed-up service. For v3
backups, this check fails if `networksetup` omits a backed-up service whose
ID still belongs to the current location. Retry `stop` once the service is
listed again. If verification fails or an untracked service still points at
DNSRivet, the backup stays in place and the job is left running. Check the
affected service, restore any untracked service's known DNS settings and
retry `stop`.
`uninstall` also removes the installed binary
and `/Library/LaunchDaemons/io.github.wenliangcao.dnsrivet.plist`. User
configuration remains intact.

Install a replacement TOML atomically with:

```bash
sudo dnsrivet restart --config dnsrivet.toml
```

If the new service fails its DNS probe or cannot verify an active system DNS
takeover, DNSRivet restores the previous config and restarts it.

Before taking over macOS DNS, DNSRivet records the current system DNS servers,
excluding loopback and its own listeners. If no configured upstream answers a
default-route query, DNSRivet first tries an eligible stale cache entry. If none
is available and system fallback is enabled, it queries the recorded servers
directly, allowing two seconds per server. These replies bypass the cache. If
no server answers, the client receives `SERVFAIL`. A configured upstream's
`SERVFAIL` counts as a DNS response and is returned if no other configured
upstream succeeds.

While the service runs, a takeover watchdog re-checks every two minutes
(immediately on daemon start) that each backed-up network service still
points exactly at the takeover address. macOS updates are known to rewrite
network preferences and silently drop the takeover; the watchdog detects
that, captures the network's current DNS as a fresh runtime fallback, and
re-applies the takeover. Original per-service DNS settings are never replaced;
new services and takeover-address history are saved before further DNS changes.
If an external tool keeps rewriting DNS, the watchdog backs off to a 30-minute
cadence and says so in the log instead of fighting it.

If macOS reports an enabled network service that was not present at startup,
the watchdog records that service's original DNS settings before pointing it
at DNSRivet. `stop` restores those settings together with the original
services. The watchdog skips subprocess checks when network preferences and the takeover
marker have not changed. A new service already using a takeover address is
skipped with a warning, allowing other services to be repaired without inventing
its original DNS settings.

A route-source check uses event-driven `AF_ROUTE` notifications with a 60-second
safety backstop. If the watcher cannot open or repeatedly fails, DNSRivet polls
IPv4 and IPv6 routes at a 1-second interval. A change or loss retires the previous
runtime resolver list and cancels outstanding system DNS retries. Until fresh
discovery succeeds, system queries fail with SERVFAIL.
Discovery retries after 1, 2, 5 and then every 30 seconds. DNSRivet checks
the selected interface. During takeover it uses the saved manual
DNS only for the same location and service. Otherwise it reads the current
service's manual DNS before trying DHCP. This read-only check excludes loopback
and never rewrites the restore snapshot. Watchdog checks also refresh from
non-loopback global resolvers when available. A managed restart falls back to the list
saved at takeover only in the same network location, for example while a VPN
owns the default route, and retries discovery. Version 3 also requires all
saved service IDs to be present before reusing that list. If those checks
fail, DNSRivet waits for live discovery. A network change that keeps the same
source address, DHCPv6-only DNS, or VPN-scoped DNS may not be detected by the DHCP
refresh; captive portal access is not guaranteed. Use `sudo dnsrivet stop` to
restore the network's resolver when necessary.

## Configuration

```toml
[service]
log_level = "info"
log_path = ""
cache_enable = true
cache_size = 4096
system_fallback = true

[listener.0]
ip = "127.0.0.1"
port = 53

[upstream.0]
name = "Primary DoH3"
type = "doh3" # doh | doh3 | dot | doq | legacy
endpoint = "https://resolver.example/dns-query"
bootstrap_ip = ""
timeout = 5000 # milliseconds; omitted = 5000
ip_stack = "both" # both | v4 | v6
```

Set `system_fallback = false` under `[service]` to disable automatic fallback
to system DNS (default `true`). If no configured upstream answers,
DNSRivet can still serve an eligible stale answer within `serve_stale_ttl`.
Otherwise it returns `SERVFAIL` without sending the query to system DNS.
Explicit `[split_dns]` rules targeting `system` still use those servers.

For foreground listeners reachable from other hosts, bind a specific interface
address instead of `0.0.0.0` or `::`; wildcard UDP listeners may reply from a
different source address on machines with multiple interfaces. Configuration
validation warns about non-loopback listeners.

An explicit `timeout = 0` removes the overall query deadline for that upstream
and disables hedging with it. It **does not disable failover**: bootstrap DNS
has its own timeouts, an encrypted connection attempt still has a five-second
cap, and multi-address legacy DNS still gives each candidate a finite budget
(five seconds divided by the remaining address count). Connection failures,
transport errors and `SERVFAIL` can still move a query to the next upstream.
A silent single-address legacy server or an established encrypted connection
may leave requests waiting indefinitely and exhaust the 512 in-flight slots.
Prefer the 5000 ms default.

Failover is hedged. Cold upstreams, and warm upstreams with fewer than four
successful RTT samples, use a 300 ms hedge delay. After four RTT samples, a warm
upstream uses an adaptive delay based on smoothed RTT and RTT variation, clamped
to 50–300 ms. If it has not answered when that delay expires, the next upstream
is queried in parallel and the first valid non-SERVFAIL answer wins.
Losing legacy attempts are cancelled; detached encrypted hedge losers are
deduplicated to at most one pioneer probe per `(upstream, generation)` so stalled
connections still back off without exhausting the budget. Configured upstream
attempts share a 512-permit budget, while system fallback and `system` split-DNS
queries use an independent 64-permit budget so stalled primaries cannot starve
fallback. Upstreams with `timeout = 0` are never raced. Hedging means a later
upstream can see a query the first one would have answered slowly, so order
upstreams you are equally willing to send queries to. Prefer `doh` before `doh3`
for steadier first queries after idle periods; DoH3 peers may close idle QUIC
connections after 30 seconds. QUIC keep-alive and 0-RTT are not enabled.

`[split_dns]` (and `--split-dns`) matches the longest suffix on DNS label
boundaries. A literal dot inside a DNS-SD instance such as `Floor 3.2` leaves
the parent domain eligible and never creates a new boundary.
Targets include `"system"` (the captured pre-takeover system DNS servers),
a configured upstream name or `"upstream.N"`, or a direct `IP[:PORT]` (default
port 53; self-listener addresses are rejected). **Upgrading:** duplicate
display names, IP-like names and `System` are still allowed without split
rules or when no rule uses the conflicting label. Older versions could silently
pick one interpretation. Now only a rule referencing a duplicate name, a name
shadowing another upstream's key, or a name colliding with `system`
(case-insensitive) or an IP target fails validation. Rename the conflicting
upstream or select an unambiguous `upstream.N`, then run `config check`
with the new binary before restarting.

Rules targeting a configured upstream share the main cache; `system` and direct `IP[:PORT]` rules bypass the
shared cache and preserve response TTLs by default. When `system` has no usable
fallback servers, it returns `SERVFAIL` without triggering normal fallback
warnings. Note: when on-demand split-tunnel tools are disconnected, `NXDOMAIN`
replies from `system` may be cached by macOS `mDNSResponder` for their SOA TTL;
flush with `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`.

Set `vpn_split_dns = true` in `[service]` to discover VPN suffixes in
`scutil --dns`. DNSRivet accepts explicit domains or scoped search suffixes
on verified numbered utun, ipsec, ppp, tun, tap and wg interfaces. It ignores
catch-alls and mDNS. Your explicit split rules always win. Otherwise the longest
VPN suffix uses only that tunnel's resolvers, without shared caching or public
fallback. The same `AF_ROUTE` notifications, with the same fallbacks, detect
tunnel links that appear or disappear. That suspends the affected routes and
refreshes the scoped DNS snapshot. A kqueue VNODE watcher also refreshes it when
`resolv.conf` changes. If that watcher cannot open or repeatedly fails, DNSRivet
polls the snapshot every 15 seconds. This option requires a readable DNS
snapshot at startup. If a refresh fails, known VPN suffixes return SERVFAIL. A suffix
still advertised without a verifiable interface stays unavailable until the
tunnel is verified or a valid snapshot withdraws that suffix. If only a
verified non-tunnel interface such as Wi-Fi still advertises the suffix,
normal routing resumes. Pin always-private names with an explicit split
rule to cover disconnected periods and discovery delays.

Set `nat64_discovery = true` in `[service]` to route the exact standard
`ipv4only.arpa` IN/AAAA discovery query to IPv6 DNS learned on the active
IPv6-only or CLAT interface. EDNS(0) options such as padding stay on that
link. Malformed or unsupported discovery requests receive a local error.
This path bypasses the cache. Explicit split rules win. Unavailable link DNS returns SERVFAIL.
It does not synthesize DNS64 answers.

Set `split_negative_ttl = 5` under `[service]` to cap NXDOMAIN and NODATA SOA
TTLs on split routes, including the first answer (0–600 seconds, opt-in).
Positive answers are unchanged. A detected default route change invalidates
split entries and cached SERVFAILs. Refreshing system DNS on the same route
keeps explicit upstream answers cached. During managed takeover, split route
changes also flush the macOS DNS cache system-wide. A same-route system DNS
refresh requests that flush only if a `system` split rule exists. Flushes are
coalesced within five seconds. Foreground mode never flushes the macOS cache.

See [`example.config.toml`](example.config.toml) for the complete annotated
example. DoH and DoH3 default to port 443; DoT and DoQ default to 853;
conventional DNS defaults to 53.

The cache accepts standard single-question recursive queries, preserves each
client's question casing, and stores responses up to 4,096 bytes. `cache_size`
is limited to 16,384 entries. Queries with EDNS options, a non-zero EDNS version,
`RD=0`, or answer/authority records bypass the cache. Unsupported encrypted
query shapes are rejected locally as described below. Cache keys include the canonical name, record
type, class, EDNS presence, and DNSSEC request bits.

The cache stores complete responses. The shortest ordinary TTL across the
answer, authority and additional sections limits reuse. A zero TTL in any of
these sections prevents caching. Positive entries last at most one day.
Negative entries also respect SOA.MINIMUM and a 600-second ceiling. Responses
with EDNS options (including Extended DNS Errors) bypass the cache. For an
empty EDNS(0) OPT, cached replies advertise the local 4,096-byte capacity
and copy the client's DO bit.

DoH and DoH3 subtract the HTTP `Age` in seconds from each record's TTL,
even when the local cache is disabled. For negative answers the SOA TTL
is first limited by SOA.MINIMUM. A 600-second record with an `Age` of 250
has 350 seconds left on the first reply. At 600 or more, its TTL is zero
and the next query goes upstream again.

With caching enabled, a final SERVFAIL can be reused for one second. All
configured upstreams on the selected route must have replied with SERVFAIL
and only the question and an optional empty OPT. Timeouts, incomplete
attempts and local errors do not qualify. A detected route change clears
these failures. After an upstream recovers, the same query may wait up to
one second for a retry.

A QUERY carrying more than one question is answered locally with a
header-only FORMERR and never forwarded (RFC 9619). Question-less queries
such as RFC 7873 cookie probes can be forwarded when only `legacy` upstreams are
configured. With encrypted upstreams configured, malformed queries receive
FORMERR and unsupported shapes (including zero questions, non-QUERY opcodes,
and non-OPT resource records/signatures) receive NOTIMP locally. Packets with
QR=1 are discarded. Every upstream and
fallback response must echo the query's question before it is returned or
cached (RFC 5452).

## Security boundary

- DNSRivet encrypts transport to compatible upstreams; it does not perform
  local DNSSEC validation.
- System fallback may use conventional unencrypted DNS, depending on the
  pre-takeover macOS configuration.
- Takeover is guarded by a periodic watchdog; between checks there is a
  window (up to the check interval) in which an externally cleared takeover
  leaves queries on the system's own DNS.
- VPN and Network Extension scoped resolvers are outside the takeover and are
  never used as fallback servers.
- Switching networks without an observed route loss or source address change
  can leave the previous system resolvers in use. After a detected change,
  system fallback stays unavailable until DNSRivet finds eligible resolvers.
- Without matching manual or automatic rules, local names (including unicast `.local` and `.lan`
  queries) are forwarded to configured upstreams and public resolvers may fail to
  resolve them. Configure `[split_dns]` to route private suffixes to `system`, a
  direct `IP[:PORT]`, or a dedicated upstream.
- The daemon runs as root for port 53 and system DNS management.
- Configuration errors omit endpoint values and TOML source. Logs redact URLs.
  Debug output can still contain domains, addresses and custom upstream names.
- Service commands modify system-wide `launchd` and network DNS state and
  therefore require `sudo`.
- The source intentionally refuses to compile for non-macOS targets.
- Dependency advisories, input constraints, and audit exceptions are documented
  in [`SECURITY.md`](SECURITY.md).

## License

MIT. See [`LICENSE`](LICENSE).

---

## 中文

> 面向 macOS 11 及后续版本的紧凑型加密 DNS 转发器。

DNSRivet 是一个以 Rust 编写的小型单进程 DNS 守护程序。它接收本机 UDP/TCP
查询，通过加密传输转发，并尽量缩短高频路径。

**平台状态：目前仅支持 macOS。** DNSRivet 不是跨平台 DNS 客户端；服务生命周期、
系统 DNS 接管和恢复均针对 macOS 与 `launchd` 实现。

单一二进制。单运行时线程。不发送遥测，也不提供远程控制接口。可选的本机 Unix socket
提供聚合计数器查询和运行时缓存清空功能。前台运行通过 `--control-socket PATH`
或 `[service].control_socket` 启用；使用 `dnsrivet stats [--json] --socket PATH`
和 `dnsrivet cache flush --socket PATH` 指向同一 socket。托管服务命令默认使用
`/Library/Application Support/DNSRivet/control.sock`。该 socket 仅 root 可访问，需加 `sudo` 运行。

## 核心能力

- 支持 DoH、DoH3、DoT、DoQ 和传统 UDP/TCP 上游
- 加密连接持久化并复用
- 通过 aws-lc-rs 使用后量子混合 TLS 密钥交换（X25519MLKEM768），服务器不支持时回落到传统算法
- 带对冲的顺序故障转移、独立超时和指数退避重连
- 按域名后缀分流到 `system`、指定上游或直连 `IP[:PORT]`（`[split_dns]` / `--split-dns`）
- 所有配置上游均未应答时，可回退到系统 DNS（`system_fallback` 默认开启）
- bootstrap 解析绕过系统 resolver，避免 DNS 自环
- UDP/TCP 本地监听、有界并发及 TCP 查询流水线
- 默认 4,096 项 LRU 缓存，直接在 DNS wire 层递减 TTL
- RFC 2308 负缓存和 EDNS 感知的 UDP 截断
- 事务式接管和恢复系统 DNS
- 原生 `launchd` 服务管理
- 一行终端参数配置，并与 TOML 共用同一套校验逻辑

## 0.5.0 预览版

可通过[预览版安装包](#安装预览版)试用。相对 0.4.3 的变化：

- 用内置的 DoH、DoH3、DoT、DoQ 客户端取代外部 DNS 传输库，并支持后量子混合 TLS 密钥交换。
- 新增 `dnsrivet stats`、`cache flush`、`config explain` 和 `doctor` 命令。
- 通过 macOS 内核事件感知网络变化，路由变化时重试在途的加密查询。
- 错开时间依次连接 IPv4 和 IPv6 地址，并对热上游自适应调整对冲延迟。
- 所有配置上游都无响应时，缓存应答过期后最多还能使用 300 秒（`serve_stale_ttl`，设为 `0` 可关闭）。
- 新增 `[service]` 下的 `system_fallback`（默认 `true`）。设为 `false` 后，所有上游均未应答且没有可用缓存时，
  直接返回 `SERVFAIL`。显式配置的 `system` 分流仍然生效。
- 新增可选配置 `vpn_split_dns`、`nat64_discovery` 和 `split_negative_ttl`。
- 只缓存确实回答了查询的应答。
- `restart --config` 失败时，即使 launchd 拒绝注册新任务，也会恢复原配置。配置无效时
  先报错，不再替换已安装的程序。
- 检查接管状态期间，如果其他程序改写了 DNS，也能发现并修复。此前这类改写会保留到
  下一次网络设置变化。
- DNS-SD 实例名中含有字面点号时，按真实父域分流，VPN 路由变化与缓存失效使用同一规则。
- 各区段中最短的普通记录 TTL 决定整包缓存寿命。带 EDNS 选项的应答仅供当前请求使用。
- DoH 和 DoH3 在首次应答前从 TTL 中扣除 HTTP `Age`。HTTP/2 按帧归还接收额度，
  避免同一连接上的多个大应答互相阻塞。
- 当前路由选中的配置上游全部返回完整、可复用的 SERVFAIL 时，缓存该失败一秒。
- 512 个转发槽位全部占用时，UDP 缓存命中仍可直接应答。需要等待发送的报文仍受额度限制。
- 接管前要求完整、匹配的 A 应答，写入 DNS 后读回核对。恢复无法确认时保留备份。
  详见 [macOS 服务验收](scripts/macos-lifecycle.md)。
- 新备份按 macOS 网络位置和服务 ID 匹配。服务改名后仍可恢复原 DNS，同名新服务单独备份。

## 0.4.3 更新

- 新增 `[split_dns]` 与 `--split-dns SUFFIX=TARGET`，按域名后缀把查询分流到
  `system`、某个配置上游或直连 `IP[:PORT]`；`system` 与直连答案不进共享缓存
- 对端关闭空闲连接后，加密上游会重新建连，不再让该通道的查询一直失败到重启
- 尝试额度耗尽时直接返回 SERVFAIL，不再回退到明文系统 DNS；系统回退使用独立的
  64 项额度，卡住的上游每条连接最多保留一个对冲探测
- legacy 上游的每个候选地址各自分配超时；bootstrap 遇到 SERVFAIL、REFUSED 或
  某个地址族查询失败时继续查询下一个服务器
- 每条客户端 TCP 连接最多 32 个在途查询；写入失败或超时后关闭连接，避免半截
  帧后再写入其他应答
- 不缓存空 referral 和非零 EDNS 扩展 RCODE
- DNS 设置恢复稳定后，看门狗会退出慢节奏；读取全部 DHCPv4 与 DHCPv6 DNS 服务器，
  DHCP 尚未完成时短暂重试
- `restart` 期间守护进程启动失败时保留接管；日志文件以 `O_NOFOLLOW` 打开
- 拒绝端口 0、最后一段全为数字的主机名，以及 DoH/DoH3 URL 中的 IPv6 字面量
  （此前本就无法工作，请改用主机名加 `bootstrap_ip`）
- Intel Homebrew 已占用 `/usr/local/bin/dnsrivet` 时，PKG 安装器会提示先执行
  `brew uninstall dnsrivet`

升级前先执行 `dnsrivet config check`，新校验拒绝的配置需要先修改。PKG 会自动重启
已加载的服务；Homebrew 升级后执行 `sudo dnsrivet restart`。从 0.4.2 之前版本升级时，
仍需按 v0.4.2 发布说明执行一次 `sudo dnsrivet stop` 再 `sudo dnsrivet start`。全部更改、
验证与兼容说明见 [完整发布说明](https://github.com/WenliangCao/DNSRivet/releases/tag/v0.4.3)。

0.4.2 加固了故障转移、换网恢复、缓存与服务生命周期处理；0.4.1 加入睡眠恢复；
0.4.0 迁移到修复后的 Hickory。

## 运行开销

release 配置启用 LTO、单 codegen unit、符号剥离和 panic abort，以控制体积。
`opt-level = "z"` 同时让 aws-lc 以体积优化模式构建，只会让 TLS 握手中的椭圆曲线运算变慢
（每次握手多几十到几百微秒）。

| 测量项 | 实测值 |
| --- | ---: |
| 剥离后的 arm64 二进制 | 3,095,976 bytes（2.95 MiB） |
| 剥离后的 x86_64 二进制 | 3,749,464 bytes（3.58 MiB） |
| 新建 DoH3 连接后的 RSS | 4,864 KiB |
| 240 次查询后的 RSS | 5,312 KiB |
| Tokio 运行时线程 | 1 |
| UDP 缓存命中延迟 p50 / p95 | 0.087 / 0.112 ms |
| 唯一 DoH3 查询延迟 p50 / p95 | 8.72 / 9.92 ms |

二进制体积和 RSS 于 2026-12-11 测量，体积为 Developer ID 签名前的数值。延迟数据来自 Apple Silicon、
macOS 27.0 开发机，测试包含 200 次缓存查询和 40 次
经公共 DoH3 端点的唯一查询。具体数值会随机器与网络路径变化。

[本地性能报告](PERFORMANCE-20261219.md) 收录了吞吐量、内存占用、性能回退和逐轮数据。
[验证指南](verification/README.md) 列出了各个子系统的检查命令、覆盖范围和假设。

## 构建与前台运行

需要 macOS 11 或更高版本以及稳定版 Rust：

```bash
cargo test --all-targets --all-features
cargo build --release
cp example.config.toml dnsrivet.toml
./target/release/dnsrivet run --config dnsrivet.toml
```

也可以完全用一行参数启动：

```bash
./target/release/dnsrivet run \
  --listen 127.0.0.1:5354 \
  --upstream 'doh3=https://resolver.example/profile'
```

每个上游使用 `TYPE=ENDPOINT` 格式；重复 `--upstream` 即可定义故障转移顺序。
可配合 `--split-dns SUFFIX=TARGET`（可重复指定）将匹配后缀路由到 `system`、
已配置上游名称或 `upstream.N`、或直连 `IP[:PORT]`：

```bash
./target/release/dnsrivet run \
  --listen 127.0.0.1:5354 \
  --upstream 'doh3=https://resolver.example/profile' \
  --split-dns 'corp.internal=10.0.0.53' \
  --split-dns 'home.arpa=system'
```
如果希望保存为文件，可以使用同一组参数生成并验证 TOML：

```bash
./target/release/dnsrivet config init \
  --upstream 'doh3=https://resolver.example/profile'
./target/release/dnsrivet config check --config dnsrivet.toml
./target/release/dnsrivet config explain git.corp.internal --config dnsrivet.toml
```

`config explain DOMAIN` 显示匹配后缀、目标、协议、缓存和回退策略，不发送查询，也不打印上游 URL。

如果目标文件已存在，`config init` 默认拒绝覆盖，只有显式加入 `--force` 才会替换；
生成文件权限为 `0600`。

非 root 调试时，请先把监听端口改成 `5354`。`run` 不修改系统 DNS。默认配置
查找顺序为 `./dnsrivet.toml`，然后是
`/Library/Application Support/DNSRivet/config.toml`。

## 安装

DNSRivet 提供两种互斥的安装方式，请不要在同一台机器上混用。

### 签名 macOS 安装包

从 [最新版本](https://github.com/WenliangCao/DNSRivet/releases/latest) 下载
`DNSRivet-*.pkg`，在 Finder 中双击安装。安装包已经签名并通过 Apple 公证，包含
同时支持 Apple Silicon 与 Intel Mac 的 Universal 2 二进制。安装器不会擅自选择
上游或接管 DNS；安装完成后显式配置并启动：

```bash
sudo dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
```

以后安装新版 PKG 时，如果 DNSRivet 已在运行，安装器会保留配置和 DNS 备份并
自动重启服务。重启或 DNS 探测失败（例如离线升级）时，安装仍成功，并提示恢复命令。

### 安装预览版

`0.5.0-preview.3` 这类预览版在 [Releases 页面](https://github.com/WenliangCao/DNSRivet/releases)
标为 **Pre-release**。预览版与正式版一样经过签名和公证，但测试时间较短。
“latest release” 链接和 Homebrew 始终指向正式版。

从 0.5.0 退回 0.4.3 前，先用预览版运行 `sudo dnsrivet stop` 并确认成功。
0.4.3 无法恢复由 0.5.0 创建的 DNS 备份。

### Homebrew

```bash
brew install dnsrivet/tap/dnsrivet
sudo dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
```

Homebrew 会安装 GitHub Release 中签名过的 Universal 2 二进制。如果 Homebrew 拒绝
加载非官方 tap，先执行 `brew trust --tap dnsrivet/tap` 信任它。

升级后需要显式让系统服务载入新版本：

```bash
brew upgrade dnsrivet
sudo dnsrivet restart
```

移除公式前，应先恢复系统 DNS 并卸载 launchd 服务：

```bash
sudo dnsrivet uninstall
brew uninstall dnsrivet
```

## 诊断

`dnsrivet doctor` 读取已安装的配置，检查 launchd、接管状态、IPv4/IPv6 路由、
系统回退候选、监听地址重叠、VPN 规则冲突和 NAT64 可用性。读取仅 root 可读的
安装配置需要 `sudo`。检查本地文件用 `dnsrivet doctor --config dnsrivet.toml`。

诊断按顺序对每个配置上游（包括内网上游）直接发送 `example.com A`，每个最多
5 秒。仅当查询域名或其 CNAME 链末端有 A 记录时，探测才算成功。
主机名仍需引导解析。不会故障转移或更改系统设置。配置不可读、探测失败或
确认接管异常时返回非零退出码。可选网络能力仅供参考。

## macOS 服务模式

服务模式要求配置中存在 loopback 的 53 端口监听器。启动服务前，请先替换示例配置中
仅用于文档展示的上游端点：

```bash
sudo ./target/release/dnsrivet start \
  --upstream 'doh3=https://resolver.example/profile'
dnsrivet status
sudo dnsrivet restart
sudo dnsrivet stop
sudo dnsrivet uninstall
```

`start` 会验证配置和端口，安装二进制与配置，加载
`io.github.wenliangcao.dnsrivet`，探测本地 DNS，再逐项备份并替换活动网络服务的
DNS。监听器必须为 `example.com A` 返回完整应答，且查询名或 CNAME 链末端有 IN/A
记录。系统回退也可能满足这一条件，可用 `doctor` 单独检查各配置上游。写入接管标记前
会逐项读回 DNS。写入、校验或创建标记失败时，会尝试回滚所有已尝试写入的服务，
包括报告写入失败的那一项。看门狗纠正 DNS 后也会读回核对。

如果 macOS 报告了启动后新出现的启用网络服务，看门狗会先记录该服务原有的 DNS，
再将它指向 DNSRivet；执行 `stop` 时会连同原有服务一起恢复。每次看门狗检查时，
DNSRivet 还会尝试从非 loopback 全局 resolver 刷新运行时回退列表。IPv4/IPv6 路由源地址
通过 AF_ROUTE 事件驱动监视，每 60 秒做一次安全检查。监视器无法启用或持续失败时，
每 1 秒轮询路由。地址变化或路由消失时，立即停用旧列表并取消在途系统 DNS 重试。
发现失败则依次间隔 1、2、5 秒重试，之后每 30 秒重试，期间无可用系统 DNS 时返回 SERVFAIL。
接管中的服务仅对同一网络位置、同一服务沿用备份中的
手动 DNS；否则先读取当前服务的手动 DNS，再尝试 DHCP。只读探测会过滤回环地址，
不改写恢复快照。托管服务重启时，仅在网络位置未变的情况下（例如 VPN 占用默认路由）
使用接管时保存的列表，并重试探测。v3 还要求所有已备份的服务 ID 仍然存在。
检查未通过时，等待实时探测成功后再启用系统回退。同源地址换网、仅 DHCPv6
或 VPN scoped DNS 不保证能刷新，强制门户也不保证可用；必要时执行
`sudo dnsrivet stop` 恢复网络原解析器。

首次成功启动后会安装稳定入口 `/usr/local/bin/dnsrivet`；如果当前命令本身由
Homebrew 等包管理器持有，则保留包管理器入口。DNSRivet 不会覆盖无关路径，卸载时
也只删除仍由自己持有的链接。

安装状态位于 `/Library/Application Support/DNSRivet/`。DNS 备份以 `0600` 权限
原子写入；没有备份时，DNSRivet 不会猜测性改写原有 DNS。服务命令只使用已安装配置、
显式 `--config` 或命令行选项，不再隐式导入当前目录的 `dnsrivet.toml`。日志位于
`/var/log/dnsrivet.log`，权限为 `0640`；连接成功日志仅在 debug 级别输出，依赖库仅
输出 error。服务文件描述符软上限为 4096，客户端 TCP 连接上限为 64，每个 TCP
连接最多 32 个并发在途查询。

旧安装升级后，执行一次 `sudo dnsrivet stop` 再 `sudo dnsrivet start`，加载新的
launchd 限制和启动恢复环境，并创建 v3 备份。`restart` 保留已有备份。v1 和 v2
仍按名称匹配服务，仅在记录了位置名称时核对位置。使用旧备份期间请避免改名或替换服务。
降级前请用新版执行 `sudo dnsrivet stop` 并确认成功，旧版本无法恢复 v3 备份。

日志不自动轮转。需要归档时，
先 stop，再把日志移动为 `/var/log/dnsrivet.log.previous`，最后 start，避免进程
继续向已改名的文件写入。

服务因配置、日志初始化或绑定失败而无法启动时，会尝试恢复原系统 DNS 后再退出。
二进制被删除、无法执行，或安全模式未加载服务时，这个恢复逻辑无法运行。优先执行
`sudo dnsrivet stop`；若程序无法执行，先用 `networksetup -listallnetworkservices`
列出服务。原本使用 DHCP DNS 的服务可用
`sudo networksetup -setdnsservers "Wi-Fi" Empty` 恢复自动 DNS；静态 DNS 则按备份
恢复原地址。

新备份记录 macOS 网络位置 ID 和每个受管服务的 ID。切换网络位置前应先执行 `stop`。
已经切换时，先回到原位置再执行 `stop`。即便位置同名，ID 不同时看门狗和恢复操作也会
拒绝写入。服务改名后按新名称恢复，复用旧名的新服务不会继承原服务的 DNS。
更新 DNS 期间请避免同时编辑网络服务。`networksetup` 按名称写入，前后两次 ID 校验
无法与其他工具的操作组成原子事务。

`start`、`stop`、`restart` 和 `uninstall` 使用跨进程锁串行执行。
`stop` 恢复 DNS 并禁用服务，保留已安装的二进制、配置和 plist。回滚与 `stop` 都会
核对仍在的已备份服务，确认自动配置或手动 DNS 地址及顺序与备份一致。若校验失败，
或未记录的服务仍指向 DNSRivet，会保留备份并让守护进程继续运行。请检查受影响的服务，
恢复未记录服务的已知 DNS 设置，再重试 `stop`。`uninstall` 还会删除已安装二进制与
`/Library/LaunchDaemons/io.github.wenliangcao.dnsrivet.plist`，用户配置仍保留。

可以在一次命令中安装新配置并重启：

```bash
sudo dnsrivet restart --config dnsrivet.toml
```

如果新服务未通过 DNS 探活，或无法验证活动的系统 DNS 接管，DNSRivet 会恢复旧配置
并重新启动。

接管 macOS DNS 前，DNSRivet 会记录当时生效的系统 DNS，过滤回环地址和自身监听地址。
对于走默认路由的查询，如果所有配置上游均未应答，DNSRivet 会先尝试使用符合条件的过期缓存。
缓存不可用且已启用系统回退时，DNSRivet 会直接查询记录的系统 DNS，每台最多等待两秒。
回退应答不进缓存。没有可用应答时返回 `SERVFAIL`。配置上游返回的 `SERVFAIL` 也算
DNS 应答，其他配置上游均未成功时会将其返回给客户端。

服务运行期间，接管看门狗每两分钟（守护进程启动时立即执行一次）核对备份内每个
网络服务是否仍严格指向接管地址。macOS 更新可能重写网络偏好、静默清除接管；
看门狗检测到后，会先把当前网络的 DNS 捕获为新的运行时回退列表，再重新接管。
原有服务的恢复 DNS 不会被替换；新服务和接管地址历史会在修改 DNS 前保存。
网络偏好及接管标记未变化时，会跳过本轮子进程检查。新服务若已经列出接管地址，
只告警并跳过该服务，其他服务仍继续修复。若有外部工具持续改写 DNS，看门狗会
退避到 30 分钟周期并在日志中说明。

## 配置与缓存

完整配置见 [`example.config.toml`](example.config.toml)。DoH/DoH3 默认端口为
443，DoT/DoQ 为 853，传统 DNS 为 53。

在 `[service]` 下设置 `system_fallback = false` 可关闭自动回退到系统 DNS 的功能
（默认为 `true`）。所有配置上游均未应答时，DNSRivet 仍可在 `serve_stale_ttl`
规定的时间内使用符合条件的过期缓存。无可用缓存时直接返回 `SERVFAIL`，查询不会
发往系统 DNS。`[split_dns]` 中显式指向 `system` 的规则仍按配置查询系统 DNS。

前台模式若需向其他主机提供 DNS，应绑定具体接口地址，避免 `0.0.0.0` 或 `::`
通配监听在多接口环境中用错误的源地址应答。配置校验会对非 loopback 监听发出警告。

`timeout` 默认 5000 毫秒。显式写 `timeout = 0` 只取消该上游每次查询的总截止时间，
并关闭涉及它的对冲，**不会禁止故障转移**。引导解析仍有独立超时，加密连接单次
建连最多等待 5 秒；传统 DNS 若解析出多个地址，每个候选仍有等待上限（5 秒除以
剩余地址数）。建连失败、传输错误或 `SERVFAIL` 仍可能触发切换。单地址传统 DNS
或已建立的加密连接如果一直不应答，查询可能无限挂起并耗尽 512 项并发额度。
建议保留默认值。

故障转移带对冲：冷上游，或 RTT 样本不足四次的热上游，使用 300 毫秒延迟。热上游
积累四次成功 RTT 样本后，延迟根据平滑 RTT 和 RTT 波动自适应，并限制在 50–300 毫秒。
延迟到期时若上游仍未应答，会并发查询下一个上游，取先到的合法且非 `SERVFAIL` 应答。
落败的 legacy 请求会取消；落败的加密对冲按
`(upstream, generation)` 去重，最多保留 1 个先锋探测继续运行至自身超时，让卡住的
连接仍能断开并退避而不占满并发额度。所有配置上游尝试共用 512 项预算，而系统
回退与 `system` 分流查询使用独立的 64 项预算，避免卡住的主上游探测饿死回退。
`timeout = 0` 的上游不参与对冲。对冲意味着后续上游可能收到首上游本可以慢速应答的查询，
因此只把同样愿意发送查询的上游排在后面。不做 keep-alive 时，建议把 `doh` 放在
`doh3` 前面，让空闲后的首个查询延迟更稳定；DoH3 对端可能在空闲 30 秒后关闭 QUIC 连接。
不启用 QUIC 0-RTT。

`[split_dns]`（及 `--split-dns`）沿 DNS 标签边界匹配最长后缀。DNS-SD 实例名
`Floor 3.2` 中的点属于标签内容，不会产生新的边界，父域仍可正常匹配。可路由到 `system`
（接管前捕获的系统 DNS）、已配置上游名称或 `upstream.N`，或直连 `IP[:PORT]`
（默认 53 端口，拒绝自环/自身监听地址）。**升级注意：** 未配置分流，或规则没有引用
冲突名称时，重名、IP 形式的名称及 `System` 仍可用。旧版可能静默选择其中一个目标；
新版只在规则实际引用重名、遮蔽其他上游表键的名称，或与 `system`（不区分大小写）、
IP 目标冲突的名称时才报错。请改名或选用无歧义的 `upstream.N`，重启前用新版程序
运行 `config check`。

指向配置上游的规则共用主缓存；
`system` 与直连 `IP[:PORT]` 规则绕过共享缓存，默认不改写应答 TTL。当 `system`
没有可用回退服务器时直接返回 `SERVFAIL`（不触发常规回退告警）。注意：当按需
分流工具断开连接时，`system` 返回的 `NXDOMAIN` 可能被 macOS `mDNSResponder`
按其 SOA TTL 缓存；可执行 `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`
刷新缓存。

在 `[service]` 中启用 `vpn_split_dns = true` 后，从 `scutil --dns` 读取已核对
接口编号的 utun、ipsec、ppp、tun、tap、wg 隧道域名或 scoped 搜索后缀，跳过
全匹配和 mDNS。手写规则优先，否则最长匹配的 VPN 后缀只走对应隧道，不共享缓存，
失败不转公共上游。启用该选项后，启动时必须能读取 DNS 快照。隧道接口增减
由同一套 `AF_ROUTE` 事件及其兜底检查发现，随即暂停相关路由并刷新快照。
`resolv.conf` 变化由 kqueue VNODE 监视器发现，同样触发刷新。该监视器无法启用或
持续失败时，每 15 秒轮询快照。
刷新失败时，已知的 VPN 后缀返回 SERVFAIL。若后缀仍在通告
但无法核实接口，继续暂停转发，直到验证通过或有效快照确认移除该后缀。
如果仅有已核实的 Wi-Fi 等非隧道接口仍在通告该后缀，则恢复正常路由。
始终需要保密的域名请设置显式分流，以覆盖断连及发现延迟。

在 `[service]` 中启用 `nat64_discovery = true` 后，IPv6-only 或 CLAT 网络中的
标准 `ipv4only.arpa` IN/AAAA 探测会绑定当前链路，直查该接口学到的 IPv6 DNS，
绕过缓存。带填充等 EDNS(0) 选项的请求仍走该链路，格式错误或不支持的探测在本地
返回错误。显式分流优先。无可用链路 DNS 时返回 SERVFAIL，不在本地合成 DNS64 答案。

可在 `[service]` 中设置 `split_negative_ttl = 5`，限制分流 NXDOMAIN 与 NODATA
应答中 SOA 的 TTL（含首次应答，0–600 秒），不改正向答案。检测到默认路由变化时，
清除分流缓存与缓存的 SERVFAIL。同一路由下更新系统 DNS 时，保留指定上游的缓存。
托管接管期间，分流路由变化还会刷新整个 macOS DNS 缓存。同一路由下更新系统 DNS
仅在有 `system` 分流规则时触发该刷新。五秒内的连续变化会合并处理，前台运行不会刷新系统缓存。

缓存仅处理标准单问题递归查询，并还原每个客户端的问题段大小写。应答超过 4096
字节不缓存，`cache_size` 最大为 16384。带 EDNS option、非零 EDNS 版本、`RD=0`
或应答/授权记录的查询绕过缓存；不支持的加密查询形态在本地拒绝。缓存键包含规范化域名、记录类型、类别、
是否使用 EDNS 和 DNSSEC 请求位。

缓存保存整份应答，寿命取应答、权威和附加区所有普通记录中最短的 TTL，任一为零就跳过
缓存。正向缓存最长一天，负缓存还受 SOA.MINIMUM 和 600 秒上限约束。带 EDNS 选项
（包括扩展 DNS 错误）的应答不缓存。对于空的 EDNS(0) OPT，缓存命中时使用本地
4096 字节接收上限和客户端的 DO 位。

即使关闭本地缓存，DoH 和 DoH3 也会从每条记录的 TTL 中扣除 HTTP `Age` 指示的秒数。
对于否定应答，先以 SOA.MINIMUM 限制 SOA 的 TTL。原始 TTL 为 600 秒、`Age` 为 250 秒时，
首次应答剩余 350 秒。`Age` 达到或超过 600 秒时，TTL 降为零，下次查询重新访问上游。

启用缓存后，只有当前路由选中的配置上游全部返回 SERVFAIL，且每份应答只含问题段
和可选的空 OPT，才会按问题缓存该失败一秒。超时、未完成的尝试和本地错误不计入。
检测到路由变化时清除这类失败。上游刚恢复时，同一问题最多要等一秒才会重试。

携带多个 question 的查询会在本地直接返回仅含报文头的 FORMERR，不会被转发
（RFC 9619）。仅配置 `legacy` 上游时，不含 question 的查询仍可转发。配置含加密
上游时，格式错误返回 FORMERR；不含 question、非 QUERY opcode、含非 OPT 记录
或签名等不支持的形态在本地返回 NOTIMP。QR=1 报文直接丢弃。所有上游与回退响应必须与请求的
question 一致，才会被返回或写入缓存（RFC 5452）。

## 安全边界

- DNSRivet 加密到兼容上游的传输，但不在本机执行 DNSSEC 验证。
- 系统 DNS 回退是否加密取决于接管前的 macOS 配置，可能使用传统明文 DNS。
- 接管由周期性看门狗守护；两次检查之间存在窗口（最长一个检查周期），期间被
  外部清除的接管会让查询走系统自身 DNS。
- VPN 与 Network Extension 的 scoped resolver 不在接管范围内，也不会被用作
  回退服务器。
- 换网时若没有观察到路由消失或源地址变化，可能沿用旧的系统解析器。检测到变化后，
  系统回退会暂停，直到发现可用的解析器。
- 未匹配到手动或自动分流规则时，`.lan` 和以单播送来的 `.local` 等局域网名字仍发往
  配置上游，公共上游可能获知这些名字却无法解析；如需本机或内网解析，可通过
  `[split_dns]` 将对应后缀路由到 `system`、直连 `IP[:PORT]` 或专用上游。
- 守护进程仍以 root 运行，以绑定 53 端口并管理系统 DNS。
- 配置错误不会回显上游端点或 TOML 原文。日志会隐藏 URL。debug 日志仍可能包含域名、IP 和自定义上游名称。
- 服务命令修改系统级 `launchd` 和网络 DNS，因此需要 `sudo`。
- 源码会主动拒绝在非 macOS 目标上编译。
- 依赖公告、输入约束和审计例外见 [`SECURITY.md`](SECURITY.md)。

## 许可证

MIT，见 [`LICENSE`](LICENSE)。
