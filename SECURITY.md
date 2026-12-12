# Security notes

## Reporting

Please avoid publishing exploitable details before a fix is available. Include the affected
version, configuration, reproduction steps, and whether the listener was loopback-only or exposed
to a network.

## Dependency security

The project uses the public raw DoH, DoH3, DoT, and DoQ transports in `hickory-net 0.26.4`
and its re-exported `hickory-proto 0.26.4` wire types. It does not use a higher-level resolver
or enable local DNSSEC validation. `.cargo/audit.toml` has no advisory exceptions.
TLS uses rustls with the aws-lc-rs provider: key exchange prefers the post-quantum hybrid
X25519MLKEM768 and falls back to classical groups when a server does not support it.

The two former exceptions were removed by upgrading the affected dependencies:

- [RUSTSEC-2026-0118](https://rustsec.org/advisories/RUSTSEC-2026-0118.html): the NSEC3
  closest-encloser validator (`DnssecDnsHandle`) moved out of `hickory-proto` in 0.26.
  Its corresponding `hickory-net` issue,
  [RUSTSEC-2026-0120](https://rustsec.org/advisories/RUSTSEC-2026-0120.html), was fixed in 0.26.1.
- [RUSTSEC-2026-0119](https://rustsec.org/advisories/RUSTSEC-2026-0119.html): quadratic name
  compression in the encoder was fixed in `hickory-proto 0.26.1`.

The 0.26.4 minimum also includes subsequent parsing and denial-of-service fixes from 0.26.2
and their follow-up corrections. Keep the lockfile's TLS, HTTP, and QUIC dependencies up to date;
upgrading Hickory alone is not a substitute for auditing the full dependency graph.

## Forwarding boundaries

The patched encoder does not remove the need for input and resource limits. Before encrypted
forwarding, `safe_encrypted_query` in `src/upstream/mod.rs` requires exactly one question and
rejects answer, authority, additional records, and signatures; an optional EDNS record is allowed.
TCP and UDP queries remain capped at 4 KiB. Client requests and configured upstream attempts
each have a 512-permit global budget, with detached encrypted hedge losers deduplicated to at
most one pioneer probe per `(upstream, generation)`. System fallback, `system` split-DNS,
VPN and NAT64 discovery queries share an independent 64-permit budget so stalled primaries
cannot starve fallback.
Each client TCP connection is additionally capped at 32 concurrent in-flight queries.
DoT permits up to 512 active requests per connection. Transport-local send queues may impose
lower limits; a full queue or an HTTP status error fails the request without discarding the
connection. Client TCP connections are capped at 64 and the launchd file descriptor soft limit
is 4096. Cache responses are limited to 4096 bytes and capacity to 16384 entries.

A configured DNS response, including SERVFAIL, never triggers plaintext system fallback.
Unsupported encrypted query shapes are answered locally with NOTIMP or FORMERR. System
fallback responses and split-DNS `system` or direct `IP[:PORT]` answers are not stored in the
shared cache, and direct split-DNS targets reject self-listener loops. Legacy UDP/TCP and
bootstrap queries use cryptographically random IDs, with the client's original ID restored on
return.

Opt-in VPN and NAT64 discovery routes bind plaintext UDP and TCP queries to the selected
interface and bypass the shared cache. If a matched route is unavailable, the query fails
with SERVFAIL. Manual split rules take priority. After a successful refresh removes a VPN
suffix, queries for it can reach the default upstreams again. Use an explicit rule pointing
to a dedicated resolver for names that must stay private even when the VPN disconnects.

DNSRivet uses the wire bytes from `DnsResponse::into_buffer()`, validates responses against
the query and restores client IDs. The optional `split_negative_ttl` cap can reduce authority
SOA TTLs in split NXDOMAIN and NODATA responses before delivery. It leaves SOA.MINIMUM
and positive answers unchanged. Responses with additional TSIG or SIG(0) records bypass
both the cap and the shared cache.

## Diagnostics

`config explain` reads local routing information without sending DNS queries. `doctor` sends
an `example.com` A query to each configured upstream, including dedicated private resolvers.
Diagnostics omit endpoint URLs, TOML source lines and HTTP error bodies. Review domain
names, custom labels and network addresses before sharing logs or command output.

Run the current checks with:

```bash
cargo audit
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

A clean audit means no matching advisories in the database used for that run, not proof that the
software is free of vulnerabilities.
