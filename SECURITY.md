# Security notes

## Reporting

Please avoid publishing exploitable details before a fix is available. Include the affected
version, configuration, reproduction steps, and whether the listener was loopback-only or exposed
to a network.

## Transport and dependency security

DNSRivet implements its own `#![forbid(unsafe_code)]` wire-level DNS framing and validation
(`src/wire.rs`) together with direct encrypted clients (`src/upstream/encrypted/{doh,dot,doq}.rs`)
for DoH (RFC 8484 over HTTP/2), DoH3 (RFC 8484 over HTTP/3), DoT (RFC 7858), and DoQ (RFC 9250).
It does not run a recursive resolver or perform local DNSSEC validation.

The encrypted clients sit directly on `h2`, `h3`, `h3-quinn`, `quinn`, `tokio-rustls`, `rustls`,
`webpki-roots`, and `aws-lc-rs`. TLS uses `rustls` with the `aws-lc-rs` provider: key exchange
prefers the post-quantum hybrid `X25519MLKEM768` and falls back to classical groups when a server
does not support it. `.cargo/audit.toml` has no advisory exceptions.

Because DNSRivet owns the encrypted framing, response-bound checks, DoT transaction-ID
multiplexing, and wire validation directly, security audits must cover both `src/wire.rs` and
`src/upstream/encrypted/` in addition to keeping the lockfile's TLS, HTTP/2, HTTP/3, and QUIC
dependencies up to date.

## Forwarding boundaries

Before encrypted forwarding, `wire::validate_encrypted_query` (called from `src/upstream/mod.rs`)
requires a standard query (`QR = 0`, `OPCODE = 0`) with exactly one question and rejects answer,
authority, non-OPT additional records, malformed EDNS option TLVs, trailing bytes, and signatures;
a single optional EDNS OPT record is allowed.

TCP and UDP client queries are capped at 4 KiB (`4096` bytes). Encrypted responses are capped at
65,535 bytes on the wire (enforced for DoH both via `Content-Length` and incremental body reads,
and by 16-bit length framing for DoT and DoQ); DoH returns HTTP/2 flow-control credit incrementally
as frames arrive.

Client requests and configured upstream attempts each have a 512-permit global budget, with
detached encrypted hedge losers deduplicated to at most one pioneer probe per
`(upstream, generation)`. System fallback, `system` split-DNS, VPN, and NAT64 discovery queries
share an independent 64-permit budget so stalled primaries cannot starve fallback.

Each client TCP connection is additionally capped at 32 concurrent in-flight queries, and global
permits are held until batched replies finish writing. DoT permits up to 512 active requests per
connection. Per-request HTTP status errors, HTTP/2 or HTTP/3 stream resets, and DoQ stream errors
fail only the affected request without tearing down the shared connection. Client TCP connections
are capped at 64 and the launchd file descriptor soft limit is 4096. Cache responses are limited to
4096 bytes and capacity to 16384 entries; both the cache (`ArenaLru`) and split-DNS index
(`SuffixTable`) use `std::collections::hash_map::RandomState` (SipHash) for HashDoS resistance.

A configured DNS response, including SERVFAIL, never triggers plaintext system fallback.
Unsupported encrypted query shapes are answered locally with NOTIMP or FORMERR. System fallback
responses and split-DNS `system` or direct `IP[:PORT]` answers are not stored in the shared cache,
and direct split-DNS targets reject self-listener loops. Outage-driven system fallback responses also
cap non-OPT RR header TTLs at 5 seconds (preserving `SOA.MINIMUM` and leaving responses with
additional `TSIG` or `SIG(0)` records untouched) and trigger an OS DNS cache flush when configured
upstreams recover. Legacy UDP/TCP and bootstrap queries use
per-query ephemeral UDP sockets and CSPRNG-generated transaction IDs (RFC 5452), with the client's
original ID restored on return.

Opt-in VPN and NAT64 discovery routes bind plaintext UDP and TCP queries to the selected interface
and bypass the shared cache. If a matched route is unavailable, the query fails with SERVFAIL.
Manual split rules take priority. After a successful refresh removes a VPN suffix, queries for it
can reach the default upstreams again. Use an explicit rule pointing to a dedicated resolver for
names that must stay private even when the VPN disconnects.

DNSRivet validates encrypted responses on the wire against the original query (QR bit, opcode, and
question section), restores the client's original transaction ID, and applies HTTP `Age` (RFC 8484
§5.1 / RFC 9111) before caching. The optional `split_negative_ttl` cap can reduce authority SOA
TTLs in split NXDOMAIN and NODATA responses before delivery; it leaves `SOA.MINIMUM` and positive
answers unchanged. Responses with additional TSIG or SIG(0) records bypass both the cap and the
shared cache.

## Diagnostics

`config explain` reads local routing information without sending DNS queries. `doctor` sends an
`example.com` A query to each configured upstream, including dedicated private resolvers.

Encrypted transport failures map errors into fixed static categories (`&'static str`) or numeric
HTTP status codes (`HTTP <code>`) by construction, so peer-supplied TLS certificate names, HTTP
response bodies, response headers, QUIC close reasons, and endpoint URLs cannot enter
`failure_summary()` or warning logs. Diagnostics also omit TOML source lines. Review domain names,
custom labels, and network addresses before sharing logs or command output.

Run the current local checks with:

```bash
cargo audit
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

A clean audit means no matching advisories in the database used for that run, not proof that the
software is free of vulnerabilities.
