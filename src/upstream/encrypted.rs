//! DoH / DoH3 / DoT / DoQ upstream channels.
//!
//! Each upstream keeps one lazily-connected multiplexed transport handle in a
//! generation-tracked slot; queries clone the cheap handle and forward raw DNS
//! wire bytes without parsing or re-encoding. Failure handling follows a fixed
//! event table:
//!
//! - send failure on a REUSED connection: invalidate that generation, no
//!   backoff, redial once while budget remains (QUIC's default 30s idle
//!   timeout kills idle connections constantly; the first query after an
//!   idle gap should stay on this upstream instead of failing over);
//! - the redial's connect failure: backoff via the connect path only;
//! - send failure after a redial, or on a freshly dialed connection:
//!   invalidate + backoff;
//! - deadline expiry without another answer since send: invalidate + backoff (a wedged-but-accepting
//!   upstream must not tax every query with its full timeout);
//! - errors from a superseded generation: no state change; retry once on
//!   the successor while budget remains if the failed lease was reused;
//! - host slept since the last query: drop the connection before sending,
//!   no backoff, and re-resolve the bootstrap address (the peer has likely
//!   forgotten it, and a black-holed send would burn the whole deadline and
//!   push the query to the plaintext system fallback);
//! - route source for the peer changed (network switch, VPN up/down): drop
//!   the connection before sending, no backoff;
//! - deadline expiry after sleep or a route change under that lease: no
//!   backoff, one retry on a fresh connection with a short extra budget.

mod doh;
mod doq;
mod dot;

use crate::config::{IpStack, Proto, Upstream};
use crate::upstream::bootstrap::Bootstrap;
use bytes::Bytes;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKOFF_SHIFT: u32 = 5; // 2^5 = 32s cap
/// A redial is only worth it while at least this much budget remains.
const MIN_REDIAL_BUDGET: Duration = Duration::from_millis(250);
/// Sleep longer than this renews connections before the next query.
const RENEW_AFTER_SLEEP: Duration = Duration::from_secs(5);
/// Route lookups cost a few syscalls; at most one per channel per interval.
const ROUTE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Extra time a query gets when the network moved under its connection.
const STALE_RETRY_BUDGET: Duration = Duration::from_secs(2);
/// RFC 8305 Happy Eyeballs stagger between candidate IP dials.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(200);
/// Upper bound on concurrent handshakes during Happy Eyeballs dialing.
/// Must cover typical dual-stack resolver RRsets (4–6 A+AAAA records) so
/// multiple blackholed addresses cannot starve later healthy candidates.
const MAX_CONCURRENT_DIALS: usize = 8;
/// Conservative idle windows below common peer/NAT timeouts: connections idle
/// longer than this may need a redial/handshake and stay on the full 300ms
/// hedge delay instead of shrinking to EWMA-based adaptive hedging.
const QUIC_WARM_IDLE: Duration = Duration::from_secs(20);
const TCP_WARM_IDLE: Duration = Duration::from_secs(50);

/// The aws-lc-rs rustls provider. Its default key exchange prefers the
/// post-quantum hybrid X25519MLKEM768 and falls back to classical groups.
pub(crate) fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// rustls config shared by every encrypted upstream: aws-lc-rs provider,
/// webpki (Mozilla) trust anchors, session resumption on by default.
/// Each transport fills in its own ALPN on a clone.
pub fn base_tls_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Paired clock readings. `Instant` stops while macOS sleeps (it reads
/// CLOCK_UPTIME_RAW) and the wall clock does not, so their drift between two
/// stamps is the time the host spent asleep. A forward wall-clock step reads
/// as sleep too; that only costs one early redial.
#[derive(Clone, Copy)]
struct Stamp {
    mono: Instant,
    wall: SystemTime,
}

impl Stamp {
    fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn slept_since(self, earlier: Stamp) -> Duration {
        let wall = self.wall.duration_since(earlier.wall).unwrap_or_default();
        wall.saturating_sub(self.mono.saturating_duration_since(earlier.mono))
    }
}

/// The kernel's source address for `peer`. `connect` on a UDP socket only
/// consults the routing table; nothing is sent. None means no route now.
pub(crate) fn route_source(peer: SocketAddr) -> Option<IpAddr> {
    let socket = super::udp_socket(peer).ok()?;
    socket.connect(&peer.into()).ok()?;
    Some(socket.local_addr().ok()?.as_socket()?.ip())
}

/// Where a connection was dialed to, and from which route-selected source.
#[derive(Clone, Copy)]
struct RoutePath {
    peer: SocketAddr,
    source: Option<IpAddr>,
    checked: Instant,
}

pub(super) struct AliveGuard(pub(super) Arc<AtomicBool>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

const NO_PIONEER: u64 = u64::MAX;

/// Deduplicates detached hedge-loser probes so at most one losing query per
/// channel generation stays alive to detect a dead connection and trigger backoff.
/// `slot` holds the claimed generation or `NO_PIONEER` when unclaimed; `SeqCst`
/// gives a single total order across lock-free release-and-reclaim transitions.
struct Pioneer<'a> {
    slot: &'a AtomicU64,
    flag: Option<&'a AtomicBool>,
    claimed: u64,
}

impl Pioneer<'_> {
    fn claim(&mut self, generation: u64) {
        let Some(flag) = self.flag else {
            return;
        };
        if self.claimed == generation {
            return;
        }
        if self.claimed != NO_PIONEER {
            let _ = self.slot.compare_exchange(
                self.claimed,
                NO_PIONEER,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        let won = generation != NO_PIONEER
            && self
                .slot
                .compare_exchange(NO_PIONEER, generation, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
        flag.store(won, Ordering::Release);
        self.claimed = if won { generation } else { NO_PIONEER };
    }
}

impl Drop for Pioneer<'_> {
    fn drop(&mut self) {
        self.claim(NO_PIONEER);
    }
}

/// Cheaply cloneable handle to an active multiplexed encrypted transport.
#[derive(Clone)]
enum Connection {
    Doh(doh::H2Client),
    Doh3(doh::H3Client),
    Dot(dot::DotClient),
    Doq(doq::DoqClient),
    #[cfg(test)]
    Mock(tests::MockClient),
}

impl Connection {
    async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
        match self {
            // Keep HTTP/2, HTTP/3, and QUIC stream futures out of every
            // forwarding task's inline state machine.
            Connection::Doh(client) => Box::pin(client.send(query)).await,
            Connection::Doh3(client) => Box::pin(client.send(query)).await,
            Connection::Dot(client) => client.send(query).await,
            Connection::Doq(client) => Box::pin(client.send(query)).await,
            #[cfg(test)]
            Connection::Mock(client) => client.send(query).await,
        }
    }
}

/// Generation-tracked connection slot. Generic over the handle type so the
/// invalidation rules are unit-testable without real connections.
struct Slot<E> {
    exchange: Option<E>,
    alive: Arc<AtomicBool>,
    generation: u64,
    connect_failures: u32,
    cooldown_until: Option<Instant>,
    /// When the slot was last leased or stored, for sleep detection.
    last_used: Option<Stamp>,
    path: Option<RoutePath>,
    last_answer: Option<Instant>,
    /// Most recent IP that completed a handshake on this network; prioritized
    /// first on post-idle/post-sleep reconnects and cleared on route change.
    last_good_ip: Option<IpAddr>,
}

impl<E> Default for Slot<E> {
    fn default() -> Self {
        Self {
            exchange: None,
            alive: Arc::new(AtomicBool::new(false)),
            generation: 0,
            connect_failures: 0,
            cooldown_until: None,
            last_used: None,
            path: None,
            last_answer: None,
            last_good_ip: None,
        }
    }
}

impl<E: Clone> Slot<E> {
    fn lease(&mut self) -> Option<(E, u64)> {
        if !self.alive.load(Ordering::Acquire) {
            self.exchange = None;
        }
        self.exchange
            .clone()
            .map(|exchange| (exchange, self.generation))
    }

    fn store(&mut self, exchange: E, alive: Arc<AtomicBool>) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.exchange = Some(exchange);
        self.alive = alive;
        self.connect_failures = 0;
        self.cooldown_until = None;
        self.last_used = Some(Stamp::now());
        self.path = None;
        self.last_answer = None;
        self.generation
    }

    fn record_path(&mut self, peer: SocketAddr, source: Option<IpAddr>) {
        self.path = Some(RoutePath {
            peer,
            source,
            checked: Instant::now(),
        });
    }

    /// Drop the connection if the host slept since the slot was last used,
    /// returning how long it slept. No backoff: the connection did not fail.
    fn drop_if_slept(&mut self, now: Stamp) -> Option<Duration> {
        let slept = now.slept_since(self.last_used.replace(now)?);
        if slept <= RENEW_AFTER_SLEEP || (self.exchange.is_none() && self.cooldown_until.is_none())
        {
            return None;
        }
        self.exchange = None;
        self.path = None;
        self.connect_failures = 0;
        self.cooldown_until = None;
        Some(slept)
    }

    /// The peer to look up when this connection's route check is due.
    fn route_check_due(&mut self, now: Instant) -> Option<SocketAddr> {
        let path = self.path.as_mut()?;
        if now.saturating_duration_since(path.checked) < ROUTE_CHECK_INTERVAL {
            return None;
        }
        path.checked = now;
        Some(path.peer)
    }

    /// Drop the connection if its route source changed, returning the old
    /// and new source. No route says nothing: the same source may return.
    fn drop_if_moved(&mut self, current: Option<IpAddr>) -> Option<(Option<IpAddr>, IpAddr)> {
        let (from, to) = (self.path?.source, current?);
        if from == Some(to) {
            return None;
        }
        self.exchange = None;
        self.path = None;
        self.last_good_ip = None;
        self.connect_failures = 0;
        self.cooldown_until = None;
        Some((from, to))
    }

    /// Clear the slot only if `generation` is still the current one; a
    /// failure from a superseded lease must never tear down its successor.
    fn invalidate(&mut self, generation: u64) -> bool {
        if self.generation == generation && self.exchange.is_some() {
            self.exchange = None;
            if let Some(path) = self.path {
                self.record_path(path.peer, route_source(path.peer));
            }
            true
        } else {
            false
        }
    }

    fn fail(&mut self, generation: u64, backoff: bool) {
        if self.invalidate(generation) && backoff {
            self.backoff();
        }
    }

    fn backoff(&mut self) -> Duration {
        self.connect_failures = self.connect_failures.saturating_add(1);
        let backoff = Duration::from_secs(1 << self.connect_failures.min(MAX_BACKOFF_SHIFT));
        self.cooldown_until = Some(Instant::now() + backoff);
        backoff
    }
}

struct Lease {
    exchange: Connection,
    generation: u64,
    reused: bool,
    path: Option<RoutePath>,
    taken: Stamp,
}

impl Lease {
    /// Whether the host slept or the route moved since this lease was taken,
    /// so a deadline expiry says nothing about the upstream itself.
    fn went_stale(&self) -> bool {
        Stamp::now().slept_since(self.taken) > RENEW_AFTER_SLEEP
            || self.path.is_some_and(|path| {
                route_source(path.peer).is_some_and(|to| Some(to) != path.source)
            })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RequestError {
    Static(&'static str),
    HttpStatus(u16),
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static(msg) => f.write_str(msg),
            Self::HttpStatus(code) => write!(f, "HTTP {code}"),
        }
    }
}

#[derive(Debug)]
pub(super) enum SendFailure {
    Deadline,
    RouteChanged,
    Transport(&'static str),
    Request(RequestError),
}

/// Map TCP connect I/O errors to a fixed category without peer or local details.
pub(super) fn classify_tcp_connect_error(err: &std::io::Error) -> &'static str {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::ConnectionRefused => "connection refused",
        ErrorKind::ConnectionReset
        | ErrorKind::BrokenPipe
        | ErrorKind::ConnectionAborted
        | ErrorKind::UnexpectedEof => "connection closed",
        ErrorKind::TimedOut => "connect timeout",
        ErrorKind::AddrNotAvailable
        | ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable => "network unreachable",
        _ => "tcp connect failed",
    }
}

/// Map TLS handshake I/O errors to a fixed category so peer-supplied TLS
/// names or certificate details can never enter logs or diagnostics.
pub(super) fn classify_tls_io_error(err: &std::io::Error) -> &'static str {
    if let Some(tls_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return classify_rustls_error(tls_err);
    }
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::BrokenPipe
        | ErrorKind::ConnectionAborted => "tls handshake closed",
        ErrorKind::TimedOut => "tls handshake timeout",
        _ => "tls handshake failed",
    }
}

fn classify_rustls_error(err: &rustls::Error) -> &'static str {
    match err {
        rustls::Error::InvalidCertificate(_) => "certificate rejected",
        rustls::Error::NoApplicationProtocol => "tls alpn mismatch",
        rustls::Error::AlertReceived(_) => "tls alert received",
        _ => "tls handshake failed",
    }
}

/// Map QUIC connection errors to a fixed category without retaining
/// peer-supplied close reasons or certificate details from `TransportError`.
pub(super) fn classify_quic_error(err: &quinn::ConnectionError) -> &'static str {
    match err {
        quinn::ConnectionError::TimedOut => "quic handshake timeout",
        quinn::ConnectionError::VersionMismatch => "quic version mismatch",
        quinn::ConnectionError::Reset => "quic connection reset",
        quinn::ConnectionError::LocallyClosed
        | quinn::ConnectionError::ConnectionClosed(_)
        | quinn::ConnectionError::ApplicationClosed(_) => "connection closed",
        quinn::ConnectionError::TransportError(te) => {
            let code = u64::from(te.code);
            if (0x0100..=0x01ff).contains(&code) {
                // RFC 9001 §4.8: CRYPTO_ERROR = 0x0100 + TLS AlertDescription.
                match code - 0x0100 {
                    // bad_certificate(42)..=certificate_unknown(46), unknown_ca(48)
                    42..=46 | 48 => "certificate rejected",
                    // no_application_protocol(120)
                    120 => "tls alpn mismatch",
                    _ => "tls handshake failed",
                }
            } else {
                "quic transport error"
            }
        }
        quinn::ConnectionError::CidsExhausted => "quic connection failed",
    }
}

pub struct Channel {
    up: Upstream,
    tls: Arc<rustls::ClientConfig>,
    bootstrap: Arc<Bootstrap>,
    /// Our own listener addresses — refuse to dial ourselves.
    deny: Arc<Vec<SocketAddr>>,
    state: std::sync::Mutex<Slot<Connection>>,
    dial_lock: Mutex<()>,
    probing_gen: AtomicU64,
    route_epoch: tokio::sync::watch::Receiver<u64>,
}

impl Channel {
    pub fn new(
        up: Upstream,
        tls: Arc<rustls::ClientConfig>,
        bootstrap: Arc<Bootstrap>,
        deny: Arc<Vec<SocketAddr>>,
        route_epoch: tokio::sync::watch::Receiver<u64>,
    ) -> Self {
        Self {
            up,
            tls,
            bootstrap,
            deny,
            state: std::sync::Mutex::new(Slot::default()),
            dial_lock: Mutex::new(()),
            probing_gen: AtomicU64::new(NO_PIONEER),
            route_epoch,
        }
    }

    #[cfg(test)]
    pub async fn query(
        &self,
        query: &Bytes,
        deadline: Option<Instant>,
        pioneer: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, String> {
        self.query_timed(query, deadline, pioneer)
            .await
            .map(|(bytes, _)| bytes)
    }

    /// Send one validated wire query within `deadline` (None = no deadline, from
    /// `timeout = 0`). Returns the DNS wire reply along with a pure post-handshake
    /// send RTT sample when no mid-query redial occurred (excluding bootstrap,
    /// TCP/QUIC connect, and TLS/X25519MLKEM768 handshake time).
    pub async fn query_timed(
        &self,
        query: &Bytes,
        mut deadline: Option<Instant>,
        pioneer: Option<&AtomicBool>,
    ) -> Result<(Vec<u8>, Option<Duration>), String> {
        let retry_budget = deadline.map(|at| {
            at.saturating_duration_since(Instant::now())
                .min(STALE_RETRY_BUDGET)
        });
        let mut guard = Pioneer {
            slot: &self.probing_gen,
            flag: pioneer,
            claimed: NO_PIONEER,
        };
        if pioneer.is_some() {
            guard.claim(self.state.lock().unwrap().generation);
        }
        let mut lease = self.acquire(deadline).await?;
        let mut route_rx = self.route_epoch.clone();
        route_rx.borrow_and_update();
        let mut retried = false;
        loop {
            guard.claim(lease.generation);
            let send_started = Instant::now();
            let result = if !retried {
                tokio::select! {
                    biased;
                    res = send(&lease.exchange, query, deadline) => res,
                    () = wait_for_stale_route(&mut route_rx, &lease) => Err(SendFailure::RouteChanged),
                }
            } else {
                send(&lease.exchange, query, deadline).await
            };
            let send_rtt = send_started.elapsed();
            match result {
                Ok(buffer) => {
                    let mut state = self.state.lock().unwrap();
                    if state.generation == lease.generation {
                        state.last_answer = Some(Instant::now());
                    }
                    return Ok((buffer, (!retried).then_some(send_rtt)));
                }
                Err(SendFailure::Request(err)) => return Err(err.to_string()),
                Err(SendFailure::RouteChanged) => {
                    self.state.lock().unwrap().fail(lease.generation, false);
                    log::debug!(
                        "upstream {}: route changed during an in-flight query; retrying immediately on a fresh connection",
                        self.up.name
                    );
                    if self.up.bootstrap_ip.is_none() {
                        self.bootstrap.reset(&self.up.host);
                    }
                    retried = true;
                    deadline = retry_budget.map(|budget| {
                        let min_at = Instant::now() + budget;
                        deadline.map_or(min_at, |cur| cur.max(min_at))
                    });
                    lease = self.acquire(deadline).await.map_err(|err| {
                        format!("route changed during query; redial failed: {err}")
                    })?;
                    route_rx.borrow_and_update();
                }
                Err(SendFailure::Deadline) => {
                    let stale = !retried && lease.went_stale();
                    {
                        let mut state = self.state.lock().unwrap();
                        let responsive = state.last_answer.is_some_and(|at| {
                            at >= lease.taken.mono && at.elapsed() <= Duration::from_secs(1)
                        });
                        if !stale && responsive && state.generation == lease.generation {
                            return Err(
                                "no answer within the deadline; connection still responsive".into(),
                            );
                        }
                        state.fail(lease.generation, !stale);
                    }
                    if !stale {
                        return Err("no answer within the deadline".into());
                    }
                    log::info!(
                        "upstream {}: network changed during a query; retrying on a fresh connection",
                        self.up.name
                    );
                    if self.up.bootstrap_ip.is_none() {
                        self.bootstrap.reset(&self.up.host);
                    }
                    retried = true;
                    deadline = retry_budget.map(|budget| Instant::now() + budget);
                    lease = self.acquire(deadline).await.map_err(|err| {
                        format!("no answer within the deadline; redial failed: {err}")
                    })?;
                }
                Err(SendFailure::Transport(err)) => {
                    let redial = lease.reused && !retried && budget_allows_redial(deadline);
                    self.state.lock().unwrap().fail(lease.generation, !redial);
                    if !redial {
                        return Err(err.into());
                    }
                    // A concurrent query may already have invalidated or
                    // replaced this generation. Share its successor without
                    // changing that connection's state or backoff.
                    log::debug!(
                        "upstream {}: stale connection ({err}); retrying once",
                        self.up.name
                    );
                    retried = true;
                    lease = self
                        .acquire(deadline)
                        .await
                        .map_err(|redial_err| format!("{err}; redial failed: {redial_err}"))?;
                }
            }
        }
    }

    fn try_reuse_warm(&self) -> Option<Lease> {
        let now = Stamp::now();
        // Fast path: check sleep, route interval, and lease under one lock.
        let (slept, route_peer, lease) = {
            let mut state = self.state.lock().unwrap();
            let slept = state.drop_if_slept(now);
            let route_peer = state.route_check_due(now.mono);
            let lease = if route_peer.is_none() {
                state.lease().map(|(exchange, generation)| Lease {
                    exchange,
                    generation,
                    reused: true,
                    path: state.path,
                    taken: now,
                })
            } else {
                None
            };
            (slept, route_peer, lease)
        };
        if let Some(slept) = slept {
            log::info!(
                "upstream {}: host slept {:.0}s; renewing connection",
                self.up.name,
                slept.as_secs_f32()
            );
            if self.up.bootstrap_ip.is_none() {
                self.bootstrap.reset(&self.up.host);
            }
        }
        if lease.is_some() {
            return lease;
        }
        if let Some(peer) = route_peer {
            let source = route_source(peer);
            let (moved, lease) = {
                let mut state = self.state.lock().unwrap();
                let moved = state.drop_if_moved(source);
                let lease = state.lease().map(|(exchange, generation)| Lease {
                    exchange,
                    generation,
                    reused: true,
                    path: state.path,
                    taken: now,
                });
                (moved, lease)
            };
            if let Some((from, to)) = moved {
                log::info!(
                    "upstream {}: route source changed from {from:?} to {to}; renewing connection",
                    self.up.name
                );
                self.bootstrap.reset(&self.up.host);
            }
            if lease.is_some() {
                return lease;
            }
        }
        None
    }

    async fn acquire(&self, deadline: Option<Instant>) -> Result<Lease, String> {
        if let Some(lease) = self.try_reuse_warm() {
            return Ok(lease);
        }
        Box::pin(self.acquire_cold(deadline)).await
    }

    async fn acquire_cold(&self, deadline: Option<Instant>) -> Result<Lease, String> {
        // Serializes cold dials so a burst cannot stampede-connect.
        let _dial = within(deadline, self.dial_lock.lock()).await?;
        if let Some(lease) = self.reuse(Stamp::now()) {
            return Ok(lease);
        }
        let need_invalidate = {
            let state = self.state.lock().unwrap();
            if let Some(until) = state.cooldown_until
                && let Some(wait) = until.checked_duration_since(Instant::now())
            {
                return Err(format!("in cooldown for {:.1}s", wait.as_secs_f32()));
            }
            state.connect_failures > 0
        };

        let resolved;
        let ips: &[IpAddr] = match &self.up.bootstrap_ip {
            Some(ip) => std::slice::from_ref(ip),
            None => {
                // While bootstrapping we have no candidate address yet. Record a
                // route for recovery even if name resolution itself fails.
                let default_ip = match self.up.ip_stack {
                    IpStack::V6 => IpAddr::from([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]),
                    _ => IpAddr::from([1, 1, 1, 1]),
                };
                let peer = SocketAddr::new(default_ip, self.up.port);
                let source = route_source(peer);
                self.state.lock().unwrap().record_path(peer, source);
                if need_invalidate {
                    self.bootstrap.invalidate(&self.up.host);
                }
                // Only hostname dials need the bootstrap future. Keep it
                // out of every warm request, like connection setup below.
                resolved = Box::pin(within(
                    deadline,
                    self.bootstrap.resolve(&self.up.host, self.up.ip_stack),
                ))
                .await?
                .map_err(|err| {
                    self.state.lock().unwrap().backoff();
                    format!("{err}; backing off after bootstrap failure")
                })?;
                &resolved
            }
        };

        let mut last_err = String::from("no candidate addresses");
        if ips.len() == 1 {
            let addr = SocketAddr::new(ips[0], self.up.port);
            if super::is_self_address(addr, &self.deny) {
                last_err = format!("{addr} points back at our own listener");
            } else {
                log::debug!(
                    "upstream {}: dialing {} {addr}",
                    self.up.name,
                    self.up.proto.as_str()
                );
                let candidate_deadline = dial_deadline(deadline, 1);
                let source = route_source(addr);
                self.state.lock().unwrap().record_path(addr, source);
                match Box::pin(connect(&self.up, &self.tls, addr, Some(candidate_deadline))).await {
                    Ok((exchange, alive)) => {
                        return Ok(self.commit_connection(addr, exchange, alive));
                    }
                    Err(err) => {
                        log::debug!("upstream {}: dial {addr}: {err}", self.up.name);
                        last_err = err.into();
                    }
                }
            }
        } else {
            // RFC 8305 Happy Eyeballs: prioritize the last working IP on this
            // network, interleave IPv4/IPv6 families, and stagger concurrent
            // handshakes so a blackholed first IP adds ~200 ms instead of
            // burning a full `deadline / N` slice sequentially.
            let last_good = self.state.lock().unwrap().last_good_ip;
            let ordered = order_dial_candidates(ips, last_good);
            let candidates: Vec<SocketAddr> = ordered
                .into_iter()
                .filter_map(|ip| {
                    let addr = SocketAddr::new(ip, self.up.port);
                    if super::is_self_address(addr, &self.deny) {
                        last_err = format!("{addr} points back at our own listener");
                        None
                    } else {
                        Some(addr)
                    }
                })
                .collect();
            if let Some((addr, exchange, alive)) = self
                .dial_happy_eyeballs(&candidates, deadline, &mut last_err)
                .await
            {
                return Ok(self.commit_connection(addr, exchange, alive));
            }
        }

        let backoff = {
            let mut state = self.state.lock().unwrap();
            state.last_good_ip = None;
            state.backoff()
        };
        Err(format!(
            "connect failed ({last_err}); backing off {backoff:?}"
        ))
    }

    fn commit_connection(
        &self,
        addr: SocketAddr,
        exchange: Connection,
        alive: Arc<AtomicBool>,
    ) -> Lease {
        log::debug!(
            "upstream {}: connected {} to {addr}",
            self.up.name,
            self.up.proto.as_str()
        );
        let source = route_source(addr);
        let mut state = self.state.lock().unwrap();
        let generation = state.store(exchange.clone(), alive);
        state.record_path(addr, source);
        state.last_good_ip = Some(addr.ip());
        Lease {
            exchange,
            generation,
            reused: false,
            path: state.path,
            taken: Stamp::now(),
        }
    }

    async fn dial_happy_eyeballs(
        &self,
        candidates: &[SocketAddr],
        deadline: Option<Instant>,
        last_err: &mut String,
    ) -> Option<(SocketAddr, Connection, Arc<AtomicBool>)> {
        let mut set = tokio::task::JoinSet::new();
        let mut next = 0usize;
        let mut stagger_at: Option<Instant> = None;

        loop {
            let due = stagger_at.is_some_and(|at| Instant::now() >= at);
            if next < candidates.len()
                && set.len() < MAX_CONCURRENT_DIALS
                && (set.is_empty() || due)
            {
                stagger_at = None;
                let addr = candidates[next];
                let remaining = candidates.len() - next;
                next += 1;
                log::debug!(
                    "upstream {}: dialing {} {addr}",
                    self.up.name,
                    self.up.proto.as_str()
                );
                let source = route_source(addr);
                self.state.lock().unwrap().record_path(addr, source);
                let overall_limit = match deadline {
                    Some(at) => at.min(Instant::now() + CONNECT_TIMEOUT),
                    None => Instant::now() + CONNECT_TIMEOUT,
                };
                if next < candidates.len() {
                    let budget = overall_limit.saturating_duration_since(Instant::now());
                    let step = HAPPY_EYEBALLS_DELAY
                        .min(budget / u32::try_from(remaining).unwrap_or(u32::MAX).max(1));
                    stagger_at = Some(Instant::now() + step);
                }
                let up = self.up.clone();
                let tls = self.tls.clone();
                set.spawn(async move {
                    let res = connect(&up, &tls, addr, Some(overall_limit)).await;
                    (addr, res)
                });
                continue;
            }
            if set.is_empty() {
                break;
            }
            // An expired stagger cannot start a dial while the pool is full.
            // Keep its original deadline, and listen again when a slot opens.
            let wake_at = stagger_at.filter(|_| set.len() < MAX_CONCURRENT_DIALS);
            let finished = tokio::select! {
                biased;
                joined = set.join_next() => joined,
                () = async {
                    match wake_at {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending().await,
                    }
                } => continue,
            };
            match finished {
                Some(Ok((addr, Ok((exchange, alive))))) => {
                    // Dropping `set` aborts all losing handshakes immediately.
                    return Some((addr, exchange, alive));
                }
                Some(Ok((addr, Err(err)))) => {
                    log::debug!("upstream {}: dial {addr}: {err}", self.up.name);
                    *last_err = err.into();
                    if set.is_empty() {
                        stagger_at = None;
                    }
                }
                Some(Err(_)) | None => {}
            }
        }
        None
    }

    /// True only when an active connection was used recently enough that it is
    /// unlikely to need a TCP/QUIC/TLS handshake on the next query.
    pub fn is_warm(&self) -> bool {
        let state = self.state.lock().unwrap();
        if state.exchange.is_none() || !state.alive.load(Ordering::Acquire) {
            return false;
        }
        let Some(last_used) = state.last_used else {
            return false;
        };
        let now = Stamp::now();
        if now.slept_since(last_used) > RENEW_AFTER_SLEEP {
            return false;
        }
        let idle_limit = match self.up.proto {
            Proto::Doh3 | Proto::Doq => QUIC_WARM_IDLE,
            Proto::Doh | Proto::Dot | Proto::Legacy => TCP_WARM_IDLE,
        };
        now.mono.saturating_duration_since(last_used.mono) < idle_limit
    }

    fn reuse(&self, taken: Stamp) -> Option<Lease> {
        let mut state = self.state.lock().unwrap();
        let (exchange, generation) = state.lease()?;
        Some(Lease {
            exchange,
            generation,
            reused: true,
            path: state.path,
            taken,
        })
    }

    pub fn status(&self) -> &'static str {
        let state = self.state.lock().unwrap();
        if state.exchange.is_some() && state.alive.load(Ordering::Acquire) {
            "warm"
        } else if state
            .cooldown_until
            .is_some_and(|until| until > Instant::now())
        {
            "cooldown"
        } else {
            "idle"
        }
    }
}

async fn within<T>(
    deadline: Option<Instant>,
    future: impl Future<Output = T>,
) -> Result<T, String> {
    match deadline {
        Some(at) => tokio::time::timeout_at(at.into(), future)
            .await
            .map_err(|_| "no answer within the deadline".into()),
        None => Ok(future.await),
    }
}

/// Order dial candidates with RFC 8305 family interleaving and optional
/// promotion of the most recently successful IP on this network.
fn order_dial_candidates(ips: &[IpAddr], last_good: Option<IpAddr>) -> Vec<IpAddr> {
    let mut v4 = ips.iter().copied().filter(IpAddr::is_ipv4);
    let mut v6 = ips.iter().copied().filter(IpAddr::is_ipv6);
    let mut out = Vec::with_capacity(ips.len());
    loop {
        match (v4.next(), v6.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    if let Some(ip) = last_good
        && let Some(pos) = out.iter().position(|&cand| cand == ip)
        && pos > 0
    {
        out[..=pos].rotate_right(1);
    }
    out
}

pub(super) fn dial_deadline(deadline: Option<Instant>, remaining: usize) -> Instant {
    let now = Instant::now();
    let budget = deadline.map_or(CONNECT_TIMEOUT, |at| at.saturating_duration_since(now));
    now + budget / u32::try_from(remaining).unwrap_or(u32::MAX)
}

fn budget_allows_redial(deadline: Option<Instant>) -> bool {
    deadline.is_none_or(|d| d.saturating_duration_since(Instant::now()) > MIN_REDIAL_BUDGET)
}

async fn wait_for_stale_route(rx: &mut tokio::sync::watch::Receiver<u64>, lease: &Lease) {
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        // Only wake queries whose actual peer route moved (or mock leases with no path).
        if lease.path.is_none() || lease.went_stale() {
            return;
        }
    }
}

async fn send(
    exchange: &Connection,
    query: &Bytes,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, SendFailure> {
    match deadline {
        Some(at) => match tokio::time::timeout_at(at.into(), exchange.send(query)).await {
            Ok(result) => result,
            Err(_) => Err(SendFailure::Deadline),
        },
        None => exchange.send(query).await,
    }
}

async fn connect(
    up: &Upstream,
    tls: &Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    deadline: Option<Instant>,
) -> Result<(Connection, Arc<AtomicBool>), &'static str> {
    let limit = match deadline {
        Some(at) => CONNECT_TIMEOUT.min(at.saturating_duration_since(Instant::now())),
        None => CONNECT_TIMEOUT,
    };
    let future = async {
        match up.proto {
            Proto::Dot => {
                let (client, alive) = dot::connect(up, tls, addr).await?;
                Ok((Connection::Dot(client), alive))
            }
            Proto::Doh => {
                let (client, alive) = doh::connect_h2(up, tls, addr).await?;
                Ok((Connection::Doh(client), alive))
            }
            Proto::Doh3 => {
                let (client, alive) = doh::connect_h3(up, tls, addr).await?;
                Ok((Connection::Doh3(client), alive))
            }
            Proto::Doq => {
                let (client, alive) = doq::connect(up, tls, addr).await?;
                Ok((Connection::Doq(client), alive))
            }
            Proto::Legacy => unreachable!("legacy upstreams don't use encrypted channels"),
        }
    };
    tokio::time::timeout(limit, future)
        .await
        .map_err(|_| "connect timeout")?
}

#[cfg(test)]
mod doh_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IpStack;
    use crate::upstream::{Backend, Manager};
    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicU64;
    use std::task::Context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};

    fn store_live<E: Clone>(slot: &mut Slot<E>, exchange: E) -> u64 {
        slot.store(exchange, Arc::new(AtomicBool::new(true)))
    }

    #[derive(Clone)]
    pub(super) struct MockClient {
        inner: Arc<std::sync::Mutex<MockState>>,
    }

    #[derive(Default)]
    struct MockState {
        failures: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
        silent: bool,
        silent_first: bool,
        request_error: Option<RequestError>,
        wrong_question: bool,
        closed: bool,
    }

    impl MockClient {
        fn pair(state: MockState) -> (Connection, Arc<AtomicBool>) {
            let alive = Arc::new(AtomicBool::new(!state.closed));
            (
                Connection::Mock(Self {
                    inner: Arc::new(std::sync::Mutex::new(state)),
                }),
                alive,
            )
        }

        pub(super) async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
            let (silent, req_err, fail_tx, wrong_question, closed) = {
                let mut state = self.inner.lock().unwrap();
                let silent = state.silent || std::mem::take(&mut state.silent_first);
                let req_err = state.request_error.take();
                (
                    silent,
                    req_err,
                    state.failures.clone(),
                    state.wrong_question,
                    state.closed,
                )
            };
            if closed {
                return Err(SendFailure::Transport("connection closed"));
            }
            if silent {
                return std::future::pending().await;
            }
            if let Some(err) = req_err {
                return Err(SendFailure::Request(err));
            }
            if let Some(failures) = fail_tx {
                let (release, pending) = oneshot::channel();
                failures.send(release).unwrap();
                let _ = pending.await;
                return Err(SendFailure::Transport("stale connection"));
            }
            let mut reply = query.to_vec();
            if wrong_question {
                // Replace "example.com" with "wrong.invalid" of different text.
                reply[13] ^= 1;
            }
            // Model DoQ's zero ID so the manager must restore the client's ID.
            reply[0] = 0;
            reply[1] = 0;
            reply[2] |= 0x80;
            Ok(reply)
        }
    }

    async fn test_manager(state: MockState) -> Manager {
        let upstream = Upstream {
            name: "in-memory encrypted transport".into(),
            proto: Proto::Doh,
            host: "resolver.test".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 0,
            ip_stack: IpStack::V4,
        };
        let manager = Manager::new(vec![upstream], &[], Vec::new()).unwrap();
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            panic!("the test upstream must use an encrypted channel");
        };
        let (exchange, alive) = MockClient::pair(state);
        channel.state.lock().unwrap().store(exchange, alive);
        manager
    }

    fn encrypted_test_query(padding: usize) -> Bytes {
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p',
            b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        if padding > 0 {
            msg[11] = 1;
            let opt_len = (padding + 4) as u16;
            msg.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
            msg.extend_from_slice(&opt_len.to_be_bytes());
            msg.extend_from_slice(&12u16.to_be_bytes());
            msg.extend_from_slice(&(padding as u16).to_be_bytes());
            msg.resize(msg.len() + padding, 0);
        }
        Bytes::from(msg)
    }

    fn start_query(
        manager: &Arc<Manager>,
        deadline: Option<Instant>,
    ) -> tokio::task::JoinHandle<Result<Vec<u8>, String>> {
        let manager = manager.clone();
        tokio::spawn(async move {
            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            channel
                .query(&encrypted_test_query(0), deadline, None)
                .await
        })
    }

    #[tokio::test(start_paused = true)]
    async fn dot_waits_past_five_seconds_but_obeys_the_channel_deadline() {
        for timeout_ms in [0, 8000, 1000] {
            let manager = test_manager(MockState::default()).await;
            let (client, mut server) = tokio::io::duplex(4096);
            let (dot_client, alive) = dot::spawn_stream(client);
            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!()
            };
            channel
                .state
                .lock()
                .unwrap()
                .store(Connection::Dot(dot_client), alive);
            let (ready, received) = oneshot::channel();
            let responder = tokio::spawn(async move {
                let len = server.read_u16().await.unwrap();
                let mut query = vec![0; usize::from(len)];
                server.read_exact(&mut query).await.unwrap();
                ready.send(()).unwrap();
                tokio::time::sleep(Duration::from_secs(6)).await;
                query[2] |= 0x80;
                let _ = server.write_u16(len).await;
                let _ = server.write_all(&query).await;
            });
            let manager = Arc::new(manager);
            let deadline = (timeout_ms > 0).then(|| {
                (tokio::time::Instant::now() + Duration::from_millis(timeout_ms)).into_std()
            });
            let pending = start_query(&manager, deadline);
            received.await.unwrap();
            tokio::time::advance(Duration::from_secs(6)).await;
            let result = pending.await.unwrap();
            if timeout_ms == 1000 {
                assert!(result.unwrap_err().contains("deadline"));
            } else {
                assert!(result.is_ok(), "timeout={timeout_ms}: {result:?}");
            }
            responder.await.unwrap();
        }
    }

    #[test]
    fn tls_prefers_post_quantum_key_exchange() {
        let provider = crypto_provider();
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519)
        );
    }

    #[tokio::test]
    async fn dot_reuses_a_backpressured_connection_without_reencoding_answers() {
        // Deliberately leave the answer owner uncompressed and mixed-case.
        fn answer(query: &[u8]) -> Vec<u8> {
            const QUESTION_END: usize = 29; // example.com. A IN
            let mut response = query[..QUESTION_END].to_vec();
            response[2] |= 0x80;
            response[3] |= 0x80;
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(
                b"\x07ExAmPlE\x03CoM\0\0\x01\0\x01\0\0\0\x2a\0\x04\xc0\0\x02\x01",
            );
            response.extend_from_slice(&query[QUESTION_END..]);
            response
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let manager = test_manager(MockState::default()).await;
            // Smaller than one padded query: writes must wait for the reader.
            let (client, mut server) = tokio::io::duplex(64);
            let (dot_client, alive) = dot::spawn_stream(client);
            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            let generation = channel
                .state
                .lock()
                .unwrap()
                .store(Connection::Dot(dot_client), alive);
            let manager = Arc::new(manager);
            let mut wire_query = encrypted_test_query(128).to_vec();
            // Mixed case QNAME + AD + CD bits.
            wire_query[12..25].copy_from_slice(b"\x07ExAmPlE\x03CoM\0");
            wire_query[3] |= 0x30;

            let (allow_reads, mut begin) = mpsc::channel(1);
            let sent = wire_query.clone();
            let responder = tokio::spawn(async move {
                for _ in 0..3 {
                    begin.recv().await.unwrap();
                    let mut responses = Vec::new();
                    for _ in 0..32 {
                        let n = server.read_u16().await.unwrap();
                        let mut query = vec![0; usize::from(n)];
                        server.read_exact(&mut query).await.unwrap();
                        // DoT may rewrite the ID, but not flags, question, or EDNS.
                        assert_eq!(&query[2..], &sent[2..]);
                        responses.push(answer(&query));
                    }
                    // Responses arrive out of order on the same connection.
                    for response in responses.into_iter().rev() {
                        server.write_u16(response.len() as u16).await.unwrap();
                        server.write_all(&response).await.unwrap();
                    }
                }
            });
            for round in 0..3 {
                let mut pending = tokio::task::JoinSet::new();
                for id in (round * 32)..((round + 1) * 32) {
                    let manager = manager.clone();
                    let mut query = wire_query.clone();
                    query[..2].copy_from_slice(&(id as u16).to_be_bytes());
                    pending.spawn(async move {
                        let expected = answer(&query);
                        assert_eq!(manager.forward(&query, false).await.unwrap(), expected);
                    });
                }
                while manager.attempts.available_permits() > super::super::MAX_ATTEMPTS - 32 {
                    tokio::task::yield_now().await;
                }
                allow_reads.send(()).await.unwrap();
                while let Some(result) = pending.join_next().await {
                    result.unwrap();
                }
                assert_eq!(
                    manager.attempts.available_permits(),
                    super::super::MAX_ATTEMPTS
                );
                let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                    unreachable!();
                };
                let state = channel.state.lock().unwrap();
                assert_eq!(state.generation, generation);
                assert_eq!(state.connect_failures, 0);
                assert!(state.cooldown_until.is_none());
            }
            responder.await.unwrap();
        })
        .await
        .expect("bounded DoT requests must survive write backpressure");
    }

    #[test]
    fn forwarding_future_keeps_connection_setup_out_of_line() {
        let upstream = Upstream {
            name: "future sizing".into(),
            proto: Proto::Doh,
            host: "resolver.test".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 5000,
            ip_stack: IpStack::V4,
        };
        let manager = Manager::new(vec![upstream], &[], Vec::new()).unwrap();
        let query = encrypted_test_query(0);
        for (name, limit, size) in [
            (
                "forward",
                1536,
                std::mem::size_of_val(&manager.forward_answer(&query, false)),
            ),
            (
                "attempt",
                1280,
                std::mem::size_of_val(&manager.entries[0].run(&query, false, None)),
            ),
        ] {
            eprintln!("{name} future: {size} bytes");
            assert!(
                size <= limit,
                "{name} future grew to {size} bytes (limit {limit})"
            );
        }
    }

    #[tokio::test]
    async fn raced_out_encrypted_upstream_still_backs_off_at_its_deadline() {
        let standby = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let standby_addr = standby.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut message = [0u8; 512];
            let (n, peer) = standby.recv_from(&mut message).await.unwrap();
            message[2] |= 0x80;
            standby.send_to(&message[..n], peer).await.unwrap();
        });
        let primary = Upstream {
            name: "silent DoH3".into(),
            proto: Proto::Doh3,
            host: "resolver.test".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 600,
            ip_stack: IpStack::V4,
        };
        let standby = Upstream {
            name: "standby".into(),
            proto: Proto::Legacy,
            host: standby_addr.ip().to_string(),
            port: standby_addr.port(),
            path: String::new(),
            bootstrap_ip: Some(standby_addr.ip()),
            timeout_ms: 600,
            ip_stack: IpStack::V4,
        };
        let manager = Manager::new(vec![primary, standby], &[], Vec::new()).unwrap();
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!();
        };
        let (exchange, alive) = MockClient::pair(MockState {
            silent: true,
            ..MockState::default()
        });
        channel.state.lock().unwrap().store(exchange, alive);

        let query = encrypted_test_query(0);
        let started = tokio::time::Instant::now();
        let response = manager.forward(&query, false).await.unwrap();
        crate::wire::validate_response(&query, &response).unwrap();
        responder.await.unwrap();
        assert!(channel.state.lock().unwrap().exchange.is_some());
        assert_eq!(
            manager.attempts.available_permits(),
            super::super::MAX_ATTEMPTS - 1
        );

        tokio::time::sleep_until(started + Duration::from_millis(750)).await;
        let state = channel.state.lock().unwrap();
        assert!(
            state.exchange.is_none(),
            "silent connection must be dropped"
        );
        assert!(
            state.cooldown_until.is_some(),
            "silent upstream must back off"
        );
        drop(state);
        assert_eq!(
            manager.attempts.available_permits(),
            super::super::MAX_ATTEMPTS
        );
    }

    #[tokio::test]
    #[ignore = "manual encrypted failover benchmark"]
    async fn benchmark_encrypted_failover() {
        use std::hint::black_box;
        for (padding, cooling) in [(0, false), (1024, false), (0, true)] {
            let mut manager = test_manager(MockState {
                wrong_question: true,
                ..MockState::default()
            })
            .await;
            if cooling {
                let Backend::Encrypted(channel) =
                    &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
                else {
                    unreachable!()
                };
                channel.up.bootstrap_ip = Some(Ipv4Addr::LOCALHOST.into());
                let mut state = channel.state.lock().unwrap();
                state.exchange = None;
                state.connect_failures = MAX_BACKOFF_SHIFT;
                state.backoff();
                state.record_path("127.0.0.1:443".parse().unwrap(), channel.up.bootstrap_ip);
            }
            let mut backup = test_manager(MockState::default()).await;
            manager.entries.append(&mut backup.entries);
            tokio::spawn(async move {
                let query = encrypted_test_query(padding);
                let mut times = [0.; 7];
                for time in &mut times {
                    let start = Instant::now();
                    for _ in 0..5_000 {
                        black_box(
                            manager
                                .forward_answer(black_box(&query), false)
                                .await
                                .unwrap(),
                        );
                    }
                    *time = start.elapsed().as_nanos() as f64 / 5000.;
                }
                times.sort_by(f64::total_cmp);
                println!(
                    "encrypted failover cooling={cooling} padding={padding} median={:.1} ns",
                    times[3]
                );
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "manual warm encrypted dispatch benchmark"]
    async fn benchmark_encrypted_dispatch() {
        use std::hint::black_box;

        for upstreams in [1, 2] {
            for padding in [0, 1024] {
                let mut manager = test_manager(MockState::default()).await;
                Arc::get_mut(&mut manager.entries[0]).unwrap().timeout_ms = 5000;
                if upstreams == 2 {
                    manager.entries.push(manager.entries[0].clone());
                }
                tokio::spawn(async move {
                    let query = encrypted_test_query(padding);
                    for _ in 0..1000 {
                        black_box(manager.forward_answer(&query, false).await.unwrap());
                    }
                    let mut samples = [0.0; 7];
                    for sample in &mut samples {
                        let started = Instant::now();
                        for _ in 0..20_000 {
                            black_box(
                                manager
                                    .forward_answer(black_box(&query), false)
                                    .await
                                    .unwrap(),
                            );
                        }
                        *sample = started.elapsed().as_nanos() as f64 / 20_000.0;
                    }
                    samples.sort_by(f64::total_cmp);
                    println!(
                        "upstreams={upstreams} padding={padding} median={:.1} ns/query min={:.1} max={:.1}",
                        samples[3], samples[0], samples[6]
                    );
                })
                .await
                .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn encrypted_mismatched_questions_are_rejected_on_both_dispatch_paths() {
        for upstreams in [1, 2] {
            let mut manager = test_manager(MockState {
                wrong_question: true,
                ..MockState::default()
            })
            .await;
            if upstreams == 2 {
                manager.entries.push(manager.entries[0].clone());
            }
            let query = encrypted_test_query(0);
            assert!(manager.forward(&query, false).await.is_none());
        }
    }

    #[tokio::test]
    async fn encrypted_forward_preserves_question_id_and_edns() {
        let manager = test_manager(MockState::default()).await;
        for padding in [0, 1024] {
            let wire_query = encrypted_test_query(padding);
            let response = manager.forward(&wire_query, false).await.unwrap();
            crate::wire::validate_response(&wire_query, &response).unwrap();
            assert_eq!(&response[..2], &wire_query[..2]);
            assert_eq!(&response[12..], &wire_query[12..]);
        }
    }

    #[tokio::test]
    async fn cancelled_connection_attempt_releases_lock_and_socket() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let manager = Arc::new(
                Manager::new(
                    vec![Upstream {
                        name: "pending TLS handshake".into(),
                        proto: Proto::Dot,
                        host: "resolver.test".into(),
                        port: addr.port(),
                        path: String::new(),
                        bootstrap_ip: Some(addr.ip()),
                        timeout_ms: 0,
                        ip_stack: IpStack::V4,
                    }],
                    &[],
                    Vec::new(),
                )
                .unwrap(),
            );
            let query = start_query(&manager, None);
            let (mut socket, _) = listener.accept().await.unwrap();
            query.abort();
            assert!(query.await.unwrap_err().is_cancelled());

            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            {
                let state = channel.state.lock().unwrap();
                assert!(state.exchange.is_none());
                assert_eq!(state.generation, 0);
                assert_eq!(state.connect_failures, 0);
                assert!(state.cooldown_until.is_none());
            }

            socket.read_to_end(&mut Vec::new()).await.unwrap();
        })
        .await
        .expect("cancelled dialing must release its resources");
    }

    #[tokio::test]
    async fn concurrent_stale_failures_share_successor_without_fallback() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (failure_tx, mut failures) = mpsc::unbounded_channel();
            let manager = test_manager(MockState {
                failures: Some(failure_tx),
                ..MockState::default()
            })
            .await;
            let manager = Arc::new(manager);
            let mut queries = Vec::new();
            for qtype in [1u16, 28, 65] {
                let manager = manager.clone();
                let mut wire_query = encrypted_test_query(0).to_vec();
                wire_query[25..27].copy_from_slice(&qtype.to_be_bytes());
                queries.push(tokio::spawn(async move {
                    let response = manager.forward(&wire_query, false).await.unwrap();
                    crate::wire::validate_response(&wire_query, &response).unwrap();
                }));
            }

            let mut pending = Vec::new();
            for _ in 0..3 {
                pending.push(failures.recv().await.unwrap());
            }
            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            let (successor, alive) = MockClient::pair(MockState::default());
            let generation = channel.state.lock().unwrap().store(successor, alive);
            for release in pending {
                release.send(()).unwrap();
            }
            for query in queries {
                query.await.unwrap();
            }

            {
                let state = channel.state.lock().unwrap();
                assert_eq!(state.generation, generation);
                assert!(state.exchange.is_some());
                assert_eq!(state.connect_failures, 0);
                assert!(state.cooldown_until.is_none());
                assert!(
                    !manager
                        .fallback_failed
                        .load(std::sync::atomic::Ordering::Relaxed)
                );
            }
        })
        .await
        .expect("concurrent queries must finish");
    }

    #[tokio::test]
    async fn failed_successor_backs_off_once_and_late_stale_failure_respects_cooldown() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (failure_tx, mut failures) = mpsc::unbounded_channel();
            let manager = test_manager(MockState {
                failures: Some(failure_tx),
                ..MockState::default()
            })
            .await;
            let manager = Arc::new(manager);
            let first = start_query(&manager, None);
            let first_failure = failures.recv().await.unwrap();
            let late = start_query(&manager, None);
            let late_failure = failures.recv().await.unwrap();

            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            let (retry_tx, mut retries) = mpsc::unbounded_channel();
            let (successor, alive) = MockClient::pair(MockState {
                failures: Some(retry_tx),
                ..MockState::default()
            });
            let generation = channel.state.lock().unwrap().store(successor, alive);
            first_failure.send(()).unwrap();
            retries.recv().await.unwrap().send(()).unwrap();
            assert_eq!(first.await.unwrap().unwrap_err(), "stale connection");

            let cooldown = {
                let state = channel.state.lock().unwrap();
                assert_eq!(state.generation, generation);
                assert!(state.exchange.is_none());
                assert_eq!(state.connect_failures, 1);
                let cooldown = state.cooldown_until;
                assert!(cooldown.is_some());
                cooldown
            };

            late_failure.send(()).unwrap();
            assert!(late.await.unwrap().unwrap_err().contains("in cooldown"));
            {
                let state = channel.state.lock().unwrap();
                assert_eq!(state.generation, generation);
                assert!(state.exchange.is_none());
                assert_eq!(state.connect_failures, 1);
                assert_eq!(state.cooldown_until, cooldown);
            }
        })
        .await
        .expect("failed retries must finish");
    }

    #[tokio::test]
    async fn stale_failure_without_retry_budget_preserves_successor() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (failure_tx, mut failures) = mpsc::unbounded_channel();
            let manager = test_manager(MockState {
                failures: Some(failure_tx),
                ..MockState::default()
            })
            .await;
            let manager = Arc::new(manager);
            let query = start_query(&manager, Some(Instant::now() + MIN_REDIAL_BUDGET));
            let failure = failures.recv().await.unwrap();
            let Backend::Encrypted(channel) = &manager.entries[0].backend else {
                unreachable!();
            };
            let (successor, alive) = MockClient::pair(MockState::default());
            let generation = channel.state.lock().unwrap().store(successor, alive);
            failure.send(()).unwrap();
            assert_eq!(query.await.unwrap().unwrap_err(), "stale connection");

            {
                let state = channel.state.lock().unwrap();
                assert_eq!(state.generation, generation);
                assert!(state.exchange.is_some());
                assert_eq!(state.connect_failures, 0);
                assert!(state.cooldown_until.is_none());
            }
        })
        .await
        .expect("queries without retry budget must finish");
    }

    #[tokio::test]
    async fn verify_cooldown_route() {
        let mut manager = test_manager(MockState::default()).await;
        let Backend::Encrypted(channel) =
            &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
        else {
            unreachable!()
        };
        let source = IpAddr::from(Ipv4Addr::LOCALHOST);
        channel.up.bootstrap_ip = Some(source);
        let peer = SocketAddr::new(source, channel.up.port);
        for due in [false, true] {
            for moved in [false, true] {
                let (checked, expires) = {
                    let mut slot = channel.state.lock().unwrap();
                    slot.exchange = None;
                    slot.backoff();
                    slot.record_path(peer, (!moved).then_some(source));
                    let path = slot.path.as_mut().unwrap();
                    if due {
                        path.checked -= ROUTE_CHECK_INTERVAL;
                    }
                    (path.checked, slot.cooldown_until)
                };
                if due && moved {
                    let _hold = channel.dial_lock.lock().await;
                    let acquire = channel.acquire(None);
                    let mut acquire = std::pin::pin!(acquire);
                    assert!(
                        acquire
                            .as_mut()
                            .poll(&mut Context::from_waker(std::task::Waker::noop()))
                            .is_pending()
                    );
                    let slot = channel.state.lock().unwrap();
                    assert_eq!(slot.cooldown_until, None);
                    assert!(slot.path.is_none());
                } else {
                    let Err(error) = channel.acquire(None).await else {
                        panic!("reused dead channel")
                    };
                    assert!(error.contains("in cooldown"));
                    let slot = channel.state.lock().unwrap();
                    assert_eq!(slot.cooldown_until, expires);
                    assert_eq!(slot.path.unwrap().checked > checked, due);
                }
            }
        }
    }

    #[test]
    #[ignore = "manual idle route probe benchmark"]
    fn benchmark_route_source() {
        for addr in ["127.0.0.1:53", "[::1]:53"] {
            let peer: SocketAddr = addr.parse().unwrap();
            let mut times = [0.; 9];
            for time in &mut times {
                let start = Instant::now();
                for _ in 0..2000 {
                    assert_eq!(route_source(std::hint::black_box(peer)), Some(peer.ip()));
                }
                *time = start.elapsed().as_nanos() as f64 / 2000.;
            }
            times.sort_by(f64::total_cmp);
            println!(
                "route source {addr} median={:.1} ns min={:.1} max={:.1}",
                times[4], times[0], times[8]
            );
        }
    }

    #[test]
    fn verify_probe_ownership() {
        for trace in 0..6u32.pow(6) {
            let slot = AtomicU64::new(NO_PIONEER);
            let flags = [AtomicBool::new(false), AtomicBool::new(false)];
            let mut guards = [None, None];
            let mut owner = None;
            let mut actions = trace;
            for _ in 0..6 {
                let id = actions as usize % 2;
                let op = (actions / 2) % 3;
                actions /= 6;
                if op == 2 {
                    drop(guards[id].take());
                    if owner.is_some_and(|(i, _)| i == id) {
                        owner = None;
                    }
                } else {
                    let generation = u64::from(op);
                    let guard = guards[id].get_or_insert(Pioneer {
                        slot: &slot,
                        flag: Some(&flags[id]),
                        claimed: NO_PIONEER,
                    });
                    guard.claim(generation);
                    if owner.is_none_or(|(i, _)| i == id) {
                        owner = Some((id, generation));
                    }
                }
                assert_eq!(
                    slot.load(Ordering::SeqCst),
                    owner.map_or(NO_PIONEER, |(_, gen_id)| gen_id)
                );
                for (i, flag) in flags.iter().enumerate() {
                    assert_eq!(
                        flag.load(Ordering::Acquire),
                        owner.is_some_and(|(j, _)| j == i),
                        "{trace}"
                    );
                }
            }
            drop(guards);
            assert_eq!(slot.load(Ordering::SeqCst), NO_PIONEER);
        }
    }

    #[test]
    fn verify_connection_generations() {
        let mut stale_while_live = 0;
        for trace in 0..6u32.pow(6) {
            let mut slot = Slot::<u8>::default();
            let mut generation = 0;
            let mut live = false;
            let mut failures = 0;
            let mut actions = trace;
            for _ in 0..6 {
                let op = actions % 6;
                actions /= 6;
                let old_until = slot.cooldown_until;
                match op {
                    0 => {
                        generation += 1;
                        store_live(&mut slot, generation as u8);
                        live = true;
                        failures = 0;
                    }
                    1 => {
                        slot.fail(generation, true);
                        failures += u32::from(live);
                        live = false;
                    }
                    2 => {
                        if generation >= 2 && live {
                            stale_while_live += 1;
                        }
                        slot.fail(generation.wrapping_sub(1), true);
                        assert_eq!(slot.cooldown_until, old_until);
                    }
                    3 => {
                        assert_eq!(slot.invalidate(generation), live);
                        live = false;
                    }
                    4 => {
                        slot.alive.store(false, Ordering::Release);
                        live = false;
                    }
                    _ if !live => {
                        failures += 1;
                        let seconds = 2u64.pow(failures).min(32);
                        assert_eq!(slot.backoff(), Duration::from_secs(seconds));
                    }
                    _ => {}
                }
                assert_eq!(
                    slot.lease(),
                    live.then_some((generation as u8, generation)),
                    "{trace}"
                );
                assert_eq!(slot.generation, generation);
                assert_eq!(slot.connect_failures, failures);
                assert_eq!(slot.cooldown_until.is_some(), failures > 0);
            }
        }
        assert!(stale_while_live > 0);
    }

    #[test]
    fn sleep_drops_the_connection_without_backoff() {
        let mut slot: Slot<u8> = Slot::default();
        let generation = store_live(&mut slot, 1);
        let last = slot.last_used.unwrap();
        let awake = Stamp {
            mono: last.mono + Duration::from_secs(60),
            wall: last.wall + Duration::from_secs(61),
        };
        assert_eq!(slot.drop_if_slept(awake), None, "1s drift is not sleep");
        let (ex, g) = slot.lease().unwrap();
        assert_eq!((ex, g), (1, generation));

        let woke = Stamp {
            mono: awake.mono + Duration::from_secs(1),
            wall: awake.wall + Duration::from_secs(3600),
        };
        assert_eq!(slot.drop_if_slept(woke), Some(Duration::from_secs(3599)));
        assert!(slot.lease().is_none());
        assert_eq!(slot.connect_failures, 0);
        assert!(slot.cooldown_until.is_none());
        assert_eq!(slot.drop_if_slept(woke), None, "nothing left to drop");
    }

    #[test]
    fn route_lookup_finds_the_local_source_without_sending() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = std::net::UdpSocket::bind(local).unwrap();
            receiver.set_nonblocking(true).unwrap();
            let peer = receiver.local_addr().unwrap();
            assert_eq!(route_source(peer), Some(peer.ip()));
            assert_eq!(
                receiver.recv(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn route_changes_drop_the_connection_without_backoff() {
        let (peer, old, new) = (
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 443)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        );
        let mut slot: Slot<u8> = Slot::default();
        let generation = store_live(&mut slot, 1);
        slot.record_path(peer, Some(old));
        slot.last_good_ip = Some(peer.ip());

        assert_eq!(slot.drop_if_moved(Some(old)), None);
        assert_eq!(slot.drop_if_moved(None), None, "no route is not a move");
        let (ex, g) = slot.lease().unwrap();
        assert_eq!((ex, g), (1, generation));

        assert_eq!(slot.drop_if_moved(Some(new)), Some((Some(old), new)));
        assert!(slot.lease().is_none());
        assert_eq!(slot.connect_failures, 0);
        assert!(slot.cooldown_until.is_none());
        assert_eq!(slot.last_good_ip, None, "learned on the old network");
        assert_eq!(slot.drop_if_moved(Some(old)), None, "nothing left to drop");
    }

    #[test]
    fn route_checks_are_rate_limited_per_connection() {
        let peer = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 53), 443));
        let mut slot: Slot<u8> = Slot::default();
        store_live(&mut slot, 1);
        assert_eq!(slot.route_check_due(Instant::now()), None, "no path yet");

        slot.record_path(peer, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        let start = slot.path.unwrap().checked;
        assert_eq!(slot.route_check_due(start), None);
        let later = start + ROUTE_CHECK_INTERVAL;
        assert_eq!(slot.route_check_due(later), Some(peer));
        assert_eq!(slot.route_check_due(later), None);
    }

    #[tokio::test]
    async fn deadline_after_a_route_change_retries_without_backoff() {
        let manager = test_manager(MockState {
            silent: true,
            ..MockState::default()
        })
        .await;
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!();
        };
        channel.state.lock().unwrap().record_path(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        );

        let message = encrypted_test_query(0);
        let deadline = Instant::now() + Duration::from_millis(100);
        let query = channel.query(&message, Some(deadline), None);
        tokio::pin!(query);
        tokio::select! {
            result = &mut query => panic!("silent connection answered: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }

        let (successor, alive) = MockClient::pair(MockState::default());
        let generation = channel.state.lock().unwrap().store(successor, alive);
        query.await.expect("the retry must reach the successor");

        let state = channel.state.lock().unwrap();
        assert_eq!(state.generation, generation);
        assert!(state.exchange.is_some());
        assert_eq!(state.connect_failures, 0);
        assert!(state.cooldown_until.is_none());
    }

    #[test]
    fn wall_clock_stepping_back_is_not_sleep() {
        let mut slot: Slot<u8> = Slot::default();
        store_live(&mut slot, 1);
        let last = slot.last_used.unwrap();
        let stepped = Stamp {
            mono: last.mono + Duration::from_secs(10),
            wall: last.wall - Duration::from_secs(3600),
        };
        assert_eq!(slot.drop_if_slept(stepped), None);
        assert!(slot.lease().is_some());
    }

    #[test]
    fn redial_budget_respects_the_deadline() {
        assert!(budget_allows_redial(None));
        assert!(budget_allows_redial(Some(
            Instant::now() + Duration::from_secs(1)
        )));
        assert!(!budget_allows_redial(Some(
            Instant::now() + Duration::from_millis(50)
        )));
    }

    #[tokio::test]
    async fn a_slow_query_and_request_errors_preserve_a_responsive_connection() {
        let manager = test_manager(MockState {
            silent_first: true,
            ..MockState::default()
        })
        .await;
        let manager = Arc::new(manager);
        let slow = start_query(&manager, Some(Instant::now() + Duration::from_millis(100)));
        tokio::time::sleep(Duration::from_millis(20)).await;
        start_query(&manager, None).await.unwrap().unwrap();
        assert!(
            slow.await
                .unwrap()
                .unwrap_err()
                .contains("still responsive")
        );
        start_query(&manager, None).await.unwrap().unwrap();
        for error in [RequestError::Static("busy"), RequestError::HttpStatus(425)] {
            let manager = test_manager(MockState {
                request_error: Some(error),
                ..MockState::default()
            })
            .await;
            let manager = Arc::new(manager);
            assert!(start_query(&manager, None).await.unwrap().is_err());
            start_query(&manager, None).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn waiting_for_a_dial_obeys_the_query_deadline() {
        let manager = test_manager(MockState::default()).await;
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!();
        };
        channel.state.lock().unwrap().exchange = None;
        let held = channel.dial_lock.lock().await;
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            channel.query(
                &encrypted_test_query(0),
                Some(Instant::now() + Duration::from_millis(20)),
                None,
            ),
        )
        .await
        .unwrap();
        assert!(result.unwrap_err().contains("deadline"));
        drop(held);
    }

    #[test]
    fn network_recovery_clears_cooldown_without_an_existing_connection() {
        let mut state: Slot<u8> = Slot::default();
        state.record_path("192.0.2.53:853".parse().unwrap(), None);
        for _ in 0..5 {
            state.backoff();
        }
        assert!(
            state
                .drop_if_moved(Some("192.0.2.2".parse().unwrap()))
                .is_some()
        );
        assert!(state.cooldown_until.is_none());
        assert_eq!(state.connect_failures, 0);
    }

    #[test]
    fn zero_query_timeout_still_bounds_dials_and_legacy_candidates() {
        for remaining in [1, 2, 4] {
            let start = Instant::now();
            let deadline = dial_deadline(None, remaining);
            let budget = Duration::from_secs(5) / remaining as u32;
            assert!(deadline >= start + budget);
            assert!(deadline <= Instant::now() + budget);
        }
    }

    #[tokio::test]
    async fn candidate_dial_leaves_time_for_the_next_address() {
        let deadline = Instant::now() + Duration::from_millis(100);
        let candidate = dial_deadline(Some(deadline), 2);
        assert!(
            within(Some(candidate), std::future::pending::<()>())
                .await
                .is_err()
        );
        let (exchange, _alive) = MockClient::pair(MockState::default());
        assert!(
            send(&exchange, &encrypted_test_query(0), Some(deadline))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn dot_accepts_more_than_32_inflight_requests() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (client, mut server) = tokio::io::duplex(4096);
            let (dot_client, _alive) = dot::spawn_stream(client);
            let exchange = Connection::Dot(dot_client);
            let mut pending = tokio::task::JoinSet::new();
            let mut responses = Vec::new();
            for _ in 0..64 {
                let exchange = exchange.clone();
                pending.spawn(async move {
                    send(&exchange, &encrypted_test_query(0), None)
                        .await
                        .is_ok()
                });
                let len = server.read_u16().await.unwrap();
                let mut query = vec![0; len as usize];
                server.read_exact(&mut query).await.unwrap();
                query[2] |= 0x80;
                responses.push(query);
            }
            for response in responses {
                server.write_u16(response.len() as u16).await.unwrap();
                server.write_all(&response).await.unwrap();
            }
            while let Some(result) = pending.join_next().await {
                assert!(result.unwrap());
            }
        })
        .await
        .expect("all 64 requests must reach the peer before it answers");
    }

    #[tokio::test]
    async fn request_after_background_exit_classifies_as_transport() {
        let (client, server) = tokio::io::duplex(64);
        drop(server);
        let (dot_client, alive) = dot::spawn_stream(client);
        for _ in 0..50 {
            if !alive.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let exchange = Connection::Dot(dot_client);
        match send(&exchange, &encrypted_test_query(0), None).await {
            Err(SendFailure::Transport(err)) => assert_eq!(err, "connection closed"),
            other => panic!(
                "a request after the background exits must classify as Transport, got {other:?}"
            ),
        }
    }

    #[tokio::test]
    async fn expired_last_answer_does_not_keep_blackholed_connection_responsive() {
        let manager = test_manager(MockState {
            silent: true,
            ..MockState::default()
        })
        .await;
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!();
        };
        let old_answer = Instant::now() - Duration::from_secs(2);
        channel.state.lock().unwrap().last_answer = Some(old_answer);
        let err = channel
            .query(
                &encrypted_test_query(0),
                Some(Instant::now() + Duration::from_millis(30)),
                None,
            )
            .await
            .unwrap_err();
        assert!(!err.contains("still responsive"), "{err}");
        let state = channel.state.lock().unwrap();
        assert!(state.exchange.is_none());
        assert!(state.cooldown_until.is_some());
    }

    #[tokio::test]
    async fn stale_deadline_retry_resets_bootstrap_cache() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let boot = Arc::new(Bootstrap::with_test_servers(vec![
            blackhole.local_addr().unwrap(),
        ]));
        let up = Upstream {
            name: "hostname DoH".into(),
            proto: Proto::Doh,
            host: "dns.example".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap_ip: None,
            timeout_ms: 100,
            ip_stack: IpStack::V4,
        };
        let channel = Channel::new(
            up,
            Arc::new(base_tls_config()),
            boot,
            Arc::new(Vec::new()),
            tokio::sync::watch::channel(0).1,
        );
        channel
            .bootstrap
            .seed_test_failure("dns.example", IpStack::V4);
        assert!(
            channel
                .bootstrap
                .has_active_failure("dns.example", IpStack::V4)
        );
        let (exchange, alive) = MockClient::pair(MockState {
            silent: true,
            ..MockState::default()
        });
        {
            let mut state = channel.state.lock().unwrap();
            state.store(exchange, alive);
            state.record_path(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            );
        }
        let message = encrypted_test_query(0);
        let query = channel.query(
            &message,
            Some(Instant::now() + Duration::from_millis(80)),
            None,
        );
        tokio::pin!(query);
        tokio::select! {
            result = &mut query => panic!("silent connection answered: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        let (successor, succ_alive) = MockClient::pair(MockState::default());
        channel.state.lock().unwrap().store(successor, succ_alive);
        query.await.expect("stale retry must reach successor");
        assert!(
            !channel
                .bootstrap
                .has_active_failure("dns.example", IpStack::V4),
            "stale deadline retry must call bootstrap.reset(&self.up.host)"
        );
    }

    #[tokio::test]
    async fn short_deadline_bootstrap_timeout_does_not_trigger_backoff() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let boot = Arc::new(Bootstrap::with_test_servers(vec![
            blackhole.local_addr().unwrap(),
        ]));
        let up = Upstream {
            name: "slow bootstrap".into(),
            proto: Proto::Dot,
            host: "unresolvable.invalid".into(),
            port: 853,
            path: String::new(),
            bootstrap_ip: None,
            timeout_ms: 50,
            ip_stack: IpStack::V4,
        };
        let channel = Channel::new(
            up,
            Arc::new(base_tls_config()),
            boot,
            Arc::new(Vec::new()),
            tokio::sync::watch::channel(0).1,
        );
        let err = channel
            .acquire(Some(Instant::now() + Duration::from_millis(20)))
            .await
            .err()
            .expect("expected deadline error during bootstrap");
        assert!(err.contains("deadline"), "{err}");
        let state = channel.state.lock().unwrap();
        assert!(state.cooldown_until.is_none());
        assert_eq!(state.connect_failures, 0);
    }

    const TEST_CERT_DER: &[u8] = &[
        48, 130, 1, 128, 48, 130, 1, 38, 160, 3, 2, 1, 2, 2, 20, 105, 212, 40, 228, 238, 197, 48,
        212, 50, 60, 139, 88, 65, 216, 237, 137, 169, 196, 252, 5, 48, 10, 6, 8, 42, 134, 72, 206,
        61, 4, 3, 2, 48, 24, 49, 22, 48, 20, 6, 3, 85, 4, 3, 12, 13, 114, 101, 115, 111, 108, 118,
        101, 114, 46, 116, 101, 115, 116, 48, 32, 23, 13, 50, 54, 49, 49, 49, 55, 50, 48, 48, 51,
        49, 54, 90, 24, 15, 50, 49, 50, 54, 49, 48, 50, 52, 50, 48, 48, 51, 49, 54, 90, 48, 24, 49,
        22, 48, 20, 6, 3, 85, 4, 3, 12, 13, 114, 101, 115, 111, 108, 118, 101, 114, 46, 116, 101,
        115, 116, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3,
        1, 7, 3, 66, 0, 4, 101, 205, 19, 164, 107, 161, 146, 74, 173, 97, 196, 121, 29, 189, 167,
        225, 71, 89, 116, 32, 104, 52, 47, 57, 131, 170, 118, 242, 43, 208, 74, 58, 176, 78, 190,
        14, 6, 107, 251, 200, 63, 217, 53, 61, 182, 62, 199, 154, 244, 240, 230, 21, 112, 74, 207,
        85, 146, 147, 116, 191, 118, 138, 69, 162, 163, 76, 48, 74, 48, 29, 6, 3, 85, 29, 14, 4,
        22, 4, 20, 86, 20, 39, 216, 10, 181, 173, 86, 232, 143, 67, 33, 117, 204, 40, 220, 145,
        185, 201, 76, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 24, 6, 3,
        85, 29, 17, 4, 17, 48, 15, 130, 13, 114, 101, 115, 111, 108, 118, 101, 114, 46, 116, 101,
        115, 116, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48, 69, 2, 32, 47, 50, 19,
        59, 199, 227, 8, 115, 120, 163, 18, 56, 22, 195, 192, 62, 206, 254, 41, 222, 238, 188, 243,
        29, 244, 38, 116, 95, 175, 172, 157, 18, 2, 33, 0, 172, 251, 134, 247, 206, 243, 210, 241,
        177, 160, 46, 219, 105, 18, 123, 152, 77, 63, 183, 118, 166, 77, 66, 84, 16, 46, 215, 88,
        254, 234, 196, 48,
    ];

    const TEST_KEY_DER: &[u8] = &[
        48, 129, 135, 2, 1, 0, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206,
        61, 3, 1, 7, 4, 109, 48, 107, 2, 1, 1, 4, 32, 145, 68, 233, 224, 119, 84, 104, 97, 7, 9,
        163, 57, 66, 103, 252, 20, 212, 37, 185, 162, 167, 231, 196, 46, 182, 45, 114, 150, 107,
        70, 122, 114, 161, 68, 3, 66, 0, 4, 101, 205, 19, 164, 107, 161, 146, 74, 173, 97, 196,
        121, 29, 189, 167, 225, 71, 89, 116, 32, 104, 52, 47, 57, 131, 170, 118, 242, 43, 208, 74,
        58, 176, 78, 190, 14, 6, 107, 251, 200, 63, 217, 53, 61, 182, 62, 199, 154, 244, 240, 230,
        21, 112, 74, 207, 85, 146, 147, 116, 191, 118, 138, 69, 162,
    ];

    #[derive(Debug)]
    struct TestCertVerifier;

    impl ServerCertVerifier for TestCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if end_entity.as_ref() == TEST_CERT_DER {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &crypto_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &crypto_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    pub(super) fn test_tls_configs(
        alpn: Option<&[u8]>,
    ) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        let provider = Arc::new(crypto_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestCertVerifier))
            .with_no_client_auth();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_CERT_DER)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER)),
            )
            .unwrap();
        if let Some(proto) = alpn {
            server_cfg.alpn_protocols = vec![proto.to_vec()];
        }
        (Arc::new(client_cfg), Arc::new(server_cfg))
    }

    /// Build TLS configs using rustls's real WebPKI verifier trusting `TEST_CERT_DER`
    /// (whose CN/SAN is `resolver.test`), so hostname mismatches produce real
    /// `rustls::CertificateError::NotValidForNameContext` errors.
    pub(super) fn test_tls_configs_strict(
        alpn: Option<&[u8]>,
    ) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        let provider = Arc::new(crypto_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(TEST_CERT_DER)).unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TEST_CERT_DER)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER)),
            )
            .unwrap();
        if let Some(proto) = alpn {
            server_cfg.alpn_protocols = vec![proto.to_vec()];
        }
        (Arc::new(client_cfg), Arc::new(server_cfg))
    }

    struct TestTlsConn {
        tcp: TcpStream,
        tls: rustls::ServerConnection,
    }

    impl TestTlsConn {
        async fn handshake(
            mut tcp: TcpStream,
            server_cfg: Arc<rustls::ServerConfig>,
        ) -> std::io::Result<Self> {
            let mut tls =
                rustls::ServerConnection::new(server_cfg).map_err(std::io::Error::other)?;
            while tls.is_handshaking() {
                Self::flush_tls(&mut tcp, &mut tls).await?;
                if tls.wants_read() {
                    let mut buf = [0u8; 4096];
                    let n = tcp.read(&mut buf).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "tls handshake eof",
                        ));
                    }
                    let mut cursor = std::io::Cursor::new(&buf[..n]);
                    while cursor.position() < n as u64 {
                        tls.read_tls(&mut cursor)?;
                        tls.process_new_packets().map_err(std::io::Error::other)?;
                    }
                }
            }
            Self::flush_tls(&mut tcp, &mut tls).await?;
            Ok(Self { tcp, tls })
        }

        async fn flush_tls(
            tcp: &mut TcpStream,
            tls: &mut rustls::ServerConnection,
        ) -> std::io::Result<()> {
            while tls.wants_write() {
                let mut out = Vec::new();
                tls.write_tls(&mut out)?;
                if !out.is_empty() {
                    tcp.write_all(&out).await?;
                }
            }
            Ok(())
        }

        async fn read_plaintext(&mut self, dst: &mut Vec<u8>) -> std::io::Result<usize> {
            use std::io::Read;
            loop {
                let mut tmp = [0u8; 4096];
                match self.tls.reader().read(&mut tmp) {
                    Ok(0) => return Ok(0),
                    Ok(n) => {
                        dst.extend_from_slice(&tmp[..n]);
                        return Ok(n);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        let mut net = [0u8; 4096];
                        let n = self.tcp.read(&mut net).await?;
                        if n == 0 {
                            return Ok(0);
                        }
                        let mut cursor = std::io::Cursor::new(&net[..n]);
                        while cursor.position() < n as u64 {
                            self.tls.read_tls(&mut cursor)?;
                            let state = self
                                .tls
                                .process_new_packets()
                                .map_err(std::io::Error::other)?;
                            if state.peer_has_closed() {
                                return Ok(0);
                            }
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        async fn write_plaintext(&mut self, data: &[u8]) -> std::io::Result<()> {
            use std::io::Write;
            self.tls.writer().write_all(data)?;
            Self::flush_tls(&mut self.tcp, &mut self.tls).await
        }

        async fn close_idle(mut self) {
            self.tls.send_close_notify();
            let _ = Self::flush_tls(&mut self.tcp, &mut self.tls).await;
            let _ = self.tcp.shutdown().await;
        }
    }

    fn h2_frame(typ: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, typ, flags]);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn dot_loopback_idle_server_close_redials_cleanly() {
        let (client_tls, server_tls) = test_tls_configs(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (first_closed_tx, first_closed_rx) = oneshot::channel();
        let mut first_closed_tx = Some(first_closed_tx);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let mut done_rx = Some(done_rx);
        let accept_count = Arc::new(AtomicU64::new(0));
        let accept_count_srv = accept_count.clone();

        let server_task = tokio::spawn(async move {
            for round in 0..2u64 {
                let (tcp, _) = listener.accept().await.unwrap();
                accept_count_srv.fetch_add(1, Ordering::Relaxed);
                let mut conn = TestTlsConn::handshake(tcp, server_tls.clone())
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                while buf.len() < 2 {
                    assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                }
                let qlen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                while buf.len() < 2 + qlen {
                    assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                }
                let mut resp = buf[2..2 + qlen].to_vec();
                resp[2] |= 0x80;
                resp[3] |= 0x80;
                let mut framed = Vec::with_capacity(2 + resp.len());
                framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                framed.extend_from_slice(&resp);
                conn.write_plaintext(&framed).await.unwrap();
                if round == 0 {
                    conn.close_idle().await;
                    if let Some(tx) = first_closed_tx.take() {
                        let _ = tx.send(());
                    }
                } else if let Some(rx) = done_rx.take() {
                    let _ = rx.await;
                }
            }
        });

        let up = Upstream {
            name: "loopback dot".into(),
            proto: Proto::Dot,
            host: "resolver.test".into(),
            port: addr.port(),
            path: String::new(),
            bootstrap_ip: Some(addr.ip()),
            timeout_ms: 3000,
            ip_stack: IpStack::V4,
        };
        let channel = Channel::new(
            up,
            client_tls,
            Arc::new(Bootstrap::new()),
            Arc::new(Vec::new()),
            tokio::sync::watch::channel(0).1,
        );

        let q1 = encrypted_test_query(0);
        let r1 = channel.query(&q1, None, None).await.unwrap();
        crate::wire::validate_response(&q1, &r1).unwrap();
        assert_eq!(channel.state.lock().unwrap().generation, 1);

        first_closed_rx.await.unwrap();
        for _ in 0..100 {
            if !channel.state.lock().unwrap().alive.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!channel.state.lock().unwrap().alive.load(Ordering::Acquire));

        let q2 = encrypted_test_query(0);
        let r2 = channel.query(&q2, None, None).await.unwrap();
        crate::wire::validate_response(&q2, &r2).unwrap();
        assert_eq!(channel.state.lock().unwrap().generation, 2);
        assert_eq!(accept_count.load(Ordering::Relaxed), 2);
        assert_eq!(channel.state.lock().unwrap().connect_failures, 0);
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn doh_loopback_idle_server_close_redials_cleanly() {
        let (client_tls, server_tls) = test_tls_configs(Some(b"h2"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (first_closed_tx, first_closed_rx) = oneshot::channel();
        let mut first_closed_tx = Some(first_closed_tx);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let mut done_rx = Some(done_rx);
        let accept_count = Arc::new(AtomicU64::new(0));
        let accept_count_srv = accept_count.clone();

        let server_task = tokio::spawn(async move {
            const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            for round in 0..2u64 {
                let (tcp, _) = listener.accept().await.unwrap();
                accept_count_srv.fetch_add(1, Ordering::Relaxed);
                let mut conn = TestTlsConn::handshake(tcp, server_tls.clone())
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                while buf.len() < PREFACE.len() {
                    assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                }
                assert_eq!(&buf[..PREFACE.len()], PREFACE);
                buf.drain(..PREFACE.len());

                conn.write_plaintext(&h2_frame(4, 0, 0, &[])).await.unwrap();

                let mut req_stream = 0u32;
                let mut dns_req = Vec::new();
                loop {
                    while buf.len() < 9 {
                        assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                    }
                    let len =
                        ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
                    let typ = buf[3];
                    let flags = buf[4];
                    let stream_id =
                        u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
                    while buf.len() < 9 + len {
                        assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                    }
                    let payload = buf[9..9 + len].to_vec();
                    buf.drain(..9 + len);
                    match typ {
                        4 if flags & 1 == 0 => {
                            conn.write_plaintext(&h2_frame(4, 1, 0, &[])).await.unwrap();
                        }
                        1 => {
                            req_stream = stream_id;
                        }
                        0 => {
                            dns_req.extend_from_slice(&payload);
                            if flags & 1 != 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }

                dns_req[2] |= 0x80;
                dns_req[3] |= 0x80;
                conn.write_plaintext(&h2_frame(1, 0x04, req_stream, &[0x88]))
                    .await
                    .unwrap();
                conn.write_plaintext(&h2_frame(0, 0x01, req_stream, &dns_req))
                    .await
                    .unwrap();

                if round == 0 {
                    let mut goaway = Vec::new();
                    goaway.extend_from_slice(&req_stream.to_be_bytes());
                    goaway.extend_from_slice(&0u32.to_be_bytes());
                    conn.write_plaintext(&h2_frame(7, 0, 0, &goaway))
                        .await
                        .unwrap();
                    conn.close_idle().await;
                    if let Some(tx) = first_closed_tx.take() {
                        let _ = tx.send(());
                    }
                } else if let Some(rx) = done_rx.take() {
                    let _ = rx.await;
                }
            }
        });

        let up = Upstream {
            name: "loopback doh".into(),
            proto: Proto::Doh,
            host: "resolver.test".into(),
            port: addr.port(),
            path: "/dns-query".into(),
            bootstrap_ip: Some(addr.ip()),
            timeout_ms: 3000,
            ip_stack: IpStack::V4,
        };
        let channel = Channel::new(
            up,
            client_tls,
            Arc::new(Bootstrap::new()),
            Arc::new(Vec::new()),
            tokio::sync::watch::channel(0).1,
        );

        let q1 = encrypted_test_query(0);
        let r1 = channel.query(&q1, None, None).await.unwrap();
        crate::wire::validate_response(&q1, &r1).unwrap();
        assert_eq!(channel.state.lock().unwrap().generation, 1);

        first_closed_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let q2 = encrypted_test_query(0);
        let r2 = channel.query(&q2, None, None).await.unwrap();
        crate::wire::validate_response(&q2, &r2).unwrap();
        assert_eq!(channel.state.lock().unwrap().generation, 2);
        assert_eq!(accept_count.load(Ordering::Relaxed), 2);
        assert_eq!(channel.state.lock().unwrap().connect_failures, 0);
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn hedged_520_query_burst_survives_blackholed_primary_encrypted_upstream() {
        let up = |name: &str| Upstream {
            name: name.into(),
            proto: Proto::Doh,
            host: "resolver.test".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 5000,
            ip_stack: IpStack::V4,
        };
        let manager =
            Arc::new(Manager::new(vec![up("blackholed"), up("healthy")], &[], Vec::new()).unwrap());
        let Backend::Encrypted(u0) = &manager.entries[0].backend else {
            unreachable!();
        };
        let (ex0, alive0) = MockClient::pair(MockState {
            silent: true,
            ..MockState::default()
        });
        u0.state.lock().unwrap().store(ex0, alive0);

        let Backend::Encrypted(u1) = &manager.entries[1].backend else {
            unreachable!();
        };
        let (ex1, alive1) = MockClient::pair(MockState::default());
        u1.state.lock().unwrap().store(ex1, alive1);

        let query = encrypted_test_query(0);
        let mut all = tokio::task::JoinSet::new();
        for wave in 0..4 {
            for _ in 0..130 {
                let manager = manager.clone();
                let query = query.clone();
                all.spawn(async move { manager.forward(&query, false).await.is_some() });
            }
            if wave < 3 {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
        }
        let mut ok = 0usize;
        while let Some(res) = all.join_next().await {
            if res.unwrap() {
                ok += 1;
            }
        }
        assert_eq!(ok, 520, "all 520 queries must succeed via healthy U1");
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(
            manager.attempts.available_permits(),
            super::super::MAX_ATTEMPTS
        );
    }

    #[tokio::test]
    async fn route_event_wakes_inflight_encrypted_query_and_retries_immediately() {
        let up = Upstream {
            name: "route-wake".into(),
            proto: Proto::Dot,
            host: "resolver.test".into(),
            port: 853,
            path: String::new(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 5000,
            ip_stack: IpStack::V4,
        };
        let manager = Arc::new(Manager::new(vec![up], &[], Vec::new()).unwrap());
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!();
        };
        // Seed a blackholed old-route connection with a 5s deadline.
        let (silent, alive) = MockClient::pair(MockState {
            silent: true,
            ..MockState::default()
        });
        channel.state.lock().unwrap().store(silent, alive);

        let mgr = manager.clone();
        let started = Instant::now();
        let query_task = tokio::spawn(async move {
            let query = encrypted_test_query(0);
            mgr.forward(&query, false).await
        });

        // Wait briefly for the query to suspend on the dead connection, then
        // deliver a route event and install the healthy successor before redial.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (healthy, healthy_alive) = MockClient::pair(MockState::default());
        {
            let _dial = channel.dial_lock.lock().await;
            manager.notify_route_change();
            tokio::time::sleep(Duration::from_millis(20)).await;
            channel.state.lock().unwrap().store(healthy, healthy_alive);
        }

        let answer = tokio::time::timeout(Duration::from_secs(1), query_task)
            .await
            .expect("query must wake immediately on route event instead of waiting 5s")
            .unwrap()
            .expect("retried query must succeed on fresh connection");
        let elapsed = started.elapsed();
        assert_eq!(&answer[..2], &[0x12, 0x34]);
        assert!(
            elapsed < Duration::from_millis(500),
            "expected fast route-change recovery, took {elapsed:?}"
        );
        // No backoff penalty after a route-change retry.
        assert!(channel.state.lock().unwrap().cooldown_until.is_none());
    }

    #[test]
    fn happy_eyeballs_prefers_last_good_ip_and_interleaves_families() {
        let ips: Vec<IpAddr> = ["192.0.2.1", "198.51.100.1", "2001:db8::1", "2001:db8::2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        // Cold: interleaves IPv4 and IPv6.
        let cold = order_dial_candidates(&ips, None);
        assert_eq!(
            cold,
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ]
        );
        // Warm history: promotes the known-good IPv6 address to index 0 (0ms stagger).
        let warm = order_dial_candidates(&ips, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(warm[0], "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(warm.len(), 4);
    }

    #[tokio::test]
    async fn happy_eyeballs_recovers_fast_when_first_ip_blackholes_and_remembers_winner() {
        // Model the AliDNS-like wake scenario: 4 candidates where the first IP
        // blackholes (unresponsive SYN/UDP) and the working loopback TLS server
        // is behind it. Happy Eyeballs connects in ~200ms (vs 1,250ms sequential),
        // then remembers `last_good_ip` so post-idle redial connects immediately.
        let (client_tls, server_tls) = test_tls_configs(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = listener.local_addr().unwrap();

        let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accept_srv = accept_count.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                accept_srv.fetch_add(1, Ordering::Relaxed);
                let mut conn = TestTlsConn::handshake(tcp, server_tls.clone())
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                while buf.len() < 2 {
                    if conn.read_plaintext(&mut buf).await.unwrap() == 0 {
                        break;
                    }
                }
                let qlen = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                while buf.len() < 2 + qlen {
                    assert!(conn.read_plaintext(&mut buf).await.unwrap() > 0);
                }
                let mut reply = buf[2..2 + qlen].to_vec();
                reply[2] |= 0x80;
                let mut framed = Vec::with_capacity(2 + reply.len());
                framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                framed.extend_from_slice(&reply);
                conn.write_plaintext(&framed).await.unwrap();
            }
        });

        let boot = Arc::new(Bootstrap::new());
        // Seed 3 blackhole TEST-NET IPs before the real loopback server.
        boot.seed_test_ips(
            "alidns.test",
            IpStack::Both,
            &[
                "192.0.2.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
                good_addr.ip(),
            ],
        );
        let up = Upstream {
            name: "happy-dot".into(),
            proto: Proto::Dot,
            host: "alidns.test".into(),
            port: good_addr.port(),
            path: String::new(),
            bootstrap_ip: None,
            timeout_ms: 5000,
            ip_stack: IpStack::Both,
        };
        let channel = Channel::new(
            up,
            client_tls,
            boot,
            Arc::new(Vec::new()),
            tokio::sync::watch::channel(0).1,
        );

        let q = encrypted_test_query(0);
        // 1) Cold dial: Happy Eyeballs staggers through blackhole candidates far
        // faster than sequential 5000/4 = 1250ms per blackholed IP.
        let t0 = Instant::now();
        let (r1, send_rtt) = channel
            .query_timed(&q, Some(Instant::now() + Duration::from_secs(5)), None)
            .await
            .unwrap();
        let cold_elapsed = t0.elapsed();
        crate::wire::validate_response(&q, &r1).unwrap();
        assert_eq!(
            channel.state.lock().unwrap().last_good_ip,
            Some(good_addr.ip())
        );
        assert!(
            cold_elapsed < Duration::from_millis(1000),
            "Happy Eyeballs should beat sequential 1250ms+ blackhole wait; took {cold_elapsed:?}"
        );
        // Pure post-handshake send RTT must exclude the ~400ms+ dial stagger.
        assert!(
            send_rtt.unwrap() < Duration::from_millis(150),
            "send_rtt should exclude dial/handshake time; got {send_rtt:?}"
        );

        // 2) Simulate idle close / sleep on the same network: `last_good_ip`
        // survives and redials immediately without hitting blackhole IPs first.
        {
            let mut state = channel.state.lock().unwrap();
            state.exchange = None;
        }
        let t1 = Instant::now();
        let (r2, _) = channel
            .query_timed(&q, Some(Instant::now() + Duration::from_secs(5)), None)
            .await
            .unwrap();
        let warm_redial = t1.elapsed();
        crate::wire::validate_response(&q, &r2).unwrap();
        assert!(
            warm_redial < Duration::from_millis(150),
            "last_good_ip redial must connect immediately without blackhole stagger; took {warm_redial:?}"
        );
        assert_eq!(accept_count.load(Ordering::Relaxed), 2);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn an_unrelated_route_change_leaves_an_exchange_alone() {
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let (epoch, mut updates) = tokio::sync::watch::channel(0u64);
        let (exchange, _alive) = MockClient::pair(MockState::default());
        let mut lease = Lease {
            exchange,
            generation: 1,
            reused: true,
            path: Some(RoutePath {
                peer,
                source: route_source(peer),
                checked: Instant::now(),
            }),
            taken: Stamp::now(),
        };
        let wait = Duration::from_millis(50);
        epoch.send(1).unwrap();
        let woken = tokio::time::timeout(wait, wait_for_stale_route(&mut updates, &lease)).await;
        assert!(woken.is_err(), "the peer's route did not move");
        lease.path.as_mut().unwrap().source = Some("192.0.2.1".parse().unwrap());
        epoch.send(2).unwrap();
        wait_for_stale_route(&mut updates, &lease).await;
    }

    #[tokio::test]
    async fn a_connection_from_before_sleep_is_not_warm() {
        let manager = test_manager(MockState::default()).await;
        let Backend::Encrypted(channel) = &manager.entries[0].backend else {
            unreachable!()
        };
        assert!(channel.is_warm());
        if let Some(last_used) = &mut channel.state.lock().unwrap().last_used {
            last_used.wall -= Duration::from_secs(3600);
        }
        assert!(!channel.is_warm());
    }
}

#[cfg(test)]
mod dial_lab;
