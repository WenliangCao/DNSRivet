pub mod bootstrap;
pub mod encrypted;
pub mod legacy;
pub mod stats;

use crate::config::{IpStack, Proto, SplitTarget, Upstream};
use bootstrap::Bootstrap;
use bytes::Bytes;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

/// Includes hedged attempts still running after their client has been answered.
const MAX_ATTEMPTS: usize = 512;
const MAX_SYSTEM_ATTEMPTS: usize = 64;
/// Cap TTLs on outage-driven system DNS fallback replies so the OS cache does
/// not retain temporary fallback answers past upstream recovery.
const FALLBACK_TTL_CAP: u32 = 5;

/// How long an upstream may stay silent before the next one is queried in
/// parallel. Well above a warm DoH/DoH3 round trip, so healthy upstreams
/// rarely trigger it, yet far below the default 5s timeout that would
/// otherwise stall every query while a transport is silently dropped (e.g.
/// UDP/443 loss breaking DoH3 while DoH still works).
const HEDGE_DELAY: Duration = Duration::from_millis(300);

/// Let connect choose an ephemeral port and a source for this specific peer.
fn udp_socket(peer: SocketAddr) -> std::io::Result<socket2::Socket> {
    socket2::Socket::new(
        socket2::Domain::for_address(peer),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
}

/// Ordered-failover view over the configured upstreams.
pub struct Manager {
    entries: Vec<Arc<Entry>>,
    has_encrypted: bool,
    listeners: Arc<Vec<SocketAddr>>,
    attempts: Arc<Semaphore>,
    system_attempts: Semaphore,
    /// Runtime-refreshable: the watchdog swaps in the current network's DNS
    /// when it recovers a lost takeover. Never persisted to the backup.
    system_fallback: watch::Sender<Vec<SocketAddr>>,
    /// Automatic fallback only. Explicit system rules use the same server list.
    pub system_fallback_enabled: bool,
    pub scoped: Option<watch::Sender<Vec<crate::osdns::ScopedRoute>>>,
    route_epoch: watch::Sender<u64>,
    fallback_active: AtomicBool,
    fallback_failed: AtomicBool,
    system_fallback_queries: AtomicU64,
    recovery_flush: Option<Arc<tokio::sync::Notify>>,
}

struct Entry {
    name: String,
    proto: Proto,
    timeout_ms: u64,
    backend: Backend,
    stats: stats::UpstreamStats,
    /// Latest failure, written only on failed attempts, for the fallback warning.
    last_failure: std::sync::Mutex<String>,
}

impl Entry {
    fn status(&self) -> &'static str {
        match &self.backend {
            Backend::Encrypted(channel) => channel.status(),
            Backend::Legacy { .. } => "stateless",
        }
    }

    fn is_warm(&self) -> bool {
        match &self.backend {
            Backend::Encrypted(channel) => channel.is_warm(),
            Backend::Legacy { .. } => true,
        }
    }
}

/// Validate a query before encrypted forwarding; returns a local error answer on rejection.
#[inline]
fn preflight_encrypted(query: &[u8]) -> Result<(), Answer> {
    crate::wire::validate_encrypted_query(query).map_err(|rcode| Answer {
        bytes: crate::wire::error_response(query, rcode),
        cacheable: false,
    })
}

/// Share immutable query storage across detached attempts without copying.
#[inline]
fn share_query(query: &Bytes) -> Bytes {
    query.clone()
}

enum Backend {
    Legacy {
        host: String,
        port: u16,
        ip: Option<IpAddr>,
        stack: IpStack,
        bootstrap: Arc<Bootstrap>,
        deny: Arc<Vec<SocketAddr>>,
    },
    // Boxed: the connection slot dwarfs the legacy variant.
    Encrypted(Box<encrypted::Channel>),
}

#[derive(Debug)]
pub struct Answer {
    pub bytes: Vec<u8>,
    pub cacheable: bool,
}

pub enum ForwardDecision {
    Answered(Answer),
    /// Every configured upstream failed to return a DNS reply; caller may serve
    /// a short-TTL (5s) stale cache entry before falling back to system DNS.
    FallbackNeeded,
    /// Incomplete attempt evidence or malformed query; fail closed with SERVFAIL.
    Failed,
}

enum ConfiguredOutcome {
    Answered(Vec<u8>),
    // A SERVFAIL still rules out system fallback, even if some attempts
    // timed out, ran out of budget, or returned transaction-specific data.
    PartialServfail(Vec<u8>),
    AllFailed,
    // Local admission failure or a task that ended without an upstream result.
    Incomplete,
}

#[derive(Default)]
struct FailedAttempts {
    unanswered: usize,
    servfail: Option<Vec<u8>>,
    reusable: usize,
}

impl FailedAttempts {
    /// Return a winner immediately, retaining the last SERVFAIL for failover.
    fn completed(&mut self, reply: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let Some(response) = reply else {
            self.unanswered += 1;
            return None;
        };
        if response[3] & 0x0f != 2 {
            return Some(response);
        }
        if crate::wire::servfail_policy(&response).is_some() {
            self.reusable += 1;
        }
        self.servfail = Some(response);
        None
    }

    fn finish(self, configured: usize) -> ConfiguredOutcome {
        if let Some(response) = self.servfail {
            if self.reusable == configured {
                ConfiguredOutcome::Answered(response)
            } else {
                ConfiguredOutcome::PartialServfail(response)
            }
        } else if self.unanswered == configured {
            ConfiguredOutcome::AllFailed
        } else {
            ConfiguredOutcome::Incomplete
        }
    }
}

impl Manager {
    pub fn new(
        all: Vec<Upstream>,
        listeners: &[SocketAddr],
        system_fallback: Vec<SocketAddr>,
    ) -> Result<Self, String> {
        let boot = Arc::new(Bootstrap::new());
        let deny = Arc::new(listeners.to_vec());
        let needs_tls = all.iter().any(|up| up.proto != Proto::Legacy);
        let tls = needs_tls.then(|| Arc::new(encrypted::base_tls_config()));
        let route_epoch = watch::Sender::new(0u64);

        let mut entries = Vec::new();
        for up in all {
            // Static-address self-loop is a config error, not a runtime skip.
            if let Some(ip) = up.bootstrap_ip
                && is_self_address(SocketAddr::new(ip, up.port), listeners)
            {
                return Err(format!(
                    "upstream {}: endpoint {}:{} points at our own listener",
                    up.name, ip, up.port
                ));
            }
            let name = up.name.clone();
            let proto = up.proto;
            let timeout_ms = up.timeout_ms;
            let backend = match up.proto {
                Proto::Legacy => Backend::Legacy {
                    host: up.host,
                    port: up.port,
                    ip: up.bootstrap_ip,
                    stack: up.ip_stack,
                    bootstrap: boot.clone(),
                    deny: deny.clone(),
                },
                _ => Backend::Encrypted(Box::new(encrypted::Channel::new(
                    up,
                    tls.clone()
                        .expect("tls config built when encrypted upstreams exist"),
                    boot.clone(),
                    deny.clone(),
                    route_epoch.subscribe(),
                ))),
            };
            entries.push(Arc::new(Entry {
                name,
                proto,
                timeout_ms,
                backend,
                stats: stats::UpstreamStats::new(),
                last_failure: std::sync::Mutex::new(String::new()),
            }));
        }
        Ok(Self {
            entries,
            has_encrypted: needs_tls,
            listeners: deny,
            attempts: Arc::new(Semaphore::new(MAX_ATTEMPTS)),
            system_attempts: Semaphore::new(MAX_SYSTEM_ATTEMPTS),
            system_fallback: watch::Sender::new(system_fallback),
            system_fallback_enabled: true,
            scoped: None,
            route_epoch,
            fallback_active: AtomicBool::new(false),
            fallback_failed: AtomicBool::new(false),
            system_fallback_queries: AtomicU64::new(0),
            recovery_flush: None,
        })
    }

    /// Wake in-flight encrypted queries running on a stale route and reset
    /// learned EWMA latency so the new network's RTT is measured fresh.
    pub fn notify_route_change(&self) {
        for entry in &self.entries {
            entry.stats.reset_network();
        }
        self.route_epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }

    pub fn set_recovery_flush(&mut self, flush: Arc<tokio::sync::Notify>) {
        self.recovery_flush = Some(flush);
    }

    pub fn fallback_active(&self) -> bool {
        self.fallback_active.load(Ordering::Relaxed)
    }

    pub fn system_fallback_queries(&self) -> u64 {
        self.system_fallback_queries.load(Ordering::Relaxed)
    }

    /// Mark an outage rescue (such as serve-stale) active so the next
    /// successful configured upstream reply triggers an OS DNS cache flush.
    pub fn mark_fallback_active(&self) {
        self.fallback_active.store(true, Ordering::Relaxed);
    }

    pub fn upstream_snapshots(&self) -> Vec<stats::UpstreamSnapshot> {
        self.entries
            .iter()
            .map(|entry| {
                entry
                    .stats
                    .snapshot(&entry.name, entry.proto.as_str(), entry.status())
            })
            .collect()
    }

    /// Replacing the list cancels outstanding retries, even on a route loss.
    pub fn set_system_fallback(&self, servers: Vec<SocketAddr>) -> bool {
        self.system_fallback.send_if_modified(|active| {
            if *active == servers {
                return false;
            }
            *active = servers;
            true
        })
    }

    pub fn route_updates(&self) -> watch::Receiver<u64> {
        self.route_epoch.subscribe()
    }

    pub fn system_updates(&self) -> watch::Receiver<Vec<SocketAddr>> {
        self.system_fallback.subscribe()
    }

    /// Try each configured upstream in config order without triggering system
    /// fallback, allowing callers to serve a bounded stale cache entry first.
    pub async fn forward_configured(&self, query: &Bytes, client_tcp: bool) -> ForwardDecision {
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return ForwardDecision::Failed;
        }
        // Admission failure bypasses system fallback. An unsupported encrypted
        // query must still receive its usual local error, even under load.
        if !self.entries.is_empty() && self.attempts.available_permits() == 0 {
            return if self.has_encrypted {
                match preflight_encrypted(query) {
                    Err(answer) => ForwardDecision::Answered(answer),
                    Ok(()) => ForwardDecision::Failed,
                }
            } else {
                ForwardDecision::Failed
            };
        }
        if self.has_encrypted
            && let Err(answer) = preflight_encrypted(query)
        {
            return ForwardDecision::Answered(answer);
        }
        let outcome = if let [entry] = self.entries.as_slice() {
            // No task, owned query copy, or JoinSet for the common single-upstream case.
            if let Ok(_permit) = self.attempts.try_acquire() {
                let result = entry.run(query, client_tcp, None).await;
                match self.configured_answer(entry, query, result, true) {
                    Some(bytes) => ConfiguredOutcome::Answered(bytes),
                    None => ConfiguredOutcome::AllFailed,
                }
            } else {
                ConfiguredOutcome::Incomplete
            }
        } else {
            Box::pin(self.forward_hedged(share_query(query), client_tcp)).await
        };
        match outcome {
            ConfiguredOutcome::Answered(bytes) => ForwardDecision::Answered(Answer {
                bytes,
                cacheable: true,
            }),
            ConfiguredOutcome::PartialServfail(bytes) => ForwardDecision::Answered(Answer {
                bytes,
                cacheable: false,
            }),
            ConfiguredOutcome::Incomplete => ForwardDecision::Failed,
            ConfiguredOutcome::AllFailed => ForwardDecision::FallbackNeeded,
        }
    }

    pub async fn forward_system_fallback(&self, query: &Bytes, client_tcp: bool) -> Option<Answer> {
        if !self.system_fallback_enabled {
            if !self.fallback_failed.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "all configured upstreams failed ({}); system DNS fallback disabled; returning SERVFAIL",
                    self.failure_summary()
                );
            }
            return None;
        }
        Box::pin(self.query_system_servers(query, client_tcp, true))
            .await
            .map(|bytes| Answer {
                bytes,
                cacheable: false,
            })
    }

    /// Try each upstream in config order; falls back to system DNS when all fail.
    #[cfg(test)]
    pub async fn forward_answer(&self, query: &Bytes, client_tcp: bool) -> Option<Answer> {
        match self.forward_configured(query, client_tcp).await {
            ForwardDecision::Answered(answer) => Some(answer),
            ForwardDecision::Failed => None,
            ForwardDecision::FallbackNeeded => {
                self.forward_system_fallback(query, client_tcp).await
            }
        }
    }

    /// Forward a split-DNS query to its matched target without failover or fallback.
    pub async fn forward_split(
        &self,
        query: &Bytes,
        client_tcp: bool,
        target: SplitTarget,
    ) -> Option<Answer> {
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return None;
        }
        let (bytes, cacheable) = match target {
            SplitTarget::System => (
                self.query_system_servers(query, client_tcp, false).await?,
                false,
            ),
            SplitTarget::Upstream(index) => {
                let entry = self.entries.get(index)?;
                if matches!(entry.backend, Backend::Encrypted(_))
                    && let Err(answer) = preflight_encrypted(query)
                {
                    return Some(answer);
                }
                let _permit = self.attempts.try_acquire().ok()?;
                let result = entry.run(query, client_tcp, None).await;
                (self.configured_answer(entry, query, result, false)?, true)
            }
            SplitTarget::Direct(addr) if !is_self_address(addr, &self.listeners) => {
                let _permit = self.attempts.try_acquire().ok()?;
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    legacy::query(addr, query, client_tcp),
                );
                (result.await.ok()?.ok()?, false)
            }
            SplitTarget::Direct(_) => return None,
        };
        Some(Answer { bytes, cacheable })
    }

    #[cfg(test)]
    async fn forward(&self, query: &[u8], client_tcp: bool) -> Option<Vec<u8>> {
        self.forward_answer(&Bytes::copy_from_slice(query), client_tcp)
            .await
            .map(|answer| answer.bytes)
    }

    async fn forward_hedged(&self, shared: Bytes, client_tcp: bool) -> ConfiguredOutcome {
        let query = shared.as_ref();
        let mut attempts = JoinSet::new();
        let mut hedged = Vec::new();
        let mut next = 0;
        let mut failures = FailedAttempts::default();
        // When to start the next upstream while earlier ones are pending.
        let mut hedge_at = None;

        loop {
            let due = hedge_at.is_some_and(|at| Instant::now() >= at);
            if attempts.is_empty() || due {
                hedge_at = None;
                let Some(entry) = self.entries.get(next) else {
                    if attempts.is_empty() {
                        break;
                    }
                    continue;
                };
                let Ok(permit) = self.attempts.clone().try_acquire_owned() else {
                    if attempts.is_empty() {
                        break;
                    }
                    // Disable this hedge, not this upstream: retry it in order
                    // when a pending attempt completes and returns its permit.
                    continue;
                };
                let index = next;
                next += 1;
                log::debug!(
                    "trying upstream {} (timeout {}ms)",
                    entry.name,
                    entry.timeout_ms
                );
                // A `timeout = 0` upstream has no overall query deadline:
                // it is never raced, and never started as a race either,
                // since a detached attempt without a deadline would leak.
                let racer = self.entries.get(next);
                if entry.timeout_ms > 0 && racer.is_some_and(|racer| racer.timeout_ms > 0) {
                    // Only shrink below 300ms when the connection is warm and recent;
                    // cold dials and post-idle reconnects keep the full handshake margin.
                    let delay = if entry.is_warm() {
                        entry.stats.adaptive_hedge_delay(HEDGE_DELAY)
                    } else {
                        HEDGE_DELAY
                    };
                    hedge_at = Some(Instant::now() + delay);
                }
                let pioneer = matches!(entry.backend, Backend::Encrypted(_))
                    .then(|| Arc::new(AtomicBool::new(false)));
                let (entry, query, flag) = (entry.clone(), share_query(&shared), pioneer.clone());
                let mut attempt = Box::pin(async move {
                    let _permit = permit;
                    (index, entry.run(&query, client_tcp, flag.as_deref()).await)
                });
                if attempts.is_empty() {
                    // Poll in the caller until we actually need a race. The
                    // owned, pinned future can then move unchanged into a task;
                    // no query is restarted and its original deadline is kept.
                    let completed = tokio::select! {
                        biased;
                        finished = &mut attempt => Some(finished),
                        () = wait_for_hedge(hedge_at) => None,
                    };
                    if let Some((_, result)) = completed {
                        let reply = self.configured_answer(
                            &self.entries[index],
                            shared.as_ref(),
                            result,
                            true,
                        );
                        if let Some(response) = failures.completed(reply) {
                            return ConfiguredOutcome::Answered(response);
                        }
                        continue;
                    }
                }
                hedged.push((attempts.spawn(attempt), pioneer));
                continue;
            }

            let (index, result) = tokio::select! {
                Some(joined) = attempts.join_next() => match joined {
                    Ok(finished) => finished,
                    Err(err) => {
                        log::debug!("upstream attempt aborted: {err}");
                        continue;
                    }
                },
                () = wait_for_hedge(hedge_at) => {
                    let slow = &self.entries[next - 1].name;
                    log::debug!("upstream {slow} slow; racing the next upstream");
                    continue;
                }
            };
            let reply = self.configured_answer(&self.entries[index], query, result, true);
            let Some(response) = failures.completed(reply) else {
                continue;
            };
            if index > 0 {
                self.entries[index].stats.record_hedge_win();
            }
            for (attempt, pioneer) in hedged {
                if pioneer.is_none_or(|flag| !flag.load(Ordering::Acquire)) {
                    attempt.abort();
                }
            }
            attempts.detach_all();
            return ConfiguredOutcome::Answered(response);
        }
        // A failed join consumed a launch slot but never completed an attempt.
        failures.finish(self.entries.len())
    }

    fn configured_answer(
        &self,
        entry: &Entry,
        query: &[u8],
        result: Result<(Vec<u8>, Option<Duration>), String>,
        track_fallback: bool,
    ) -> Option<Vec<u8>> {
        let name = &entry.name;
        let (mut response, sample_rtt) = match result {
            Ok(pair) => pair,
            Err(err) => {
                log::debug!("upstream {name}: {err}");
                entry.stats.record_err();
                *entry.last_failure.lock().unwrap() = err;
                return None;
            }
        };
        // Every backend validates before returning from Entry::attempt. Do not
        // parse the same question again here; this layer only selects answers.
        if response[3] & 0x0f == 2 {
            entry.stats.record_servfail();
        } else {
            entry.stats.record_ok(sample_rtt);
            if track_fallback {
                let fallback_was_active = self.fallback_active.swap(false, Ordering::Relaxed);
                let fallback_had_failed = self.fallback_failed.swap(false, Ordering::Relaxed);
                if fallback_was_active {
                    log::info!("configured DNS upstreams recovered; system fallback inactive");
                    if let Some(flush) = &self.recovery_flush {
                        flush.notify_one();
                    }
                } else if fallback_had_failed {
                    log::info!("configured DNS upstreams recovered after a SERVFAIL episode");
                }
            }
        }
        // Transports may rewrite the DNS ID (DoQ pins it to 0).
        response[..2].copy_from_slice(&query[..2]);
        Some(response)
    }

    fn failure_summary(&self) -> String {
        let failures: Vec<String> = self
            .entries
            .iter()
            .map(|entry| format!("{}: {}", entry.name, entry.last_failure.lock().unwrap()))
            .collect();
        failures.join("; ")
    }

    /// The caller monitors the selected interface and servers for changes.
    pub async fn forward_scoped(
        &self,
        query: &[u8],
        client_tcp: bool,
        route: &crate::osdns::ScopedRoute,
    ) -> Option<Answer> {
        let _permit = self.system_attempts.try_acquire().ok()?;
        let interface = route.interface?;
        for &server in &route.servers {
            if is_self_address(server, &self.listeners) {
                continue;
            }
            let attempt = legacy::query_scoped(server, query, client_tcp, interface);
            let result = tokio::time::timeout(Duration::from_secs(2), attempt).await;
            if let Ok(Ok(response)) = result
                && response[3] & 15 != 2
            {
                return Some(Answer {
                    bytes: response,
                    cacheable: false,
                });
            }
        }
        None
    }

    async fn query_system_servers(
        &self,
        query: &[u8],
        client_tcp: bool,
        track_fallback: bool,
    ) -> Option<Vec<u8>> {
        let _permit = self.system_attempts.try_acquire().ok()?;
        let mut updates = self.system_updates();
        let system_fallback = updates.borrow_and_update().clone();
        if system_fallback.is_empty() {
            if track_fallback && !self.fallback_failed.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "all configured upstreams failed ({}) and no system DNS fallback is available; returning SERVFAIL",
                    self.failure_summary()
                );
            }
            return None;
        }
        if track_fallback {
            self.system_fallback_queries.fetch_add(1, Ordering::Relaxed);
            if !self.fallback_active.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "all configured upstreams failed ({}); using pre-takeover system DNS directly",
                    self.failure_summary()
                );
            }
        }
        for server in &system_fallback {
            let attempt = legacy::query(*server, query, client_tcp);
            let result = tokio::select! {
                biased;
                _ = updates.changed() => return None,
                result = tokio::time::timeout(Duration::from_secs(2), attempt) => result,
            };
            match result {
                Ok(Ok(mut response)) => {
                    // legacy::query already checks the ID and question, including TCP retries.
                    if response[3] & 0x0f == 2 {
                        log::debug!("system DNS fallback {server}: SERVFAIL");
                        continue;
                    }
                    if track_fallback {
                        crate::wire::cap_all_ttls(&mut response, FALLBACK_TTL_CAP);
                        if self.fallback_failed.swap(false, Ordering::Relaxed) {
                            log::info!("system DNS fallback recovered");
                        }
                    }
                    return Some(response);
                }
                Ok(Err(err)) => log::debug!("system DNS fallback {server}: {err}"),
                Err(_) => log::debug!("system DNS fallback {server}: timeout after 2000ms"),
            }
        }
        if track_fallback && !self.fallback_failed.swap(true, Ordering::Relaxed) {
            log::warn!("system DNS fallback also failed; returning SERVFAIL");
        }
        None
    }
}

async fn wait_for_hedge(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

impl Entry {
    async fn run(
        &self,
        query: &Bytes,
        client_tcp: bool,
        pioneer: Option<&AtomicBool>,
    ) -> Result<(Vec<u8>, Option<Duration>), String> {
        let deadline =
            (self.timeout_ms > 0).then(|| Instant::now() + Duration::from_millis(self.timeout_ms));
        self.attempt(query, client_tcp, deadline, pioneer).await
    }

    async fn attempt(
        &self,
        query: &Bytes,
        client_tcp: bool,
        deadline: Option<Instant>,
        pioneer: Option<&AtomicBool>,
    ) -> Result<(Vec<u8>, Option<Duration>), String> {
        match &self.backend {
            Backend::Legacy {
                host,
                port,
                ip,
                stack,
                bootstrap,
                deny,
            } => {
                if let Some(ip) = ip {
                    let started = Instant::now();
                    return legacy::query_with_deadline(
                        SocketAddr::new(*ip, *port),
                        query,
                        client_tcp,
                        deadline,
                    )
                    .await
                    .map(|response| (response, Some(started.elapsed())))
                    .map_err(|err| {
                        if err == "timeout" {
                            format!("timeout after {}ms", self.timeout_ms)
                        } else {
                            err
                        }
                    });
                }
                Box::pin(legacy_bootstrap_attempt(
                    host,
                    *port,
                    *stack,
                    bootstrap,
                    deny,
                    query,
                    client_tcp,
                    deadline,
                    self.timeout_ms,
                ))
                .await
            }
            Backend::Encrypted(channel) => {
                let (response, send_rtt) = channel.query_timed(query, deadline, pioneer).await?;
                crate::wire::validate_response(query, &response)
                    .map_err(|err| format!("rejected response: {err}"))?;
                Ok((response, send_rtt))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn legacy_bootstrap_attempt(
    host: &str,
    port: u16,
    stack: IpStack,
    bootstrap: &Arc<Bootstrap>,
    deny: &[SocketAddr],
    query: &[u8],
    client_tcp: bool,
    deadline: Option<Instant>,
    timeout_ms: u64,
) -> Result<(Vec<u8>, Option<Duration>), String> {
    let run = async {
        let ips = bootstrap.resolve(host, stack).await?;
        let count = ips.len();
        let mut last_err = None;
        for (index, &ip) in ips.iter().enumerate() {
            let addr = SocketAddr::new(ip, port);
            if is_self_address(addr, deny) {
                last_err = Some(format!("{addr} points back at our own listener"));
                continue;
            }
            let candidate_deadline = (deadline.is_some() || count > 1)
                .then(|| encrypted::dial_deadline(deadline, count - index));
            let started = Instant::now();
            match legacy::query_with_deadline(addr, query, client_tcp, candidate_deadline).await {
                Ok(response) => return Ok((response, Some(started.elapsed()))),
                Err(err) if err == "timeout" => last_err = Some(format!("timeout querying {addr}")),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| "no addresses".into()))
    };
    if let Some(at) = deadline {
        tokio::time::timeout_at(at.into(), run)
            .await
            .unwrap_or_else(|_| Err(format!("timeout after {timeout_ms}ms")))
    } else {
        run.await
    }
}

/// One self-dial rule for literal, bootstrap-resolved, and encrypted targets.
pub(crate) fn is_self_address(addr: SocketAddr, listeners: &[SocketAddr]) -> bool {
    let ip = addr.ip().to_canonical();
    listeners.iter().any(|listener| {
        listener.port() == addr.port()
            && (listener.ip().to_canonical() == ip || ip.is_loopback() || ip.is_unspecified())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[test]
    fn verify_fallback_evidence() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Event {
            TimedOut,
            JoinedWithoutResult,
            Servfail,
            Truncated,
        }
        use Event::*;

        // A task that disappeared supplied no DNS evidence. Enumerate every
        // completion order, with and without an unstarted backup.
        for n in 2..=5 {
            for code in 0..4usize.pow(n) {
                let events: Vec<_> = (0..n)
                    .map(|i| {
                        [TimedOut, JoinedWithoutResult, Servfail, Truncated][(code >> (i * 2)) & 3]
                    })
                    .collect();
                for (terminal, skipped) in [(None, 0), (None, 1), (Some(0), 0), (Some(3), 0)] {
                    let mut failures = FailedAttempts::default();
                    let mut replies = Vec::new();
                    for (i, event) in events.iter().enumerate() {
                        let result = match event {
                            TimedOut => None,
                            JoinedWithoutResult => continue,
                            Servfail | Truncated => {
                                let mut reply =
                                    crate::wire::servfail_response(&labeled_query(i as u16));
                                if *event == Truncated {
                                    reply[2] |= 2;
                                }
                                replies.push(reply.clone());
                                Some(reply)
                            }
                        };
                        assert!(failures.completed(result).is_none());
                    }
                    // A positive or negative answer from a remaining backup
                    // supersedes every earlier partial result.
                    if let Some(rcode) = terminal {
                        let mut answer = labeled_query(42).to_vec();
                        answer[2] |= 0x80;
                        answer[3] = rcode;
                        assert_eq!(failures.completed(Some(answer.clone())), Some(answer));
                        continue;
                    }
                    let all = |kind| skipped == 0 && events.iter().all(|&e| e == kind);
                    let result = failures.finish(events.len() + skipped);
                    match (replies.last(), result) {
                        (Some(last), ConfiguredOutcome::Answered(bytes)) if all(Servfail) => {
                            assert_eq!(last, &bytes)
                        }
                        (Some(last), ConfiguredOutcome::PartialServfail(bytes))
                            if !all(Servfail) =>
                        {
                            assert_eq!(last, &bytes)
                        }
                        (None, ConfiguredOutcome::AllFailed) if all(TimedOut) => {}
                        (None, ConfiguredOutcome::Incomplete) if !all(TimedOut) => {}
                        _ => panic!("incorrect fallback decision for {events:?} skipped={skipped}"),
                    }
                }
            }
        }
    }

    #[test]
    fn verify_request_storage() {
        let packet = labeled_query(1);
        let mut checked = 0;
        for encrypted in [false, true] {
            for padding in [0, 1, 512, 4000] {
                let mut wire = packet.to_vec();
                if padding != 0 {
                    wire[11] = 1;
                    wire.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0]);
                    wire.extend_from_slice(&(padding + 4u16).to_be_bytes());
                    wire.extend_from_slice(&12u16.to_be_bytes());
                    wire.extend_from_slice(&padding.to_be_bytes());
                    wire.resize(wire.len() + usize::from(padding), 0);
                }
                let mut frame = vec![0, 0];
                frame.extend_from_slice(&wire);
                for query in [Bytes::copy_from_slice(&wire), Bytes::from(frame).slice(2..)] {
                    if encrypted {
                        preflight_encrypted(&query).unwrap();
                    }
                    let first = share_query(&query);
                    let second = share_query(&first);
                    assert_eq!(first.as_ptr(), query.as_ptr());
                    assert_eq!(second.as_ptr(), query.as_ptr());
                    drop(query);
                    drop(first);
                    assert_eq!(second.as_ref(), wire);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 16);
        assert!(preflight_encrypted(&[0; 12]).is_err());
    }

    #[test]
    fn self_dial_checks_normalize_mapped_addresses_and_keep_remote_targets() {
        let listeners = [
            "127.0.0.1:53".parse().unwrap(),
            "192.0.2.1:5354".parse().unwrap(),
        ];
        for addr in [
            "127.0.0.2:53",
            "[::1]:53",
            "[::ffff:127.0.0.1]:53",
            "0.0.0.0:53",
            "192.0.2.1:5354",
            "[::ffff:192.0.2.1]:5354",
        ] {
            assert!(is_self_address(addr.parse().unwrap(), &listeners), "{addr}");
        }
        for addr in ["127.0.0.1:853", "192.0.2.2:53", "[2001:db8::53]:53"] {
            assert!(
                !is_self_address(addr.parse().unwrap(), &listeners),
                "{addr}"
            );
        }
    }

    #[test]
    fn encrypted_encoder_accepts_only_single_question_queries() {
        let base = crate::probe::QUERY.to_vec();
        assert!(preflight_encrypted(&base).is_ok());

        let mut with_opt = base.clone();
        with_opt[11] = 1;
        with_opt.extend_from_slice(&crate::wire::minimal_opt(0));
        assert!(preflight_encrypted(&with_opt).is_ok());

        let a_rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
        let tsig_rr = [0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0];

        let mut invalid: Vec<(Vec<u8>, u8)> = Vec::new();
        // Answer RR -> NOTIMP
        let mut msg = base.clone();
        msg[7] = 1;
        msg.extend_from_slice(&a_rr);
        invalid.push((msg, 4));
        // Authority RR -> NOTIMP
        let mut msg = base.clone();
        msg[9] = 1;
        msg.extend_from_slice(&a_rr);
        invalid.push((msg, 4));
        // Non-OPT additional RR -> NOTIMP
        let mut msg = base.clone();
        msg[11] = 1;
        msg.extend_from_slice(&a_rr);
        invalid.push((msg, 4));
        // QDCOUNT = 0 -> NOTIMP
        let mut msg = vec![0; 12];
        msg[2] = 0x01;
        invalid.push((msg, 4));
        // QDCOUNT = 2 -> NOTIMP
        let mut msg = base.clone();
        msg[5] = 2;
        msg.extend_from_slice(&base[12..]);
        invalid.push((msg, 4));
        // QR = 1 (Response) -> NOTIMP
        let mut msg = base.clone();
        msg[2] |= 0x80;
        invalid.push((msg, 4));
        // OpCode = Update -> NOTIMP
        let mut msg = base.clone();
        msg[2] |= 5 << 3;
        invalid.push((msg, 4));
        // TSIG signature RR -> NOTIMP
        let mut msg = base.clone();
        msg[11] = 1;
        msg.extend_from_slice(&tsig_rr);
        invalid.push((msg, 4));
        // Truncated question -> FORMERR
        invalid.push((base[..12].to_vec(), 1));
        // Duplicate OPT -> FORMERR
        let mut msg = with_opt.clone();
        msg[11] = 2;
        msg.extend_from_slice(&crate::wire::minimal_opt(0));
        invalid.push((msg, 1));
        // Truncated EDNS option TLV -> FORMERR
        let mut msg = with_opt;
        *msg.last_mut().unwrap() = 3;
        msg.extend_from_slice(&[0, 12, 0]);
        invalid.push((msg, 1));

        for (bytes, expected_rcode) in invalid {
            let err = preflight_encrypted(&bytes).expect_err("must reject invalid query");
            assert_eq!(err.bytes[3] & 0x0f, expected_rcode, "{bytes:?}");
            assert!(!err.cacheable);
        }
    }

    #[tokio::test]
    async fn changing_network_cancels_the_old_system_query_before_retry() {
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = old.local_addr().unwrap();
        let manager = Manager::new(vec![], &[], vec![addr]).unwrap();
        let query = Bytes::from_static(&TEST_QUERY);
        let request = manager.forward_split(&query, false, SplitTarget::System);
        tokio::pin!(request);
        let mut buf = [0; 512];
        tokio::select! {
            _ = &mut request => panic!("missing initial system request"),
            result = old.recv_from(&mut buf) => { result.unwrap(); }
        }
        assert!(!manager.set_system_fallback(vec![addr]));
        manager.set_system_fallback(vec![]);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), request)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            manager
                .forward_split(&query, false, SplitTarget::System)
                .await
                .is_none()
        );
        assert!(old.try_recv_from(&mut buf).is_err());
    }

    #[tokio::test]
    async fn exhausted_upstreams_use_direct_system_fallback() {
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (n, peer) = fallback.recv_from(&mut query).await.unwrap();
            query[2] |= 0x80;
            query[3] |= 0x80;
            fallback.send_to(&query[..n], peer).await.unwrap();
        });

        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let upstream = Upstream {
            name: "dead primary".into(),
            proto: Proto::Legacy,
            host: dead_addr.ip().to_string(),
            port: dead_addr.port(),
            path: String::new(),
            bootstrap_ip: Some(dead_addr.ip()),
            timeout_ms: 20,
            ip_stack: IpStack::Both,
        };
        let manager = Manager::new(
            vec![upstream],
            &["127.0.0.1:5354".parse().unwrap()],
            vec![fallback_addr],
        )
        .unwrap();
        let query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];
        let response = manager.forward(&query, false).await.unwrap();
        assert_eq!(&response[..2], &query[..2]);
        assert_ne!(response[2] & 0x80, 0);
        assert!(manager.fallback_active.load(Ordering::Relaxed));
        assert!(!manager.fallback_failed.load(Ordering::Relaxed));
        responder.await.unwrap();
        drop(dead);
    }

    #[tokio::test]
    async fn fallback_caps_positive_and_negative_ttls_and_recovery_notifies_flush() {
        let primary_down = Arc::new(AtomicBool::new(true));
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary.local_addr().unwrap();
        let primary_flag = primary_down.clone();
        let primary_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = primary.recv_from(&mut buf).await {
                if primary_flag.load(Ordering::Relaxed) {
                    continue;
                }
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[3] |= 0x80;
                reply[7] = 1;
                reply
                    .extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 198, 51, 100, 1]);
                let _ = primary.send_to(&reply, peer).await;
            }
        });

        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap();
        let fallback_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = fallback.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[3] |= 0x80;
                if reply[13] == b'n' {
                    // Negative NXDOMAIN with SOA RR TTL = 3600s and SOA.MINIMUM = 1800s.
                    reply[3] |= 3;
                    reply[9] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 6, 0, 1, 0, 0, 14, 16, 0, 24, 0xc0, 12, 0xc0, 12,
                    ]);
                    reply.extend_from_slice(&[0; 16]);
                    reply.extend_from_slice(&1800u32.to_be_bytes());
                } else {
                    // Positive A record with TTL = 300s.
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 9,
                    ]);
                }
                let _ = fallback.send_to(&reply, peer).await;
            }
        });

        let flush = Arc::new(tokio::sync::Notify::new());
        let mut manager = Manager::new(
            vec![test_upstream("primary", primary_addr, 30)],
            &[],
            vec![fallback_addr],
        )
        .unwrap();
        manager.set_recovery_flush(flush.clone());

        let pos_q = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1, b'p', 0, 0,
            1, 0, 1,
        ];
        let neg_q = [
            0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 1, b'n', 0, 0,
            1, 0, 1,
        ];

        // Intentional SplitTarget::System queries must keep their original 300s TTL.
        let split = manager
            .forward_split(&Bytes::copy_from_slice(&pos_q), false, SplitTarget::System)
            .await
            .unwrap();
        assert_eq!(
            &split.bytes[pos_q.len() + 6..pos_q.len() + 10],
            &300u32.to_be_bytes()
        );
        assert!(!manager.fallback_active.load(Ordering::Relaxed));

        // Outage fallback caps both positive (300 -> 5s) and negative SOA TTL (3600 -> 5s)
        // while leaving SOA.MINIMUM (1800s) untouched.
        let fb_pos = manager.forward(&pos_q, false).await.unwrap();
        assert_eq!(
            &fb_pos[pos_q.len() + 6..pos_q.len() + 10],
            &FALLBACK_TTL_CAP.to_be_bytes()
        );
        assert!(manager.fallback_active.load(Ordering::Relaxed));

        let fb_neg = manager.forward(&neg_q, false).await.unwrap();
        assert_eq!(
            &fb_neg[neg_q.len() + 6..neg_q.len() + 10],
            &FALLBACK_TTL_CAP.to_be_bytes()
        );
        assert_eq!(
            &fb_neg[fb_neg.len() - 4..],
            &1800u32.to_be_bytes(),
            "SOA.MINIMUM must stay intact on fallback replies"
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, flush.notified())
                .await
                .is_err(),
            "flush must not fire before primary recovery"
        );

        // Once the configured upstream answers again, fallback clears, original TTL is
        // preserved, and recovery_flush is notified exactly once.
        primary_down.store(false, Ordering::Relaxed);
        let recovered = manager.forward(&pos_q, false).await.unwrap();
        assert_eq!(
            &recovered[pos_q.len() + 6..pos_q.len() + 10],
            &300u32.to_be_bytes()
        );
        assert!(!manager.fallback_active.load(Ordering::Relaxed));
        tokio::time::timeout(Duration::from_secs(1), flush.notified())
            .await
            .expect("recovery from fallback must trigger an OS cache flush");

        // Subsequent normal queries do not spuriously trigger another flush.
        let steady = manager.forward(&pos_q, false).await.unwrap();
        assert_eq!(
            &steady[pos_q.len() + 6..pos_q.len() + 10],
            &300u32.to_be_bytes()
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, flush.notified())
                .await
                .is_err()
        );

        primary_task.abort();
        fallback_task.abort();
    }

    fn test_upstream(name: &str, addr: SocketAddr, timeout_ms: u64) -> Upstream {
        Upstream {
            name: name.into(),
            proto: Proto::Legacy,
            host: addr.ip().to_string(),
            port: addr.port(),
            path: String::new(),
            bootstrap_ip: Some(addr.ip()),
            timeout_ms,
            ip_stack: IpStack::Both,
        }
    }

    const TEST_QUERY: [u8; 17] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];

    /// Documented hazard, locked in as a regression test: with an explicit
    /// `timeout = 0`, a silent single-IP legacy server can hang the query and
    /// the healthy second upstream is never consulted.
    #[tokio::test]
    async fn zero_timeout_never_fails_over_past_a_blackhole() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("blackhole", blackhole.local_addr().unwrap(), 0),
                test_upstream("healthy", healthy.local_addr().unwrap(), 0),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        let pending = tokio::time::timeout(
            Duration::from_millis(300),
            manager.forward(&TEST_QUERY, false),
        )
        .await;
        assert!(pending.is_err(), "timeout=0 must hang, not fail over");

        let mut buf = [0u8; 512];
        assert!(blackhole.try_recv_from(&mut buf).is_ok());
        assert!(
            healthy.try_recv_from(&mut buf).is_err(),
            "healthy upstream must receive zero packets"
        );
    }

    fn labeled_query(id: u16) -> Bytes {
        let mut query = Vec::from(id.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        query.into()
    }

    /// Spawn a UDP responder that echoes with QR set; `mutate_name` turns it
    /// into a liar answering a different question.
    async fn udp_responder(mutate_name: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut message = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut message).await.unwrap();
            message[2] |= 0x80;
            if mutate_name {
                message[13] = b'z';
            }
            sock.send_to(&message[..n], peer).await.unwrap();
        });
        (addr, task)
    }

    #[tokio::test]
    async fn responses_answering_a_different_question_are_rejected() {
        let (liar_addr, liar) = udp_responder(true).await;
        let (healthy_addr, healthy) = udp_responder(false).await;
        let manager = Manager::new(
            vec![
                test_upstream("liar", liar_addr, 200),
                test_upstream("healthy", healthy_addr, 200),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        let query = labeled_query(0x4242);
        let response = manager.forward(&query, false).await.unwrap();
        assert_eq!(response[13], b'a', "answer must echo the real question");
        liar.await.unwrap();
        healthy.await.unwrap();
    }

    #[tokio::test]
    async fn fallback_responses_are_validated_too() {
        let (liar_addr, liar) = udp_responder(true).await;
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let manager = Manager::new(
            vec![test_upstream("dead", dead.local_addr().unwrap(), 20)],
            &["127.0.0.1:5354".parse().unwrap()],
            vec![liar_addr],
        )
        .unwrap();

        let query = labeled_query(0x4243);
        assert!(manager.forward(&query, false).await.is_none());
        assert!(manager.fallback_failed.load(Ordering::Relaxed));
        liar.await.unwrap();
        drop(dead);
    }

    /// Control group: any positive timeout restores ordered failover.
    #[tokio::test]
    async fn bounded_timeout_fails_over_to_the_healthy_upstream() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (n, peer) = healthy.recv_from(&mut query).await.unwrap();
            query[2] |= 0x80;
            healthy.send_to(&query[..n], peer).await.unwrap();
        });

        let manager = Manager::new(
            vec![
                test_upstream("blackhole", blackhole.local_addr().unwrap(), 200),
                test_upstream("healthy", healthy_addr, 200),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        let response = manager.forward(&TEST_QUERY, false).await.unwrap();
        assert_eq!(&response[..2], &TEST_QUERY[..2]);
        assert_ne!(response[2] & 0x80, 0);
        responder.await.unwrap();

        let mut buf = [0u8; 512];
        assert!(blackhole.try_recv_from(&mut buf).is_ok());
    }

    #[tokio::test]
    async fn silent_upstream_is_raced_well_before_its_timeout() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (healthy_addr, healthy) = udp_responder(false).await;
        let manager = Manager::new(
            vec![
                test_upstream("blackhole", blackhole.local_addr().unwrap(), 5000),
                test_upstream("healthy", healthy_addr, 5000),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        let started = Instant::now();
        let response = manager.forward(&TEST_QUERY, false).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(&response[..2], &TEST_QUERY[..2]);
        assert!(elapsed >= HEDGE_DELAY, "raced too early: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "waited out: {elapsed:?}");
        healthy.await.unwrap();

        let mut buf = [0u8; 512];
        assert!(blackhole.try_recv_from(&mut buf).is_ok());
    }

    #[tokio::test]
    async fn servfail_racer_does_not_discard_a_successful_primary() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary.local_addr().unwrap();
        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup_addr = backup.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut primary_query = [0u8; 512];
            let (n, peer) = primary.recv_from(&mut primary_query).await.unwrap();
            let mut backup_query = [0u8; 512];
            let (m, backup_peer) = backup.recv_from(&mut backup_query).await.unwrap();
            backup_query[2] |= 0x80;
            backup_query[3] = 0x82;
            backup
                .send_to(&backup_query[..m], backup_peer)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            primary_query[2] |= 0x80;
            primary.send_to(&primary_query[..n], peer).await.unwrap();
        });
        let manager = Manager::new(
            vec![
                test_upstream("slow success", primary_addr, 1000),
                test_upstream("fast SERVFAIL", backup_addr, 1000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        let response = manager.forward(&TEST_QUERY, false).await.unwrap();
        assert_eq!(response[3] & 0x0f, 0);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn negative_answers_are_not_treated_as_server_failure() {
        for rcode in [0, 3, 5] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = server.local_addr().unwrap();
            let responder = tokio::spawn(async move {
                let mut query = [0u8; 512];
                let (n, peer) = server.recv_from(&mut query).await.unwrap();
                query[2] |= 0x80;
                query[3] = 0x80 | rcode;
                server.send_to(&query[..n], peer).await.unwrap();
            });
            let manager =
                Manager::new(vec![test_upstream("answer", addr, 1000)], &[], Vec::new()).unwrap();
            let response = manager.forward(&TEST_QUERY, false).await.unwrap();
            assert_eq!(response[3] & 0x0f, rcode);
            responder.await.unwrap();
        }
    }

    #[tokio::test]
    async fn losing_legacy_attempts_release_their_budget_before_the_timeout() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (healthy_addr, healthy) = udp_responder(false).await;
        let manager = Manager::new(
            vec![
                test_upstream("blackhole", blackhole.local_addr().unwrap(), 5000),
                test_upstream("healthy", healthy_addr, 5000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        manager.forward(&TEST_QUERY, false).await.unwrap();
        healthy.await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
    }

    #[tokio::test]
    async fn promoting_a_slow_attempt_to_a_task_never_resends_it() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (backup_addr, backup) = udp_responder(false).await;
        let manager = Manager::new(
            vec![
                test_upstream("slow", primary.local_addr().unwrap(), 5000),
                test_upstream("backup", backup_addr, 5000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        manager.forward(&TEST_QUERY, false).await.unwrap();
        backup.await.unwrap();
        tokio::task::yield_now().await;
        let mut packet = [0; 512];
        assert!(primary.try_recv_from(&mut packet).is_ok());
        assert!(
            primary.try_recv_from(&mut packet).is_err(),
            "moving the future must not restart the request"
        );
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
    }

    #[tokio::test]
    async fn cancelling_an_inline_multi_upstream_attempt_releases_its_budget() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("slow", primary.local_addr().unwrap(), 5000),
                test_upstream("backup", backup.local_addr().unwrap(), 5000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                manager.forward(&TEST_QUERY, false)
            )
            .await
            .is_err()
        );
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
        assert!(backup.try_recv_from(&mut [0; 512]).is_err());
    }

    #[tokio::test]
    async fn budget_blocked_hedge_still_tries_the_backup_after_primary_timeout() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (healthy_addr, healthy) = udp_responder(false).await;
        let manager = Manager::new(
            vec![
                test_upstream("blackhole", blackhole.local_addr().unwrap(), 400),
                test_upstream("healthy", healthy_addr, 1000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        let _reserved = manager
            .attempts
            .acquire_many((MAX_ATTEMPTS - 1) as u32)
            .await
            .unwrap();
        let response =
            tokio::time::timeout(Duration::from_secs(2), manager.forward(&TEST_QUERY, false))
                .await
                .unwrap()
                .expect("the backup must not be skipped when the hedge has no budget");
        assert_eq!(response[3] & 0x0f, 0);
        healthy.await.unwrap();
        assert_eq!(manager.attempts.available_permits(), 1);
    }

    #[tokio::test]
    async fn exhausted_attempt_budget_never_opens_an_upstream_socket() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(
            vec![test_upstream("blocked", server.local_addr().unwrap(), 1000)],
            &[],
            vec![server.local_addr().unwrap()],
        )
        .unwrap();
        let _reserved = manager
            .attempts
            .acquire_many(MAX_ATTEMPTS as u32)
            .await
            .unwrap();
        assert!(manager.forward(&TEST_QUERY, false).await.is_none());
        assert!(server.try_recv_from(&mut [0; 512]).is_err());
    }

    #[tokio::test]
    async fn zero_timeout_upstream_is_never_started_as_a_race() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary.local_addr().unwrap();
        let slow_answer = tokio::spawn(async move {
            let mut message = [0u8; 512];
            let (n, peer) = primary.recv_from(&mut message).await.unwrap();
            tokio::time::sleep(HEDGE_DELAY + Duration::from_millis(100)).await;
            message[2] |= 0x80;
            primary.send_to(&message[..n], peer).await.unwrap();
        });
        let unbounded = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("slow primary", primary_addr, 5000),
                test_upstream("unbounded", unbounded.local_addr().unwrap(), 0),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        manager.forward(&TEST_QUERY, false).await.unwrap();
        slow_answer.await.unwrap();
        let mut buf = [0u8; 512];
        assert!(
            unbounded.try_recv_from(&mut buf).is_err(),
            "a deadline-free attempt must not be raced and then detached"
        );
    }

    #[tokio::test]
    async fn answering_upstream_is_not_raced() {
        let (primary_addr, primary) = udp_responder(false).await;
        let standby = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("primary", primary_addr, 5000),
                test_upstream("standby", standby.local_addr().unwrap(), 5000),
            ],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();

        manager.forward(&TEST_QUERY, false).await.unwrap();
        primary.await.unwrap();
        tokio::time::sleep(HEDGE_DELAY + Duration::from_millis(100)).await;
        let mut buf = [0u8; 512];
        assert!(
            standby.try_recv_from(&mut buf).is_err(),
            "standby must not see queries the primary answered"
        );
    }

    #[tokio::test]
    async fn exhausted_upstreams_record_missing_system_fallback_once() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let upstream = Upstream {
            name: "dead primary".into(),
            proto: Proto::Legacy,
            host: dead_addr.ip().to_string(),
            port: dead_addr.port(),
            path: String::new(),
            bootstrap_ip: Some(dead_addr.ip()),
            timeout_ms: 20,
            ip_stack: IpStack::Both,
        };
        let manager = Manager::new(
            vec![upstream],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();
        let query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];

        assert!(manager.forward(&query, false).await.is_none());
        assert!(manager.fallback_failed.load(Ordering::Relaxed));
        assert!(!manager.fallback_active.load(Ordering::Relaxed));
        assert!(manager.forward(&query, false).await.is_none());
        assert!(manager.fallback_failed.load(Ordering::Relaxed));
        drop(dead);
    }
    #[tokio::test]
    async fn servfail_from_any_configured_upstream_never_uses_system_dns() {
        for count in [1, 2] {
            let configured = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = configured.local_addr().unwrap();
            let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let responder = tokio::spawn(async move {
                for _ in 0..count {
                    let mut buf = [0; 512];
                    let (n, peer) = configured.recv_from(&mut buf).await.unwrap();
                    buf[2] |= 0x80;
                    buf[3] = 0x82;
                    configured.send_to(&buf[..n], peer).await.unwrap();
                }
            });
            let manager = Manager::new(
                (0..count)
                    .map(|_| test_upstream("SERVFAIL", addr, 100))
                    .collect(),
                &[],
                vec![fallback.local_addr().unwrap()],
            )
            .unwrap();
            let response = manager.forward(&labeled_query(7), false).await.unwrap();
            assert_eq!(response[3] & 15, 2);
            assert!(!manager.fallback_active.load(Ordering::Relaxed));
            assert!(fallback.try_recv_from(&mut [0; 512]).is_err());
            responder.await.unwrap();
        }
    }

    #[tokio::test]
    async fn partial_servfail_cannot_be_cached_or_trigger_system_fallback() {
        for silent in [false, true] {
            let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let last = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let manager = Manager::new(
                vec![
                    test_upstream("first", first.local_addr().unwrap(), 100),
                    test_upstream("last", last.local_addr().unwrap(), 500),
                ],
                &[],
                vec![fallback.local_addr().unwrap()],
            )
            .unwrap();
            let responder = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (n, peer) = first.recv_from(&mut buf).await.unwrap();
                if !silent {
                    let mut reply = crate::wire::servfail_response(&buf[..n]);
                    reply[2] |= 2; // A truncated error is not reusable.
                    first.send_to(&reply, peer).await.unwrap();
                }
                let (n, peer) = last.recv_from(&mut buf).await.unwrap();
                last.send_to(&crate::wire::servfail_response(&buf[..n]), peer)
                    .await
                    .unwrap();
            });
            let answer = manager
                .forward_answer(&labeled_query(7), false)
                .await
                .unwrap();
            assert_eq!(answer.bytes[3] & 15, 2);
            assert!(!answer.cacheable);
            assert!(fallback.try_recv_from(&mut [0; 512]).is_err());
            responder.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unsupported_encrypted_queries_are_answered_locally() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut upstream = test_upstream("encrypted", socket.local_addr().unwrap(), 100);
        upstream.proto = Proto::Dot;
        let manager =
            Manager::new(vec![upstream], &[], vec![socket.local_addr().unwrap()]).unwrap();
        for (query, rcode) in [
            (vec![0; 12], 4),
            (vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], 1),
        ] {
            let answer = manager
                .forward_answer(&Bytes::from(query), false)
                .await
                .unwrap();
            assert_eq!(answer.bytes[3] & 15, rcode);
            assert!(!answer.cacheable);
        }
        assert!(socket.try_recv_from(&mut [0; 512]).is_err());
    }

    #[tokio::test]
    #[ignore = "manual saturated preflight and admission benchmark"]
    async fn benchmark_saturated_dispatch() {
        use std::hint::black_box;
        let query = Bytes::from_static(&TEST_QUERY);
        for count in [1, 2, 32, 512] {
            let manager = Manager::new(
                (0..count)
                    .map(|_| test_upstream("test", "127.0.0.1:53".parse().unwrap(), 100))
                    .collect(),
                &[],
                vec![],
            )
            .unwrap();
            let _held = manager
                .attempts
                .acquire_many(MAX_ATTEMPTS as u32)
                .await
                .unwrap();
            let mut times = [0.; 7];
            for time in &mut times {
                let start = Instant::now();
                for _ in 0..100_000 {
                    assert!(
                        manager
                            .forward_answer(black_box(&query), false)
                            .await
                            .is_none()
                    );
                }
                *time = start.elapsed().as_nanos() as f64 / 100_000.;
            }
            times.sort_by(f64::total_cmp);
            println!(
                "saturated upstreams={count} median={:.1} ns/query",
                times[3]
            );
        }
    }

    #[tokio::test]
    async fn verify_saturated_dispatch() {
        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fallback = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&upstream, &fallback] {
            socket.set_nonblocking(true).unwrap();
        }
        let mut checked = 0;
        for count in 1..=4 {
            for mask in 0..1usize << count {
                let entries = (0..count).map(|i| {
                    let mut up = test_upstream("test", upstream.local_addr().unwrap(), 100);
                    if mask & (1 << i) != 0 {
                        up.proto = [Proto::Dot, Proto::Doh, Proto::Doh3, Proto::Doq][i];
                    }
                    up
                });
                let manager =
                    Manager::new(entries.collect(), &[], vec![fallback.local_addr().unwrap()])
                        .unwrap();
                let held = manager
                    .attempts
                    .acquire_many(MAX_ATTEMPTS as u32)
                    .await
                    .unwrap();
                for tcp in [false, true] {
                    for (query, expected) in [
                        (&TEST_QUERY[..], None),
                        (&[0; 12][..], Some(4)),
                        (&TEST_QUERY[..12], Some(1)),
                    ] {
                        let query = &Bytes::copy_from_slice(query);
                        for selected in std::iter::once(None).chain((0..count).map(Some)) {
                            let (answer, encrypted) = match selected {
                                Some(i) => (
                                    manager
                                        .forward_split(query, tcp, SplitTarget::Upstream(i))
                                        .await,
                                    mask & (1 << i) != 0,
                                ),
                                None => (manager.forward_answer(query, tcp).await, mask != 0),
                            };
                            let code = answer.map(|a| {
                                assert!(!a.cacheable);
                                assert_eq!(a.bytes[..2], query[..2]);
                                a.bytes[3] & 15
                            });
                            assert_eq!(
                                code,
                                expected.filter(|_| encrypted),
                                "n={count}, mask={mask}, route={selected:?}"
                            );
                            assert!(!manager.fallback_active.load(Ordering::Relaxed));
                            assert_eq!(
                                manager.system_attempts.available_permits(),
                                MAX_SYSTEM_ATTEMPTS
                            );
                            checked += 1;
                        }
                    }
                }
                drop(held);
                assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
            }
        }
        assert_eq!(checked, 768);
        for socket in [&upstream, &fallback] {
            assert_eq!(
                socket.recv_from(&mut [0; 512]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn genuine_upstream_exhaustion_uses_independent_system_attempts_budget() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = fallback.recv_from(&mut buf).await.unwrap();
            seen_tx.send(()).unwrap();
            release_rx.await.unwrap();
            buf[2] |= 0x80;
            buf[3] |= 0x80;
            fallback.send_to(&buf[..n], peer).await.unwrap();
        });

        let manager = Arc::new(
            Manager::new(
                vec![test_upstream("dead", dead_addr, 20)],
                &[],
                vec![fallback_addr],
            )
            .unwrap(),
        );
        let mgr = manager.clone();
        let pending = tokio::spawn(async move { mgr.forward(&TEST_QUERY, false).await });
        seen_rx.await.unwrap();
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
        assert_eq!(
            manager.system_attempts.available_permits(),
            MAX_SYSTEM_ATTEMPTS - 1
        );
        // Saturating remaining system_attempts blocks a second fallback query.
        let _sys_reserved = manager
            .system_attempts
            .acquire_many((MAX_SYSTEM_ATTEMPTS - 1) as u32)
            .await
            .unwrap();
        assert!(manager.forward(&TEST_QUERY, false).await.is_none());
        release_tx.send(()).unwrap();
        assert!(pending.await.unwrap().is_some());
        responder.await.unwrap();
        drop(dead);
    }

    #[tokio::test]
    async fn servfail_does_not_clear_fallback_active() {
        let configured = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = configured.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = configured.recv_from(&mut buf).await.unwrap();
            buf[2] |= 0x80;
            buf[3] = 0x82;
            configured.send_to(&buf[..n], peer).await.unwrap();
        });
        let manager =
            Manager::new(vec![test_upstream("SERVFAIL", addr, 100)], &[], vec![]).unwrap();
        manager.fallback_active.store(true, Ordering::Relaxed);
        let response = manager.forward(&labeled_query(9), false).await.unwrap();
        assert_eq!(response[3] & 0x0f, 2);
        assert!(manager.fallback_active.load(Ordering::Relaxed));
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn legacy_multi_ip_fails_over_when_first_ip_blackholes() {
        let (blackhole, healthy, port) = loop {
            let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = blackhole.local_addr().unwrap().port();
            if let Ok(healthy) =
                UdpSocket::bind(SocketAddr::new("::1".parse().unwrap(), port)).await
            {
                break (blackhole, healthy, port);
            }
        };
        let responder = tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (n, peer) = healthy.recv_from(&mut query).await.unwrap();
            query[2] |= 0x80;
            healthy.send_to(&query[..n], peer).await.unwrap();
        });
        let up = Upstream {
            name: "multi-ip legacy".into(),
            proto: Proto::Legacy,
            host: "dns.example".into(),
            port,
            path: String::new(),
            bootstrap_ip: None,
            timeout_ms: 400,
            ip_stack: IpStack::Both,
        };
        let manager = Manager::new(vec![up], &[], Vec::new()).unwrap();
        let Backend::Legacy { bootstrap, .. } = &manager.entries[0].backend else {
            unreachable!();
        };
        bootstrap.seed_test_ips(
            "dns.example",
            IpStack::Both,
            &[blackhole.local_addr().unwrap().ip(), "::1".parse().unwrap()],
        );

        let response = manager.forward(&TEST_QUERY, false).await.unwrap();
        assert_eq!(&response[..2], &TEST_QUERY[..2]);
        assert_ne!(response[2] & 0x80, 0);
        responder.await.unwrap();
        let mut buf = [0u8; 512];
        assert!(blackhole.try_recv_from(&mut buf).is_ok());
    }

    #[tokio::test]
    async fn verify_scoped_servfail_failover() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let route = crate::osdns::ScopedRoute {
            suffix: "a".into(),
            interface: std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()),
            servers: vec![first.local_addr().unwrap(), second.local_addr().unwrap()],
        };
        let manager = Manager::new(vec![], &[], vec![]).unwrap();
        let query = labeled_query(7);
        let request = manager.forward_scoped(&query, false, &route);
        tokio::pin!(request);

        for (server, rcode) in [(first, 2), (second, 0)] {
            let mut buf = [0; 512];
            let (n, peer) = tokio::select! {
                answer = &mut request => panic!("scoped forwarding ended early: {answer:?}"),
                received = server.recv_from(&mut buf) => received.unwrap(),
            };
            // The upstream transaction ID is randomized for each attempt.
            assert_eq!(&buf[2..n], &query[2..]);
            buf[2] |= 0x80;
            buf[3] = 0x80 | rcode;
            server.send_to(&buf[..n], peer).await.unwrap();
        }
        let mut expected = query.to_vec();
        expected[2..4].copy_from_slice(&[0x81, 0x80]);
        assert_eq!(request.await.unwrap().bytes, expected);
    }

    #[tokio::test]
    async fn forward_split_routes_system_upstream_and_direct_without_fallback_state() {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (secondary_addr, secondary_task) = udp_responder(false).await;
        let (system_addr, system_task) = udp_responder(false).await;
        let (direct_addr, direct_task) = udp_responder(false).await;
        let listener_addr: SocketAddr = "127.0.0.1:5354".parse().unwrap();

        let manager = Manager::new(
            vec![
                test_upstream("primary", primary.local_addr().unwrap(), 100),
                test_upstream("secondary", secondary_addr, 200),
            ],
            &[listener_addr],
            vec![system_addr],
        )
        .unwrap();

        let sys_ans = manager
            .forward_split(&labeled_query(1), false, SplitTarget::System)
            .await
            .unwrap();
        assert!(!sys_ans.cacheable);
        assert!(!manager.fallback_active.load(Ordering::Relaxed));
        assert!(!manager.fallback_failed.load(Ordering::Relaxed));
        system_task.await.unwrap();

        manager.set_system_fallback(Vec::new());
        assert!(
            manager
                .forward_split(&labeled_query(2), false, SplitTarget::System)
                .await
                .is_none()
        );
        assert!(!manager.fallback_failed.load(Ordering::Relaxed));

        manager.fallback_active.store(true, Ordering::Relaxed);
        let up_ans = manager
            .forward_split(&labeled_query(3), false, SplitTarget::Upstream(1))
            .await
            .unwrap();
        assert!(up_ans.cacheable);
        assert!(manager.fallback_active.load(Ordering::Relaxed));
        secondary_task.await.unwrap();

        let direct_ans = manager
            .forward_split(&labeled_query(4), false, SplitTarget::Direct(direct_addr))
            .await
            .unwrap();
        assert!(!direct_ans.cacheable);
        direct_task.await.unwrap();

        assert!(
            manager
                .forward_split(&labeled_query(5), false, SplitTarget::Direct(listener_addr))
                .await
                .is_none()
        );
        assert!(primary.try_recv_from(&mut [0u8; 512]).is_err());
    }

    #[tokio::test]
    async fn adaptive_hedging_races_warm_fast_primary_below_300ms_and_keeps_300ms_when_cold() {
        // 1) Warm fast primary (5 quick replies -> EWMA ~1ms) hedges at ~50ms when blackholed.
        let primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let primary_addr = primary.local_addr().unwrap();
        let backup = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let backup_addr = backup.local_addr().unwrap();

        let p_sock = primary.clone();
        let p_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..5 {
                let (n, peer) = p_sock.recv_from(&mut buf).await.unwrap();
                buf[2] |= 0x80;
                p_sock.send_to(&buf[..n], peer).await.unwrap();
            }
            let _ = p_sock.recv_from(&mut buf).await;
        });
        let b_sock = backup.clone();
        let b_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = b_sock.recv_from(&mut buf).await.unwrap();
            buf[2] |= 0x80;
            b_sock.send_to(&buf[..n], peer).await.unwrap();
        });

        let manager = Manager::new(
            vec![
                test_upstream("primary", primary_addr, 2000),
                test_upstream("backup", backup_addr, 2000),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();

        for i in 0..5 {
            assert!(manager.forward(&labeled_query(i), false).await.is_some());
        }
        let started = Instant::now();
        let ans = manager.forward(&labeled_query(6), false).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(ans[3] & 0x0f, 0);
        assert!(
            elapsed < Duration::from_millis(200),
            "warm adaptive hedge should fire around 50ms; took {elapsed:?}"
        );
        assert_eq!(manager.upstream_snapshots()[1].hedges_won, 1);
        p_task.abort();
        b_task.await.unwrap();

        // 2) Cold encrypted primary with warmed EWMA stats MUST still wait full 300ms
        // so TCP/QUIC + X25519MLKEM768 handshakes do not falsely trigger backup hedging.
        let (backup2_addr, backup2_task) = udp_responder(false).await;
        let cold_enc = Upstream {
            name: "cold-doq".into(),
            proto: Proto::Doq,
            host: "resolver.test".into(),
            port: 853,
            path: String::new(),
            bootstrap_ip: Some("192.0.2.53".parse().unwrap()),
            timeout_ms: 2000,
            ip_stack: IpStack::V4,
        };
        let mgr2 = Manager::new(
            vec![cold_enc, test_upstream("backup2", backup2_addr, 2000)],
            &[],
            Vec::new(),
        )
        .unwrap();
        // Pre-warm EWMA to 10ms, while encrypted slot has no active connection (is_warm == false).
        for _ in 0..10 {
            mgr2.entries[0]
                .stats
                .record_ok(Some(Duration::from_millis(10)));
        }
        assert!(!mgr2.entries[0].is_warm());
        let t0 = Instant::now();
        let ans2 = mgr2.forward(&labeled_query(7), false).await.unwrap();
        let cold_hedge = t0.elapsed();
        assert_eq!(ans2[3] & 0x0f, 0);
        assert!(
            cold_hedge >= HEDGE_DELAY,
            "cold encrypted primary must keep full 300ms handshake margin; hedged in {cold_hedge:?}"
        );
        backup2_task.await.unwrap();
    }

    #[test]
    fn a_cancelled_racer_and_a_timeout_cannot_authorize_system_fallback() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("primary", addr, 30_000),
                test_upstream("backup", addr, 10),
            ],
            &[],
            Vec::new(),
        )
        .unwrap();
        let query = labeled_query(1);
        let mut request = std::pin::pin!(manager.forward_configured(&query, false));

        // Keep the caller alive while shutting down the runtime that owns
        // the still-pending primary. The backup has already timed out.
        let first = runtime();
        first.block_on(async {
            let backup_finished = std::future::poll_fn(|cx| {
                assert!(request.as_mut().poll(cx).is_pending());
                if manager.entries[1].last_failure.lock().unwrap().is_empty() {
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            });
            tokio::time::timeout(Duration::from_secs(5), backup_finished)
                .await
                .unwrap();
        });
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS - 1);
        drop(first);
        let decision = runtime().block_on(request);
        assert!(matches!(decision, ForwardDecision::Failed));
        assert_eq!(manager.attempts.available_permits(), MAX_ATTEMPTS);
    }

    #[tokio::test]
    async fn losing_the_last_permit_between_upstreams_never_reaches_system_dns() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let system = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let manager = Manager::new(
            vec![
                test_upstream("first", addr, 50),
                test_upstream("second", addr, 50),
            ],
            &[],
            vec![system.local_addr().unwrap()],
        )
        .unwrap();
        let _others = manager
            .attempts
            .acquire_many((MAX_ATTEMPTS - 1) as u32)
            .await
            .unwrap();
        // Another query takes the permit as soon as the first upstream times out.
        let rival = manager.attempts.clone();
        let query = labeled_query(1);
        let forward = manager.forward_answer(&query, false);
        tokio::pin!(forward);
        assert!(futures_pending(&mut forward).await);
        let rival = tokio::spawn(async move { rival.acquire_owned().await.unwrap() });
        assert!(forward.await.is_none(), "overload must fail closed");
        drop(rival.await.unwrap());
        assert_eq!(
            system.try_recv(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "an untried upstream has not failed"
        );
        assert_eq!(manager.system_fallback_queries(), 0);
    }

    /// Poll once and report whether the future is still waiting.
    async fn futures_pending<F: Future + Unpin>(future: &mut F) -> bool {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::pin::Pin::new(&mut *future).poll(cx).is_pending())
        })
        .await
    }
}
