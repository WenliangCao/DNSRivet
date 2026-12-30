//! UDP + TCP DNS listener loops feeding the cache and upstream manager.

mod cache;
mod events;
mod network;

pub(crate) use network::Route;

#[cfg(test)]
use crate::config::SplitRule;
use crate::config::{Config, Service, SplitRules, SplitTarget};
use crate::control::{self, Controller, StatusSnapshot};
use crate::metrics::Metrics;
use crate::osdns::ScopedRoute;
use crate::upstream::{ForwardDecision, Manager};
use crate::wire;
use bytes::Bytes;
use cache::Cache;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

/// Bound on concurrently in-flight queries (memory backstop).
const MAX_INFLIGHT: usize = 512;
const MAX_TCP_CONNECTIONS: usize = 64;
const MAX_TCP_INFLIGHT_PER_CONN: usize = 32;
// Bound synchronous datagram draining per readiness wakeup so TCP and upstream
// tasks never starve on the single-threaded reactor.
const UDP_BATCH_LIMIT: usize = 64;
// One grace period for a duplicate. Uncacheable answers and unbounded
// upstream timeouts must not serialize the entire queue behind one leader.
const FILL_WAIT: Duration = Duration::from_millis(50);
const MAX_QUERY_SIZE: usize = 4096;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

const WATCHDOG_INTERVAL: Duration = Duration::from_secs(120);
const WATCHDOG_SLOW_INTERVAL: Duration = Duration::from_secs(1800);
/// Coalesce macOS atomic `preferences.plist` writes before reading back.
const WATCHDOG_VNODE_DEBOUNCE: Duration = Duration::from_millis(150);
/// A reassert followed by renewed drift within this window counts as a flap
/// strike (matching the original 3 × 120s window, independent of how many
/// vnode events fire in between); `FLAP_STRIKES` strikes switch to slow mode.
const FLAP_WINDOW: Duration = Duration::from_secs(360);
/// Sustained stability required before leaving slow mode (3 × 30 min).
const SLOW_MODE_RECOVERY: Duration = Duration::from_secs(3 * 1800);
const FLAP_STRIKES: u32 = 3;

fn watchdog_address(managed: bool, listeners: &[SocketAddr]) -> Option<IpAddr> {
    if !managed {
        return None;
    }
    crate::service::takeover_address(listeners).ok()
}

pub(crate) fn scoped_routes(config: &Config) -> Result<Vec<crate::osdns::ScopedRoute>, String> {
    network::discover(
        Route::current(),
        &config.listeners,
        network::Options::from(&config.service),
        &[],
    )
}

pub async fn serve(
    config: Config,
    control_socket: Option<PathBuf>,
    managed: bool,
) -> Result<(), String> {
    // Take one baseline for both startup lookup and subsequent change detection.
    let route = Route::current();
    let (system_fallback, saved) =
        match crate::osdns::fallback_servers(&config.listeners, managed, route.source()) {
            Ok(crate::osdns::Fallback { servers, saved }) => {
                if !config.service.system_fallback {
                    log::info!("automatic system DNS fallback disabled");
                } else if servers.is_empty() {
                    log::warn!("no usable system DNS fallback server was found");
                } else {
                    log::info!("system DNS fallback ready: {servers:?}");
                }
                (servers, saved)
            }
            Err(err) => {
                log::warn!("system DNS discovery failed: {err}");
                (Vec::new(), false)
            }
        };
    let retry = saved || system_fallback.is_empty();
    let mut manager = Manager::new(config.upstreams, &config.listeners, system_fallback)?;
    let options = network::Options::from(&config.service);
    if options.nat64 || options.vpn {
        let routes = network::discover(route, &config.listeners, options, &[])?;
        manager.scoped = Some(tokio::sync::watch::Sender::new(routes));
    }
    let resolver = Arc::new(Resolver::new(
        manager,
        &config.service,
        SplitRules::new(config.split_dns),
        managed,
    ));
    let tcp_connections = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));

    for addr in &config.listeners {
        let udp = UdpSocket::bind(addr)
            .await
            .map_err(|e| format!("bind udp {addr}: {e}"))?;
        let tcp = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind tcp {addr}: {e}"))?;
        log::info!("listening on {addr} (udp+tcp)");
        tokio::spawn(udp_loop(Arc::new(udp), resolver.clone()));
        tokio::spawn(tcp_loop(tcp, resolver.clone(), tcp_connections.clone()));
    }

    let effective_socket = control_socket
        .or_else(|| config.service.control_socket.map(PathBuf::from))
        .or_else(|| managed.then(|| PathBuf::from(control::DEFAULT_SOCKET_PATH)));
    let _socket_guard = if let Some(path) = effective_socket {
        match control::bind(&path) {
            Ok((listener, guard)) => {
                log::info!("control socket listening on {}", path.display());
                tokio::spawn(control::serve(listener, resolver.clone()));
                Some(guard)
            }
            Err(err) => {
                log::warn!("control socket disabled: {err}");
                None
            }
        }
    } else {
        None
    };

    // The takeover watchdog only makes sense with a loopback:53 listener
    // (service mode). Its gate — backup, marker, root — is re-evaluated on
    // every tick, never once at startup: `start` boots this daemon before it
    // writes the backup, so a one-shot check would disable the watchdog
    // forever.
    if let Some(takeover_ip) = watchdog_address(managed, &config.listeners) {
        tokio::spawn(watchdog_loop(takeover_ip, resolver.clone()));
        tokio::spawn(network::flush_loop(resolver.clone()));
    }

    tokio::spawn(network::refresh_loop(
        config.listeners,
        resolver,
        route,
        retry,
        managed,
        options,
    ));
    wait_for_shutdown().await;
    log::info!("shutting down");
    Ok(())
}

/// Periodically verify the DNS takeover and repair it when an external event
/// (a macOS update rewriting network preferences, another tool) removed it.
/// The first tick fires immediately, so a daemon restarted while DNS is
/// already drifted recovers in seconds rather than a full interval.
async fn watchdog_loop(server: IpAddr, resolver: Arc<Resolver>) {
    if !nix::unistd::geteuid().is_root() {
        log::info!("takeover watchdog inactive: not running as root");
        return;
    }
    let mut prefs_watcher =
        events::VnodeWatcher::watch(Path::new("/Library/Preferences/SystemConfiguration")).ok();
    if prefs_watcher.is_some() {
        log::debug!("takeover watchdog: kqueue VNODE active on SystemConfiguration");
    }
    let mut vnode_errors = events::ErrorLimiter::new();
    let mut interval = tokio::time::interval(WATCHDOG_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut flap = WatchdogFlap::default();
    let mut gate = crate::osdns::WatchdogGate::default();
    let mut first = true;
    loop {
        if first {
            first = false;
            interval.tick().await;
        } else {
            let vnode_event = tokio::select! {
                _ = interval.tick() => None,
                ev = async {
                    match &prefs_watcher {
                        Some(w) if !flap.slow_mode => w.wait_change().await,
                        _ => std::future::pending().await,
                    }
                } => Some(ev),
            };
            if let Some(ev) = vnode_event {
                match events::handle_watcher_result(
                    &mut prefs_watcher,
                    &mut vnode_errors,
                    ev,
                    Instant::now(),
                ) {
                    events::WatchStep::Event => {
                        Metrics::inc(&resolver.metrics.kernel_vnode_events);
                        tokio::time::sleep(WATCHDOG_VNODE_DEBOUNCE).await;
                    }
                    events::WatchStep::TransientError => {
                        tokio::time::sleep(WATCHDOG_VNODE_DEBOUNCE).await;
                    }
                    events::WatchStep::Disabled(err) => {
                        log::warn!(
                            "takeover watchdog kqueue VNODE failed repeatedly ({err}); falling back to periodic checks"
                        );
                    }
                }
            }
        }
        if !gate.is_due() {
            if flap.record_stable(Instant::now()) {
                set_watchdog_interval(&mut interval, WATCHDOG_INTERVAL);
                log::info!("DNS settings stable again; watchdog back to normal cadence");
            }
            continue;
        }
        // networksetup/scutil are blocking subprocess calls; keep them off
        // the single-threaded reactor.
        let snapshot = WatchdogSnapshot::capture(&resolver.manager, Route::current());
        let outcome =
            match tokio::task::spawn_blocking(move || crate::osdns::watchdog_tick(server)).await {
                Ok(outcome) => outcome,
                Err(err) => {
                    log::warn!("takeover watchdog task failed: {err}");
                    continue;
                }
            };
        if outcome.is_ok() {
            gate.passed();
        }
        let after = Route::current();
        match outcome {
            Ok(crate::osdns::TickOutcome::NotActive) => {
                log::debug!("takeover watchdog idle: takeover not active");
            }
            Ok(crate::osdns::TickOutcome::Clean {
                captured,
                capture_error,
            }) => {
                if let Some(captured) = captured {
                    snapshot.publish(&resolver, after, captured);
                } else if let Some(reason) = capture_error {
                    log::debug!("runtime system DNS servers not refreshed: {reason}");
                }
                if flap.record_stable(Instant::now()) {
                    set_watchdog_interval(&mut interval, WATCHDOG_INTERVAL);
                    log::info!("DNS settings stable again; watchdog back to normal cadence");
                }
            }
            Ok(crate::osdns::TickOutcome::Reasserted {
                corrected,
                captured,
                capture_error,
            }) => {
                log::warn!(
                    "system DNS no longer pointed at {server} on {corrected:?}; takeover reasserted"
                );
                if captured.is_empty() {
                    log::warn!(
                        "could not capture the current network DNS; keeping the previous fallback list: {}",
                        capture_error
                            .as_deref()
                            .unwrap_or("no usable DNS server was reported")
                    );
                } else {
                    snapshot.publish(&resolver, after, captured);
                }
                if flap.record_reassert(Instant::now()) {
                    set_watchdog_interval(&mut interval, WATCHDOG_SLOW_INTERVAL);
                    log::warn!(
                        "DNS settings keep being rewritten externally; another DNS manager may be active — checking every {}s from now on",
                        WATCHDOG_SLOW_INTERVAL.as_secs()
                    );
                }
            }
            Err(err) => log::warn!("takeover watchdog: {err}"),
        }
    }
}

/// Take the evidence before the blocking OS call. A check can publish at most once.
struct WatchdogSnapshot {
    route: Route,
    routes: tokio::sync::watch::Receiver<u64>,
    system: tokio::sync::watch::Receiver<Vec<SocketAddr>>,
}

impl WatchdogSnapshot {
    fn capture(manager: &Manager, route: Route) -> Self {
        Self {
            route,
            routes: manager.route_updates(),
            system: manager.system_updates(),
        }
    }

    fn publish(self, resolver: &Resolver, after: Route, captured: Vec<SocketAddr>) {
        // Leaving and returning can preserve both the source IP and an empty
        // resolver list. Only the route notification records that transition.
        if self.route.source().is_some()
            && self.route == after
            && matches!(self.routes.has_changed(), Ok(false))
            && matches!(self.system.has_changed(), Ok(false))
        {
            log::info!("runtime system DNS servers refreshed: {captured:?}");
            resolver.update_system(captured);
        }
    }
}

fn set_watchdog_interval(interval: &mut tokio::time::Interval, period: Duration) {
    *interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.reset();
}

/// Time-windowed flap detector for event-driven watchdog checks.
///
/// Counting checks instead of elapsed time breaks when kqueue vnode events fire
/// on watchdog self-writes or unrelated `SystemConfiguration` plist churn; using
/// monotonic elapsed time keeps the 6-minute flap window and 90-minute recovery
/// window invariant regardless of event frequency.
#[derive(Default)]
struct WatchdogFlap {
    last_reassert: Option<Instant>,
    strikes: u32,
    slow_mode: bool,
}

impl WatchdogFlap {
    /// Record a takeover reassertion. Returns `true` when entering slow mode.
    fn record_reassert(&mut self, now: Instant) -> bool {
        let within_window = self
            .last_reassert
            .is_some_and(|at| now.saturating_duration_since(at) <= FLAP_WINDOW);
        self.strikes = if self.slow_mode || within_window {
            self.strikes.saturating_add(1)
        } else {
            1
        };
        self.last_reassert = Some(now);
        if self.strikes >= FLAP_STRIKES && !self.slow_mode {
            self.slow_mode = true;
            return true;
        }
        false
    }

    /// Record a clean/unchanged observation. Returns `true` when exiting slow mode.
    fn record_stable(&mut self, now: Instant) -> bool {
        let Some(at) = self.last_reassert else {
            return false;
        };
        let elapsed = now.saturating_duration_since(at);
        if self.slow_mode {
            if elapsed >= SLOW_MODE_RECOVERY {
                self.last_reassert = None;
                self.strikes = 0;
                self.slow_mode = false;
                return true;
            }
            return false;
        }
        if elapsed >= FLAP_WINDOW {
            self.last_reassert = None;
            self.strikes = 0;
        }
        false
    }
}

/// The listeners and in-flight requests share one immutable routing table
/// and one global query budget. Clone a single handle on dispatch.
struct Resolver {
    flush: Arc<tokio::sync::Notify>,
    manager: Arc<Manager>,
    cache: Cache,
    rules: SplitRules,
    inflight: Arc<Semaphore>,
    metrics: Arc<Metrics>,
    managed: bool,
    cache_enabled: bool,
}

impl Controller for Resolver {
    fn snapshot(&self) -> StatusSnapshot {
        let (cache_entries, cache_capacity) = self.cache.len_and_capacity();
        let scoped_routes = self.manager.scoped.as_ref().map_or(0, |s| s.borrow().len());
        StatusSnapshot {
            version: env!("CARGO_PKG_VERSION"),
            cache_enabled: self.cache_enabled,
            cache_entries,
            cache_capacity,
            serve_stale_ttl: self.cache.stale_ttl,
            system_fallback_enabled: self.manager.system_fallback_enabled,
            fallback_active: self.manager.system_fallback_enabled && self.manager.fallback_active(),
            system_fallback_queries: self.manager.system_fallback_queries(),
            split_rules: self.rules.len(),
            scoped_routes,
            metrics: self.metrics.snapshot(),
            upstreams: self.manager.upstream_snapshots(),
        }
    }

    fn flush_cache(&self) -> usize {
        let removed = self.cache.clear();
        if self.managed {
            self.flush.notify_one();
        }
        removed
    }
}

impl Resolver {
    fn new(mut manager: Manager, service: &Service, rules: SplitRules, managed: bool) -> Self {
        let flush = Arc::new(tokio::sync::Notify::new());
        manager.system_fallback_enabled = service.system_fallback;
        manager.set_recovery_flush(flush.clone());
        let mut cache = Cache::new(service.cache_enable, service.cache_size);
        cache.split_negative_ttl = service.split_negative_ttl;
        cache.stale_ttl = service.serve_stale_ttl;
        Self {
            manager: Arc::new(manager),
            cache,
            flush,
            rules,
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
            metrics: Arc::new(Metrics::new()),
            managed,
            cache_enabled: service.cache_enable,
        }
    }

    fn update_scoped(&self, next: Vec<crate::osdns::ScopedRoute>) {
        let Some(active) = &self.manager.scoped else {
            return;
        };
        if *active.borrow() == next {
            return;
        }
        let previous = active.send_replace(next);
        self.cache.evict(&previous);
        self.cache.evict(&active.borrow());
        self.flush.notify_one();
    }

    fn update_system(&self, servers: Vec<SocketAddr>) {
        if self.manager.set_system_fallback(servers)
            && self
                .rules
                .iter()
                .any(|rule| rule.target == SplitTarget::System)
        {
            // System answers bypass our cache. Only the OS can have cached
            // them. Explicit upstreams have not changed on this route.
            self.flush.notify_one();
        }
    }

    /// Retire everything learned on the previous network.
    fn leave_network(&self) {
        self.manager.set_system_fallback(Vec::new());
        self.manager.notify_route_change();
        self.route_changed();
    }

    fn route_changed(&self) {
        self.cache.invalidate();
        if !self.rules.is_empty() {
            self.flush.notify_one();
        }
    }
}

async fn udp_receive_error(last_warning: &mut Option<Instant>, err: std::io::Error) {
    if warning_due(last_warning) {
        log::warn!("udp recv error: {err}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
}

async fn udp_loop(sock: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    // The extra byte detects datagrams clipped by recv_from. Oversized input
    // must not be forwarded as if it were a complete, valid 4 KiB query.
    let mut buf = vec![0u8; MAX_QUERY_SIZE + 1];
    let mut response = Vec::with_capacity(512);
    let mut last_warning = None;
    loop {
        if let Err(err) = sock.readable().await {
            udp_receive_error(&mut last_warning, err).await;
            continue;
        }
        for _ in 0..UDP_BATCH_LIMIT {
            let (n, peer) = match sock.try_recv_from(&mut buf) {
                Ok(received) => received,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    udp_receive_error(&mut last_warning, err).await;
                    break;
                }
            };
            if !(12..=MAX_QUERY_SIZE).contains(&n) || buf[2] & 0x80 != 0 {
                continue;
            }
            Metrics::inc(&resolver.metrics.queries_udp);
            let query = &buf[..n];
            let miss = lookup_indexed(
                &resolver.manager,
                &resolver.cache,
                &resolver.rules,
                query,
                false,
                &mut response,
                Some(&resolver.metrics),
            );
            // Inline replies need no task or forwarding slot. A blocked send
            // must take the same bounded path as a miss before we spawn it.
            if miss.is_none() {
                match sock.try_send_to(&response, peer) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    _ => continue,
                }
            }
            let Ok(permit) = resolver.inflight.clone().try_acquire_owned() else {
                Metrics::inc(&resolver.metrics.dropped_inflight);
                if warning_due(&mut last_warning) {
                    log::warn!("dropping query: {MAX_INFLIGHT} already in flight");
                }
                continue;
            };
            let sock = sock.clone();
            let Some(miss) = miss else {
                let reply = std::mem::take(&mut response);
                tokio::spawn(async move {
                    let _ = sock.send_to(&reply, peer).await;
                    drop(permit);
                });
                continue;
            };
            let query = Bytes::copy_from_slice(query);
            let resolver = resolver.clone();
            tokio::spawn(async move {
                let response = miss
                    .forward_with_metrics(
                        &resolver.manager,
                        &resolver.cache,
                        &query,
                        false,
                        Some(&resolver.metrics),
                    )
                    .await;
                let _ = sock.send_to(&response, peer).await;
                drop(permit);
            });
        }
    }
}

async fn tcp_loop(listener: TcpListener, resolver: Arc<Resolver>, connections: Arc<Semaphore>) {
    let mut last_warning = None;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(connection) = connections.clone().try_acquire_owned() else {
                    if warning_due(&mut last_warning) {
                        log::warn!("dropping TCP connection: {MAX_TCP_CONNECTIONS} already open");
                    }
                    continue;
                };
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let _connection = connection;
                    let _ = tcp_conn(stream, resolver).await;
                });
            }
            Err(err) => {
                if warning_due(&mut last_warning) {
                    log::warn!("tcp accept error: {err}");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn warning_due(last: &mut Option<Instant>) -> bool {
    let now = Instant::now();
    if last.is_some_and(|at| now.duration_since(at) < Duration::from_secs(1)) {
        return false;
    }
    *last = Some(now);
    true
}

/// Write all bytes, touching Tokio's timer wheel only when the socket blocks.
/// Never resume a connection after a partial write times out or fails.
async fn write_all_timed(
    writer: &mut (impl AsyncWrite + Unpin),
    mut data: &[u8],
) -> std::io::Result<()> {
    let remaining = std::future::poll_fn(|cx| {
        while !data.is_empty() {
            match Pin::new(&mut *writer).poll_write(cx, data) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => data = &data[n..],
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Ready(Ok(data)),
            }
        }
        Poll::Ready(Ok(&[][..]))
    })
    .await?;
    if !remaining.is_empty() {
        tokio::time::timeout(TCP_IDLE_TIMEOUT, writer.write_all(remaining)).await??;
    }
    Ok(())
}

/// Cancellation-safe read into `read_buf[read_end..]`. Avoids registering an
/// idle timer when bytes are already queued in the kernel socket buffer.
async fn read_more(
    reader: &mut (impl AsyncRead + Unpin),
    read_buf: &mut [u8],
    read_pos: &mut usize,
    read_end: &mut usize,
) -> std::io::Result<bool> {
    if *read_pos > 0 {
        let rem = *read_end - *read_pos;
        if rem > 0 {
            read_buf.copy_within(*read_pos..*read_end, 0);
        }
        *read_pos = 0;
        *read_end = rem;
    }
    let dst = &mut read_buf[*read_end..];
    let probe = std::future::poll_fn(|cx| {
        let mut rbuf = ReadBuf::new(dst);
        match Pin::new(&mut *reader).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(rbuf.filled().len()))),
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Ready(None),
        }
    })
    .await;
    if let Some(result) = probe {
        let n = result?;
        *read_end += n;
        return Ok(n > 0);
    }
    match tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read(dst)).await {
        Ok(Ok(n)) => {
            *read_end += n;
            Ok(n > 0)
        }
        Ok(Err(err)) => Err(err),
        Err(_) => Ok(false),
    }
}

async fn write_completed_misses(
    writer: &mut (impl AsyncWrite + Unpin),
    first: Result<(Vec<u8>, tokio::sync::OwnedSemaphorePermit), tokio::task::JoinError>,
    pending: &mut tokio::task::JoinSet<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>,
    frame: &mut Vec<u8>,
    permits: &mut Vec<tokio::sync::OwnedSemaphorePermit>,
) -> std::io::Result<()> {
    let (reply, permit) = first.map_err(std::io::Error::other)?;
    frame.extend_from_slice(&reply);
    permits.push(permit);
    while let Some(result) = pending.try_join_next() {
        let (reply, permit) = result.map_err(std::io::Error::other)?;
        frame.extend_from_slice(&reply);
        permits.push(permit);
    }
    let res = write_all_timed(writer, frame).await;
    frame.clear();
    permits.clear();
    res
}

/// RFC 7766. Only this task can write. Never resume a connection after a
/// partial write fails. Each queued answer owns its permit until written.
async fn tcp_conn(mut stream: TcpStream, resolver: Arc<Resolver>) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let (reader, writer) = stream.split();
    serve_tcp(reader, writer, resolver).await
}

async fn serve_tcp(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    resolver: Arc<Resolver>,
) -> std::io::Result<()> {
    let mut read_buf = vec![0u8; MAX_QUERY_SIZE + 2];
    let mut read_pos = 0usize;
    let mut read_end = 0usize;
    let mut pending = tokio::task::JoinSet::<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>::new();
    let mut response = Vec::new();
    let mut frame = Vec::new();
    let mut write_permits = Vec::new();
    let lookup_tcp = |query: &[u8], response: &mut Vec<u8>, metrics: Option<&Metrics>| {
        if let Some(m) = metrics {
            Metrics::inc(&m.queries_tcp);
        }
        lookup_indexed(
            &resolver.manager,
            &resolver.cache,
            &resolver.rules,
            query,
            true,
            response,
            metrics,
        )
    };
    let mut reading = true;
    let mut reserved_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
    // The first buffered frame was counted, then left waiting for capacity.
    // Look it up again: the cache or the route may have changed meanwhile.
    let mut blocked = false;
    while reading || !pending.is_empty() {
        // Process every complete frame already buffered in memory without
        // arming timers, copying hits, or contending on the global semaphore.
        let mut need_permit_for_miss = false;
        if reading {
            loop {
                let avail = &read_buf[read_pos..read_end];
                let Some((len, rest)) = avail.split_first_chunk::<2>() else {
                    break;
                };
                let size = usize::from(u16::from_be_bytes(*len));
                if !(12..=MAX_QUERY_SIZE).contains(&size) {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                if rest.len() < size {
                    break;
                }
                let Some(payload) = buffered_query(avail) else {
                    // QR=1 packet on client stream: skip without answering.
                    read_pos += 2 + size;
                    continue;
                };
                let metrics = (!blocked).then_some(&*resolver.metrics);
                if let Some(miss) = lookup_tcp(payload, &mut response, metrics) {
                    if pending.len() >= MAX_TCP_INFLIGHT_PER_CONN {
                        blocked = true;
                        break;
                    }
                    let permit = match reserved_permit.take() {
                        Some(permit) => permit,
                        None => match resolver.inflight.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                blocked = true;
                                need_permit_for_miss = true;
                                break;
                            }
                        },
                    };
                    blocked = false;
                    let query = Bytes::copy_from_slice(payload);
                    read_pos += 2 + size;
                    let resolver = resolver.clone();
                    pending.spawn(async move {
                        let reply = miss
                            .forward_with_metrics(
                                &resolver.manager,
                                &resolver.cache,
                                &query,
                                true,
                                Some(&resolver.metrics),
                            )
                            .await;
                        (tcp_frame(&query, reply), permit)
                    });
                } else {
                    blocked = false;
                    append_frame(&mut frame, &response);
                    read_pos += 2 + size;
                    if frame.len() >= 16 * 1024 {
                        write_all_timed(&mut writer, &frame).await?;
                        frame.clear();
                    }
                }
            }
        }
        // Never hold a reserved forwarding permit while idle or writing.
        reserved_permit = None;
        if !frame.is_empty() {
            write_all_timed(&mut writer, &frame).await?;
            frame.clear();
        }
        if !reading || pending.len() >= MAX_TCP_INFLIGHT_PER_CONN {
            if let Some(result) = pending.join_next().await {
                write_completed_misses(
                    &mut writer,
                    result,
                    &mut pending,
                    &mut frame,
                    &mut write_permits,
                )
                .await?;
            }
            continue;
        }
        if need_permit_for_miss {
            let acquire =
                tokio::time::timeout(TCP_IDLE_TIMEOUT, resolver.inflight.clone().acquire_owned());
            tokio::select! {
                biased;
                Some(result) = pending.join_next(), if !pending.is_empty() => {
                    write_completed_misses(&mut writer, result, &mut pending, &mut frame, &mut write_permits).await?;
                }
                acquired = acquire => {
                    match acquired {
                        Ok(Ok(permit)) => reserved_permit = Some(permit),
                        _ => reading = false,
                    }
                }
            }
            continue;
        }
        tokio::select! {
            biased;
            Some(result) = pending.join_next(), if !pending.is_empty() => {
                write_completed_misses(&mut writer, result, &mut pending, &mut frame, &mut write_permits).await?;
            }
            more = read_more(&mut reader, &mut read_buf, &mut read_pos, &mut read_end) => {
                if !more? {
                    reading = false;
                }
            }
        }
    }
    Ok(())
}

fn buffered_query(input: &[u8]) -> Option<&[u8]> {
    let (len, rest) = input.split_first_chunk::<2>()?;
    let size = usize::from(u16::from_be_bytes(*len));
    let payload = rest.get(..size)?;
    ((12..=MAX_QUERY_SIZE).contains(&size) && payload[2] & 0x80 == 0).then_some(payload)
}

fn append_frame(frame: &mut Vec<u8>, response: &[u8]) {
    frame.extend_from_slice(
        &u16::try_from(response.len())
            .expect("bounded DNS reply")
            .to_be_bytes(),
    );
    frame.extend_from_slice(response);
}

fn tcp_frame(query: &[u8], mut response: Vec<u8>) -> Vec<u8> {
    if response.len() > u16::MAX as usize {
        response = wire::servfail_response(query);
    }
    let mut framed = Vec::with_capacity(response.len() + 2);
    append_frame(&mut framed, &response);
    framed
}

#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Default,
    Manual(SplitTarget),
    // A table index can refer to a different tunnel after a refresh.
    Scoped(Box<ScopedRoute>),
}

struct Miss {
    cache_generation: u64,
    route_generation: u64,
    target: Destination,
    meta: Option<wire::OwnedQueryMeta>,
}

fn scoped_route<'a>(
    query: &[u8],
    routes: &'a [ScopedRoute],
) -> Result<Option<&'a ScopedRoute>, u8> {
    let Some(index) = wire::match_domain_suffix(query, routes) else {
        return Ok(None);
    };
    let route = &routes[index];
    if route.suffix == crate::osdns::NAT64_NAME && !wire::nat64_discovery(query)? {
        return Ok(None);
    }
    Ok(Some(route))
}

fn scoped_route_for_qname<'a>(
    query: &[u8],
    qname: &[u8],
    routes: &'a [ScopedRoute],
) -> Result<Option<&'a ScopedRoute>, u8> {
    let Some(index) = wire::match_qname_suffix(qname, routes) else {
        return Ok(None);
    };
    let route = &routes[index];
    if route.suffix == crate::osdns::NAT64_NAME && !wire::nat64_discovery(query)? {
        return Ok(None);
    }
    Ok(Some(route))
}

/// None means the reply is ready in `response`; misses leave it untouched.
#[cfg(test)]
fn lookup(
    manager: &Manager,
    cache: &Cache,
    rules: &[SplitRule],
    query: &[u8],
    client_tcp: bool,
    response: &mut Vec<u8>,
) -> Option<Miss> {
    let rules = SplitRules::new(rules.to_vec());
    let metrics = Metrics::new();
    lookup_indexed(
        manager,
        cache,
        &rules,
        query,
        client_tcp,
        response,
        Some(&metrics),
    )
}

fn lookup_indexed(
    manager: &Manager,
    cache: &Cache,
    rules: &SplitRules,
    query: &[u8],
    client_tcp: bool,
    response: &mut Vec<u8>,
    metrics: Option<&Metrics>,
) -> Option<Miss> {
    if wire::is_multi_question_query(query) {
        if let Some(m) = metrics {
            Metrics::inc(&m.local_errors);
        }
        *response = formerr(query);
        return None;
    }
    if rules.is_empty() && manager.scoped.is_none() {
        let meta = cache.query_meta(query);
        if let Some(parsed) = &meta
            && cached_reply(cache, parsed, query, client_tcp, response)
        {
            if let Some(m) = metrics {
                Metrics::inc(&m.cache_hits);
            }
            count_client_servfail(metrics, response);
            return None;
        }
        if meta.is_some()
            && let Some(m) = metrics
        {
            Metrics::inc(&m.cache_misses);
        }
        return Some(Miss {
            cache_generation: cache.generation(),
            route_generation: cache.route_generation(),
            target: Destination::Default,
            meta: meta.map(wire::QueryMeta::into_owned),
        });
    }
    // Parse standard cacheable queries once so split-DNS, scoped routes, and
    // cache lookup share the same canonical lowercase wire QNAME.
    let parsed_meta = cache.query_meta(query);
    let target = if let Some(parsed) = &parsed_meta {
        let qname = parsed.qname();
        if let Some(target) = rules.match_qname(qname) {
            if let Some(m) = metrics {
                Metrics::inc(&m.split_manual);
            }
            Destination::Manual(target)
        } else if let Some(active) = &manager.scoped {
            match scoped_route_for_qname(query, qname, &active.borrow()) {
                Ok(Some(route)) => {
                    if let Some(m) = metrics {
                        Metrics::inc(&m.split_scoped);
                    }
                    Destination::Scoped(Box::new(route.clone()))
                }
                Ok(None) => Destination::Default,
                Err(rcode) => {
                    if let Some(m) = metrics {
                        Metrics::inc(&m.local_errors);
                    }
                    *response = wire::error_response(query, rcode);
                    return None;
                }
            }
        } else {
            Destination::Default
        }
    } else if let Some(target) = rules.match_query(query) {
        if let Some(m) = metrics {
            Metrics::inc(&m.split_manual);
        }
        Destination::Manual(target)
    } else if let Some(active) = &manager.scoped {
        match scoped_route(query, &active.borrow()) {
            Ok(Some(route)) => {
                if let Some(m) = metrics {
                    Metrics::inc(&m.split_scoped);
                }
                Destination::Scoped(Box::new(route.clone()))
            }
            Ok(None) => Destination::Default,
            Err(rcode) => {
                if let Some(m) = metrics {
                    Metrics::inc(&m.local_errors);
                }
                *response = wire::error_response(query, rcode);
                return None;
            }
        }
    } else {
        Destination::Default
    };
    let meta = match target {
        Destination::Default | Destination::Manual(SplitTarget::Upstream(_)) => parsed_meta,
        _ => None,
    };
    if let Some(parsed) = &meta
        && cached_reply(cache, parsed, query, client_tcp, response)
    {
        if let Some(m) = metrics {
            Metrics::inc(&m.cache_hits);
        }
        count_client_servfail(metrics, response);
        return None;
    }
    if meta.is_some()
        && let Some(m) = metrics
    {
        Metrics::inc(&m.cache_misses);
    }
    Some(Miss {
        cache_generation: cache.generation(),
        route_generation: cache.route_generation(),
        target,
        meta: meta.map(wire::QueryMeta::into_owned),
    })
}

fn count_client_servfail(metrics: Option<&Metrics>, response: &[u8]) {
    if response.get(3).is_some_and(|flags| flags & 0x0f == 2)
        && let Some(metrics) = metrics
    {
        Metrics::inc(&metrics.servfail_sent);
    }
}

fn cached_reply<'a>(
    cache: &Cache,
    meta: impl Into<wire::QueryKey<'a>>,
    query: &[u8],
    tcp: bool,
    response: &mut Vec<u8>,
) -> bool {
    let meta = meta.into();
    if !cache.get_into(meta, [query[0], query[1]], tcp, response) {
        return false;
    }
    let end = 12 + meta.qname().len();
    response[12..end].copy_from_slice(&query[12..end]);
    log::debug!("cache hit");
    true
}

fn stale_reply<'a>(
    cache: &Cache,
    meta: impl Into<wire::QueryKey<'a>>,
    query: &[u8],
    tcp: bool,
    response: &mut Vec<u8>,
) -> bool {
    let meta = meta.into();
    if !cache.get_stale_into(meta, [query[0], query[1]], tcp, response) {
        return false;
    }
    let end = 12 + meta.qname().len();
    response[12..end].copy_from_slice(&query[12..end]);
    log::debug!("serve-stale hit");
    true
}

#[cfg(test)]
pub(crate) async fn resolve_twice(manager: &Manager, query: &[u8]) -> [Vec<u8>; 2] {
    let cache = Cache::new(true, 4);
    let first = resolve_query(manager, &cache, &[], query, false).await;
    let mut other = query.to_vec();
    other[1] ^= 1;
    let second = resolve_query(manager, &cache, &[], &other, false).await;
    assert_eq!(&first[..2], &query[..2]);
    assert_eq!(&second[..2], &other[..2]);
    [first, second]
}

#[cfg(test)]
async fn resolve_query(
    manager: &Manager,
    cache: &Cache,
    rules: &[SplitRule],
    query: &[u8],
    client_tcp: bool,
) -> Vec<u8> {
    let mut response = Vec::new();
    match lookup(manager, cache, rules, query, client_tcp, &mut response) {
        Some(miss) => {
            miss.forward(manager, cache, &Bytes::copy_from_slice(query), client_tcp)
                .await
        }
        None => response,
    }
}

impl Miss {
    #[cfg(test)]
    async fn forward(
        &self,
        manager: &Manager,
        cache: &Cache,
        query: &Bytes,
        client_tcp: bool,
    ) -> Vec<u8> {
        self.forward_with_metrics(manager, cache, query, client_tcp, None)
            .await
    }

    async fn forward_with_metrics(
        &self,
        manager: &Manager,
        cache: &Cache,
        query: &Bytes,
        client_tcp: bool,
        metrics: Option<&Metrics>,
    ) -> Vec<u8> {
        let _fill = match self.meta.as_ref().map(|meta| cache.begin_fill(meta)) {
            Some(Err(wait)) => {
                if let Some(reply) =
                    Box::pin(self.wait_for_fill(manager, cache, query, client_tcp, wait, metrics))
                        .await
                {
                    return reply;
                }
                None
            }
            other => other.and_then(Result::ok),
        };
        let answer = match &self.target {
            Destination::Default if manager.scoped.is_none() => {
                self.forward_default_with_stale(manager, cache, query, client_tcp, metrics)
                    .await
            }
            _ => {
                Box::pin(self.forward_non_default(manager, cache, query, client_tcp, metrics)).await
            }
        };
        let Some(mut answer) = answer else {
            let response = wire::servfail_response(query);
            count_client_servfail(metrics, &response);
            return response;
        };
        count_client_servfail(metrics, &answer.bytes);
        if self.target != Destination::Default
            && let Some(cap) = cache.split_negative_ttl
        {
            wire::cap_negative_ttl(&mut answer.bytes, cap);
        }
        if answer.cacheable
            && let Some(meta) = &self.meta
            && self.cache_generation == cache.generation()
        {
            cache.store(meta, &answer.bytes, self.target != Destination::Default);
        }
        if client_tcp {
            answer.bytes
        } else {
            udp_response(query, self.meta.as_ref(), answer.bytes)
        }
    }

    async fn wait_for_fill(
        &self,
        manager: &Manager,
        cache: &Cache,
        query: &Bytes,
        client_tcp: bool,
        mut wait: tokio::sync::watch::Receiver<()>,
        metrics: Option<&Metrics>,
    ) -> Option<Vec<u8>> {
        let _ = tokio::time::timeout(FILL_WAIT, wait.changed()).await;
        // A route may have changed while this query was asleep. Only
        // use an ordinary cache hit after rechecking the destination.
        let current = match &self.target {
            Destination::Manual(_) => self.route_generation == cache.route_generation(),
            Destination::Default => manager
                .scoped
                .as_ref()
                .is_none_or(|routes| scoped_route(query, &routes.borrow()) == Ok(None)),
            Destination::Scoped(_) => false,
        };
        if !current {
            let response = wire::servfail_response(query);
            count_client_servfail(metrics, &response);
            return Some(response);
        }
        let mut reply = Vec::new();
        if let Some(meta) = &self.meta
            && cached_reply(cache, meta, query, client_tcp, &mut reply)
        {
            if let Some(m) = metrics {
                Metrics::inc(&m.cache_coalesced);
            }
            count_client_servfail(metrics, &reply);
            return Some(reply);
        }
        None
    }

    async fn forward_default_with_stale(
        &self,
        manager: &Manager,
        cache: &Cache,
        query: &Bytes,
        client_tcp: bool,
        metrics: Option<&Metrics>,
    ) -> Option<crate::upstream::Answer> {
        match manager.forward_configured(query, client_tcp).await {
            ForwardDecision::Answered(answer) => Some(answer),
            ForwardDecision::Failed => None,
            ForwardDecision::FallbackNeeded => {
                if let Some(meta) = &self.meta {
                    let mut fresh = Vec::new();
                    // A cached SERVFAIL is no answer. Stale data or the system
                    // fallback can still resolve this query.
                    if cached_reply(cache, meta, query, client_tcp, &mut fresh)
                        && fresh[3] & 15 != 2
                    {
                        // The lookup already counted this query as a miss.
                        if let Some(metrics) = metrics {
                            Metrics::inc(&metrics.cache_coalesced);
                        }
                        return Some(crate::upstream::Answer {
                            bytes: fresh,
                            cacheable: false,
                        });
                    }
                    let mut stale = Vec::new();
                    if stale_reply(cache, meta, query, client_tcp, &mut stale) {
                        manager.mark_fallback_active();
                        if let Some(m) = metrics {
                            Metrics::inc(&m.cache_stale_hits);
                        }
                        return Some(crate::upstream::Answer {
                            bytes: stale,
                            cacheable: false,
                        });
                    }
                }
                manager.forward_system_fallback(query, client_tcp).await
            }
        }
    }

    async fn forward_non_default(
        &self,
        manager: &Manager,
        cache: &Cache,
        query: &Bytes,
        client_tcp: bool,
        metrics: Option<&Metrics>,
    ) -> Option<crate::upstream::Answer> {
        match &self.target {
            Destination::Manual(target) => {
                if self.route_generation != cache.route_generation() {
                    return None;
                }
                let result = manager.forward_split(query, client_tcp, *target).await;
                if self.route_generation != cache.route_generation() {
                    return None;
                }
                result
            }
            target => {
                let selected = match target {
                    Destination::Scoped(route) => Some(route.as_ref()),
                    _ => None,
                };
                let request = async {
                    match selected {
                        Some(route) => manager.forward_scoped(query, client_tcp, route).await,
                        None => {
                            self.forward_default_with_stale(
                                manager, cache, query, client_tcp, metrics,
                            )
                            .await
                        }
                    }
                };
                if let Some(active) = &manager.scoped {
                    // wait_for checks the current snapshot before waiting. Poll it
                    // first to catch changes during the UDP task handoff as well.
                    let mut updates = active.subscribe();
                    tokio::select! {
                        biased;
                        _ = updates.wait_for(|routes| scoped_route(query, routes) != Ok(selected)) => None,
                        answer = request => answer,
                    }
                } else {
                    request.await
                }
            }
        }
    }
}

fn udp_response(
    query: &[u8],
    meta: Option<&wire::OwnedQueryMeta>,
    mut response: Vec<u8>,
) -> Vec<u8> {
    // All clients may receive at least 512 bytes, even without EDNS.
    if response.len() > 512 {
        let max_payload = meta.map_or_else(
            || wire::udp_payload_size(query),
            |meta| usize::from(meta.udp_size),
        );
        wire::truncate_to(&mut response, max_payload, query);
    }
    response
}

/// Header-only FORMERR for multi-question queries. The question section is
/// dropped and every count zeroed: RFC 9619 constrains all OPCODE=0 messages,
/// so echoing QDCOUNT > 1 would make the error response itself malformed.
fn formerr(query: &[u8]) -> Vec<u8> {
    wire::error_response(query, 1)
}

async fn wait_for_shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn persistent_udp_errors_yield_even_while_log_messages_are_suppressed() {
        let mut warning = None;
        for _ in 0..20 {
            let start = tokio::time::Instant::now();
            udp_receive_error(&mut warning, std::io::Error::other("injected")).await;
            assert!(start.elapsed() >= Duration::from_millis(50));
        }
    }

    #[test]
    fn only_a_managed_service_can_start_the_takeover_watchdog() {
        let listeners = ["127.0.0.2:53".parse().unwrap()];
        assert_eq!(watchdog_address(false, &listeners), None);
        assert_eq!(watchdog_address(true, &listeners), Some(listeners[0].ip()));
        assert_eq!(
            watchdog_address(true, &["127.0.0.2:5354".parse().unwrap()]),
            None
        );
    }
    use crate::config::{IpStack, Proto, Upstream};

    pub(super) fn test_resolver(
        manager: Arc<Manager>,
        cache: Cache,
        inflight: Arc<Semaphore>,
    ) -> Arc<Resolver> {
        Arc::new(Resolver {
            flush: Arc::new(tokio::sync::Notify::new()),
            manager,
            cache,
            rules: SplitRules::new(vec![]),
            inflight,
            metrics: Arc::new(Metrics::new()),
            managed: false,
            cache_enabled: true,
        })
    }

    #[test]
    fn watchdog_publication_requires_uninterrupted_route_and_resolver_state() {
        let home = Route {
            v4: Some("192.0.2.1".parse().unwrap()),
            v6: None,
        };
        let lost = Route::default();
        let captured = vec!["192.0.2.10:53".parse().unwrap()];
        let newer = vec!["192.0.2.20:53".parse().unwrap()];
        for initial in [vec![], newer.clone()] {
            for (before, after) in [(home, home), (home, lost), (lost, lost), (lost, home)] {
                for retired in 0..=2 {
                    for updated in [false, true] {
                        let manager = Manager::new(vec![], &[], initial.clone()).unwrap();
                        let resolver = test_resolver(
                            Arc::new(manager),
                            Cache::new(true, 1),
                            Arc::new(Semaphore::new(1)),
                        );
                        let snapshot = WatchdogSnapshot::capture(&resolver.manager, before);
                        let mut expected = initial.clone();
                        for _ in 0..retired {
                            resolver.leave_network();
                            expected.clear();
                        }
                        if updated {
                            expected = if expected.is_empty() {
                                newer.clone()
                            } else {
                                vec![]
                            };
                            resolver.update_system(expected.clone());
                        }
                        if before == home && after == home && retired == 0 && !updated {
                            expected = captured.clone();
                        }
                        snapshot.publish(&resolver, after, captured.clone());
                        assert_eq!(
                            *resolver.manager.system_updates().borrow(),
                            expected,
                            "{initial:?} {before:?} -> {after:?}, retired={retired}, updated={updated}"
                        );
                    }
                }
            }
        }
    }

    fn multi_question_query() -> Vec<u8> {
        let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        query.extend_from_slice(&[1, b'b', 0, 0, 1, 0, 1]);
        query
    }

    #[test]
    #[ignore = "measure the forwarding state retained while a request is pending"]
    fn benchmark_forwarding_size() {
        let resolver = test_resolver(
            Arc::new(Manager::new(vec![], &[], vec![]).unwrap()),
            Cache::new(true, 1),
            Arc::new(Semaphore::new(1)),
        );
        let query = Bytes::from(named_a_query(0, &[b"bench", b"invalid"]));
        let miss = lookup(
            &resolver.manager,
            &resolver.cache,
            &[],
            &query,
            false,
            &mut Vec::new(),
        )
        .unwrap();
        let forwarding = async move {
            miss.forward(&resolver.manager, &resolver.cache, &query, false)
                .await
        };
        let miss_size = std::mem::size_of::<Miss>();
        let forwarding_size = std::mem::size_of_val(&forwarding);
        eprintln!("miss={miss_size} borrowed forwarding={forwarding_size} bytes");
        assert!(miss_size <= 320);
        assert!(forwarding_size <= 2_408);
    }

    #[test]
    fn formerr_is_a_header_only_response() {
        let query = multi_question_query();
        let response = formerr(&query);
        assert_eq!(response.len(), 12);
        assert_eq!(&response[..2], &query[..2]);
        assert_ne!(response[2] & 0x80, 0); // QR
        assert_eq!(response[2] & 0x01, query[2] & 0x01); // RD echoed
        assert_eq!(response[3] & 0x0f, 1); // FORMERR
        assert_eq!(&response[4..12], &[0u8; 8]); // all four counts zero
    }

    #[tokio::test]
    async fn cached_udp_answers_preserve_ids_truncation_and_inflight_budget() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let manager = Arc::new(
            Manager::new(
                vec![Upstream {
                    name: "must remain unused".into(),
                    proto: Proto::Legacy,
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    path: String::new(),
                    bootstrap_ip: Some(addr.ip()),
                    timeout_ms: 50,
                    ip_stack: IpStack::Both,
                }],
                &[],
                Vec::new(),
            )
            .unwrap(),
        );
        let cache = Cache::new(true, 2);
        let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let meta = wire::parse_query_meta(&query).unwrap();
        let mut answer = query.clone();
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[7] = 40;
        for _ in 0..40 {
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        }
        cache.insert(&meta, &answer);
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listen_addr = listener.local_addr().unwrap();
        let inflight = Arc::new(Semaphore::new(1));
        let serving = tokio::spawn(udp_loop(
            listener,
            test_resolver(manager, cache, inflight.clone()),
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(listen_addr).await.unwrap();
        let mut response = [0; 1024];
        for id in [3u16, 9, 42] {
            query[..2].copy_from_slice(&id.to_be_bytes());
            client.send(&query).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(1), client.recv(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&response[..2], &query[..2]);
            assert!(n <= 512);
            assert_ne!(response[2] & 2, 0);
            wire::validate_response(&query, &response[..n]).unwrap();
        }
        query[2] |= 0x80;
        client.send(&query).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), client.recv(&mut response))
                .await
                .is_err()
        );
        query[2] &= 0x7f;
        assert!(upstream.try_recv_from(&mut [0; 512]).is_err());
        let held = inflight.acquire().await.unwrap();
        // Busy forwards must not block a synchronous cache hit. A different
        // name still needs a permit before any work can reach the upstream.
        query[1] = 43;
        query[13] = b'A';
        client.send(&query).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(1), client.recv(&mut response))
            .await
            .expect("a cache hit can be sent while all forwarding slots are occupied")
            .unwrap();
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(&response[12..n], &query[12..]);
        assert_ne!(response[2] & 2, 0);
        query[13] = b'b';
        client.send(&query).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), upstream.recv_from(&mut [0; 512]))
                .await
                .is_err()
        );
        assert_eq!(inflight.available_permits(), 0);
        drop(held);
        assert_eq!(inflight.available_permits(), 1);
        serving.abort();
        assert!(serving.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn multi_question_queries_never_reach_an_upstream() {
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream_sock.local_addr().unwrap();
        let manager = Manager::new(
            vec![Upstream {
                name: "counting".into(),
                proto: Proto::Legacy,
                host: addr.ip().to_string(),
                port: addr.port(),
                path: String::new(),
                bootstrap_ip: Some(addr.ip()),
                timeout_ms: 50,
                ip_stack: IpStack::Both,
            }],
            &["127.0.0.1:5354".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();
        let cache = Cache::new(false, 1);
        let query = multi_question_query();
        let meta = wire::parse_query_meta(&query);
        assert!(
            meta.is_none(),
            "multi-question queries must bypass the cache"
        );

        for client_tcp in [false, true] {
            let response = resolve_query(&manager, &cache, &[], &query, client_tcp).await;
            assert_eq!(response.len(), 12);
            assert_eq!(&response[..2], &query[..2]);
            assert_ne!(response[2] & 0x80, 0);
            assert_eq!(response[3] & 0x0f, 1);
            assert_eq!(&response[4..12], &[0u8; 8]);
        }

        let mut buf = [0u8; 512];
        assert!(
            upstream_sock.try_recv_from(&mut buf).is_err(),
            "upstream received a packet for a FORMERR-gated query"
        );
    }
    #[tokio::test]
    async fn fallback_answers_bypass_cache_and_cache_hits_echo_question_case() {
        let query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let mut answer = query.clone();
        answer[2] |= 0x80;
        answer[7] = 1;
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let manager = Manager::new(vec![], &[], vec![socket.local_addr().unwrap()]).unwrap();
        let sent = answer.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut sent = sent;
            sent[..2].copy_from_slice(&buf[..2]);
            socket.send_to(&sent, peer).await.unwrap();
        });
        let cache = Cache::new(true, 2);
        let meta = cache.query_meta(&query).unwrap();
        let mut expected_fallback = answer.clone();
        wire::cap_all_ttls(&mut expected_fallback, 5);
        assert_eq!(
            resolve_query(&manager, &cache, &[], &query, false).await,
            expected_fallback
        );
        assert!(lookup(&manager, &cache, &[], &query, false, &mut Vec::new()).is_some());
        responder.await.unwrap();
        cache.insert(&meta, &answer);
        let mut upper = query.clone();
        upper[13] = b'A';
        let mut response = Vec::new();
        assert!(lookup(&manager, &cache, &[], &upper, false, &mut response).is_none());
        assert_eq!(response[13], b'A');
        assert!(lookup(&manager, &cache, &[], &query, false, &mut response).is_none());
        assert_eq!(response[13], b'a');
    }
    #[test]
    fn verify_buffered_query_boundaries() {
        // Every length field, both QR values, exact, short and surplus input.
        let mut data = vec![0; 2 + u16::MAX as usize + 1];
        assert!(buffered_query(&[]).is_none());
        assert!(buffered_query(&[0]).is_none());
        let mut accepted = 0;
        for len in 0..=u16::MAX {
            data[..2].copy_from_slice(&len.to_be_bytes());
            let n = usize::from(len);
            for qr in [0, 0x80] {
                data[4] = qr;
                for available in [n + 1, n + 2, n + 3] {
                    let query = buffered_query(&data[..available]);
                    let ok = qr == 0 && (12..=MAX_QUERY_SIZE).contains(&n) && available >= n + 2;
                    assert_eq!(query.is_some(), ok, "len={n} qr={qr} bytes={available}");
                    if let Some(payload) = query {
                        assert_eq!(payload, &data[2..2 + n]);
                        accepted += 1;
                    }
                }
            }
        }
        assert_eq!(accepted, 2 * (MAX_QUERY_SIZE - 11));
    }

    #[tokio::test]
    async fn verify_interleaved_tcp_reads() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 500\n",
            upstream.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Arc::new(Manager::new(config.upstreams, &[], vec![]).unwrap());
        let inflight = Arc::new(Semaphore::new(1));
        let resolver = test_resolver(manager, Cache::new(false, 1), inflight.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let query = named_a_query(1, &[b"next"]);
        let frame = tcp_frame(&query, query.clone());
        // The first reply must make progress with any prefix of the second
        // frame pending, including while the second waits for the only slot.
        tokio::time::timeout(Duration::from_secs(5), async {
            for prefix in 0..=frame.len() {
                let mut client = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let server = tokio::spawn(tcp_conn(stream, resolver.clone()));
                let mut first = frame.clone();
                first[3] = 0;
                first.extend_from_slice(&frame[..prefix]);
                client.write_all(&first).await.unwrap();
                for id in 0..=1 {
                    if id == 1 {
                        client.write_all(&frame[prefix..]).await.unwrap();
                        client.shutdown().await.unwrap();
                    }
                    let mut buf = [0u8; 64];
                    let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
                    buf[2] |= 0x80;
                    upstream.send_to(&buf[..n], peer).await.unwrap();
                    let len = client.read_u16().await.unwrap();
                    assert_eq!(usize::from(len), query.len());
                    client.read_exact(&mut buf[..n]).await.unwrap();
                    assert_eq!(&buf[..2], &[0, id]);
                    assert_eq!(&buf[3..n], &query[3..]);
                }
                server.await.unwrap().unwrap();
                assert_eq!(inflight.available_permits(), 1);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tcp_pipelining_returns_fast_answers_without_waiting_for_slow_queries() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let manager = Arc::new(
                Manager::new(
                    vec![Upstream {
                        name: "pipelined".into(),
                        proto: Proto::Legacy,
                        host: address.ip().to_string(),
                        port: address.port(),
                        path: String::new(),
                        bootstrap_ip: Some(address.ip()),
                        timeout_ms: 5000,
                        ip_stack: IpStack::Both,
                    }],
                    &[],
                    vec![],
                )
                .unwrap(),
            );
            let responder = tokio::spawn(async move {
                let mut responses = Vec::new();
                for _ in 0..2 {
                    let mut packet = vec![0; 512];
                    let (n, peer) = upstream.recv_from(&mut packet).await.unwrap();
                    packet.truncate(n);
                    packet[2] |= 0x80;
                    responses.push((packet, peer));
                }
                responses.sort_by_key(|(packet, _)| std::cmp::Reverse(packet[13]));
                for (packet, peer) in responses {
                    upstream.send_to(&packet, peer).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let serving = tokio::spawn(tcp_conn(
                stream,
                test_resolver(manager, Cache::new(false, 1), Arc::new(Semaphore::new(2))),
            ));
            let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
            let mut frames = tcp_frame(&query, query.clone());
            query[1] = 2;
            query[13] = b'b';
            frames.extend_from_slice(&tcp_frame(&query, query.clone()));
            client.write_all(&frames).await.unwrap();
            client.shutdown().await.unwrap();
            for id in [2, 1] {
                let len = client.read_u16().await.unwrap();
                let mut answer = vec![0; len as usize];
                client.read_exact(&mut answer).await.unwrap();
                assert_eq!(answer[1], id);
                assert_ne!(answer[2] & 0x80, 0);
            }
            serving.await.unwrap().unwrap();
            responder.await.unwrap();
        })
        .await
        .expect("the peer must receive both pipelined queries before answering");
    }

    #[test]
    fn oversized_tcp_answers_become_well_formed_servfail_frames() {
        let query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let frame = tcp_frame(&query, vec![0; 65_536]);
        assert_eq!(
            u16::from_be_bytes([frame[0], frame[1]]) as usize,
            frame.len() - 2
        );
        assert_eq!(frame[5] & 15, 2);
        wire::validate_response(&query, &frame[2..]).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_slow_query_exceeding_idle_timeout_still_writes_response() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let manager = Arc::new(
            Manager::new(
                vec![Upstream {
                    name: "slow".into(),
                    proto: Proto::Legacy,
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    path: String::new(),
                    bootstrap_ip: Some(addr.ip()),
                    timeout_ms: 20_000,
                    ip_stack: IpStack::Both,
                }],
                &[],
                Vec::new(),
            )
            .unwrap(),
        );
        let (tx_seen, mut rx_seen) = tokio::sync::mpsc::channel(1);
        let responder = tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            buf.truncate(n);
            buf[2] |= 0x80;
            tx_seen.send((buf, peer, upstream)).await.unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let serving = tokio::spawn(tcp_conn(
            stream,
            test_resolver(manager, Cache::new(false, 1), Arc::new(Semaphore::new(4))),
        ));

        let query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        client
            .write_all(&tcp_frame(&query, query.clone()))
            .await
            .unwrap();
        let (mut resp, peer, upstream) = rx_seen.recv().await.unwrap();
        responder.await.unwrap();

        // Advance past TCP_IDLE_TIMEOUT while the client keeps the TCP stream open and idle.
        tokio::time::advance(TCP_IDLE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        resp[3] = 0x80;
        upstream.send_to(&resp, peer).await.unwrap();

        let len = client.read_u16().await.unwrap() as usize;
        let mut answer = vec![0u8; len];
        client.read_exact(&mut answer).await.unwrap();
        wire::validate_response(&query, &answer).unwrap();
        assert_eq!(&answer[..2], &[0, 7]);
        serving.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn verify_tcp_write_timeout() {
        // An outstanding miss must never be spliced into a partial write.
        // Bound the sink itself instead of relying on OS socket buffer sizes
        // or advancing a paused clock while real loopback I/O is pending.
        let manager = Arc::new(Manager::new(vec![], &[], vec![]).unwrap());
        let marker = named_a_query(0x9999, &[b"b"]);
        let first = multi_question_query();
        let mut second = first.clone();
        second[..2].copy_from_slice(&[0, 2]);
        // Without a pending miss a short successful write must still time
        // out. Otherwise a later write could mask the lost suffix.
        for (miss, inline) in [(true, false), (false, true), (true, true)] {
            let mut input = Vec::new();
            if miss {
                append_frame(&mut input, &marker);
            }
            let mut expected = Vec::new();
            if inline {
                for q in [&first, &second] {
                    append_frame(&mut input, q);
                    append_frame(&mut expected, &formerr(q));
                }
            } else {
                append_frame(&mut expected, &wire::servfail_response(&marker));
            }
            for cut in 0..expected.len() {
                let permits = Arc::new(Semaphore::new(3));
                let resolver =
                    test_resolver(manager.clone(), Cache::new(false, 0), permits.clone());
                let (mut writer, mut sink) = tokio::io::duplex(cut + 1);
                writer.write_u8(0).await.unwrap(); // allow zero bytes of progress
                let serving = serve_tcp(input.as_slice(), writer, resolver);
                let result =
                    tokio::time::timeout(TCP_IDLE_TIMEOUT + Duration::from_secs(1), serving)
                        .await
                        .expect("write timeout did not close the connection");
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
                let mut bytes = Vec::new();
                sink.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(&bytes[1..], &expected[..cut]);
                tokio::task::yield_now().await;
                assert_eq!(permits.available_permits(), 3);
            }
        }
    }

    #[tokio::test]
    async fn verify_tcp_miss_batching_and_permits() {
        // 1) Coalesced misses in `write_completed_misses` must retain their
        //    permits until `write_all_timed` finishes writing to the peer.
        let manager = Arc::new(Manager::new(vec![], &[], vec![]).unwrap());
        let q1 = named_a_query(0x1001, &[b"a"]);
        let q2 = named_a_query(0x1002, &[b"b"]);
        let mut two_frames = Vec::new();
        append_frame(&mut two_frames, &q1);
        append_frame(&mut two_frames, &q2);

        let permits = Arc::new(Semaphore::new(2));
        let resolver = test_resolver(manager.clone(), Cache::new(false, 0), permits.clone());
        let expected_len = tcp_frame(&q1, wire::servfail_response(&q1)).len()
            + tcp_frame(&q2, wire::servfail_response(&q2)).len();
        // Hold less than one frame so `write_all_timed` blocks while holding permits.
        let (writer, mut sink) = tokio::io::duplex(8);
        let serving = tokio::spawn(serve_tcp(
            std::io::Cursor::new(two_frames.clone()),
            writer,
            resolver,
        ));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            permits.available_permits(),
            0,
            "permits must stay held until write_all_timed completes"
        );
        let mut received = Vec::new();
        sink.read_to_end(&mut received).await.unwrap();
        serving.await.unwrap().unwrap();
        assert_eq!(received.len(), expected_len);
        assert_eq!(permits.available_permits(), 2);

        // 2) Global permit exhaustion (`need_permit_for_miss` + `reserved_permit`)
        //    must deliver every pipelined miss without dropping buffered bytes.
        let q3 = named_a_query(0x1003, &[b"c"]);
        let mut three_frames = two_frames.clone();
        append_frame(&mut three_frames, &q3);
        let one_permit = Arc::new(Semaphore::new(1));
        let resolver = test_resolver(manager, Cache::new(false, 0), one_permit.clone());
        let (writer, mut sink) = tokio::io::duplex(4096);
        let serving = tokio::spawn(serve_tcp(
            std::io::Cursor::new(three_frames),
            writer,
            resolver,
        ));
        let mut ids = Vec::new();
        for _ in 0..3 {
            let len = usize::from(sink.read_u16().await.unwrap());
            let mut reply = vec![0u8; len];
            sink.read_exact(&mut reply).await.unwrap();
            ids.push(u16::from_be_bytes([reply[0], reply[1]]));
        }
        serving.await.unwrap().unwrap();
        ids.sort_unstable();
        assert_eq!(ids, vec![0x1001, 0x1002, 0x1003]);
        assert_eq!(one_permit.available_permits(), 1);
    }

    #[tokio::test]
    async fn tcp_per_conn_cap_prevents_exhausting_global_inflight() {
        let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = upstream.local_addr().unwrap();
        let (tx_seen, mut rx_seen) = tokio::sync::mpsc::channel(64);
        let upstream_rx = upstream.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream_rx.recv_from(&mut buf).await {
                if tx_seen.send((buf[..n].to_vec(), peer)).await.is_err() {
                    break;
                }
            }
        });

        let manager = Arc::new(
            Manager::new(
                vec![Upstream {
                    name: "cap".into(),
                    proto: Proto::Legacy,
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    path: String::new(),
                    bootstrap_ip: Some(addr.ip()),
                    timeout_ms: 2_000,
                    ip_stack: IpStack::Both,
                }],
                &[],
                Vec::new(),
            )
            .unwrap(),
        );
        let global_inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let serving = tokio::spawn(tcp_conn(
            stream,
            test_resolver(manager, Cache::new(false, 1), global_inflight.clone()),
        ));

        let mut batch = Vec::new();
        for id in 0..(MAX_TCP_INFLIGHT_PER_CONN + 2) as u16 {
            let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
            q[..2].copy_from_slice(&id.to_be_bytes());
            batch.extend_from_slice(&tcp_frame(&q, q.clone()));
        }
        client.write_all(&batch).await.unwrap();
        client.shutdown().await.unwrap();

        let mut held = Vec::new();
        for _ in 0..MAX_TCP_INFLIGHT_PER_CONN {
            held.push(
                tokio::time::timeout(Duration::from_secs(1), rx_seen.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), rx_seen.recv())
                .await
                .is_err()
        );
        assert_eq!(
            global_inflight.available_permits(),
            MAX_INFLIGHT - MAX_TCP_INFLIGHT_PER_CONN
        );

        let (mut first_q, first_peer) = held.remove(0);
        first_q[2] |= 0x80;
        upstream.send_to(&first_q, first_peer).await.unwrap();
        held.push(
            tokio::time::timeout(Duration::from_secs(1), rx_seen.recv())
                .await
                .unwrap()
                .unwrap(),
        );
        for (mut q, peer) in held {
            q[2] |= 0x80;
            upstream.send_to(&q, peer).await.unwrap();
        }
        if let Ok(Some((mut q, peer))) =
            tokio::time::timeout(Duration::from_secs(1), rx_seen.recv()).await
        {
            q[2] |= 0x80;
            upstream.send_to(&q, peer).await.unwrap();
        }
        for _ in 0..(MAX_TCP_INFLIGHT_PER_CONN + 2) {
            let len = client.read_u16().await.unwrap() as usize;
            let mut answer = vec![0u8; len];
            client.read_exact(&mut answer).await.unwrap();
            assert_ne!(answer[2] & 0x80, 0);
        }
        serving.await.unwrap().unwrap();
        responder.abort();
    }

    #[tokio::test]
    async fn final_servfail_is_reused_only_until_route_change_and_never_skips_failover() {
        use std::sync::atomic::AtomicUsize;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint='{addr}'\n[upstream.1]\nendpoint='{addr}'"
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        let r = test_resolver(
            Arc::new(manager),
            Cache::new(true, 4),
            Arc::new(Semaphore::new(1)),
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                let attempt = count.fetch_add(1, Ordering::Relaxed) + 1;
                let mut reply = wire::servfail_response(&buf[..n]);
                if attempt == 4 {
                    reply[3] = 0x80;
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
                    ]);
                }
                server.send_to(&reply, peer).await.unwrap();
            }
        });
        for (id, expected, attempts) in [(1, 2, 2), (2, 2, 2), (3, 0, 4), (4, 0, 4)] {
            if id == 3 {
                r.route_changed();
            }
            let q = named_a_query(id, &[if id == 2 { b"EXAMPLE" } else { b"example" }]);
            let answer = resolve_query(&r.manager, &r.cache, &[], &q, false).await;
            assert_eq!(&answer[..2], &q[..2]);
            assert_eq!(&answer[12..q.len()], &q[12..]);
            assert_eq!(answer[3] & 15, expected);
            assert_eq!(hits.load(Ordering::Relaxed), attempts);
        }
        task.abort();
    }

    #[tokio::test]
    async fn servfail_strips_edns_cookie_and_trailing_records() {
        let mut query = vec![
            0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 1, 1, b'a', 0, 0, 1, 0, 1,
        ];
        let question_end = query.len();
        // OPT RR with 8-byte RFC 7873 COOKIE option (code 10, len 8).
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 12]);
        query.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);

        let manager = Manager::new(vec![], &[], Vec::new()).unwrap();
        let cache = Cache::new(false, 1);
        let resp = resolve_query(&manager, &cache, &[], &query, false).await;
        assert_eq!(resp.len(), question_end);
        assert_eq!(&resp[..2], &[0x42, 0x42]);
        assert_eq!(resp[2], 0x81);
        assert_eq!(resp[3], 0x82);
        assert_eq!(&resp[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        wire::validate_response(&query, &resp).unwrap();
    }

    #[test]
    fn watchdog_flap_enters_slow_mode_under_external_rewrites_and_ignores_self_writes() {
        let t0 = Instant::now();
        let mut flap = WatchdogFlap::default();
        let mut last_stamp = Some(1u64);
        let mut current_stamp = 1u64;
        let mut reasserts = 0u32;

        // Simulate an external DNS manager overwriting preferences every 10s,
        // with each watchdog reassert triggering its own vnode echo 150ms later
        // plus bursts of unrelated SystemConfiguration vnode events.
        for round in 0..10u64 {
            let now = t0 + Duration::from_secs(round * 10);
            if flap.slow_mode {
                // Slow mode pauses vnode reactions until slow interval elapses.
                break;
            }
            // External write changes preferences stamp -> drift detected -> reassert.
            current_stamp += 1;
            assert_ne!(Some(current_stamp), last_stamp);
            reasserts += 1;
            // Watchdog writes preferences.plist and records the post-write stamp.
            current_stamp += 1;
            last_stamp = Some(current_stamp);
            let entered_slow = flap.record_reassert(now);
            assert_eq!(entered_slow, reasserts == FLAP_STRIKES);

            // 150ms later: vnode event from watchdog's OWN write arrives.
            // Stamp matches `last_stamp` -> NOT misclassified as drift, and does
            // NOT reset flap strikes despite rapid vnode firing.
            let self_echo = now + WATCHDOG_VNODE_DEBOUNCE;
            assert_eq!(Some(current_stamp), last_stamp);
            assert!(!flap.record_stable(self_echo));
            for burst in 1..=5 {
                assert!(!flap.record_stable(self_echo + Duration::from_millis(burst * 50)));
            }
        }

        // Reassertions are strictly bounded at FLAP_STRIKES (3) before slow mode engages.
        assert_eq!(reasserts, FLAP_STRIKES);
        assert!(flap.slow_mode);

        // Stable checks before SLOW_MODE_RECOVERY (90m) keep slow mode active.
        let last_at = flap.last_reassert.unwrap();
        assert!(!flap.record_stable(last_at + WATCHDOG_SLOW_INTERVAL));
        assert!(flap.slow_mode);
        assert!(!flap.record_stable(last_at + WATCHDOG_SLOW_INTERVAL * 2));
        assert!(flap.slow_mode);

        // Once sustained stability reaches SLOW_MODE_RECOVERY, slow mode exits cleanly.
        assert!(flap.record_stable(last_at + SLOW_MODE_RECOVERY));
        assert!(!flap.slow_mode);
        assert_eq!(flap.strikes, 0);
        assert!(flap.last_reassert.is_none());
    }

    fn named_a_query(id: u16, labels: &[&[u8]]) -> Vec<u8> {
        let mut q = Vec::from(id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in labels {
            q.push(label.len() as u8);
            q.extend_from_slice(label);
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    async fn counting_responder(
        sock: Arc<UdpSocket>,
        rcode: u8,
        ttl: u32,
        count: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::Relaxed);
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80 | rcode;
            if rcode == 0 {
                resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&[0, 4, 10, 0, 0, 1]);
            } else {
                resp[8..10].copy_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&24u16.to_be_bytes());
                resp.extend_from_slice(&[0xc0, 0x0c, 0xc0, 0x0c]);
                resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
                resp.extend_from_slice(&ttl.to_be_bytes());
            }
            let _ = sock.send_to(&resp, peer).await;
        }
    }

    #[tokio::test]
    async fn a_late_timeout_must_not_extend_a_fresh_duplicate_answer() {
        let peer = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 300\n",
            peer.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        let mut cache = Cache::new(true, 2);
        cache.stale_ttl = 300;
        let metrics = Metrics::new();
        let a = Bytes::from(named_a_query(1, &[b"fresh", b"test"]));
        let b = named_a_query(2, &[b"fresh", b"test"]);
        let first = lookup(&manager, &cache, &[], &a, false, &mut Vec::new()).unwrap();
        let (late, fast) = tokio::join!(
            first.forward_with_metrics(&manager, &cache, &a, false, Some(&metrics)),
            async {
                // Observe the first request without answering it. The duplicate
                // can make progress independently once the fill grace expires.
                tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut [0; 512]))
                    .await
                    .unwrap()
                    .unwrap();
                let task = tokio::spawn(counting_responder(peer.clone(), 0, 1, Arc::default()));
                let reply = resolve_query(&manager, &cache, &[], &b, false).await;
                task.abort();
                let _ = task.await;
                reply
            }
        );
        assert_eq!(&fast[..2], &[0, 2]);
        assert_eq!(&late[..2], &[0, 1]);
        let offset = a.len() + 6;
        let ttl = |reply: &[u8]| u32::from_be_bytes(reply[offset..offset + 4].try_into().unwrap());
        assert_eq!(ttl(&fast), 1);
        let mut current = Vec::new();
        assert!(lookup(&manager, &cache, &[], &a, false, &mut current).is_none());
        assert_eq!(ttl(&current), 1);
        assert_eq!(
            (
                ttl(&late),
                metrics.snapshot().cache_stale_hits,
                manager.fallback_active()
            ),
            (1, 0, false)
        );
        let stats = metrics.snapshot();
        assert_eq!((stats.cache_hits, stats.cache_coalesced), (0, 1));
    }

    #[tokio::test]
    async fn a_late_timeout_skips_a_cached_servfail_and_uses_the_system_fallback() {
        let peer = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let system = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 300\n",
            peer.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let system_addr = system.local_addr().unwrap();
        let manager = Manager::new(config.upstreams, &[], vec![system_addr]).unwrap();
        let fallback = tokio::spawn(counting_responder(system, 0, 60, Arc::default()));
        let mut cache = Cache::new(true, 2);
        cache.stale_ttl = 300;
        let a = Bytes::from(named_a_query(1, &[b"fresh", b"test"]));
        let b = named_a_query(2, &[b"fresh", b"test"]);
        let first = lookup(&manager, &cache, &[], &a, false, &mut Vec::new()).unwrap();
        let (late, failed) = tokio::join!(first.forward(&manager, &cache, &a, false), async {
            let mut buf = [0; 512];
            // Leave the first request unanswered and fail its duplicate.
            let (_, first_peer) = peer.recv_from(&mut buf).await.unwrap();
            let fail_duplicate = async {
                loop {
                    let (n, from) = peer.recv_from(&mut buf).await.unwrap();
                    if from != first_peer {
                        buf[2..4].copy_from_slice(&[0x81, 0x82]);
                        peer.send_to(&buf[..n], from).await.unwrap();
                        break;
                    }
                }
            };
            tokio::join!(
                resolve_query(&manager, &cache, &[], &b, false),
                fail_duplicate
            )
            .0
        });
        fallback.abort();
        assert_eq!(failed[3] & 15, 2);
        assert_eq!((&late[..2], late[3] & 15), (&[0, 1][..], 0));
    }

    #[tokio::test]
    async fn tcp_pipeline_counts_each_consumed_frame_once() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\n[split_dns]\n'test' = 'upstream.0'\n",
            socket.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Arc::new(Manager::new(config.upstreams, &[], vec![]).unwrap());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer = tokio::spawn(counting_responder(socket, 0, 60, count.clone()));
        let mut resolver =
            test_resolver(manager, Cache::new(true, 64), Arc::new(Semaphore::new(64)));
        let r = Arc::get_mut(&mut resolver).unwrap();
        r.rules = SplitRules::new(config.split_dns);

        // A slice reader delivers all frames in a single read. No timer or TCP
        // segmentation can move the 33rd frame to a later batch.
        let n = MAX_TCP_INFLIGHT_PER_CONN + 1;
        let mut input = Vec::new();
        for id in 0..n {
            let q = named_a_query(id as u16, &[format!("q{id}").as_bytes(), b"test"]);
            append_frame(&mut input, &q);
        }
        let mut output = Vec::new();
        serve_tcp(input.as_slice(), &mut output, resolver.clone())
            .await
            .unwrap();
        peer.abort();
        let _ = peer.await;
        let mut ids = Vec::new();
        let mut rest = output.as_slice();
        while !rest.is_empty() {
            let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            assert_eq!(rest[5] & 15, 0);
            ids.push(usize::from(u16::from_be_bytes([rest[2], rest[3]])));
            rest = &rest[2 + len..];
        }
        ids.sort_unstable();
        assert_eq!(ids, (0..n).collect::<Vec<_>>());
        assert_eq!(count.load(Ordering::Relaxed), n);
        let stats = resolver.metrics.snapshot();
        assert_eq!(
            (stats.queries_tcp, stats.cache_misses, stats.split_manual),
            (n as u64, n as u64, n as u64)
        );
    }

    #[tokio::test]
    async fn blocked_tcp_frame_uses_the_route_current_when_it_resumes() {
        for route_changed in [false, true] {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let config = crate::config::load_text(&format!(
                "[upstream.0]\nendpoint = '{}'\n[split_dns]\n'test' = 'upstream.0'\n",
                socket.local_addr().unwrap()
            ))
            .unwrap()
            .config;
            let manager = Arc::new(Manager::new(config.upstreams, &[], vec![]).unwrap());
            let peer = tokio::spawn(counting_responder(socket, 0, 60, Arc::default()));
            let permits = Arc::new(Semaphore::new(1));
            let mut resolver = test_resolver(manager, Cache::new(true, 64), permits.clone());
            let r = Arc::get_mut(&mut resolver).unwrap();
            r.rules = SplitRules::new(config.split_dns);

            let held = permits.acquire_owned().await.unwrap();
            let mut input = Vec::new();
            append_frame(&mut input, &named_a_query(7, &[b"q", b"test"]));
            let (writer, mut sink) = tokio::io::duplex(4096);
            let serving = tokio::spawn({
                let resolver = resolver.clone();
                async move { serve_tcp(input.as_slice(), writer, resolver).await }
            });
            while resolver.metrics.snapshot().queries_tcp == 0 {
                tokio::task::yield_now().await;
            }
            if route_changed {
                resolver.cache.invalidate();
            } else {
                resolver.cache.clear();
            }
            drop(held);
            let mut output = Vec::new();
            sink.read_to_end(&mut output).await.unwrap();
            serving.await.unwrap().unwrap();
            peer.abort();
            assert_eq!(output[5] & 15, 0, "route_changed={route_changed}");
            // Waiting for a permit must not count the frame twice either.
            let stats = resolver.metrics.snapshot();
            assert_eq!(
                (stats.queries_tcp, stats.cache_misses, stats.split_manual),
                (1, 1, 1)
            );
        }
    }

    #[tokio::test]
    async fn verify_duplicate_reuse_requires_a_cacheable_reply() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 500\n",
            socket.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        let a = named_a_query(1, &[b"Host", b"test"]);
        let b = named_a_query(2, &[b"HOST", b"test"]);
        for (enabled, ttl, forwarded) in [(true, 60, 1), (true, 0, 2), (false, 60, 2)] {
            let cache = Cache::new(enabled, 2);
            let count: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
            let task = tokio::spawn(counting_responder(socket.clone(), 0, ttl, count.clone()));
            let (first, second) = tokio::join!(biased;
                resolve_query(&manager, &cache, &[], &a, true),
                resolve_query(&manager, &cache, &[], &b, false),
            );
            task.abort();
            let _ = task.await;
            assert_eq!(count.load(Ordering::Relaxed), forwarded);
            for (query, answer) in [(&a, first), (&b, second)] {
                assert_eq!(&answer[..2], &query[..2]);
                assert_eq!(&answer[12..query.len()], &query[12..]);
                assert_eq!(answer[3] & 15, 0);
            }
        }
    }

    #[tokio::test]
    async fn flush_keeps_inflight_replies_out_of_the_cache_without_failing_them() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 500\n",
            server.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        let split = [SplitRule {
            suffix: "corp".into(),
            target: SplitTarget::Upstream(0),
        }];
        let query = named_a_query(1, &[b"host", b"corp"]);
        for (rules, route_changed) in [(&[][..], false), (&split, false), (&split, true)] {
            let cache = Cache::new(true, 2);
            let upstream = async {
                let mut buf = [0; 512];
                let (n, peer) = server.recv_from(&mut buf).await.unwrap();
                if route_changed {
                    cache.invalidate();
                } else {
                    cache.clear();
                }
                let mut answer = buf[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[7] = 1;
                answer.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
                server.send_to(&answer, peer).await.unwrap();
            };
            let (reply, ()) = tokio::join!(
                resolve_query(&manager, &cache, rules, &query, false),
                upstream
            );
            assert_eq!(reply[3] & 15, if route_changed { 2 } else { 0 });
            let mut cached = Vec::new();
            assert!(
                lookup(&manager, &cache, rules, &query, false, &mut cached).is_some(),
                "the old reply refilled the flushed cache"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn verify_waiter_rechecks_route_after_fill_or_timeout() {
        // Poll the follower until it subscribes, then change the routing
        // table before it can see a cache hit. No wall-clock races.
        let query = named_a_query(1, &[b"Host", b"corp"]);
        let owned_meta = wire::parse_query_meta(&query).unwrap().into_owned();
        for manual in [false, true] {
            for changed in [false, true] {
                for cancel in [false, true] {
                    let mut manager = Manager::new(vec![], &[], vec![]).unwrap();
                    manager.scoped = Some(tokio::sync::watch::Sender::new(Vec::new()));
                    let rules = if manual {
                        vec![SplitRule {
                            suffix: "corp".into(),
                            target: SplitTarget::Upstream(0),
                        }]
                    } else {
                        vec![]
                    };
                    let cache = Cache::new(true, 2);
                    let leader = cache.begin_fill(&owned_meta).unwrap();
                    let mut wait =
                        std::pin::pin!(resolve_query(&manager, &cache, &rules, &query, false));
                    assert!(
                        wait.as_mut()
                            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                            .is_pending()
                    );
                    if changed {
                        if manual {
                            cache.invalidate();
                        } else {
                            manager
                                .scoped
                                .as_ref()
                                .unwrap()
                                .send_replace(vec![ScopedRoute {
                                    suffix: "corp".into(),
                                    interface: None,
                                    servers: vec![],
                                }]);
                        }
                    } else {
                        // A flush is not a route change.
                        cache.clear();
                    }
                    let mut answer = query.clone();
                    answer[2] |= 0x80;
                    answer[7] = 1;
                    answer
                        .extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
                    cache.insert(&wire::parse_query_meta(&query).unwrap(), &answer);
                    let start = tokio::time::Instant::now();
                    if cancel {
                        drop(leader);
                    }
                    let result = tokio::time::timeout(FILL_WAIT * 2, wait).await.unwrap();
                    assert_eq!(result[3] & 15, if changed { 2 } else { 0 });
                    assert_eq!(start.elapsed() < FILL_WAIT, cancel);
                }
            }
        }
    }

    #[tokio::test]
    async fn every_servfail_reply_is_counted_once() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 500\n",
            socket.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        let no_upstream = Manager::new(vec![], &[], vec![]).unwrap();
        // Echo each question with SERVFAIL, except NOERROR for "ok".
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                buf[2] = 0x81;
                buf[3] = if &buf[13..15] == b"ok" { 0x80 } else { 0x82 };
                socket.send_to(&buf[..n], peer).await.unwrap();
            }
        });
        let split = [SplitRule {
            suffix: "test".into(),
            target: SplitTarget::Upstream(0),
        }];
        for rules in [&[][..], &split] {
            let rules = SplitRules::new(rules.to_vec());
            let cache = Cache::new(true, 2);
            let metrics = Metrics::new();
            let ask = async |manager: &Manager, id, label: &[u8]| {
                let query = named_a_query(id, &[label, b"test"]);
                let mut response = Vec::new();
                let miss = lookup_indexed(
                    manager,
                    &cache,
                    &rules,
                    &query,
                    false,
                    &mut response,
                    Some(&metrics),
                );
                if let Some(miss) = miss {
                    response = miss
                        .forward_with_metrics(manager, &cache, &query.into(), false, Some(&metrics))
                        .await;
                }
                response[3] & 15
            };
            let sent = || metrics.servfail_sent.load(Ordering::Relaxed);

            assert_eq!(ask(&manager, 1, b"ok").await, 0);
            assert_eq!(sent(), 0);
            // One forwarded reply and one waiter that reuses it.
            let replies = tokio::join!(biased;
                ask(&manager, 2, b"fail"),
                ask(&manager, 3, b"fail"),
            );
            assert_eq!(replies, (2, 2));
            assert_eq!(metrics.cache_coalesced.load(Ordering::Relaxed), 1);
            assert_eq!(sent(), 2);
            assert_eq!(ask(&manager, 4, b"fail").await, 2);
            assert_eq!(metrics.cache_hits.load(Ordering::Relaxed), 1);
            assert_eq!(sent(), 3);
            // No upstream answer: DNSRivet synthesizes the reply.
            assert_eq!(ask(&no_upstream, 5, b"local").await, 2);
            assert_eq!(sent(), 4);
            // A split waiter whose route changes also gets a synthesized reply.
            let held = named_a_query(6, &[b"held", b"test"]);
            let held = wire::parse_query_meta(&held).unwrap().into_owned();
            let _leader = cache.begin_fill(&held).unwrap();
            let (rcode, ()) = tokio::join!(biased;
                ask(&no_upstream, 7, b"held"),
                async { cache.invalidate() },
            );
            assert_eq!(rcode, 2);
            assert_eq!(sent(), 5);
        }
        task.abort();
    }

    #[tokio::test]
    async fn truncated_edns_cache_hits_keep_opt_and_tcp_retries_get_full_data() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint = '{}'\ntimeout = 500\n",
            server.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        let manager = Manager::new(config.upstreams, &[], Vec::new()).unwrap();
        let cache = Cache::new(true, 1);
        let mut query = named_a_query(1, &[b"big", b"test"]);
        let end = query.len();
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            let mut response = buf[..end].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[7] = 32;
            for _ in 0..32 {
                response
                    .extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            }
            response.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
            server.send_to(&response, peer).await.unwrap();
        });
        for id in [1, 2] {
            query[1] = id;
            let response = resolve_query(&manager, &cache, &[], &query, false).await;
            assert_eq!(response[1], id);
            assert_ne!(response[2] & 2, 0);
            assert_eq!(&response[6..12], &[0, 0, 0, 0, 0, 1]);
            assert_eq!(&response[end..], &[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
            assert!(response.len() <= 512);
        }
        task.await.unwrap();
        let full = resolve_query(&manager, &cache, &[], &query, true).await;
        assert_eq!(full[2] & 2, 0);
        assert_eq!(full[7], 32);
        assert_eq!(full.len(), end + 32 * 16 + 11);
    }

    #[tokio::test]
    async fn in_flight_queries_follow_effective_routes_across_scoped_refreshes() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let config = crate::config::load_text(&format!("[upstream.0]\nendpoint='{addr}'"))
            .unwrap()
            .config;
        let mut manager = Manager::new(config.upstreams, &[], vec![]).unwrap();
        manager.scoped = Some(tokio::sync::watch::Sender::new(Vec::new()));
        let mut r = test_resolver(
            Arc::new(manager),
            Cache::new(true, 4),
            Arc::new(Semaphore::new(1)),
        );
        let query = Bytes::from(named_a_query(7, &[b"host", b"corp"]));
        let vpn = ScopedRoute {
            suffix: "corp".into(),
            interface: std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()),
            servers: vec![addr],
        };
        let other = ScopedRoute {
            suffix: "unrelated".into(),
            ..vpn.clone()
        };
        let new_dns = ScopedRoute {
            servers: vec!["127.0.0.1:1".parse().unwrap()],
            ..vpn.clone()
        };
        let new_link = ScopedRoute {
            interface: Some(std::num::NonZeroU32::MAX),
            ..vpn.clone()
        };
        let mut buf = [0; 512];
        for (before, after, expected) in [
            (vec![], vec![other.clone()], 0),
            (vec![], vec![vpn.clone()], 2),
            (vec![vpn.clone()], vec![other.clone(), vpn.clone()], 0),
            (vec![vpn.clone()], vec![new_dns], 2),
            (vec![vpn.clone()], vec![new_link], 2),
            (vec![vpn.clone()], vec![], 2),
        ] {
            r.update_scoped(before);
            let request = resolve_query(&r.manager, &r.cache, &[], &query, false);
            let upstream = async {
                let (n, peer) =
                    tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                // Publish only after the actual datagram, before replying.
                r.update_scoped(after);
                buf[2] |= 0x80;
                socket.send_to(&buf[..n], peer).await.unwrap();
            };
            let (response, ()) = tokio::join!(request, upstream);
            assert_eq!(response[3] & 15, expected);
        }

        // UDP may also queue a miss before polling the forwarding future.
        r.update_scoped(vec![vpn.clone()]);
        let miss = lookup(&r.manager, &r.cache, &[], &query, false, &mut Vec::new()).unwrap();
        r.update_scoped(vec![other]);
        assert_eq!(
            miss.forward(&r.manager, &r.cache, &query, false).await[3] & 15,
            2
        );
        assert!(socket.try_recv_from(&mut buf).is_err());

        // An explicit upstream stays in force across system and VPN updates.
        let r = Arc::get_mut(&mut r).unwrap();
        r.rules = SplitRules::new(vec![SplitRule {
            suffix: "corp".into(),
            target: SplitTarget::Upstream(0),
        }]);
        let miss = lookup(
            &r.manager,
            &r.cache,
            &r.rules,
            &query,
            false,
            &mut Vec::new(),
        )
        .unwrap();
        r.update_system(vec![addr]);
        r.update_scoped(vec![vpn]);
        let task = tokio::spawn(counting_responder(Arc::new(socket), 0, 60, Arc::default()));
        let reply = miss.forward(&r.manager, &r.cache, &query, false).await;
        assert_eq!(reply[3] & 15, 0);
        task.abort();
    }

    #[tokio::test]
    async fn failed_vpn_refresh_suspends_known_suffixes_until_verified_or_withdrawn() {
        let public = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let public_addr = public.local_addr().unwrap();
        let private = ScopedRoute {
            suffix: "corp.test".into(),
            interface: std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()),
            servers: vec![vpn.local_addr().unwrap()],
        };
        let mut manager = Manager::new(vec![], &[], vec![public_addr]).unwrap();
        manager.scoped = Some(tokio::sync::watch::Sender::new(vec![private.clone()]));
        let r = test_resolver(
            Arc::new(manager),
            Cache::new(true, 4),
            Arc::new(Semaphore::new(1)),
        );
        let query = named_a_query(1, &[b"host", b"corp", b"test"]);
        let ask = || resolve_query(&r.manager, &r.cache, &[], &query, false);
        let options = network::Options {
            nat64: false,
            vpn: true,
        };
        let refresh = |scan| network::apply_scan(&r, Route::default(), options, scan);
        let public_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let vpn_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let default = tokio::spawn(counting_responder(public, 3, 60, public_hits.clone()));
        let local = tokio::spawn(counting_responder(vpn, 0, 60, vpn_hits.clone()));
        assert_eq!(ask().await[3] & 15, 0);
        for _ in 0..2 {
            refresh(Err("snapshot unavailable".into()));
            assert_eq!(ask().await[3] & 15, 2);
        }
        assert_eq!(public_hits.load(Ordering::Relaxed), 0);
        assert_eq!(vpn_hits.load(Ordering::Relaxed), 1);
        refresh(Ok(vec![private]));
        assert_eq!(ask().await[3] & 15, 0);
        assert_eq!(vpn_hits.load(Ordering::Relaxed), 2);
        refresh(Err("snapshot unavailable".into()));
        refresh(Ok(vec![]));
        assert_eq!(ask().await[3] & 15, 3);
        assert_eq!(public_hits.load(Ordering::Relaxed), 1);
        default.abort();
        local.abort();
    }

    #[tokio::test]
    async fn vpn_discovery_replaces_cached_answers_and_never_uses_default_on_failure() {
        let public = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn_addr = vpn.local_addr().unwrap();
        let public_addr = public.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn(counting_responder(public, 3, 60, hits.clone()));
        let local = tokio::spawn(counting_responder(vpn, 0, 60, Arc::default()));
        let config = crate::config::load_text(&format!(
            "[service]\nvpn_split_dns=true\n[upstream.0]\nendpoint='{public_addr}'"
        ))
        .unwrap();
        assert!(config.warnings.is_empty());
        assert!(config.config.service.vpn_split_dns);
        let mut manager = Manager::new(config.config.upstreams, &[], vec![public_addr]).unwrap();
        manager.scoped = Some(tokio::sync::watch::Sender::new(Vec::new()));
        let r = test_resolver(
            Arc::new(manager),
            Cache::new(true, 4),
            Arc::new(Semaphore::new(1)),
        );
        let query = named_a_query(1, &["Étage 3.2".as_bytes(), b"corp", b"test"]);
        let ask = || resolve_query(&r.manager, &r.cache, &[], &query, false);
        assert_eq!(ask().await[3] & 15, 3);
        let mut vpn_route = crate::osdns::ScopedRoute {
            suffix: "corp.test".into(),
            interface: std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()),
            servers: vec![vpn_addr],
        };
        r.update_scoped(vec![vpn_route.clone()]);
        assert_eq!(ask().await[3] & 15, 0);
        let manual = [SplitRule {
            suffix: "test".into(),
            target: SplitTarget::System,
        }];
        let forced = lookup(
            &r.manager,
            &r.cache,
            &manual,
            &query,
            false,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(forced.target, Destination::Manual(SplitTarget::System));
        vpn_route.servers.clear();
        r.update_scoped(vec![vpn_route]);
        assert_eq!(ask().await[3] & 15, 2);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        r.update_scoped(vec![]);
        assert_eq!(ask().await[3] & 15, 3);
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        task.abort();
        local.abort();
    }

    #[tokio::test]
    async fn nat64_uses_only_exact_aaaa_and_bypasses_cache_without_fallback() {
        let fake = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
        let addr = fake.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn(counting_responder(fake, 3, 60, hits.clone()));
        let mut manager = Manager::new(vec![], &[], vec![addr]).unwrap();
        let route = crate::osdns::ScopedRoute {
            suffix: "ipv4only.arpa".into(),
            interface: std::num::NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()),
            servers: vec![addr],
        };
        manager.scoped = Some(tokio::sync::watch::Sender::new(vec![route.clone()]));
        let cache = Cache::new(true, 4);
        let mut query = named_a_query(7, &[b"IPv4only", b"arpa"]);
        let target = |q: &[u8], rules: &[SplitRule]| {
            lookup(&manager, &cache, rules, q, false, &mut Vec::new())
                .unwrap()
                .target
        };
        assert_eq!(target(&query, &[]), Destination::Default);
        let n = query.len();
        query[n - 3] = 28;
        assert_eq!(
            target(&query, &[]),
            Destination::Scoped(Box::new(route.clone()))
        );
        assert_eq!(
            target(
                &query,
                &[SplitRule {
                    suffix: "arpa".into(),
                    target: SplitTarget::System
                }]
            ),
            Destination::Manual(SplitTarget::System)
        );
        let mut child = named_a_query(8, &[b"sub", b"ipv4only", b"arpa"]);
        let n = child.len();
        child[n - 3] = 28;
        assert_eq!(target(&child, &[]), Destination::Default);
        for tcp in [true, false] {
            assert_eq!(
                resolve_query(&manager, &cache, &[], &query, tcp).await[3] & 15,
                3
            );
        }
        let mut padded = query.clone();
        padded[11] = 1;
        padded.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 12, 0, 2, 0, 0]);
        assert!(wire::parse_query_meta(&padded).is_none());
        assert_eq!(
            target(&padded, &[]),
            Destination::Scoped(Box::new(route.clone()))
        );
        assert_eq!(
            resolve_query(&manager, &cache, &[], &padded, false).await[3] & 15,
            3
        );
        let mut unsupported = padded.clone();
        unsupported[query.len() + 6] = 1; // EDNS version
        assert_eq!(
            resolve_query(&manager, &cache, &[], &unsupported, false).await[3] & 15,
            4
        );
        padded[query.len() + 14] = 3; // option overruns RDLEN
        assert_eq!(
            resolve_query(&manager, &cache, &[], &padded, false).await[3] & 15,
            1
        );
        manager
            .scoped
            .as_ref()
            .unwrap()
            .send_modify(|routes| routes[0].servers.clear());
        assert_eq!(
            resolve_query(&manager, &cache, &[], &query, false).await[3] & 15,
            2
        );
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        task.abort();
    }

    #[tokio::test]
    async fn same_route_system_refresh_keeps_explicit_upstream_cache() {
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = server.local_addr().unwrap();
        let config = crate::config::load_text(&format!(
            "[upstream.0]\nendpoint='{addr}'\n[split_dns]\n'corp'='upstream.0'"
        ))
        .unwrap()
        .config;
        let mut rules = config.split_dns;
        let mut resolver = Resolver {
            flush: Arc::new(tokio::sync::Notify::new()),
            manager: Arc::new(Manager::new(config.upstreams, &[], vec![]).unwrap()),
            cache: Cache::new(true, 4),
            rules: SplitRules::new(rules.clone()),
            inflight: Arc::new(Semaphore::new(1)),
            metrics: Arc::new(Metrics::new()),
            managed: false,
            cache_enabled: true,
        };
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn(counting_responder(server, 0, 60, hits.clone()));
        let query = named_a_query(1, &[b"Floor 3.2", b"corp"]);
        let ask =
            async |r: &Resolver| resolve_query(&r.manager, &r.cache, &r.rules, &query, false).await;
        assert_eq!(ask(&resolver).await[3] & 15, 0);
        resolver.update_system(vec![addr]);
        assert_eq!(ask(&resolver).await[3] & 15, 0);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert!(
            tokio::time::timeout(Duration::ZERO, resolver.flush.notified())
                .await
                .is_err()
        );

        rules.push(SplitRule {
            suffix: "lan".into(),
            target: SplitTarget::System,
        });
        resolver.rules = SplitRules::new(rules);
        resolver.update_system(vec![]);
        tokio::time::timeout(Duration::from_secs(1), resolver.flush.notified())
            .await
            .unwrap();
        assert_eq!(ask(&resolver).await[3] & 15, 0);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        resolver.route_changed();
        assert_eq!(ask(&resolver).await[3] & 15, 0);
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        task.abort();
    }

    /// Uncacheable queries take a separate path through `lookup_indexed`. It must
    /// not send an internal name to the public upstream.
    #[test]
    fn uncacheable_queries_take_the_same_route() {
        let route = crate::osdns::ScopedRoute {
            suffix: "vpn".into(),
            interface: None,
            servers: vec!["192.0.2.53:53".parse().unwrap()],
        };
        let mut manager = Manager::new(vec![], &[], vec![]).unwrap();
        manager.scoped = Some(tokio::sync::watch::Sender::new(vec![route.clone()]));
        let rules = [SplitRule {
            suffix: "corp".into(),
            target: SplitTarget::Upstream(0),
        }];
        for (zone, expected) in [
            (&b"corp"[..], Destination::Manual(SplitTarget::Upstream(0))),
            (b"vpn", Destination::Scoped(Box::new(route))),
            (b"test", Destination::Default),
        ] {
            let plain = named_a_query(1, &[b"Host", zone]);
            let mut iterative = plain.clone();
            iterative[2] = 0;
            let mut cookie = plain.clone();
            cookie[11] = 1;
            cookie.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8]);
            cookie.extend_from_slice(&[7; 8]);
            for (query, cacheable) in [(&plain, true), (&iterative, false), (&cookie, false)] {
                assert_eq!(wire::parse_query_meta(query).is_some(), cacheable);
                for enabled in [true, false] {
                    let cache = Cache::new(enabled, 4);
                    let miss = lookup(&manager, &cache, &rules, query, false, &mut Vec::new());
                    let miss = miss.unwrap();
                    assert_eq!(miss.target, expected, "{query:?} {enabled}");
                }
            }
        }
    }

    #[tokio::test]
    async fn split_ttl_applies_on_first_reply_and_invalidation_keeps_default_entries() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn(counting_responder(sock, 3, 3600, hits.clone()));
        let config = format!(
            "[service]\nsplit_negative_ttl = 5\n[upstream.0]\nendpoint='{addr}'\n[split_dns]\n'corp'='upstream.0'\n'lan'='system'\n"
        );
        assert!(crate::config::load_text(&config.replace("= 5", "= 601")).is_err());
        let loaded = crate::config::load_text(&config).unwrap();
        assert!(loaded.warnings.is_empty());
        let rules = loaded.config.split_dns;
        let manager = Manager::new(loaded.config.upstreams, &[], vec![addr]).unwrap();
        let mut cache = Cache::new(true, 4);
        cache.split_negative_ttl = loaded.config.service.split_negative_ttl;
        let corp = named_a_query(1, &[b"Floor 3.2", b"corp"]);
        let lan = named_a_query(2, &[b"host", b"lan"]);
        let public = named_a_query(3, &[b"example"]);
        for (query, expected) in [(&corp, 5u32), (&corp, 5), (&lan, 5), (&public, 3600)] {
            let reply = resolve_query(&manager, &cache, &rules, query, false).await;
            assert_eq!(reply[3] & 15, 3);
            assert_eq!(
                &reply[query.len() + 6..query.len() + 10],
                &expected.to_be_bytes()
            );
        }
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        cache.invalidate();
        assert!(lookup(&manager, &cache, &rules, &public, false, &mut Vec::new()).is_none());
        let stale = lookup(&manager, &cache, &rules, &corp, false, &mut Vec::new()).unwrap();
        cache.invalidate();
        assert_eq!(
            stale
                .forward(&manager, &cache, &Bytes::from(corp), false)
                .await[3]
                & 15,
            2
        );
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        task.abort();
    }

    #[tokio::test]
    async fn split_dns_end_to_end_system_upstream_and_direct_with_cache_policy() {
        use std::sync::atomic::AtomicUsize;

        let default_up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let split_up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sys_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let direct_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let split_hits = Arc::new(AtomicUsize::new(0));
        let sys_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits = Arc::new(AtomicUsize::new(0));

        let t1 = tokio::spawn(counting_responder(
            split_up.clone(),
            0,
            60,
            split_hits.clone(),
        ));
        let t2 = tokio::spawn(counting_responder(
            sys_sock.clone(),
            3,
            120,
            sys_hits.clone(),
        ));
        let t3 = tokio::spawn(counting_responder(
            direct_sock.clone(),
            0,
            45,
            direct_hits.clone(),
        ));

        let up0 = Upstream {
            name: "default".into(),
            proto: Proto::Legacy,
            host: default_up.local_addr().unwrap().ip().to_string(),
            port: default_up.local_addr().unwrap().port(),
            path: String::new(),
            bootstrap_ip: Some(default_up.local_addr().unwrap().ip()),
            timeout_ms: 500,
            ip_stack: IpStack::Both,
        };
        let up1 = Upstream {
            name: "corp".into(),
            proto: Proto::Legacy,
            host: split_up.local_addr().unwrap().ip().to_string(),
            port: split_up.local_addr().unwrap().port(),
            path: String::new(),
            bootstrap_ip: Some(split_up.local_addr().unwrap().ip()),
            timeout_ms: 500,
            ip_stack: IpStack::Both,
        };
        let manager = Arc::new(
            Manager::new(vec![up0, up1], &[], vec![sys_sock.local_addr().unwrap()]).unwrap(),
        );
        let cache = Arc::new(Cache::new(true, 16));
        let rules: Arc<[SplitRule]> = Arc::from([
            SplitRule {
                suffix: "corp.example".into(),
                target: SplitTarget::Upstream(1),
            },
            SplitRule {
                suffix: "home.arpa".into(),
                target: SplitTarget::System,
            },
            SplitRule {
                suffix: "lan".into(),
                target: SplitTarget::Direct(direct_sock.local_addr().unwrap()),
            },
        ]);

        // 1) Upstream split rule uses shared cache.
        let q_up = named_a_query(1, &[b"app", b"corp", b"example"]);
        let r1 = resolve_query(&manager, &cache, &rules, &q_up, false).await;
        let r2 = resolve_query(&manager, &cache, &rules, &q_up, false).await;
        assert_eq!(r1[3] & 0x0f, 0);
        assert_eq!(r2, r1);
        assert_eq!(split_hits.load(Ordering::Relaxed), 1);

        // 2) System split rule bypasses cache, preserves 120s negative TTL (no 5s rewrite),
        //    still rejects multi-question with FORMERR, and returns SERVFAIL when fallback is empty.
        let q_sys = named_a_query(2, &[b"nas", b"home", b"arpa"]);
        let s1 = resolve_query(&manager, &cache, &rules, &q_sys, false).await;
        let s2 = resolve_query(&manager, &cache, &rules, &q_sys, false).await;
        assert_eq!(s1[3] & 0x0f, 3);
        assert_eq!(s2, s1);
        assert_eq!(sys_hits.load(Ordering::Relaxed), 2);
        // SOA RR TTL at offset q_sys.len() + 6 must remain 120 (not rewritten to 5).
        let ttl_off = q_sys.len() + 6;
        assert_eq!(
            u32::from_be_bytes(s1[ttl_off..ttl_off + 4].try_into().unwrap()),
            120
        );

        let mut multi_sys = q_sys.clone();
        multi_sys[4..6].copy_from_slice(&2u16.to_be_bytes());
        multi_sys.extend_from_slice(&[1, b'x', 0, 0, 1, 0, 1]);
        let formerr_resp = resolve_query(&manager, &cache, &rules, &multi_sys, false).await;
        assert_eq!(formerr_resp.len(), 12);
        assert_eq!(formerr_resp[3] & 0x0f, 1);
        assert_eq!(sys_hits.load(Ordering::Relaxed), 2);

        manager.set_system_fallback(Vec::new());
        let sf = resolve_query(&manager, &cache, &rules, &q_sys, false).await;
        assert_eq!(sf[3] & 0x0f, 2);

        // 3) Direct split rule works over TCP and bypasses shared cache,
        //    and preserves client EDNS UDP payload size on UDP.
        let q_dir = named_a_query(3, &[b"printer", b"lan"]);
        let d1 = resolve_query(&manager, &cache, &rules, &q_dir, true).await;
        let d2 = resolve_query(&manager, &cache, &rules, &q_dir, true).await;
        assert_eq!(d1[3] & 0x0f, 0);
        assert_eq!(d2, d1);
        assert_eq!(direct_hits.load(Ordering::Relaxed), 2);

        let big_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_sock.local_addr().unwrap();
        let big_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, peer) = big_sock.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6..8].copy_from_slice(&40u16.to_be_bytes());
                resp[10..12].fill(0);
                resp.truncate(q_dir.len());
                for _ in 0..40 {
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1,
                    ]);
                }
                big_sock.send_to(&resp, peer).await.unwrap();
            }
        });
        let big_rules = [SplitRule {
            suffix: "big.lan".into(),
            target: SplitTarget::Direct(big_addr),
        }];
        let q_small_udp = named_a_query(4, &[b"srv", b"big", b"lan"]);
        let trunc = resolve_query(&manager, &cache, &big_rules, &q_small_udp, false).await;
        assert!(trunc.len() <= 512 && trunc[2] & 0x02 != 0);

        let mut q_edns = named_a_query(5, &[b"srv", b"big", b"lan"]);
        q_edns[11] = 1;
        q_edns.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        let full = resolve_query(&manager, &cache, &big_rules, &q_edns, false).await;
        assert!(full.len() > 512 && full[2] & 0x02 == 0);
        big_task.await.unwrap();
        assert!(default_up.try_recv_from(&mut [0u8; 512]).is_err());

        for t in [t1, t2, t3] {
            t.abort();
        }
    }

    #[tokio::test]
    async fn disabled_system_fallback_sends_no_packets_but_keeps_stale_and_system_rules() {
        let tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = tls.local_addr().unwrap();
        let loaded = crate::config::load_text(&format!(
            "[service]\nsystem_fallback = false\n\
             [upstream.0]\nendpoint = 'tls://{peer}'\n\
             [upstream.1]\nendpoint = 'https://{peer}/dns-query'\n\
             [split_dns]\n'internal.test' = 'system'\n"
        ))
        .unwrap();
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        let config = loaded.config;
        assert!(
            config
                .explain("a.test")
                .unwrap()
                .contains("Fallback     disabled")
        );
        let (addr, udp, tcp) = crate::test_dns::bind("127.0.0.1:0");
        udp.set_nonblocking(true).unwrap();
        tcp.set_nonblocking(true).unwrap();
        let manager = Manager::new(config.upstreams, &config.listeners, vec![addr]).unwrap();
        let resolver = Resolver::new(
            manager,
            &config.service,
            SplitRules::new(config.split_dns),
            false,
        );
        let resolve = |query, client_tcp| {
            resolve_query(
                &resolver.manager,
                &resolver.cache,
                &resolver.rules,
                query,
                client_tcp,
            )
        };

        // Close each connection after its ClientHello. Both encrypted upstreams must be tried.
        let failures = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = tls.accept().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 22);
            }
        });
        let miss = named_a_query(1, &[b"a", b"test"]);
        let fail = wire::servfail_response(&miss);
        assert_eq!(resolve(&miss, false).await, fail);
        tokio::time::timeout(Duration::from_secs(2), failures)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            udp.recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // Refreshing the resolver list must never re-enable automatic fallback.
        resolver.update_system(Vec::new());
        resolver.update_system(vec![addr]);
        assert_eq!(resolve(&miss, true).await, fail);
        let stale = named_a_query(2, &[b"stale", b"test"]);
        let mut answer = stale.clone();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[7] = 1;
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
        resolver
            .cache
            .insert(&wire::parse_query_meta(&stale).unwrap(), &answer);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let ttl = stale.len() + 6;
        answer[ttl..ttl + 4].copy_from_slice(&cache::STALE_REPLY_TTL.to_be_bytes());
        assert_eq!(resolve(&stale, false).await, answer);
        let status = resolver.snapshot();
        assert!(!status.system_fallback_enabled);
        assert!(!status.fallback_active);
        assert_eq!(
            udp.recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            tcp.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // Positive control on the very same socket, with fallback still disabled.
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let responder = tokio::spawn(counting_responder(
            Arc::new(UdpSocket::from_std(udp).unwrap()),
            0,
            60,
            hits.clone(),
        ));
        let split = named_a_query(3, &[b"internal", b"test"]);
        for client_tcp in [false, true] {
            let reply = resolve(&split, client_tcp).await;
            wire::validate_response(&split, &reply).unwrap();
            assert_eq!(reply[3] & 15, 0);
        }
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        assert_eq!(resolver.manager.system_fallback_queries(), 0);
        responder.abort();
    }

    #[tokio::test]
    async fn serve_stale_caps_ttl_at_5s_avoids_plaintext_leak_and_flushes_os_on_recovery() {
        let primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let primary_addr = primary.local_addr().unwrap();
        let sys = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sys_addr = sys.local_addr().unwrap();
        let sys_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sys_task = tokio::spawn(counting_responder(sys, 0, 60, sys_hits.clone()));

        let flush = Arc::new(tokio::sync::Notify::new());
        let mut manager = Manager::new(
            vec![Upstream {
                name: "primary".into(),
                proto: Proto::Legacy,
                host: primary_addr.ip().to_string(),
                port: primary_addr.port(),
                path: String::new(),
                bootstrap_ip: Some(primary_addr.ip()),
                timeout_ms: 80,
                ip_stack: IpStack::V4,
            }],
            &[],
            vec![sys_addr],
        )
        .unwrap();
        manager.set_recovery_flush(flush.clone());
        let manager = Arc::new(manager);

        let mut cache = Cache::new(true, 8);
        cache.stale_ttl = 300;
        let metrics = Metrics::new();

        // Seed a default positive answer with TTL = 1s.
        let query = Bytes::from(named_a_query(0x1122, &[b"stale", b"example"]));
        let mut resp = query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 93, 184, 216, 34]);
        let meta = cache.query_meta(&query).unwrap().into_owned();
        cache.store(&meta, &resp, false);

        // Wait past 1s fresh TTL while primary is silent (outage).
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let miss = lookup(&manager, &cache, &[], &query, false, &mut Vec::new()).unwrap();
        let rescued = miss
            .forward_with_metrics(&manager, &cache, &query, false, Some(&metrics))
            .await;
        assert_eq!(rescued[3] & 0x0f, 0);
        let ttl_off = query.len() + 6;
        assert_eq!(
            u32::from_be_bytes(rescued[ttl_off..ttl_off + 4].try_into().unwrap()),
            cache::STALE_REPLY_TTL
        );
        assert_eq!(metrics.snapshot().cache_stale_hits, 1);
        assert_eq!(sys_hits.load(Ordering::Relaxed), 0);
        assert!(manager.fallback_active());

        // Primary recovers: next successful answer MUST notify OS cache flush (da27657 invariant).
        let primary_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p_task = tokio::spawn(counting_responder(primary, 0, 60, primary_hits.clone()));
        let q2 = Bytes::from(named_a_query(0x2233, &[b"fresh", b"example"]));
        let miss2 = lookup(&manager, &cache, &[], &q2, false, &mut Vec::new()).unwrap();
        let recovered = miss2
            .forward_with_metrics(&manager, &cache, &q2, false, Some(&metrics))
            .await;
        assert_eq!(recovered[3] & 0x0f, 0);
        assert!(!manager.fallback_active());
        tokio::time::timeout(Duration::from_secs(1), flush.notified())
            .await
            .expect("OS DNS cache flush must trigger when upstream recovers after serve-stale");

        p_task.abort();
        sys_task.abort();
    }

    #[tokio::test]
    async fn leaving_a_network_retires_its_resolvers_connections_and_answers() {
        let system = "192.0.2.53:53".parse().unwrap();
        let resolver = test_resolver(
            Arc::new(Manager::new(vec![], &[], vec![system]).unwrap()),
            Cache::new(true, 4),
            Arc::new(Semaphore::new(1)),
        );
        let system = resolver.manager.system_updates();
        let epoch = resolver.manager.route_updates();
        let generations = (
            resolver.cache.generation(),
            resolver.cache.route_generation(),
        );
        resolver.leave_network();
        assert!(system.borrow().is_empty(), "the old network's resolver");
        assert!(epoch.has_changed().unwrap(), "in-flight queries");
        assert_ne!(resolver.cache.generation(), generations.0);
        assert_ne!(resolver.cache.route_generation(), generations.1);
    }
}
