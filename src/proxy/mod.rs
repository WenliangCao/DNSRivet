//! UDP + TCP DNS listener loops feeding the cache and upstream manager.

mod cache;
mod network;

pub(crate) use network::Route;

use crate::config::{Config, SplitRule, SplitTarget};
use crate::osdns::ScopedRoute;
use crate::upstream::Manager;
use crate::wire;
use cache::Cache;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

/// Bound on concurrently in-flight queries (memory backstop).
const MAX_INFLIGHT: usize = 512;
const MAX_TCP_CONNECTIONS: usize = 64;
const MAX_TCP_INFLIGHT_PER_CONN: usize = 32;
// One grace period for a duplicate. Uncacheable answers and unbounded
// upstream timeouts must not serialize the entire queue behind one leader.
const FILL_WAIT: Duration = Duration::from_millis(50);
const MAX_QUERY_SIZE: usize = 4096;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

const WATCHDOG_INTERVAL: Duration = Duration::from_secs(120);
const WATCHDOG_SLOW_INTERVAL: Duration = Duration::from_secs(1800);
/// A reassert followed by renewed drift within this many ticks counts as one
/// flap strike; this many strikes switch to the slow cadence.
const FLAP_WINDOW_TICKS: u32 = 3;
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

pub async fn serve(config: Config, managed: bool) -> Result<(), String> {
    // Take one baseline for both startup lookup and subsequent change detection.
    let route = Route::current();
    let (system_fallback, saved) =
        match crate::osdns::fallback_servers(&config.listeners, managed, route.source()) {
            Ok(crate::osdns::Fallback { servers, saved }) => {
                if servers.is_empty() {
                    log::warn!("no usable system DNS fallback server was found");
                } else {
                    log::info!("system DNS fallback ready: {servers:?}");
                }
                (servers, saved)
            }
            Err(err) => {
                log::warn!("system DNS fallback unavailable: {err}");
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
    let mut cache = Cache::new(config.service.cache_enable, config.service.cache_size);
    cache.split_negative_ttl = config.service.split_negative_ttl;
    let resolver = Arc::new(Resolver {
        manager: Arc::new(manager),
        cache,
        flush: tokio::sync::Notify::new(),
        rules: config.split_dns,
        inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
    });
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

    // The takeover watchdog only makes sense with a loopback:53 listener
    // (service mode). Its gate — backup, marker, root — is re-evaluated on
    // every tick, never once at startup: `start` boots this daemon before it
    // writes the backup, so a one-shot check would disable the watchdog
    // forever.
    if let Some(takeover_ip) = watchdog_address(managed, &config.listeners) {
        tokio::spawn(watchdog_loop(takeover_ip, resolver.clone()));
        if !resolver.rules.is_empty() || resolver.manager.scoped.is_some() {
            tokio::spawn(network::flush_loop(resolver.clone()));
        }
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
    let mut interval = tokio::time::interval(WATCHDOG_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticks_since_reassert: Option<u32> = None;
    let mut flap_strikes = 0u32;
    let mut slow_mode = false;
    let mut last_stamp = None;
    loop {
        interval.tick().await;
        let stamp = crate::osdns::watchdog_stamp();
        if stamp.is_some() && stamp == last_stamp {
            if record_stable_tick(&mut ticks_since_reassert, &mut flap_strikes, &mut slow_mode) {
                set_watchdog_interval(&mut interval, WATCHDOG_INTERVAL);
                log::info!("DNS settings stable again; watchdog back to normal cadence");
            }
            continue;
        }
        // networksetup/scutil are blocking subprocess calls; keep them off
        // the single-threaded reactor.
        let before = Route::current();
        let updates = resolver.manager.system_updates();
        let outcome =
            match tokio::task::spawn_blocking(move || crate::osdns::watchdog_tick(server)).await {
                Ok(outcome) => outcome,
                Err(err) => {
                    log::warn!("takeover watchdog task failed: {err}");
                    continue;
                }
            };
        if outcome.is_ok() {
            last_stamp = crate::osdns::watchdog_stamp();
        }
        // A slow takeover check must not republish a previous network's DNS.
        let current = before.source().is_some()
            && before == Route::current()
            && matches!(updates.has_changed(), Ok(false));
        match outcome {
            Ok(crate::osdns::TickOutcome::NotActive) => {
                log::debug!("takeover watchdog idle: takeover not active");
            }
            Ok(crate::osdns::TickOutcome::Clean {
                captured,
                capture_error,
            }) => {
                if let Some(captured) = captured
                    && current
                {
                    log::info!("runtime system DNS fallback refreshed: {captured:?}");
                    resolver.update_system(captured);
                } else if let Some(reason) = capture_error {
                    log::debug!("runtime system DNS fallback not refreshed: {reason}");
                }
                if record_stable_tick(&mut ticks_since_reassert, &mut flap_strikes, &mut slow_mode)
                {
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
                } else if current {
                    log::info!("runtime system DNS fallback refreshed: {captured:?}");
                    resolver.update_system(captured);
                }
                flap_strikes = if ticks_since_reassert.is_some() {
                    flap_strikes + 1
                } else {
                    1
                };
                ticks_since_reassert = Some(0);
                if flap_strikes >= FLAP_STRIKES && !slow_mode {
                    slow_mode = true;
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

fn set_watchdog_interval(interval: &mut tokio::time::Interval, period: Duration) {
    *interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.reset();
}

fn record_stable_tick(
    ticks_since_reassert: &mut Option<u32>,
    flap_strikes: &mut u32,
    slow_mode: &mut bool,
) -> bool {
    if let Some(ticks) = ticks_since_reassert {
        *ticks += 1;
        if *ticks >= FLAP_WINDOW_TICKS {
            *ticks_since_reassert = None;
            *flap_strikes = 0;
            if *slow_mode {
                *slow_mode = false;
                return true;
            }
        }
    }
    false
}

/// The listeners and in-flight requests share one immutable routing table
/// and one global query budget. Clone a single handle on dispatch.
struct Resolver {
    flush: tokio::sync::Notify,
    manager: Arc<Manager>,
    cache: Cache,
    rules: Vec<SplitRule>,
    inflight: Arc<Semaphore>,
}

impl Resolver {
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

    fn route_changed(&self) {
        self.cache.invalidate();
        if !self.rules.is_empty() {
            self.flush.notify_one();
        }
    }
}

async fn udp_loop(sock: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    // The extra byte detects datagrams clipped by recv_from. Oversized input
    // must not be forwarded as if it were a complete, valid 4 KiB query.
    let mut buf = vec![0u8; MAX_QUERY_SIZE + 1];
    let mut response = Vec::new();
    let mut last_warning = None;
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(err) => {
                if warning_due(&mut last_warning) {
                    log::warn!("udp recv error: {err}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !(12..=MAX_QUERY_SIZE).contains(&n) || buf[2] & 0x80 != 0 {
            continue;
        }
        let query = &buf[..n];
        let Resolver { cache, rules, .. } = &*resolver;
        let miss = lookup(&resolver.manager, cache, rules, query, false, &mut response);
        // Inline replies need no task or forwarding slot. A blocked send
        // must take the same bounded path as a miss before we spawn it.
        if miss.is_none() {
            match sock.try_send_to(&response, peer) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => continue,
            }
        }
        let Ok(permit) = resolver.inflight.clone().try_acquire_owned() else {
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
        let query = query.to_vec();
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let response = miss
                .forward(&resolver.manager, &resolver.cache, &query, false)
                .await;
            let _ = sock.send_to(&response, peer).await;
            drop(permit);
        });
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

/// Read a frame and reserve the global budget. The connection task owns
/// its local budget via pending.len() and the batch permit count. Keep this
/// future pinned across writes, even between the two length octets.
async fn read_query(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    query: &mut Vec<u8>,
    inflight: &Arc<Semaphore>,
) -> std::io::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    loop {
        let Ok(Ok(size)) = tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read_u16()).await else {
            return Ok(None); // Half-close or idle. Drain outstanding replies.
        };
        let n = usize::from(size);
        if !(12..=MAX_QUERY_SIZE).contains(&n) {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        query.resize(n, 0);
        tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read_exact(query)).await??;
        if query[2] & 0x80 == 0 {
            return Ok(
                tokio::time::timeout(TCP_IDLE_TIMEOUT, inflight.clone().acquire_owned())
                    .await
                    .ok()
                    .and_then(Result::ok),
            );
        }
    }
}

/// RFC 7766. Only this task can write. Never resume a connection after a
/// partial write fails. Each queued answer owns its permit until written.
async fn tcp_conn(mut stream: TcpStream, resolver: Arc<Resolver>) -> std::io::Result<()> {
    let (reader, mut writer) = stream.split();
    let mut reader = tokio::io::BufReader::with_capacity(MAX_QUERY_SIZE + 2, reader);
    let mut pending = tokio::task::JoinSet::<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>::new();
    let mut query = Vec::new();
    let mut response = Vec::new();
    let mut frame = Vec::new();
    let lookup_tcp = |query: &[u8], response: &mut Vec<u8>| {
        lookup(
            &resolver.manager,
            &resolver.cache,
            &resolver.rules,
            query,
            true,
            response,
        )
    };
    let mut reading = true;
    while reading || !pending.is_empty() {
        // read_exact and read_u16 aren't cancellation safe. Keep the *same*
        // read/permit future pinned while completed requests release slots.
        let next = {
            let read = read_query(&mut reader, &mut query, &resolver.inflight);
            tokio::pin!(read);
            loop {
                if pending.is_empty() {
                    break if reading { read.await? } else { None };
                }
                tokio::select! {
                    biased;
                    Some(result) = pending.join_next() => {
                        let (reply, _permit) = result.map_err(std::io::Error::other)?;
                        tokio::time::timeout(TCP_IDLE_TIMEOUT, writer.write_all(&reply)).await??;
                    }
                    next = &mut read, if reading && pending.len() < MAX_TCP_INFLIGHT_PER_CONN => break next?,
                }
            }
        };
        let Some(mut permit) = next else {
            reading = false;
            continue;
        };
        if let Some(miss) = lookup_tcp(&query, &mut response) {
            let resolver = resolver.clone();
            let query = std::mem::take(&mut query);
            pending.spawn(async move {
                let reply = miss
                    .forward(&resolver.manager, &resolver.cache, &query, true)
                    .await;
                (tcp_frame(&query, reply), permit)
            });
        } else {
            frame.clear();
            append_frame(&mut frame, &response);
            // Each spawned miss owns one slot, as does every inline frame.
            // Batch complete, already-buffered hits only. Never delay a write
            // for another byte, a permit, or an upstream response.
            while pending.len() + permit.num_permits() < MAX_TCP_INFLIGHT_PER_CONN
                && frame.len() < 2 * MAX_QUERY_SIZE
                && let Some(next) = buffered_query(reader.buffer())
                && let Ok(extra) = resolver.inflight.clone().try_acquire_owned()
            {
                if lookup_tcp(next, &mut response).is_some() {
                    break;
                }
                permit.merge(extra);
                append_frame(&mut frame, &response);
                let n = 2 + next.len();
                tokio::io::AsyncBufReadExt::consume(&mut reader, n);
            }
            tokio::time::timeout(TCP_IDLE_TIMEOUT, writer.write_all(&frame)).await??;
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
    generation: u64,
    target: Destination,
    meta: Option<wire::QueryMeta>,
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

/// None means the reply is ready in `response`; misses leave it untouched.
fn lookup(
    manager: &Manager,
    cache: &Cache,
    rules: &[SplitRule],
    query: &[u8],
    client_tcp: bool,
    response: &mut Vec<u8>,
) -> Option<Miss> {
    if wire::is_multi_question_query(query) {
        *response = formerr(query);
        return None;
    }
    let target = if let Some(i) = wire::match_domain_suffix(query, rules) {
        Destination::Manual(rules[i].target)
    } else if let Some(active) = &manager.scoped {
        match scoped_route(query, &active.borrow()) {
            Ok(Some(route)) => Destination::Scoped(Box::new(route.clone())),
            Ok(None) => Destination::Default,
            Err(rcode) => {
                *response = wire::error_response(query, rcode);
                return None;
            }
        }
    } else {
        Destination::Default
    };
    let meta = match target {
        Destination::Default | Destination::Manual(SplitTarget::Upstream(_)) => {
            cache.query_meta(query)
        }
        _ => None,
    };
    if let Some(parsed) = &meta
        && cached_reply(cache, parsed, query, client_tcp, response)
    {
        return None;
    }
    Some(Miss {
        generation: cache.generation(),
        target,
        meta,
    })
}

fn cached_reply(
    cache: &Cache,
    meta: &wire::QueryMeta,
    query: &[u8],
    tcp: bool,
    response: &mut Vec<u8>,
) -> bool {
    if !cache.get_into(meta, [query[0], query[1]], response) {
        return false;
    }
    let end = 12 + meta.qname().len();
    response[12..end].copy_from_slice(&query[12..end]);
    if !tcp && response.len() > meta.udp_size {
        wire::truncate_to(response, meta.udp_size, query);
    }
    log::debug!("cache hit");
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
        Some(miss) => miss.forward(manager, cache, query, client_tcp).await,
        None => response,
    }
}

impl Miss {
    async fn forward(
        self,
        manager: &Manager,
        cache: &Cache,
        query: &[u8],
        client_tcp: bool,
    ) -> Vec<u8> {
        let _fill = match self.meta.as_ref().map(|meta| cache.begin_fill(meta)) {
            Some(Err(mut wait)) => {
                let _ = tokio::time::timeout(FILL_WAIT, wait.changed()).await;
                // A route may have changed while this query was asleep. Only
                // use an ordinary cache hit after rechecking the destination.
                let current = match &self.target {
                    Destination::Manual(_) => self.generation == cache.generation(),
                    Destination::Default => manager
                        .scoped
                        .as_ref()
                        .is_none_or(|routes| scoped_route(query, &routes.borrow()) == Ok(None)),
                    Destination::Scoped(_) => false,
                };
                if !current {
                    return wire::servfail_response(query);
                }
                let mut reply = Vec::new();
                if let Some(meta) = &self.meta
                    && cached_reply(cache, meta, query, client_tcp, &mut reply)
                {
                    return reply;
                }
                None
            }
            other => other.and_then(Result::ok),
        };
        let answer = match &self.target {
            Destination::Manual(target) => {
                if self.generation != cache.generation() {
                    return wire::servfail_response(query);
                }
                let result = manager.forward_split(query, client_tcp, *target).await;
                if self.generation != cache.generation() {
                    return wire::servfail_response(query);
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
                        None => manager.forward_answer(query, client_tcp).await,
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
        };
        let Some(mut answer) = answer else {
            return wire::servfail_response(query);
        };
        if self.target != Destination::Default
            && let Some(cap) = cache.split_negative_ttl
        {
            wire::cap_negative_ttl(&mut answer.bytes, cap);
        }
        if answer.cacheable
            && let Some(meta) = &self.meta
            && (answer.bytes[3] & 15 != 2 || self.generation == cache.generation())
        {
            cache.store(meta, &answer.bytes, self.target != Destination::Default);
        }
        if client_tcp {
            answer.bytes
        } else {
            udp_response(query, self.meta.as_ref(), answer.bytes)
        }
    }
}

fn udp_response(query: &[u8], meta: Option<&wire::QueryMeta>, mut response: Vec<u8>) -> Vec<u8> {
    // All clients may receive at least 512 bytes, even without EDNS.
    if response.len() > 512 {
        let max_payload = meta.map_or_else(|| wire::udp_payload_size(query), |meta| meta.udp_size);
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

    fn test_resolver(
        manager: Arc<Manager>,
        cache: Cache,
        inflight: Arc<Semaphore>,
    ) -> Arc<Resolver> {
        Arc::new(Resolver {
            flush: tokio::sync::Notify::new(),
            manager,
            cache,
            rules: vec![],
            inflight,
        })
    }

    fn multi_question_query() -> Vec<u8> {
        let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        query.extend_from_slice(&[1, b'b', 0, 0, 1, 0, 1]);
        query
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
        assert_eq!(
            resolve_query(&manager, &cache, &[], &query, false).await,
            answer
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
    async fn tcp_write_timeout_prevents_subsequent_frames() {
        // Unresponsive upstream with 11s timeout: marker query finishes after 10s write timeout.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = upstream.local_addr().unwrap();
        let manager = Arc::new(
            Manager::new(
                vec![Upstream {
                    name: "blackhole".into(),
                    proto: Proto::Legacy,
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    path: String::new(),
                    bootstrap_ip: Some(addr.ip()),
                    timeout_ms: 11_000,
                    ip_stack: IpStack::Both,
                }],
                &[],
                Vec::new(),
            )
            .unwrap(),
        );

        let cache = Cache::new(true, 4);
        let cached_query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let meta = wire::parse_query_meta(&cached_query).unwrap();
        let mut big_answer = cached_query.clone();
        big_answer[2] = 0x81;
        big_answer[3] = 0x80;
        // 250 A records = 4,019 bytes (fits Cache::insert's 4,096-byte cap).
        let rrs: u16 = 250;
        big_answer[6..8].copy_from_slice(&rrs.to_be_bytes());
        for _ in 0..rrs {
            big_answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        }
        cache.insert(&meta, &big_answer);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        nix::sys::socket::setsockopt(&listener, nix::sys::socket::sockopt::SndBuf, &1024).unwrap();
        nix::sys::socket::setsockopt(&listener, nix::sys::socket::sockopt::RcvBuf, &1024).unwrap();
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        nix::sys::socket::setsockopt(&sock, nix::sys::socket::sockopt::RcvBuf, &1024).unwrap();
        let mut client = sock.connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let serving = tokio::spawn(tcp_conn(
            stream,
            test_resolver(manager, cache, Arc::new(Semaphore::new(64))),
        ));

        // Send 1 uncached marker query (11s timeout) + 300 cached ~4 KiB responses (~1.2 MiB).
        let mut batch = Vec::new();
        let marker_query = vec![
            0x99, 0x99, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'b', 0, 0, 1, 0, 1,
        ];
        batch.extend_from_slice(&tcp_frame(&marker_query, marker_query.clone()));
        for id in 1..=300u16 {
            let mut q = cached_query.clone();
            q[..2].copy_from_slice(&id.to_be_bytes());
            batch.extend_from_slice(&tcp_frame(&q, q.clone()));
        }
        client.write_all(&batch).await.unwrap();

        // Wait until tcp_conn has read marker_query and let cached writers fill the socket buffer.
        let mut probe = [0u8; 64];
        upstream.recv_from(&mut probe).await.unwrap();
        for _ in 0..1024 {
            tokio::task::yield_now().await;
        }

        // Keep the read loop alive past t=10s by sending an ignored QR=1 packet at t=5s.
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        let mut keepalive = cached_query.clone();
        keepalive[2] |= 0x80;
        client
            .write_all(&tcp_frame(&keepalive, keepalive.clone()))
            .await
            .unwrap();

        // Advance to t=10.5s so the blocked cached frame hits TCP_IDLE_TIMEOUT (10s) first,
        // then advance to t=11.5s so marker_query's 11s timeout fires and tries to write.
        tokio::time::advance(Duration::from_millis(5_500)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let _ = client.shutdown().await;

        let mut received = Vec::new();
        let mut buf = [0u8; 8192];
        while let Ok(n) = client.read(&mut buf).await {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }

        let frame_len = 2 + big_answer.len();
        assert!(
            received.len() < 300 * frame_len,
            "expected write timeout to stop remaining frames, got {} bytes",
            received.len()
        );
        let complete = received.len() / frame_len;
        for i in 0..complete {
            let frame = &received[i * frame_len..(i + 1) * frame_len];
            let len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
            assert_eq!(len, big_answer.len());
            let id = u16::from_be_bytes([frame[2], frame[3]]);
            assert!((1..=300).contains(&id), "unexpected frame id {id:#x}");
            assert_eq!(&frame[4..], &big_answer[2..]);
        }
        let tail = &received[complete * frame_len..];
        if tail.len() >= 2 {
            assert_eq!(
                u16::from_be_bytes([tail[0], tail[1]]) as usize,
                big_answer.len(),
                "trailing partial frame must be the interrupted big frame, not marker"
            );
        }
        if tail.len() >= 4 {
            let id = u16::from_be_bytes([tail[2], tail[3]]);
            assert!((1..=300).contains(&id), "unexpected tail frame id {id:#x}");
            assert_eq!(&tail[4..], &big_answer[2..2 + tail.len() - 4]);
        }
        assert!(serving.await.is_ok(), "tcp_conn task must not panic");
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
    fn record_stable_tick_exits_slow_mode_after_flap_window() {
        let mut ticks_since = Some(0);
        let mut strikes = FLAP_STRIKES;
        let mut slow_mode = true;

        assert!(!record_stable_tick(
            &mut ticks_since,
            &mut strikes,
            &mut slow_mode
        ));
        assert!(slow_mode);
        assert!(!record_stable_tick(
            &mut ticks_since,
            &mut strikes,
            &mut slow_mode
        ));
        assert!(slow_mode);
        assert!(record_stable_tick(
            &mut ticks_since,
            &mut strikes,
            &mut slow_mode
        ));
        assert!(!slow_mode);
        assert_eq!(strikes, 0);
        assert!(ticks_since.is_none());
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

    #[tokio::test(start_paused = true)]
    async fn verify_waiter_rechecks_route_after_fill_or_timeout() {
        // Poll the follower until it subscribes, then change the routing
        // table before it can see a cache hit. No wall-clock races.
        let query = named_a_query(1, &[b"Host", b"corp"]);
        let meta = wire::parse_query_meta(&query).unwrap();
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
                    let leader = cache.begin_fill(&meta).unwrap();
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
                    }
                    let mut answer = query.clone();
                    answer[2] |= 0x80;
                    answer[7] = 1;
                    answer
                        .extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
                    cache.insert(&meta, &answer);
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
        let query = named_a_query(7, &[b"host", b"corp"]);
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
        r.rules.push(SplitRule {
            suffix: "corp".into(),
            target: SplitTarget::Upstream(0),
        });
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
        let mut resolver = Resolver {
            flush: tokio::sync::Notify::new(),
            manager: Arc::new(Manager::new(config.upstreams, &[], vec![]).unwrap()),
            cache: Cache::new(true, 4),
            rules: config.split_dns,
            inflight: Arc::new(Semaphore::new(1)),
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

        resolver.rules.push(SplitRule {
            suffix: "lan".into(),
            target: SplitTarget::System,
        });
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
            stale.forward(&manager, &cache, &corp, false).await[3] & 15,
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
}
