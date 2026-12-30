//! Hostname resolution that never touches the system resolver — once we own
//! the OS DNS, getaddrinfo would loop straight back into our own listener.
//! Queries go directly to hardcoded public bootstrap servers: UDP first, TCP
//! when UDP is lost or truncated. A failed refresh falls back to the last
//! known addresses for up to [`MAX_STALE`] and pauses lookups for that host
//! for [`RETRY_AFTER_FAILURE`].

use crate::config::IpStack;
use crate::ttl_now;
use crate::upstream::legacy;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

const SERVERS: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
];
/// Anycast public resolvers answer in tens of milliseconds; past 1s the
/// datagram is almost certainly lost, so retrying over TCP beats waiting.
const UDP_TIMEOUT: Duration = Duration::from_secs(1);
/// Covers the TCP handshake plus one exchange. Together with [`UDP_TIMEOUT`]
/// this bounds one server to 3s and a full failed lookup to 12s.
const TCP_TIMEOUT: Duration = Duration::from_secs(2);
const PARTIAL_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 86_400;
/// How long expired addresses remain a fallback when every bootstrap server
/// fails. Upstream providers rarely renumber within a day; beyond that a
/// hard error is more honest than dialing addresses that may be reassigned.
const MAX_STALE: Duration = Duration::from_secs(86_400);

/// Pause between lookups after a failed refresh, as in RFC 8767's failure
/// recheck timer. While bootstrap servers are unreachable, only one caller
/// per host pays the lookup timeouts in each window; the rest get cached
/// addresses (or the cached error) at once. Longer delays recovery.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30);

type Key = (String, IpStack);

struct Entry {
    // Readers keep their dial order even when a refresh replaces the entry.
    ips: Arc<[IpAddr]>,
    expires: Duration,
}

impl Entry {
    fn is_fresh(&self, now: Duration) -> bool {
        now < self.expires
    }

    fn is_servable(&self, now: Duration) -> bool {
        now.saturating_sub(self.expires) <= MAX_STALE
    }
}

struct Failure {
    err: String,
    retry_at: Duration,
}

#[derive(Default)]
struct Slot {
    /// Last successful answer, kept past expiry as a fallback.
    entry: Option<Entry>,
    /// Last failed refresh; no new lookup before its `retry_at`.
    failure: Option<Failure>,
    /// Held for the whole lookup so one refresh runs per key at a time.
    refresh: Arc<tokio::sync::Mutex<()>>,
    // Only the owner of refresh can register a lookup. Reset drops its
    // sender to retire both the pending I/O and the right to publish.
    active: Option<tokio::sync::oneshot::Sender<()>>,
}

enum Plan {
    Answer(Result<Arc<[IpAddr]>, String>),
    Refresh {
        refresh: Arc<tokio::sync::Mutex<()>>,
        stale: Option<Arc<[IpAddr]>>,
    },
}

impl Slot {
    fn plan(&mut self, now: Duration) -> Plan {
        if let Some(entry) = &self.entry {
            if entry.is_fresh(now) {
                return Plan::Answer(Ok(entry.ips.clone()));
            }
            if !entry.is_servable(now) {
                self.entry = None;
            }
        }
        let stale = self.entry.as_ref().map(|entry| entry.ips.clone());
        if let Some(failure) = &self.failure
            && now < failure.retry_at
        {
            return Plan::Answer(stale.ok_or_else(|| failure.err.clone()));
        }
        Plan::Refresh {
            refresh: self.refresh.clone(),
            stale,
        }
    }

    fn record(
        &mut self,
        result: Result<(Vec<IpAddr>, u64), String>,
        now: Duration,
    ) -> Result<Arc<[IpAddr]>, String> {
        match result {
            Ok((ips, ttl)) => {
                let ips: Arc<[IpAddr]> = ips.into();
                self.failure = None;
                // With TTL 0 this entry is expired at once, so the next lookup
                // queries again but still has a fallback during an outage.
                self.entry = Some(Entry {
                    ips: ips.clone(),
                    expires: now + Duration::from_secs(ttl),
                });
                Ok(ips)
            }
            Err(err) => {
                self.failure = Some(Failure {
                    err: err.clone(),
                    retry_at: now
                        + if self
                            .entry
                            .as_ref()
                            .is_some_and(|entry| entry.is_servable(now))
                        {
                            RETRY_AFTER_FAILURE
                        } else {
                            Duration::from_secs(2)
                        },
                });
                match &self.entry {
                    Some(entry) if entry.is_servable(now) => {
                        log::warn!(
                            "{err}; using cached addresses {:?} for {}s",
                            entry.ips,
                            RETRY_AFTER_FAILURE.as_secs()
                        );
                        Ok(entry.ips.clone())
                    }
                    _ => {
                        self.entry = None;
                        Err(err)
                    }
                }
            }
        }
    }
}

pub struct Bootstrap {
    servers: Vec<SocketAddr>,
    slots: Mutex<HashMap<Key, Slot>>,
}

impl Bootstrap {
    pub fn new() -> Self {
        Self::with_servers(SERVERS.map(|ip| SocketAddr::new(ip, 53)).to_vec())
    }

    fn with_servers(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub async fn resolve(
        self: &Arc<Self>,
        host: &str,
        stack: IpStack,
    ) -> Result<Arc<[IpAddr]>, String> {
        let key = (host.to_ascii_lowercase(), stack);
        let (refresh, stale) = match self.plan(&key) {
            Plan::Answer(result) => return result,
            Plan::Refresh { refresh, stale } => (refresh, stale),
        };
        let refreshing = match refresh.clone().try_lock_owned() {
            Ok(guard) => guard,
            // Another caller is refreshing: use stale addresses rather than
            // wait out its timeouts, or wait and share its outcome.
            Err(_) => {
                if let Some(ips) = stale {
                    return Ok(ips);
                }
                let guard = refresh.lock_owned().await;
                match self.plan(&key) {
                    Plan::Answer(result) => return result,
                    // Nothing was cached when this wait began, so these came
                    // from the lookup it joined. Share them even with TTL 0
                    // instead of queueing one lookup per waiter.
                    Plan::Refresh {
                        stale: Some(ips), ..
                    } => return Ok(ips),
                    Plan::Refresh { stale: None, .. } => guard,
                }
            }
        };
        let (active, retired) = tokio::sync::oneshot::channel();
        self.slots.lock().unwrap().get_mut(&key).unwrap().active = Some(active);
        // A full failed lookup outlasts typical upstream timeouts. Run it as
        // its own task so a cancelled caller still records the outcome, which
        // is what lets later callers use stale addresses and the retry pause.
        let this = self.clone();
        let host = host.to_owned();
        tokio::spawn(async move {
            let _refreshing = refreshing;
            const RETIRED: &str = "network changed during bootstrap";
            let result = tokio::select! {
                biased;
                _ = retired => return Err(RETIRED.into()),
                result = this.lookup(&host, stack) => result,
            };
            let mut slots = this.slots.lock().unwrap();
            let slot = slots.get_mut(&key).unwrap();
            // Reset may have raced with the final poll. The refresh guard
            // excludes another registration until this task returns.
            slot.active.take().ok_or(RETIRED)?;
            slot.record(result, ttl_now())
        })
        .await
        .unwrap_or_else(|err| Err(format!("bootstrap refresh aborted: {err}")))
    }

    /// Force re-resolution after connect failures (host may have moved).
    /// The old addresses stay cached as a fallback if re-resolution fails.
    pub fn invalidate(&self, host: &str) {
        self.expire(host, false);
    }

    /// A new network should not inherit the old network's failure pause.
    pub fn reset(&self, host: &str) {
        self.expire(host, true);
    }

    fn expire(&self, host: &str, network_changed: bool) {
        let now = ttl_now();
        for ((name, _), slot) in self.slots.lock().unwrap().iter_mut() {
            if !name.eq_ignore_ascii_case(host) {
                continue;
            }
            if let Some(entry) = &mut slot.entry {
                entry.expires = entry.expires.min(now);
            }
            if network_changed {
                slot.failure = None;
                slot.active = None;
            }
        }
    }

    fn plan(&self, key: &Key) -> Plan {
        let mut slots = self.slots.lock().unwrap();
        match slots.get_mut(key) {
            Some(slot) => slot,
            None => slots.entry(key.clone()).or_default(),
        }
        .plan(ttl_now())
    }

    /// Queries bootstrap servers in order; under `IpStack::Both`, queries
    /// subsequent servers for a missing family if one family errored.
    async fn lookup(&self, host: &str, stack: IpStack) -> Result<(Vec<IpAddr>, u64), String> {
        let query_a = if stack != IpStack::V6 {
            Some(crate::wire::encode_query(host, TYPE_A)?)
        } else {
            None
        };
        let query_aaaa = if stack != IpStack::V4 {
            Some(crate::wire::encode_query(host, TYPE_AAAA)?)
        } else {
            None
        };
        let mut need_a = query_a.is_some();
        let mut need_aaaa = query_aaaa.is_some();
        let mut a_errored = false;
        let mut aaaa_errored = false;
        let mut ips = Vec::new();
        let mut min_ttl = MAX_TTL_SECS;
        let mut last_err = String::from("no bootstrap servers");

        for server in ordered_servers(&self.servers, stack) {
            // A and AAAA go out together so a lost datagram costs one timeout.
            let (a, aaaa) = tokio::join!(
                query_if(need_a, server, query_a.as_deref()),
                query_if(need_aaaa, server, query_aaaa.as_deref()),
            );
            for (result, need, errored) in [
                (a, &mut need_a, &mut a_errored),
                (aaaa, &mut need_aaaa, &mut aaaa_errored),
            ] {
                match result {
                    Some(Ok((mut got, ttl))) => {
                        *need = false;
                        *errored = false;
                        min_ttl = min_ttl.min(u64::from(ttl));
                        ips.append(&mut got);
                    }
                    Some(Err(err)) => {
                        *errored = true;
                        last_err = err;
                    }
                    None => {}
                }
            }
            if !need_a && !need_aaaa && !ips.is_empty() {
                break;
            }
            if ips.is_empty() && !need_a && !need_aaaa {
                need_a = stack != IpStack::V6;
                need_aaaa = stack != IpStack::V4;
            }
        }
        if !ips.is_empty() {
            order_candidates(&mut ips);
            let max_ttl = if a_errored || aaaa_errored {
                PARTIAL_TTL_SECS
            } else {
                MAX_TTL_SECS
            };
            let ttl = min_ttl.min(max_ttl);
            log::debug!("bootstrap: {ips:?} (ttl {ttl}s)");
            return Ok((ips, ttl));
        }
        Err(format!("bootstrap failed: {last_err}"))
    }
}

fn order_candidates(ips: &mut Vec<IpAddr>) {
    // Prefer IPv4 while preserving the resolver's order within each family.
    // Even non-adjacent repeats must consume just one share of the deadline.
    ips.sort_by_key(IpAddr::is_ipv6);
    deduplicate(ips);
}

fn deduplicate<T: Copy + Eq + std::hash::Hash>(ips: &mut Vec<T>) {
    let mut unique = 0;
    for index in 0..ips.len() {
        // Keep small and repetitive answers allocation-free. Once a linear
        // search gets expensive, discard the gap between the compacted
        // prefix and unread tail and retain first occurrences in order.
        if unique == 16 && ips.len() > 32 {
            ips.drain(unique..index);
            let mut seen = std::collections::HashSet::with_capacity(ips.len());
            ips.retain(|ip| seen.insert(*ip));
            return;
        }
        if !ips[..unique].contains(&ips[index]) {
            ips.swap(unique, index);
            unique += 1;
        }
    }
    ips.truncate(unique);
}

fn ordered_servers(servers: &[SocketAddr], stack: IpStack) -> Vec<SocketAddr> {
    let mut servers = servers.to_vec();
    servers.sort_by_key(|server| match stack {
        IpStack::V4 => server.is_ipv6(),
        IpStack::V6 => server.is_ipv4(),
        IpStack::Both => false,
    });
    servers
}

async fn query(server: SocketAddr, bytes: &[u8]) -> Result<(Vec<IpAddr>, u32), String> {
    let response = exchange(server, bytes).await?;
    crate::wire::parse_bootstrap_ips(&response)
        .map_err(|err| format!("bootstrap server {server}: {err}"))
}

async fn query_if(
    wanted: bool,
    server: SocketAddr,
    bytes: Option<&[u8]>,
) -> Option<Result<(Vec<IpAddr>, u32), String>> {
    if wanted && let Some(bytes) = bytes {
        Some(query(server, bytes).await)
    } else {
        None
    }
}

/// UDP first; TCP when the datagram times out, errors, or comes back truncated.
async fn exchange(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let udp_err = match tokio::time::timeout(
        UDP_TIMEOUT,
        legacy::query_udp_with_retry(server, query, false),
    )
    .await
    {
        Ok(Ok(response)) if !legacy::is_truncated(&response) => return Ok(response),
        Ok(Ok(_)) => "truncated".to_string(),
        Ok(Err(err)) => err,
        Err(_) => "timed out".to_string(),
    };
    match tokio::time::timeout(TCP_TIMEOUT, legacy::query_tcp(server, query)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(err)) => Err(format!(
            "bootstrap server {server}: udp {udp_err}, tcp {err}"
        )),
        Err(_) => Err(format!(
            "bootstrap server {server}: udp {udp_err}, tcp timed out"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    impl Bootstrap {
        pub(in crate::upstream) fn with_test_servers(servers: Vec<SocketAddr>) -> Self {
            Self::with_servers(servers)
        }

        pub(in crate::upstream) fn seed_test_ips(
            &self,
            host: &str,
            stack: IpStack,
            ips: &[IpAddr],
        ) {
            let mut slots = self.slots.lock().unwrap();
            slots
                .entry((host.to_ascii_lowercase(), stack))
                .or_default()
                .entry = Some(Entry {
                ips: ips.into(),
                expires: ttl_now() + Duration::from_secs(300),
            });
        }

        pub(in crate::upstream) fn seed_test_failure(&self, host: &str, stack: IpStack) {
            let mut slots = self.slots.lock().unwrap();
            let slot = slots.entry((host.to_ascii_lowercase(), stack)).or_default();
            slot.failure = Some(Failure {
                err: "seeded failure".into(),
                retry_at: ttl_now() + RETRY_AFTER_FAILURE,
            });
        }

        pub(in crate::upstream) fn has_active_failure(&self, host: &str, stack: IpStack) -> bool {
            self.slots
                .lock()
                .unwrap()
                .get(&(host.to_ascii_lowercase(), stack))
                .is_some_and(|slot| slot.failure.is_some())
        }
    }

    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    fn qtype_of(request: &[u8]) -> u16 {
        let (_, end) = crate::wire::read_name(request, 12).unwrap();
        u16::from_be_bytes([request[end], request[end + 1]])
    }

    fn answer_with_ttl(request: &[u8], ttl: u32) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[2] |= 0x80;
        reply[3] = 0x80;
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        let qtype = qtype_of(request);
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&qtype.to_be_bytes());
        reply.extend_from_slice(&[0, 1]);
        reply.extend_from_slice(&ttl.to_be_bytes());
        if qtype == TYPE_A {
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(&V4.octets());
        } else {
            reply.extend_from_slice(&16u16.to_be_bytes());
            reply.extend_from_slice(&V6.octets());
        }
        reply
    }

    fn answer_with_type(request: &[u8], answer_type: u16) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[2] |= 0x80;
        reply[3] = 0x80;
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&answer_type.to_be_bytes());
        reply.extend_from_slice(&[0, 1]);
        reply.extend_from_slice(&300u32.to_be_bytes());
        match answer_type {
            TYPE_A => {
                reply.extend_from_slice(&4u16.to_be_bytes());
                reply.extend_from_slice(&V4.octets());
            }
            TYPE_AAAA => {
                reply.extend_from_slice(&16u16.to_be_bytes());
                reply.extend_from_slice(&V6.octets());
            }
            _ => unreachable!(),
        }
        reply
    }

    fn answer_with_ipv4_ttl(request: &[u8], ttl: u32, address: Ipv4Addr) -> Vec<u8> {
        let mut reply = answer_with_ttl(request, ttl);
        let start = reply.len() - 4;
        reply[start..].copy_from_slice(&address.octets());
        reply
    }

    fn answer(request: &[u8]) -> Vec<u8> {
        answer_with_ttl(request, 300)
    }

    /// Swallows every UDP datagram and answers A/AAAA over TCP, like a path
    /// that drops UDP port 53. The UDP socket lives as long as the runtime.
    async fn udp_blackhole_server() -> SocketAddr {
        let (addr, udp, listener) = crate::test_dns::bind_tokio("127.0.0.1:0");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while udp.recv_from(&mut buf).await.is_ok() {}
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).await.unwrap();
                    let mut request = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).await.unwrap();
                    let response = answer(&request);
                    let len = u16::try_from(response.len()).unwrap();
                    stream.write_all(&len.to_be_bytes()).await.unwrap();
                    stream.write_all(&response).await.unwrap();
                });
            }
        });
        addr
    }

    /// Counts UDP queries and never answers; TCP on the same port is refused.
    /// Each lookup therefore costs one full UDP timeout.
    async fn counting_blackhole_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while udp.recv_from(&mut buf).await.is_ok() {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        (addr, queries)
    }

    fn insert_cached(boot: &Bootstrap, ips: &[IpAddr], expires: Duration) {
        boot.slots
            .lock()
            .unwrap()
            .entry(("dns.example".into(), IpStack::V4))
            .or_default()
            .entry = Some(Entry {
            ips: ips.into(),
            expires,
        });
    }

    /// A loopback port with nothing listening: UDP and TCP are both refused.
    async fn dead_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    #[ignore = "manual bootstrap candidate ordering benchmark"]
    fn benchmark_candidate_order() {
        use std::hint::black_box;
        use std::time::Instant;
        for count in [2, 8, 16, 32, 64, 128, 256, 1024, 4096] {
            for distinct in [count, count.min(4)] {
                let input: Vec<_> = (0..count)
                    .map(|i| {
                        let ix = i % distinct;
                        if ix % 2 == 0 {
                            IpAddr::V6(Ipv6Addr::from(ix as u128))
                        } else {
                            IpAddr::V4(Ipv4Addr::from(ix as u32))
                        }
                    })
                    .collect();
                let mut ips = Vec::with_capacity(count);
                let repeats = (100_000 / count).max(8);
                let mut times = [0.; 7];
                for time in &mut times {
                    let start = Instant::now();
                    for _ in 0..repeats {
                        ips.clone_from(&input);
                        order_candidates(black_box(&mut ips));
                        assert_eq!(black_box(&ips).len(), distinct);
                    }
                    *time = start.elapsed().as_nanos() as f64 / repeats as f64;
                }
                times.sort_by(f64::total_cmp);
                println!(
                    "addresses={count} distinct={distinct} median={:.1} ns",
                    times[3]
                );
                if distinct == count && count <= 4 {
                    break;
                }
            }
        }
    }

    #[test]
    fn large_candidate_lists_have_a_linear_comparison_budget() {
        use std::cell::Cell;
        use std::hash::{Hash, Hasher};

        #[derive(Clone, Copy, Eq)]
        struct Address<'a>(usize, &'a Cell<usize>);
        impl PartialEq for Address<'_> {
            fn eq(&self, other: &Self) -> bool {
                self.1.set(self.1.get() + 1);
                self.0 == other.0
            }
        }
        impl Hash for Address<'_> {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.0.hash(state);
            }
        }

        for size in [32, 256, 4096] {
            for distinct in [4, 16, size / 2, size] {
                let comparisons = Cell::new(0);
                let mut ips: Vec<_> = (0..size)
                    .map(|i| Address(i % distinct, &comparisons))
                    .collect();
                deduplicate(&mut ips);
                assert!(ips.iter().map(|ip| ip.0).eq(0..distinct));
                // Allow the small linear prefix and ample room for hash collisions.
                assert!(
                    comparisons.get() <= 32 * size,
                    "{size}/{distinct}: {} comparisons",
                    comparisons.get()
                );
            }
        }
    }

    #[test]
    fn verify_candidate_order() {
        // Every word of length 0..=7 over two IPv4 and two IPv6 addresses.
        let addresses = [
            IpAddr::V4(V4),
            IpAddr::from([192, 0, 2, 2]),
            IpAddr::V6(V6),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let mut cases = 0;
        for n in 0..=7 {
            for mut word in 0..4usize.pow(n) {
                let mut ips: Vec<_> = (0..n)
                    .map(|_| {
                        let ip = addresses[word % 4];
                        word /= 4;
                        ip
                    })
                    .collect();
                let mut expected = Vec::new();
                for ipv6 in [false, true] {
                    for &ip in &ips {
                        if ip.is_ipv6() == ipv6 && !expected.contains(&ip) {
                            expected.push(ip);
                        }
                    }
                }
                order_candidates(&mut ips);
                assert_eq!(ips, expected);
                cases += 1;
            }
        }
        // Exercise the large-answer path, where the linear prefix switches to
        // a hash set after 16 distinct addresses. Keep duplicate addresses in
        // the tail so first-occurrence order remains part of the property.
        let mut long: Vec<_> = (0..40)
            .map(|i| {
                let n = (i / 2 + 1) as u8;
                if i % 2 == 0 {
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
                } else {
                    IpAddr::V6(Ipv6Addr::from(u128::from(n)))
                }
            })
            .collect();
        long.extend_from_within(..8);
        let original = long.clone();
        let mut expected = Vec::new();
        for ipv6 in [false, true] {
            for &ip in &original {
                if ip.is_ipv6() == ipv6 && !expected.contains(&ip) {
                    expected.push(ip);
                }
            }
        }
        order_candidates(&mut long);
        assert_eq!(long, expected);
        cases += 1;
        assert_eq!(cases, 21846);
    }

    #[test]
    fn ipv6_stack_prefers_ipv6_bootstrap_servers() {
        let servers = Bootstrap::new().servers;
        let servers = ordered_servers(&servers, IpStack::V6);
        assert!(servers[..2].iter().all(SocketAddr::is_ipv6));
        assert!(servers[2..].iter().all(SocketAddr::is_ipv4));
    }

    #[test]
    fn bootstrap_server_addresses_include_both_ip_stacks() {
        assert!(SERVERS.iter().any(IpAddr::is_ipv4));
        assert!(SERVERS.iter().any(IpAddr::is_ipv6));
    }

    #[tokio::test]
    async fn lost_udp_falls_back_to_tcp_with_a_and_aaaa_in_parallel() {
        let boot = Arc::new(Bootstrap::with_servers(vec![udp_blackhole_server().await]));
        let started = std::time::Instant::now();
        let ips = boot.resolve("dns.example", IpStack::Both).await.unwrap();
        assert_eq!(&*ips, [IpAddr::V4(V4), IpAddr::V6(V6)]);
        // Sequential A then AAAA would spend two full UDP timeouts.
        assert!(
            started.elapsed() < UDP_TIMEOUT * 2,
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn invalidated_entry_survives_as_fallback_when_refresh_fails() {
        let boot = Arc::new(Bootstrap::with_servers(vec![dead_server().await]));
        let cached = [IpAddr::V4(V4)];
        insert_cached(&boot, &cached, ttl_now() + Duration::from_secs(300));

        boot.invalidate("DNS.example");
        let key = ("dns.example".to_string(), IpStack::V4);
        let expired = {
            let slots = boot.slots.lock().unwrap();
            !slots[&key].entry.as_ref().unwrap().is_fresh(ttl_now())
        };
        assert!(expired, "invalidate must expire the entry, not delete it");
        let ips = boot.resolve("dns.example", IpStack::V4).await.unwrap();
        assert_eq!(&*ips, cached);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failed_lookup_and_then_pause() {
        let (server, queries) = counting_blackhole_server().await;
        let boot = Arc::new(Bootstrap::with_servers(vec![server]));

        let (first, second) = tokio::join!(
            boot.resolve("dns.example", IpStack::V4),
            boot.resolve("dns.example", IpStack::V4),
        );
        assert!(first.is_err() && second.is_err());
        assert_eq!(queries.load(Ordering::Relaxed), 1);

        let started = std::time::Instant::now();
        let err = boot.resolve("dns.example", IpStack::V4).await.unwrap_err();
        assert!(err.contains("bootstrap failed:"), "{err}");
        assert!(
            started.elapsed() < UDP_TIMEOUT / 2,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn verify_bootstrap_snapshots() {
        let boot = Arc::new(Bootstrap::with_servers(vec![]));
        let v4 = IpAddr::V4(V4);
        let v6 = IpAddr::V6(V6);
        let both = [v4, v6];
        let stacks = [
            (IpStack::V4, &[v4][..]),
            (IpStack::V6, &[v6][..]),
            (IpStack::Both, &both[..]),
        ];
        for (stack, ips) in stacks {
            boot.seed_test_ips("dns.example", stack, ips);
        }
        for (stack, ips) in stacks {
            let first = boot.resolve("DNS.example", stack).await.unwrap();
            let second = boot.resolve("dns.EXAMPLE", stack).await.unwrap();
            assert!(Arc::ptr_eq(&first, &second));
            boot.seed_test_ips("dns.example", stack, &[IpAddr::from([192, 0, 2, 2])]);
            let replacement = boot.resolve("dns.example", stack).await.unwrap();
            assert_eq!(first.as_ref(), ips);
            assert_eq!(replacement.as_ref(), [IpAddr::from([192, 0, 2, 2])]);
        }
        assert_eq!(boot.slots.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    #[ignore = "manual warm hostname resolution benchmark"]
    async fn benchmark_bootstrap_hit() {
        use std::hint::black_box;
        for n in [1, 8, 64] {
            let boot = Arc::new(Bootstrap::with_servers(vec![]));
            let ips = vec![IpAddr::V4(V4); n];
            boot.seed_test_ips("dns.example", IpStack::V4, &ips);
            let mut times = [0.; 7];
            for time in &mut times {
                let start = std::time::Instant::now();
                for _ in 0..100_000 {
                    let hit = boot
                        .resolve(black_box("dns.example"), IpStack::V4)
                        .await
                        .unwrap();
                    assert_eq!(hit.len(), n);
                    black_box(hit);
                }
                *time = start.elapsed().as_nanos() as f64 / 100_000.;
            }
            times.sort_by(f64::total_cmp);
            println!("cached bootstrap addresses={n} median={:.1} ns", times[3]);
        }
    }

    #[tokio::test]
    async fn stale_callers_do_not_wait_for_an_inflight_refresh() {
        let (server, queries) = counting_blackhole_server().await;
        let boot = Arc::new(Bootstrap::with_servers(vec![server]));
        let cached = [IpAddr::V4(V4)];
        insert_cached(&boot, &cached, ttl_now());

        let (refreshing, waiting) = tokio::join!(boot.resolve("dns.example", IpStack::V4), async {
            // Let the first caller start its refresh.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let started = std::time::Instant::now();
            let ips = boot.resolve("dns.example", IpStack::V4).await;
            (ips, started.elapsed())
        });
        assert_eq!(&*refreshing.unwrap(), cached);
        assert_eq!(&*waiting.0.unwrap(), cached);
        assert!(waiting.1 < UDP_TIMEOUT / 2, "{:?}", waiting.1);
        assert_eq!(queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_caller_still_records_the_failed_refresh() {
        let (server, queries) = counting_blackhole_server().await;
        let boot = Arc::new(Bootstrap::with_servers(vec![server]));
        let cached = [IpAddr::V4(V4)];
        insert_cached(&boot, &cached, ttl_now());

        // Upstream timeouts can be far shorter than a failed lookup.
        let cancelled = tokio::time::timeout(
            Duration::from_millis(100),
            boot.resolve("dns.example", IpStack::V4),
        )
        .await;
        assert!(cancelled.is_err());
        tokio::time::sleep(UDP_TIMEOUT + Duration::from_millis(300)).await;

        let started = std::time::Instant::now();
        let ips = boot.resolve("dns.example", IpStack::V4).await.unwrap();
        assert_eq!(&*ips, cached);
        assert!(
            started.elapsed() < UDP_TIMEOUT / 2,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn refresh_failure_without_cache_is_an_error() {
        let boot = Arc::new(Bootstrap::with_servers(vec![dead_server().await]));
        let err = boot.resolve("dns.example", IpStack::V4).await.unwrap_err();
        assert!(err.contains("bootstrap failed:"), "{err}");
    }

    #[tokio::test]
    async fn legacy_resolution_rejects_self_addresses_before_sending() {
        use crate::config::{Proto, Upstream};
        use crate::upstream::{Backend, Manager};

        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        let self_ip: IpAddr = "192.0.2.53".parse().unwrap();
        let up = Upstream {
            name: "resolved legacy".into(),
            proto: Proto::Legacy,
            host: "dns.example".into(),
            port: addr.port(),
            path: String::new(),
            bootstrap_ip: None,
            timeout_ms: 1000,
            ip_stack: IpStack::V4,
        };
        let manager =
            Manager::new(vec![up], &[SocketAddr::new(self_ip, addr.port())], vec![]).unwrap();
        let Backend::Legacy { bootstrap, .. } = &manager.entries[0].backend else {
            unreachable!()
        };
        // Every loopback on this port is denied, including IPv4-mapped IPv6.
        let ips = [self_ip, addr.ip(), "::ffff:127.0.0.1".parse().unwrap()];
        insert_cached(bootstrap, &ips, ttl_now() + Duration::from_secs(60));
        let query = crate::wire::encode_query("review.invalid.", TYPE_A).unwrap();
        assert!(manager.forward(&query, false).await.is_none());
        assert!(
            target.try_recv_from(&mut [0; 512]).is_err(),
            "must not send to a resolved self address"
        );
    }

    #[test]
    fn bootstrap_refreshes_after_sleep_but_keeps_bounded_stale_fallback() {
        let mut slot = Slot::default();
        slot.record(Ok((vec![IpAddr::V4(V4)], 60)), Duration::ZERO)
            .unwrap();
        assert!(matches!(
            slot.plan(Duration::from_secs(10)),
            Plan::Answer(Ok(_))
        ));
        assert!(matches!(
            slot.plan(Duration::from_secs(3610)),
            Plan::Refresh { stale: Some(_), .. }
        ));
        assert!(matches!(
            slot.plan(MAX_STALE + Duration::from_secs(61)),
            Plan::Refresh { stale: None, .. }
        ));
    }

    #[test]
    fn stale_entry_is_servable_for_one_day_after_expiry() {
        let expires = ttl_now();
        let entry = Entry {
            ips: Arc::from([IpAddr::V4(V4)]),
            expires,
        };
        assert!(!entry.is_fresh(expires));
        assert!(entry.is_servable(expires + MAX_STALE));
        assert!(!entry.is_servable(expires + MAX_STALE + Duration::from_secs(1)));
    }
    #[test]
    fn cold_bootstrap_failure_retries_quickly_and_network_reset_clears_it() {
        let now = ttl_now();
        let mut slot = Slot::default();
        assert!(slot.record(Err("offline".into()), now).is_err());
        assert!(matches!(
            slot.plan(now + Duration::from_secs(2)),
            Plan::Refresh { .. }
        ));
        let boot = Bootstrap::new();
        boot.slots
            .lock()
            .unwrap()
            .insert(("dns.example".into(), IpStack::V4), slot);
        boot.reset("dns.example");
        assert!(matches!(
            boot.plan(&("dns.example".into(), IpStack::V4)),
            Plan::Refresh { .. }
        ));
    }

    async fn mock_udp_dns(
        mut handler: impl FnMut(u16, &[u8]) -> Vec<u8> + Send + 'static,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let resp = handler(qtype_of(&buf[..n]), &buf[..n]);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn rcode_answer(request: &[u8], rcode: u8) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[2] |= 0x80;
        reply[3] = 0x80 | (rcode & 0x0f);
        reply
    }

    #[tokio::test]
    async fn verify_bootstrap_reset() {
        // An old-network packet may be waiting on the socket when reset
        // runs. A later success must not publish stale addresses, nor may a
        // later failure delay the first refresh on the new network.
        for fail in [false, true] {
            for delivered in [false, true] {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let boot = Arc::new(Bootstrap::with_servers(vec![socket.local_addr().unwrap()]));
                let client = boot.clone();
                let first =
                    tokio::spawn(async move { client.resolve("dns.example", IpStack::V4).await });
                let mut packet = [0u8; 512];
                let (n, peer) = tokio::time::timeout(UDP_TIMEOUT, socket.recv_from(&mut packet))
                    .await
                    .unwrap()
                    .unwrap();
                let old = if fail {
                    rcode_answer(&packet[..n], 2)
                } else {
                    answer(&packet[..n])
                };
                // No scheduler yield between the old reply and the reset.
                socket.writable().await.unwrap();
                if delivered {
                    socket.try_send_to(&old, peer).unwrap();
                }
                boot.reset("DNS.EXAMPLE");
                if !delivered {
                    socket.try_send_to(&old, peer).unwrap();
                }
                let result = tokio::time::timeout(UDP_TIMEOUT / 2, first)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(result.is_err(), "old answer escaped {result:?}");
                assert!(!boot.has_active_failure("dns.example", IpStack::V4));
                let fresh = async {
                    let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
                    socket.send_to(&answer(&packet[..n]), peer).await.unwrap();
                };
                let (ips, ()) = tokio::time::timeout(UDP_TIMEOUT, async {
                    tokio::join!(boot.resolve("dns.example", IpStack::V4), fresh)
                })
                .await
                .unwrap();
                assert_eq!(&ips.unwrap()[..], &[IpAddr::V4(V4)]);
            }
        }
    }

    #[tokio::test]
    async fn non_noerror_rcode_returns_error_and_fails_over() {
        let servfail_srv = mock_udp_dns(|_, req| rcode_answer(req, 2)).await;
        let refused_srv = mock_udp_dns(|_, req| rcode_answer(req, 5)).await;
        let healthy_srv = mock_udp_dns(|_, req| answer(req)).await;

        let failing = Arc::new(Bootstrap::with_servers(vec![servfail_srv, refused_srv]));
        let err = failing
            .resolve("dns.example", IpStack::V4)
            .await
            .unwrap_err();
        assert!(err.contains("ServFail") || err.contains("Refused"), "{err}");

        let failover = Arc::new(Bootstrap::with_servers(vec![servfail_srv, healthy_srv]));
        assert_eq!(
            failover
                .resolve("dns.example", IpStack::V4)
                .await
                .unwrap()
                .as_ref(),
            [IpAddr::V4(V4)]
        );
    }

    #[tokio::test]
    async fn bootstrap_rejects_trailing_bytes_after_all_declared_sections() {
        let server = mock_udp_dns(|_, request| {
            let mut reply = answer(request);
            reply.push(0xff);
            reply
        })
        .await;
        let boot = Arc::new(Bootstrap::with_servers(vec![server]));
        assert!(boot.resolve("dns.example", IpStack::V4).await.is_err());
    }

    #[tokio::test]
    async fn bootstrap_rejects_addresses_outside_requested_ip_stack() {
        let srv = mock_udp_dns(|rtype, req| {
            let opposite = if rtype == TYPE_A { TYPE_AAAA } else { TYPE_A };
            answer_with_type(req, opposite)
        })
        .await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv]));
        let v4 = boot.resolve("dns.example", IpStack::V4).await;
        assert!(v4.is_err(), "V4 lookup returned {v4:?}");
        let v6 = boot.resolve("dns.example", IpStack::V6).await;
        assert!(v6.is_err(), "V6 lookup returned {v6:?}");
    }

    #[tokio::test]
    async fn dual_stack_partial_failure_recovers_missing_family_from_next_server() {
        let srv0 = mock_udp_dns(|rtype, req| match rtype {
            TYPE_A => answer(req),
            _ => rcode_answer(req, 2),
        })
        .await;
        let srv1_a_queries = Arc::new(AtomicUsize::new(0));
        let srv1_a = srv1_a_queries.clone();
        let srv1 = mock_udp_dns(move |rtype, req| match rtype {
            TYPE_A => {
                srv1_a.fetch_add(1, Ordering::Relaxed);
                answer(req)
            }
            _ => answer(req),
        })
        .await;

        let boot = Arc::new(Bootstrap::with_servers(vec![srv0, srv1]));
        let ips = boot.resolve("dns.example", IpStack::Both).await.unwrap();
        assert_eq!(&*ips, [IpAddr::V4(V4), IpAddr::V6(V6)]);
        assert_eq!(
            srv1_a_queries.load(Ordering::Relaxed),
            0,
            "srv1 must only be queried for the missing AAAA family"
        );
        let slots = boot.slots.lock().unwrap();
        let ttl = slots[&("dns.example".into(), IpStack::Both)]
            .entry
            .as_ref()
            .unwrap()
            .expires
            .saturating_sub(ttl_now());
        assert!(ttl > Duration::from_secs(PARTIAL_TTL_SECS));
    }

    #[tokio::test]
    async fn sign_bit_ttl_expires_at_once() {
        let srv = mock_udp_dns(|_, req| answer_with_ttl(req, 0x8000_0000)).await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv]));
        assert_eq!(
            boot.resolve("dns.example", IpStack::V4)
                .await
                .unwrap()
                .as_ref(),
            [IpAddr::V4(V4)]
        );
        let slots = boot.slots.lock().unwrap();
        let entry = slots[&("dns.example".into(), IpStack::V4)].entry.as_ref();
        assert!(!entry.unwrap().is_fresh(ttl_now()));
    }

    #[tokio::test]
    async fn zero_ttl_lookup_is_shared_by_concurrent_callers() {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::Relaxed);
                // Let every caller join the lookup before it completes.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = sock.send_to(&answer_with_ttl(&buf[..n], 0), peer).await;
            }
        });
        let boot = Arc::new(Bootstrap::with_servers(vec![addr]));
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let boot = boot.clone();
            callers.spawn(async move { boot.resolve("dns.example", IpStack::V4).await });
        }
        while let Some(result) = callers.join_next().await {
            assert_eq!(result.unwrap().unwrap().as_ref(), [IpAddr::V4(V4)]);
        }
        assert_eq!(requests.load(Ordering::Relaxed), 1);
        boot.resolve("dns.example", IpStack::V4).await.unwrap();
        assert_eq!(requests.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn zero_ttl_addresses_remain_a_fallback_when_bootstrap_fails() {
        let mut requests = 0;
        let srv = mock_udp_dns(move |_, req| {
            requests += 1;
            if requests == 1 {
                answer_with_ttl(req, 0)
            } else {
                rcode_answer(req, 2)
            }
        })
        .await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv]));
        for _ in 0..2 {
            assert_eq!(
                boot.resolve("dns.example", IpStack::V4)
                    .await
                    .unwrap()
                    .as_ref(),
                [IpAddr::V4(V4)]
            );
        }
        assert!(boot.has_active_failure("dns.example", IpStack::V4));
    }

    #[tokio::test]
    async fn zero_ttl_addresses_are_returned_once_and_requeried() {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let srv = mock_udp_dns(move |_, req| {
            let index = count.fetch_add(1, Ordering::Relaxed) as u8 + 1;
            answer_with_ipv4_ttl(req, 0, Ipv4Addr::new(192, 0, 2, index))
        })
        .await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv]));
        assert_eq!(
            boot.resolve("dns.example", IpStack::V4)
                .await
                .unwrap()
                .as_ref(),
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        assert_eq!(
            boot.resolve("dns.example", IpStack::V4)
                .await
                .unwrap()
                .as_ref(),
            [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]
        );
        assert_eq!(requests.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn positive_bootstrap_ttls_below_sixty_seconds_are_preserved() {
        let srv = mock_udp_dns(|_, req| answer_with_ttl(req, 1)).await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv]));
        boot.resolve("dns.example", IpStack::V4).await.unwrap();
        let slots = boot.slots.lock().unwrap();
        let expires = slots[&("dns.example".into(), IpStack::V4)]
            .entry
            .as_ref()
            .unwrap()
            .expires;
        assert!(expires.saturating_sub(ttl_now()) <= Duration::from_secs(1));
    }

    #[tokio::test]
    async fn dual_stack_persistent_partial_failure_caps_ttl_at_60s() {
        let srv0 = mock_udp_dns(|rtype, req| match rtype {
            TYPE_A => answer(req),
            _ => rcode_answer(req, 2),
        })
        .await;
        let boot = Arc::new(Bootstrap::with_servers(vec![srv0]));
        let ips = boot.resolve("dns.example", IpStack::Both).await.unwrap();
        assert_eq!(&*ips, [IpAddr::V4(V4)]);
        let slots = boot.slots.lock().unwrap();
        let ttl = slots[&("dns.example".into(), IpStack::Both)]
            .entry
            .as_ref()
            .unwrap()
            .expires
            .saturating_sub(ttl_now());
        assert!(ttl <= Duration::from_secs(PARTIAL_TTL_SECS));
    }
}
