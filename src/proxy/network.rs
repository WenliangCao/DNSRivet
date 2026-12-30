//! Refresh runtime resolvers without changing the DNS restoration snapshot.
//!
//! Uses Darwin `AF_ROUTE` and `kqueue(EVFILT_VNODE)` notifications for sub-100ms
//! reaction to route, interface, VPN, and DNS configuration changes, paired with
//! `/private/var/run/resolv.conf` fingerprint filtering and a 60s safety-net check.

use super::{Resolver, events};
use crate::metrics::Metrics;
use crate::osdns::ScopedRoute;
use crate::upstream::encrypted::route_source;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Route {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
}

impl Route {
    pub fn current() -> Self {
        // UDP connect only consults the routing table. Check both families so
        // losing one route on a dual-stack host also retires stale resolvers.
        Self {
            v4: route_source(SocketAddr::from(([1, 1, 1, 1], 53))),
            v6: route_source(SocketAddr::from((
                [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111],
                53,
            ))),
        }
    }

    pub fn source(self) -> Option<IpAddr> {
        self.v4.or(self.v6)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Options {
    pub nat64: bool,
    pub vpn: bool,
}

impl From<&crate::config::Service> for Options {
    fn from(service: &crate::config::Service) -> Self {
        Self {
            nat64: service.nat64_discovery,
            vpn: service.vpn_split_dns,
        }
    }
}

fn sort_routes(routes: &mut [ScopedRoute]) {
    routes.sort_by(|a, b| crate::wire::suffix_order(a.suffix.as_bytes(), b.suffix.as_bytes()));
}

pub(super) fn discover(
    route: Route,
    listeners: &[SocketAddr],
    options: Options,
    known: &[String],
) -> Result<Vec<ScopedRoute>, String> {
    let mut routes = pending_routes(route, options.nat64);
    if let Some(discovery) = routes.first_mut()
        && let Some(source) = route.v6
    {
        *discovery = crate::osdns::nat64_route(source, listeners);
    }
    if options.vpn {
        routes.extend(crate::osdns::vpn_routes(listeners, known)?);
        sort_routes(&mut routes);
    }
    Ok(routes)
}

/// Continue matching previously private suffixes during rediscovery, but
/// never send to an address from the old tunnel.
fn suspend(resolver: &Resolver, route: Route, options: Options) {
    let Some(active) = &resolver.manager.scoped else {
        return;
    };
    let mut next = pending_routes(route, options.nat64);
    for known in active
        .borrow()
        .iter()
        .filter(|r| r.suffix != crate::osdns::NAT64_NAME)
    {
        next.push(ScopedRoute {
            suffix: known.suffix.clone(),
            interface: None,
            servers: Vec::new(),
        });
    }
    sort_routes(&mut next);
    resolver.update_scoped(next);
}

pub(super) fn apply_scan(
    resolver: &Resolver,
    route: Route,
    options: Options,
    scan: Result<Vec<ScopedRoute>, String>,
) {
    match scan {
        Ok(routes) => resolver.update_scoped(routes),
        Err(error) => {
            log::warn!("scoped DNS discovery failed: {error}");
            suspend(resolver, route, options);
        }
    }
}

fn pending_routes(route: Route, nat64: bool) -> Vec<ScopedRoute> {
    // A CLAT address in RFC 7335's 192.0.0.0/29 is not native IPv4.
    let native_v4 = route.v4.is_some_and(
        |ip| !matches!(ip, IpAddr::V4(v4) if v4.octets()[..3] == [192,0,0] && v4.octets()[3] < 8),
    );
    if nat64 && !native_v4 && route.v6.is_some() {
        vec![ScopedRoute {
            suffix: crate::osdns::NAT64_NAME.into(),
            interface: None,
            servers: Vec::new(),
        }]
    } else {
        Vec::new()
    }
}

/// Retry quickly during DHCP negotiation, then check late leases at low cost.
const DELAYS: [u64; 4] = [1, 2, 5, 30];

#[derive(Default)]
struct Discovery {
    route: Route,
    generation: u64,
    links: Option<Vec<u32>>,
    link_generation: u64,
    failures: usize,
    due: Option<Duration>,
}

impl Discovery {
    fn observe(&mut self, route: Route) -> bool {
        if self.route == route {
            return false;
        }
        self.route = route;
        self.generation += 1;
        self.failures = 0;
        self.due = route.source().map(|_| Duration::ZERO);
        true
    }

    fn failed(&mut self, now: Duration) {
        self.due = Some(now + Duration::from_secs(DELAYS[self.failures]));
        self.failures = (self.failures + 1).min(DELAYS.len() - 1);
    }

    fn observe_links(&mut self, links: Option<Vec<u32>>, moved: bool) -> bool {
        if !moved && self.links == links {
            return false;
        }
        self.links = links;
        self.link_generation += 1;
        true
    }

    fn finish_scan(
        &self,
        resolver: &Resolver,
        options: Options,
        started: u64,
        scan: Result<Vec<ScopedRoute>, String>,
    ) {
        if started == self.link_generation {
            apply_scan(resolver, self.route, options, scan);
        }
    }

    fn finish_probe(
        &mut self,
        resolver: &Resolver,
        started: u64,
        result: Result<Vec<SocketAddr>, String>,
        now: Duration,
    ) {
        if started != self.generation {
            return;
        }
        match result {
            Ok(servers) => {
                resolver.update_system(servers);
                log::info!("runtime system DNS refreshed");
            }
            Err(error) => {
                self.failed(now);
                log::debug!("system DNS discovery failed: {error}");
            }
        }
    }
}

/// Coalesce rapid kernel routing/interface bursts (Wi-Fi roam, DHCP + RA, VPN bring-up).
const KERNEL_EVENT_DEBOUNCE: Duration = Duration::from_millis(75);
/// Low-frequency safety backstop when `AF_ROUTE` is active: catches rare kernel
/// route-socket buffer drops (`ENOBUFS`) or sleep edge cases at 60x lower wakeup
/// rate than 1 Hz polling, without spawning subprocesses unless state changed.
const SAFETY_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// Fallback poll cadence used only if `AF_ROUTE` cannot open.
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Fallback scoped-DNS scan cadence used only if `VnodeWatcher` cannot open.
const FALLBACK_SCOPED_REFRESH: Duration = Duration::from_secs(15);
const RESOLV_CONF_DIR: &str = "/private/var/run";
const RESOLV_CONF_PATH: &str = "/private/var/run/resolv.conf";

async fn wait_optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

pub(super) async fn refresh_loop(
    listeners: Vec<SocketAddr>,
    resolver: Arc<Resolver>,
    route: Route,
    retry: bool,
    managed: bool,
    options: Options,
) {
    // A restart with saved servers in the same location is not a transition.
    let mut discovery = Discovery {
        route,
        due: retry.then_some(Duration::ZERO),
        ..Discovery::default()
    };
    let mut route_watcher = match events::RouteWatcher::open() {
        Ok(w) => {
            log::debug!("route monitor: event-driven AF_ROUTE active (60s safety backstop)");
            Some(w)
        }
        Err(err) => {
            log::warn!("AF_ROUTE unavailable ({err}); falling back to 1s route polling");
            None
        }
    };
    let mut dns_vnode = if options.vpn || options.nat64 {
        match events::VnodeWatcher::watch(Path::new(RESOLV_CONF_DIR)) {
            Ok(w) => {
                log::debug!("scoped DNS monitor: event-driven kqueue VNODE on resolv.conf active");
                Some(w)
            }
            Err(err) => {
                log::debug!("kqueue VNODE on {RESOLV_CONF_DIR} unavailable: {err}");
                None
            }
        }
    } else {
        None
    };
    let mut route_errors = events::ErrorLimiter::new();
    let mut vnode_errors = events::ErrorLimiter::new();
    let mut last_resolv = events::file_fingerprint(Path::new(RESOLV_CONF_PATH));

    let mut probes = JoinSet::new();
    let mut generation = 0;
    let mut scoped = JoinSet::new();
    let mut scoped_generation = 0;
    let tunnel_links = || {
        if options.vpn {
            crate::osdns::tunnel_indices()
        } else {
            Some(Vec::new())
        }
    };
    discovery.links = tunnel_links();
    if discovery.links.is_none() {
        suspend(&resolver, route, options);
    }
    let mut next_scan: Option<Duration> = if (options.vpn || options.nat64) && dns_vnode.is_none() {
        Some(crate::ttl_now() + FALLBACK_SCOPED_REFRESH)
    } else {
        None
    };
    let mut debounce_until: Option<Instant> = None;
    let mut check_cadence = if route_watcher.is_some() {
        SAFETY_CHECK_INTERVAL
    } else {
        FALLBACK_POLL_INTERVAL
    };
    let mut safety_tick = Instant::now() + check_cadence;

    loop {
        let now_ttl = crate::ttl_now();
        let now_inst = Instant::now();
        let mut next_timer = safety_tick;
        if let Some(at) = debounce_until {
            next_timer = next_timer.min(at);
        }
        if probes.is_empty()
            && let Some(due) = discovery.due
        {
            next_timer = next_timer.min(now_inst + due.saturating_sub(now_ttl));
        }
        if scoped.is_empty()
            && let Some(due) = next_scan
        {
            next_timer = next_timer.min(now_inst + due.saturating_sub(now_ttl));
        }

        let mut scan = None;
        let mut probe_result = None;
        let mut kernel_event = false;

        tokio::select! {
            result = scoped.join_next(), if !scoped.is_empty() => {
                scan = result;
            }
            result = probes.join_next(), if !probes.is_empty() => {
                probe_result = result;
            }
            ev = async {
                match &route_watcher {
                    Some(w) => w.wait_change().await,
                    None => std::future::pending().await,
                }
            } => {
                match events::handle_watcher_result(&mut route_watcher, &mut route_errors, ev, Instant::now()) {
                    events::WatchStep::Event => {
                        Metrics::inc(&resolver.metrics.kernel_route_events);
                        kernel_event = true;
                    }
                    events::WatchStep::TransientError => {
                        // Treat transient errors (e.g. ENOBUFS) as a possible route change.
                        kernel_event = true;
                    }
                    events::WatchStep::Disabled(err) => {
                        log::warn!("AF_ROUTE watcher failed repeatedly ({err}); falling back to 1s route polling");
                        check_cadence = FALLBACK_POLL_INTERVAL;
                        safety_tick = Instant::now() + check_cadence;
                        kernel_event = true;
                    }
                }
            }
            ev = async {
                match &dns_vnode {
                    Some(w) => w.wait_change().await,
                    None => std::future::pending().await,
                }
            } => {
                match events::handle_watcher_result(&mut dns_vnode, &mut vnode_errors, ev, Instant::now()) {
                    events::WatchStep::Event => {
                        // Filter unrelated `/private/var/run` churn (pid/sock files):
                        // only react when `resolv.conf` actually changed.
                        let current = events::file_fingerprint(Path::new(RESOLV_CONF_PATH));
                        if current != last_resolv {
                            last_resolv = current;
                            Metrics::inc(&resolver.metrics.kernel_vnode_events);
                            if options.vpn || options.nat64 {
                                next_scan = Some(Duration::ZERO);
                            }
                            kernel_event = true;
                        } else {
                            continue;
                        }
                    }
                    events::WatchStep::TransientError => {
                        if options.vpn || options.nat64 {
                            next_scan = Some(Duration::ZERO);
                        }
                        kernel_event = true;
                    }
                    events::WatchStep::Disabled(err) => {
                        log::warn!(
                            "kqueue VNODE watcher on {RESOLV_CONF_DIR} failed repeatedly ({err}); falling back to 15s scoped DNS polling"
                        );
                        if options.vpn || options.nat64 {
                            next_scan = Some(Duration::ZERO);
                        }
                        kernel_event = true;
                    }
                }
            }
            () = wait_optional_deadline(Some(next_timer)) => {
                let now = Instant::now();
                if debounce_until.is_some_and(|at| now >= at) {
                    debounce_until = None;
                }
                if now >= safety_tick {
                    safety_tick = now + check_cadence;
                    // On the 60s safety tick, also check if resolv.conf moved without an event.
                    if options.vpn || options.nat64 {
                        let current = events::file_fingerprint(Path::new(RESOLV_CONF_PATH));
                        if current != last_resolv {
                            last_resolv = current;
                            next_scan = Some(Duration::ZERO);
                        }
                    }
                }
            }
        }

        if kernel_event {
            if debounce_until.is_none() {
                debounce_until = Some(Instant::now() + KERNEL_EVENT_DEBOUNCE);
            }
            continue;
        }

        let route = Route::current();
        let moved = discovery.observe(route);
        if moved {
            resolver.leave_network();
            log::info!("route changed; previous system DNS retired and in-flight queries woken");
        }
        let current_links = tunnel_links();
        let now = crate::ttl_now();
        if discovery.observe_links(current_links, moved) {
            suspend(&resolver, route, options);
            if options.vpn || options.nat64 {
                next_scan = Some(Duration::ZERO);
            }
        }
        if let Some(scan) = scan {
            discovery.finish_scan(
                &resolver,
                options,
                scoped_generation,
                scan.unwrap_or_else(|e| Err(e.to_string())),
            );
        }
        if let Some(active) = &resolver.manager.scoped
            && discovery.links.is_some()
            && scoped.is_empty()
            && next_scan.is_some_and(|due| now >= due)
        {
            next_scan = dns_vnode.is_none().then_some(now + FALLBACK_SCOPED_REFRESH);
            scoped_generation = discovery.link_generation;
            let listeners = listeners.clone();
            let known: Vec<_> = active
                .borrow()
                .iter()
                .filter(|r| r.suffix != crate::osdns::NAT64_NAME)
                .map(|r| r.suffix.clone())
                .collect();
            scoped.spawn_blocking(move || discover(route, &listeners, options, &known));
        }
        if let Some(result) = probe_result {
            discovery.finish_probe(
                &resolver,
                generation,
                result.unwrap_or_else(|e| Err(e.to_string())),
                now,
            );
        }
        if probes.is_empty()
            && discovery.due.is_some_and(|due| now >= due)
            && let Some(source) = route.source()
        {
            discovery.due = None;
            generation = discovery.generation;
            let listeners = listeners.clone();
            probes
                .spawn_blocking(move || crate::osdns::route_fallback(source, &listeners, managed));
        }
    }
}

/// Coalesce DNS changes while the interface settles. Only a managed takeover
/// can flush mDNSResponder, which has no per-domain cache eviction command.
pub(super) async fn flush_loop(resolver: Arc<Resolver>) {
    const MIN_INTERVAL: Duration = Duration::from_secs(5);
    loop {
        resolver.flush.notified().await;
        let result = tokio::task::spawn_blocking(|| {
            if nix::unistd::geteuid().is_root()
                && crate::osdns::takeover_state() == crate::osdns::TakeoverState::Active
            {
                crate::osdns::flush_caches();
            }
        })
        .await;
        if let Err(err) = result {
            log::warn!("DNS cache flush task failed: {err}");
        }
        tokio::time::sleep(MIN_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obsolete_discovery_cannot_publish_suspend_or_delay_current_dns() {
        use crate::proxy::{cache::Cache, tests::test_resolver};
        use crate::upstream::Manager;
        use tokio::sync::{Semaphore, watch};

        let home = Route {
            v4: Some("192.0.2.1".parse().unwrap()),
            v6: None,
        };
        let options = Options {
            vpn: true,
            nat64: false,
        };
        let server = |n| SocketAddr::from(([192, 0, 2, n], 53));
        let vpn = |servers| ScopedRoute {
            suffix: "corp.test".into(),
            interface: None,
            servers,
        };
        // Launch a scan and a probe together, then enumerate two observations
        // before either completes. A tunnel-only change invalidates just the scan.
        let observations = [
            (home, Some(vec![1])),
            (home, Some(vec![2])),
            (home, None),
            (Route::default(), Some(vec![1])),
        ];
        for first in &observations {
            for second in &observations {
                for success in [false, true] {
                    let mut state = Discovery {
                        route: home,
                        links: Some(vec![1]),
                        ..Default::default()
                    };
                    let scan = state.link_generation;
                    let probe = state.generation;
                    let mut moved = false;
                    let mut changed = false;
                    for (route, links) in [first, second] {
                        moved |= *route != home;
                        changed |= links.as_deref() != Some(&[1][..]);
                        let step = state.observe(*route);
                        state.observe_links(links.clone(), step);
                    }
                    let mut manager = Manager::new(vec![], &[], vec![server(1)]).unwrap();
                    let current = vec![vpn(vec![server(2)])];
                    manager.scoped = Some(watch::Sender::new(current.clone()));
                    let resolver = test_resolver(
                        Arc::new(manager),
                        Cache::new(true, 1),
                        Arc::new(Semaphore::new(1)),
                    );
                    let old = vec![vpn(vec![server(3)])];
                    let due = state.due;
                    state.finish_scan(
                        &resolver,
                        options,
                        scan,
                        success.then_some(old.clone()).ok_or_else(|| "scan".into()),
                    );
                    state.finish_probe(
                        &resolver,
                        probe,
                        success
                            .then_some(vec![server(4)])
                            .ok_or_else(|| "probe".into()),
                        Duration::from_secs(10),
                    );
                    let expected = if moved || changed {
                        current
                    } else if success {
                        old
                    } else {
                        vec![vpn(vec![])]
                    };
                    let trace = format!("{first:?}, {second:?}, success={success}");
                    assert_eq!(
                        *resolver.manager.scoped.as_ref().unwrap().borrow(),
                        expected,
                        "scan: {trace}"
                    );
                    assert_eq!(
                        *resolver.manager.system_updates().borrow(),
                        [server(if !moved && success { 4 } else { 1 })],
                        "probe: {trace}"
                    );
                    assert_eq!(
                        state.due,
                        if moved || success {
                            due
                        } else {
                            Some(Duration::from_secs(11))
                        },
                        "retry: {trace}"
                    );
                }
            }
        }
    }

    #[test]
    fn nat64_requires_opt_in_and_an_ipv6_route_without_native_ipv4() {
        let v6 = Route {
            v4: None,
            v6: Some("2001:db8::1".parse().unwrap()),
        };
        assert!(pending_routes(v6, false).is_empty());
        assert!(pending_routes(Route::default(), true).is_empty());
        assert!(
            pending_routes(
                Route {
                    v4: Some("192.0.2.1".parse().unwrap()),
                    ..v6
                },
                true
            )
            .is_empty()
        );
        for v4 in [None, Some("192.0.0.2".parse().unwrap())] {
            let routes = pending_routes(Route { v4, ..v6 }, true);
            assert_eq!(routes[0].suffix, "ipv4only.arpa");
            assert!(routes[0].servers.is_empty());
        }
    }

    #[test]
    fn loss_and_return_of_the_same_route_invalidates_pending_discovery() {
        let home = Route {
            v4: Some("192.0.2.1".parse().unwrap()),
            v6: None,
        };
        let mut state = Discovery {
            route: home,
            ..Default::default()
        };
        assert!(!state.observe(home));
        let original = state.generation;
        assert!(state.observe(Route::default()));
        assert!(state.due.is_none());
        assert!(state.observe(home));
        assert_ne!(original, state.generation);
        assert_eq!(state.due, Some(Duration::ZERO));
        for delay in [1, 2, 5, 30, 30] {
            state.failed(Duration::from_secs(10));
            assert_eq!(state.due, Some(Duration::from_secs(10 + delay)));
        }
        assert!(state.observe(Route {
            v6: Some("2001:db8::1".parse().unwrap()),
            ..home
        }));
        state.failed(Duration::ZERO);
        assert_eq!(state.due, Some(Duration::from_secs(1)));
    }
}
