//! Refresh runtime resolvers without changing the DNS restoration snapshot.

use super::Resolver;
use crate::upstream::encrypted::route_source;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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

/// Retry quickly during DHCP negotiation, then check late leases at low cost.
const DELAYS: [u64; 4] = [1, 2, 5, 30];

#[derive(Default)]
struct Discovery {
    route: Route,
    generation: u64,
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
}

pub(super) async fn refresh_loop(
    listeners: Vec<SocketAddr>,
    resolver: Arc<Resolver>,
    route: Route,
    retry: bool,
    managed: bool,
) {
    // A restart with saved servers in the same location is not a transition.
    let mut discovery = Discovery {
        route,
        due: retry.then_some(Duration::ZERO),
        ..Discovery::default()
    };
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut probes = JoinSet::new();
    let mut generation = 0;
    loop {
        // At most one blocking probe. Keep observing while networksetup runs.
        let result = tokio::select! {
            _ = interval.tick() => None,
            result = probes.join_next(), if !probes.is_empty() => result,
        };
        let route = Route::current();
        if discovery.observe(route) {
            resolver.manager.set_system_fallback(Vec::new());
            resolver.invalidate_split();
            log::info!("route changed; previous system DNS retired");
        }
        let now = crate::ttl_now();
        if let Some(result) = result
            && generation == discovery.generation
        {
            match result {
                Ok(Ok(servers)) => {
                    resolver.update_system(servers);
                    log::info!("runtime system DNS refreshed");
                }
                failed => {
                    discovery.failed(now);
                    log::debug!("system DNS discovery failed: {failed:?}");
                }
            }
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
