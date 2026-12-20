//! Lock-free runtime telemetry counters for local observability (`dnsrivet stats`).
//! Zero heap allocations, zero locks, and zero external telemetry.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub struct Metrics {
    started_at: Instant,
    pub queries_udp: AtomicU64,
    pub queries_tcp: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub cache_coalesced: AtomicU64,
    pub cache_prefetches: AtomicU64,
    pub cache_prefetch_ok: AtomicU64,
    pub split_manual: AtomicU64,
    pub split_scoped: AtomicU64,
    pub servfail_sent: AtomicU64,
    pub local_errors: AtomicU64,
    pub dropped_inflight: AtomicU64,
    pub kernel_route_events: AtomicU64,
    pub kernel_vnode_events: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            queries_udp: AtomicU64::new(0),
            queries_tcp: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_coalesced: AtomicU64::new(0),
            cache_prefetches: AtomicU64::new(0),
            cache_prefetch_ok: AtomicU64::new(0),
            split_manual: AtomicU64::new(0),
            split_scoped: AtomicU64::new(0),
            servfail_sent: AtomicU64::new(0),
            local_errors: AtomicU64::new(0),
            dropped_inflight: AtomicU64::new(0),
            kernel_route_events: AtomicU64::new(0),
            kernel_vnode_events: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn snapshot(&self) -> Snapshot {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Snapshot {
            uptime_secs: self.uptime_secs(),
            queries_udp: load(&self.queries_udp),
            queries_tcp: load(&self.queries_tcp),
            cache_hits: load(&self.cache_hits),
            cache_misses: load(&self.cache_misses),
            cache_coalesced: load(&self.cache_coalesced),
            cache_prefetches: load(&self.cache_prefetches),
            cache_prefetch_ok: load(&self.cache_prefetch_ok),
            split_manual: load(&self.split_manual),
            split_scoped: load(&self.split_scoped),
            servfail_sent: load(&self.servfail_sent),
            local_errors: load(&self.local_errors),
            dropped_inflight: load(&self.dropped_inflight),
            kernel_route_events: load(&self.kernel_route_events),
            kernel_vnode_events: load(&self.kernel_vnode_events),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub uptime_secs: u64,
    pub queries_udp: u64,
    pub queries_tcp: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_coalesced: u64,
    pub cache_prefetches: u64,
    pub cache_prefetch_ok: u64,
    pub split_manual: u64,
    pub split_scoped: u64,
    pub servfail_sent: u64,
    pub local_errors: u64,
    pub dropped_inflight: u64,
    pub kernel_route_events: u64,
    pub kernel_vnode_events: u64,
}

impl Snapshot {
    pub fn total_queries(&self) -> u64 {
        self.queries_udp.saturating_add(self.queries_tcp)
    }

    pub fn cache_hit_rate_pct(&self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            0.0
        } else {
            (self.cache_hits as f64) * 100.0 / (total as f64)
        }
    }
}
