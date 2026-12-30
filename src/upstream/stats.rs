//! Lock-free per-upstream pure-query latency (RFC 6298 EWMA) and health tracker.
//!
//! Feeds warm-only adaptive hedging and `dnsrivet stats` observability.
//! Samples are recorded strictly around post-handshake exchanges so TCP/QUIC/TLS
//! handshakes never skew the smoothed RTT estimate.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Minimum RTT samples before switching from the conservative cold hedge delay
/// to the EWMA-derived adaptive hedge delay on warm connections.
const WARM_SAMPLES: u64 = 4;
/// Floor for adaptive hedging so fast resolvers never cause duplicate traffic
/// on ordinary jitter.
const MIN_ADAPTIVE_HEDGE: Duration = Duration::from_millis(50);

pub struct UpstreamStats {
    /// Packed `(srtt_us: u32) | ((rttvar_us: u32) << 32)` for single-atomic updates.
    ewma_packed: AtomicU64,
    last_rtt_us: AtomicU64,
    samples: AtomicU64,
    ok: AtomicU64,
    err: AtomicU64,
    servfail: AtomicU64,
    hedges_won: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct UpstreamSnapshot {
    pub name: String,
    pub proto: &'static str,
    pub state: &'static str,
    pub srtt_ms: Option<f64>,
    pub last_rtt_ms: Option<f64>,
    pub ok: u64,
    pub err: u64,
    pub servfail: u64,
    pub hedges_won: u64,
}

impl Default for UpstreamStats {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamStats {
    pub fn new() -> Self {
        Self {
            ewma_packed: AtomicU64::new(0),
            last_rtt_us: AtomicU64::new(0),
            samples: AtomicU64::new(0),
            ok: AtomicU64::new(0),
            err: AtomicU64::new(0),
            servfail: AtomicU64::new(0),
            hedges_won: AtomicU64::new(0),
        }
    }

    #[inline]
    fn unpack_ewma(&self) -> (u64, u64) {
        let packed = self.ewma_packed.load(Ordering::Relaxed);
        (packed & 0xffff_ffff, packed >> 32)
    }

    #[inline]
    fn pack_ewma(srtt: u64, rttvar: u64) -> u64 {
        let s = srtt.min(u64::from(u32::MAX));
        let v = rttvar.min(u64::from(u32::MAX));
        s | (v << 32)
    }

    /// Record a successful non-SERVFAIL answer; update EWMA only when a pure
    /// post-handshake `rtt` sample was captured.
    #[inline]
    pub fn record_ok(&self, rtt: Option<Duration>) {
        self.ok.fetch_add(1, Ordering::Relaxed);
        let Some(rtt) = rtt else {
            return;
        };
        let rtt_us = (rtt.as_micros() as u64).clamp(1, 60_000_000);
        self.last_rtt_us.store(rtt_us, Ordering::Relaxed);
        let prev_samples = self.samples.fetch_add(1, Ordering::Relaxed);
        if prev_samples == 0 {
            self.ewma_packed
                .store(Self::pack_ewma(rtt_us, rtt_us / 2), Ordering::Relaxed);
            return;
        }
        let (srtt, rttvar) = self.unpack_ewma();
        let diff = srtt.abs_diff(rtt_us);
        // rttvar' = 3/4 * rttvar + 1/4 * |srtt - rtt|
        let next_var = (rttvar * 3 + diff) / 4;
        // srtt' = 7/8 * srtt + 1/8 * rtt
        let next_srtt = ((srtt * 7 + rtt_us) / 8).max(1);
        self.ewma_packed
            .store(Self::pack_ewma(next_srtt, next_var), Ordering::Relaxed);
    }

    pub fn record_servfail(&self) {
        self.servfail.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_err(&self) {
        self.err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_hedge_win(&self) {
        self.hedges_won.fetch_add(1, Ordering::Relaxed);
    }

    /// Clear learned latency after a route change so the new network's RTT is
    /// measured fresh.
    pub fn reset_network(&self) {
        self.samples.store(0, Ordering::Relaxed);
        self.ewma_packed.store(0, Ordering::Relaxed);
    }

    /// Adaptive hedge delay for a **warm** connection: conservative `max_delay`
    /// until `WARM_SAMPLES` answers have been observed, then
    /// `clamp(max(2*srtt, srtt + 4*rttvar), 50ms, max_delay)`.
    pub fn adaptive_hedge_delay(&self, max_delay: Duration) -> Duration {
        if self.samples.load(Ordering::Relaxed) < WARM_SAMPLES {
            return max_delay;
        }
        let (srtt, rttvar) = self.unpack_ewma();
        let est_us = (srtt.saturating_mul(2)).max(srtt.saturating_add(rttvar.saturating_mul(4)));
        let floor = MIN_ADAPTIVE_HEDGE.min(max_delay);
        Duration::from_micros(est_us).clamp(floor, max_delay)
    }

    pub fn snapshot(
        &self,
        name: &str,
        proto: &'static str,
        state: &'static str,
    ) -> UpstreamSnapshot {
        let samples = self.samples.load(Ordering::Relaxed);
        let last = self.last_rtt_us.load(Ordering::Relaxed);
        UpstreamSnapshot {
            name: name.to_owned(),
            proto,
            state,
            srtt_ms: (samples > 0).then(|| self.unpack_ewma().0 as f64 / 1000.0),
            last_rtt_ms: (last > 0).then_some(last as f64 / 1000.0),
            ok: self.ok.load(Ordering::Relaxed),
            err: self.err.load(Ordering::Relaxed),
            servfail: self.servfail.load(Ordering::Relaxed),
            hedges_won: self.hedges_won.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_hedge_uses_cold_default_then_tracks_ewma() {
        let stats = UpstreamStats::new();
        let default = Duration::from_millis(300);
        for _ in 0..3 {
            assert_eq!(stats.adaptive_hedge_delay(default), default);
            stats.record_ok(Some(Duration::from_millis(10)));
        }
        assert_eq!(stats.adaptive_hedge_delay(default), default);
        stats.record_ok(Some(Duration::from_millis(10)));
        assert_eq!(
            stats.adaptive_hedge_delay(default),
            Duration::from_millis(50)
        );

        let slow = UpstreamStats::new();
        for _ in 0..10 {
            slow.record_ok(Some(Duration::from_millis(120)));
        }
        let d = slow.adaptive_hedge_delay(default);
        assert!(d >= Duration::from_millis(200) && d <= default, "got {d:?}");
    }

    #[test]
    fn missing_rtt_counts_ok_without_polluting_ewma_samples() {
        let stats = UpstreamStats::new();
        for _ in 0..5 {
            stats.record_ok(None);
        }
        let snap = stats.snapshot("u", "doq", "warm");
        assert_eq!(snap.ok, 5);
        assert!(snap.srtt_ms.is_none());
        assert_eq!(
            stats.adaptive_hedge_delay(Duration::from_millis(300)),
            Duration::from_millis(300)
        );
    }
}
