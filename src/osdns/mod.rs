#[cfg(target_os = "macos")]
pub(crate) mod lock;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{
    BACKUP_PATH, Fallback, NAT64_NAME, ScopedRoute, TakeoverState, TickOutcome, backup_exists,
    current_loopback_dns, fallback_servers, flush_caches, nat64_route, release,
    release_on_startup_failure, route_fallback, take_over, takeover_intact, takeover_state,
    tunnel_indices, vpn_routes, watchdog_stamp, watchdog_tick,
};

#[cfg(not(target_os = "macos"))]
compile_error!("DNSRivet currently supports macOS only");
