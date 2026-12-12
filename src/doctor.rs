//! Read-only macOS checks and independent, time-bounded upstream probes.

use crate::config::{Config, SplitRule, SplitTarget};
use crate::osdns::{self, ScopedRoute, TakeoverState};
use crate::proxy::Route;
use crate::upstream::{Manager, is_self_address};
use crate::{config, service, wire};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// Match the service readiness probe. Never send a user's private name.
const PROBE: &[u8] =
    b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
// Even timeout=0 must not hang diagnosis on a silent resolver.
const PROBE_LIMIT: Duration = Duration::from_secs(5);

pub fn run(path: Option<PathBuf>) -> Result<String, String> {
    let path = path.unwrap_or_else(|| PathBuf::from(service::CONFIG_PATH));
    let state = osdns::takeover_state();
    let loaded = service::is_loaded()?;
    let route = Route::current();
    let takeover = service::takeover_status();
    let managed = state == TakeoverState::Active;
    let mut failed = takeover.is_err() || (managed && !loaded);
    let mut lines = vec![
        format!("launchd: {}", if loaded { "loaded" } else { "not loaded" }),
        takeover.unwrap_or_else(|message| message),
        format!(
            "IPv4 route: {}, IPv6 route: {}",
            available(route.v4.is_some()),
            available(route.v6.is_some())
        ),
    ];
    let loaded_config = match config::load(&path) {
        Ok(loaded) => loaded,
        Err(err) => {
            lines.push(format!("config: {}: {err}", path.display()));
            lines.push("use --config PATH for a readable configuration".into());
            return Err(format!("cannot run upstream probes\n{}", lines.join("\n")));
        }
    };
    let config = loaded_config.config;
    lines.push(format!(
        "config: valid, {} listener(s), {} upstream(s)",
        config.listeners.len(),
        config.upstreams.len()
    ));
    lines.extend(loaded_config.warnings);
    match osdns::fallback_servers(&config.listeners, managed, route.source()) {
        Ok(fallback) => {
            let origin = if fallback.saved { "saved" } else { "live" };
            lines.push(format!(
                "system fallback: {} eligible server(s) ({origin})",
                fallback.servers.len()
            ));
            if fallback.servers.is_empty()
                && config
                    .split_dns
                    .iter()
                    .any(|rule| rule.target == SplitTarget::System)
            {
                lines.push("warning: system split rules have no usable resolver".into());
            }
        }
        Err(err) => lines.push(format!("system fallback: unavailable ({err})")),
    }
    match osdns::current_loopback_dns() {
        Ok(addrs) => {
            let overlap = addrs
                .iter()
                .any(|addr| is_self_address(*addr, &config.listeners));
            lines.push(match (overlap, managed) {
                (true, false) => {
                    "loop check: system DNS overlaps a listener without active takeover".into()
                }
                (true, true) => "loop check: takeover loopback excluded from fallback".into(),
                _ => "loop check: no listener overlap in system DNS".into(),
            });
        }
        Err(err) => lines.push(format!("loop check: unavailable ({err})")),
    }
    match osdns::vpn_routes(&config.listeners) {
        Ok(routes) => lines.push(vpn_report(
            &config.split_dns,
            &routes,
            config.service.vpn_split_dns,
        )),
        Err(err) => lines.push(format!("VPN: unavailable ({err})")),
    }
    let nat64 = if config.service.nat64_discovery {
        match crate::proxy::scoped_routes(&config) {
            Ok(routes) => match routes.iter().find(|r| r.suffix == osdns::NAT64_NAME) {
                Some(route) if route.servers.is_empty() => "link DNS unavailable",
                Some(_) => "link DNS available",
                None => "inactive on this route",
            },
            Err(_) => "discovery unavailable",
        }
    } else {
        "disabled"
    };
    lines.push(format!("NAT64 discovery: {nat64}"));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    failed |= runtime.block_on(probe(config, &mut lines))?;
    let report = lines.join("\n");
    if failed {
        Err(format!("diagnostic checks failed\n{report}"))
    } else {
        Ok(report)
    }
}

fn available(present: bool) -> &'static str {
    if present { "available" } else { "unavailable" }
}

fn vpn_report(rules: &[SplitRule], routes: &[ScopedRoute], enabled: bool) -> String {
    let overlaps = routes
        .iter()
        .filter(|route| {
            wire::match_suffix(route.suffix.as_bytes(), rules).is_some()
                || rules.iter().any(|rule| {
                    wire::match_suffix(rule.suffix.as_bytes(), std::slice::from_ref(*route))
                        .is_some()
                })
        })
        .count();
    let unusable = routes
        .iter()
        .filter(|route| route.servers.is_empty())
        .count();
    let mode = if enabled { "enabled" } else { "disabled" };
    format!(
        "VPN: auto routing {mode}, {} suffix(es), {overlaps} overlap manual rules, {unusable} without usable DNS",
        routes.len()
    )
}

async fn probe(config: Config, lines: &mut Vec<String>) -> Result<bool, String> {
    let protocols: Vec<_> = config.upstreams.iter().map(|up| up.proto).collect();
    let manager = Manager::new(config.upstreams, &config.listeners, Vec::new())?;
    let mut failed = false;
    for (index, (key, proto)) in config.upstream_keys.iter().zip(protocols).enumerate() {
        let start = Instant::now();
        let request = manager.forward_split(PROBE, true, SplitTarget::Upstream(index));
        let result = match tokio::time::timeout(PROBE_LIMIT, request).await {
            Err(_) => "timeout",
            Ok(None) => "no valid response (check transport, bootstrap and self-loops)",
            Ok(Some(answer)) => match answer.bytes[3] & 15 {
                0 if answer.bytes[6..8] != [0, 0] => "ok",
                0 => "no answer records",
                2 => "SERVFAIL",
                3 => "NXDOMAIN",
                5 => "REFUSED",
                _ => "DNS error",
            },
        };
        failed |= result != "ok";
        lines.push(format!(
            "{key} ({}): {result} in {} ms",
            proto.as_str(),
            start.elapsed().as_millis()
        ));
    }
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[test]
    fn vpn_overlap_counts_parents_and_children_but_not_partial_labels() {
        let rules = [SplitRule {
            suffix: "corp.test".into(),
            target: SplitTarget::System,
        }];
        let routes = ["test", "internal.corp.test", "notcorp.test"].map(|s| ScopedRoute {
            suffix: s.to_string(),
            interface: None,
            servers: Vec::new(),
        });
        assert!(vpn_report(&rules, &routes, true).contains("2 overlap"));
    }

    #[tokio::test]
    async fn doctor_reports_each_upstream_without_failover_or_display_names() {
        let good = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = config::load_text(&format!(
            "[upstream.2]\nname='private-id'\nendpoint='{}'\n[upstream.5]\nendpoint='{}'",
            bad.local_addr().unwrap(),
            good.local_addr().unwrap()
        ))
        .unwrap()
        .config;
        for (socket, ok) in [(good, true), (bad, false)] {
            tokio::spawn(async move {
                let mut buf = [0; 512];
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                if ok {
                    reply[7] = 1;
                    reply
                        .extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 192, 0, 2, 1]);
                } else {
                    reply[3] = 2;
                }
                socket.send_to(&reply, peer).await.unwrap();
            });
        }
        let mut lines = Vec::new();
        assert!(probe(config, &mut lines).await.unwrap());
        assert!(lines[0].starts_with("upstream.2 (legacy): SERVFAIL"));
        assert!(lines[1].starts_with("upstream.5 (legacy): ok"));
        assert!(!lines.join("").contains("private-id"));
    }
}
