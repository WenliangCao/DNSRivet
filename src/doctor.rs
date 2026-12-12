//! Read-only macOS checks and independent, time-bounded upstream probes.

use crate::config::{Config, SplitRule, SplitTarget};
use crate::osdns::{self, ScopedRoute, TakeoverState};
use crate::proxy::Route;
use crate::upstream::{Manager, is_self_address};
use crate::{config, service, wire};
use hickory_net::proto::op::{Message, ResponseCode};
use hickory_net::proto::rr::{DNSClass, RData};
use std::collections::HashMap;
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
    match osdns::vpn_routes(&config.listeners, &[]) {
        Ok(routes) => lines.push(vpn_report(
            &config.split_dns,
            &routes,
            config.service.vpn_split_dns,
        )),
        Err(err) => lines.push(format!("VPN: unavailable ({err})")),
    }
    let nat64 = nat64_report(
        config.service.nat64_discovery,
        config
            .service
            .nat64_discovery
            .then(|| crate::proxy::nat64_route(route, &config.listeners))
            .flatten()
            .as_ref(),
    );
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

fn nat64_report(enabled: bool, route: Option<&ScopedRoute>) -> &'static str {
    if !enabled {
        return "disabled";
    }
    match route {
        Some(route) if route.servers.is_empty() => "link DNS unavailable",
        Some(_) => "link DNS available",
        None => "inactive on this route",
    }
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

/// The transport has already matched the question against PROBE. Only a
/// terminal IN/A reachable from that name counts, regardless of record order.
fn probe_result(bytes: &[u8]) -> &'static str {
    let Ok(message) = Message::from_vec(bytes) else {
        return "malformed response";
    };
    match message.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::ServFail => return "SERVFAIL",
        ResponseCode::NXDomain => return "NXDOMAIN",
        ResponseCode::Refused => return "REFUSED",
        _ => return "DNS error",
    }
    let [question] = message.queries.as_slice() else {
        return "missing question";
    };
    if crate::upstream::legacy::is_truncated(bytes) {
        return "truncated response";
    }
    let mut answers = HashMap::new();
    for record in &message.answers {
        if record.dns_class == DNSClass::IN && matches!(record.data, RData::A(_) | RData::CNAME(_))
        {
            answers.insert(&record.name, &record.data);
        }
    }
    let mut owner = question.name();
    // Removing each hop bounds the walk even for a CNAME cycle.
    while let Some(data) = answers.remove(owner) {
        match data {
            RData::A(_) => return "ok",
            RData::CNAME(alias) => owner = &alias.0,
            _ => break,
        }
    }
    "no terminal A answer"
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
            Ok(Some(answer)) => probe_result(&answer.bytes),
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
    fn nat64_report_reflects_flag_and_link_state_independently_of_vpn() {
        let with_dns = ScopedRoute {
            suffix: osdns::NAT64_NAME.into(),
            interface: None,
            servers: vec!["[2001:db8::53]:53".parse().unwrap()],
        };
        let without_dns = ScopedRoute {
            suffix: osdns::NAT64_NAME.into(),
            interface: None,
            servers: Vec::new(),
        };
        assert_eq!(nat64_report(false, Some(&with_dns)), "disabled");
        assert_eq!(nat64_report(true, None), "inactive on this route");
        assert_eq!(
            nat64_report(true, Some(&without_dns)),
            "link DNS unavailable"
        );
        assert_eq!(nat64_report(true, Some(&with_dns)), "link DNS available");
        assert!(
            crate::proxy::nat64_route(
                Route {
                    v4: Some("192.0.2.1".parse().unwrap()),
                    v6: Some("2001:db8::1".parse().unwrap()),
                },
                &[],
            )
            .is_none()
        );
    }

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

    #[test]
    fn probe_follows_aliases_and_rejects_nodata_unrelated_addresses_and_loops() {
        use hickory_net::proto::op::MessageType;
        use hickory_net::proto::rr::{
            Name, Record,
            rdata::{A, CNAME},
        };
        let mut reply = Message::from_vec(PROBE).unwrap();
        reply.metadata.message_type = MessageType::Response;
        let name = reply.queries[0].name().clone();
        let mid = Name::from_ascii("alias.example.").unwrap();
        let end = Name::from_ascii("target.example.").unwrap();
        let alias = |from, to| Record::from_rdata(from, 30, RData::CNAME(CNAME(to)));
        let address =
            |owner| Record::from_rdata(owner, 30, RData::A(A("192.0.2.1".parse().unwrap())));
        reply.add_answer(alias(name.clone(), mid.clone()));
        let result = |m: &Message| probe_result(&m.to_vec().unwrap());
        assert_eq!(result(&reply), "no terminal A answer");
        reply.add_answer(address(end.clone()));
        assert_eq!(result(&reply), "no terminal A answer");
        let mut cycle = reply.clone();
        cycle.add_answer(alias(mid.clone(), name));
        assert_eq!(result(&cycle), "no terminal A answer");
        reply.add_answer(alias(mid, end));
        assert_eq!(result(&reply), "ok");
        reply.answers[1].dns_class = DNSClass::CH;
        assert_ne!(result(&reply), "ok");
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
