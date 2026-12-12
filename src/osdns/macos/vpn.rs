//! Read per-domain tunnel resolvers without adding them to global fallback.

use super::{
    NAT64_NAME, SCUTIL, ScopedRoute, filter_fallback_servers, parse_dns_socket, run, stdout,
};
use crate::{config::valid_dns_name, wire::suffix_order};
use nix::net::if_::{if_nameindex, if_nametoindex};
use std::net::SocketAddr;
use std::num::NonZeroU32;

fn tunnel(name: &str) -> bool {
    ["utun", "ipsec", "ppp", "tun", "tap", "wg"]
        .iter()
        .any(|prefix| {
            name.strip_prefix(prefix)
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Detect VPN link creation/removal even when the default route stays on Wi-Fi.
pub fn tunnel_indices() -> Option<Vec<u32>> {
    let interfaces = if_nameindex().ok()?;
    Some(
        interfaces
            .iter()
            .filter(|i| i.name().to_str().is_ok_and(tunnel))
            .map(|i| i.index())
            .collect(),
    )
}

pub fn vpn_routes(listeners: &[SocketAddr], known: &[String]) -> Result<Vec<ScopedRoute>, String> {
    let text = stdout(&run(SCUTIL, &["--dns"])?, "read VPN DNS")?;
    parse(&text, listeners, known, |name| if_nametoindex(name).ok())
}

fn parse(
    text: &str,
    listeners: &[SocketAddr],
    known: &[String],
    index_of: impl Fn(&str) -> Option<u32>,
) -> Result<Vec<ScopedRoute>, String> {
    // "No DNS configuration available" during a transition is not evidence
    // that a VPN withdrew its private suffixes.
    if !text
        .lines()
        .any(|line| line.trim_end() == "DNS configuration")
        || !text.lines().any(|line| line.starts_with("resolver #"))
    {
        return Err("unavailable VPN DNS snapshot".into());
    }
    let denied: Vec<_> = listeners.iter().map(SocketAddr::ip).collect();
    let mut routes = Vec::new();
    let mut suspended = Vec::new();
    for section in text.split("DNS configuration").skip(1) {
        let scoped = section.starts_with(" (for scoped queries)");
        if !scoped && section.starts_with(" (") {
            continue;
        }
        for block in section.split("resolver #").skip(1) {
            if !block.contains(':') {
                return Err("incomplete VPN DNS snapshot".into());
            }
            let mut domain = None;
            let mut search = Vec::new();
            let mut interface = None;
            let mut servers = Vec::new();
            let mut port = Some(53);
            let mut mdns = false;
            for (key, value) in block.lines().filter_map(|line| line.split_once(':')) {
                let value = value.trim();
                match key.trim() {
                    "domain" => domain = Some(value),
                    "options" => mdns |= value.split_whitespace().any(|v| v == "mdns"),
                    "port" => port = value.parse::<u16>().ok().filter(|p| *p != 0),
                    "if_index" => {
                        if let Some((index, name)) = value.split_once(" (")
                            && let Some(name) = name.strip_suffix(')')
                            && let Ok(index) = index.parse::<NonZeroU32>()
                            && index_of(name) == Some(index.get())
                        {
                            interface = Some((index, name));
                        }
                    }
                    key if key.starts_with("search domain[") && scoped => search.push(value),
                    key if key.starts_with("nameserver[") => {
                        if let Ok(server) = parse_dns_socket(value) {
                            servers.push(server);
                        }
                    }
                    _ => {}
                }
            }
            // Wi-Fi can advertise the same suffix after VPN disconnect.
            // Skip only this verified non-tunnel block, leaving any other
            // resolver for the suffix to establish or suspend the route.
            if mdns || interface.is_some_and(|(_, name)| !tunnel(name)) {
                continue;
            }
            // Only a scoped tunnel without a domain can use search suffixes.
            if let Some(domain) = domain {
                search.clear();
                search.push(domain);
            }
            let (Some((index, _)), Some(port)) = (interface, port) else {
                // A still-advertised suffix with an unverifiable link is not
                // a withdrawal. Never adopt a new suffix from this block.
                for suffix in search {
                    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
                    if known.contains(&suffix) {
                        suspended.push(ScopedRoute {
                            suffix,
                            interface: None,
                            servers: Vec::new(),
                        });
                    }
                }
                continue;
            };
            let mut servers = filter_fallback_servers(servers, &denied);
            servers.retain_mut(|addr| {
                addr.set_port(port);
                if let SocketAddr::V6(v6) = addr {
                    if v6.scope_id() != 0 && v6.scope_id() != index.get() {
                        return false;
                    }
                    if v6.ip().is_unicast_link_local() {
                        v6.set_scope_id(index.get());
                    }
                }
                true
            });
            for suffix in search {
                let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
                if !valid_dns_name(&suffix) || suffix == NAT64_NAME {
                    continue;
                }
                routes.push(ScopedRoute {
                    suffix,
                    interface: Some(index),
                    servers: servers.clone(),
                });
            }
        }
    }
    // Verified duplicates always take priority over unverified ones.
    routes.extend(suspended);
    // Stable ordering gives the first supplemental resolver priority over
    // a duplicate in the scoped section, including across different tunnels.
    routes.sort_by(|a, b| suffix_order(a.suffix.as_bytes(), b.suffix.as_bytes()));
    routes.dedup_by(|a, b| a.suffix == b.suffix);
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguish_unavailable_snapshot_from_a_valid_snapshot_without_tunnels() {
        for text in [
            "",
            "No DNS configuration available\n",
            "DNS configuration\n",
            "DNS configuration\nresolver #1\n",
        ] {
            assert!(parse(text, &[], &[], |_| None).is_err());
        }
        let public_only = "DNS configuration\nresolver #1\n nameserver[0] : 192.0.2.1\n";
        assert!(parse(public_only, &[], &[], |_| None).unwrap().is_empty());
    }

    #[test]
    fn refresh_suspends_known_suffix_until_the_tunnel_is_verified_or_withdrawn() {
        let snapshot = "DNS configuration\nresolver #1\n domain : CORP.test.\n nameserver[0] : 192.0.2.53\n if_index : 4 (utun2)\n";
        let known = ["corp.test".to_owned()];
        assert!(parse(snapshot, &[], &[], |_| None).unwrap().is_empty());
        for index in [Some(9), None] {
            let routes = parse(snapshot, &[], &known, |_| index).unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].suffix, "corp.test");
            assert!(routes[0].interface.is_none() && routes[0].servers.is_empty());
        }
        let restored = parse(snapshot, &[], &known, |_| Some(4)).unwrap();
        assert_eq!(restored[0].interface, NonZeroU32::new(4));
        assert_eq!(restored[0].servers.len(), 1);
        let withdrawn = "DNS configuration\nresolver #1\n nameserver[0] : 192.0.2.1\n";
        assert!(parse(withdrawn, &[], &known, |_| None).unwrap().is_empty());
    }

    const WIFI: &str = "DNS configuration
resolver #1
 nameserver[0] : 192.0.2.1
DNS configuration (for scoped queries)
resolver #1
 search domain[0] : CORP.test.
 nameserver[0] : 192.0.2.1
 if_index : 6 (en0)
";

    #[test]
    fn verified_wifi_search_suffix_does_not_keep_a_withdrawn_vpn_route() {
        let known = ["corp.test".to_owned()];
        let wifi = |name: &str| (name == "en0").then_some(6);
        let fresh = parse(WIFI, &[], &[], wifi).unwrap();
        assert!(fresh.is_empty());
        let refreshed = parse(WIFI, &[], &known, wifi).unwrap();
        assert_eq!(refreshed, fresh);
        let next: Vec<_> = refreshed.into_iter().map(|r| r.suffix).collect();
        assert_eq!(parse(WIFI, &[], &next, wifi).unwrap(), fresh);
    }

    #[test]
    fn wifi_cannot_clear_an_unverified_route_for_the_same_suffix() {
        let known = ["corp.test".to_owned()];
        let mixed = format!(
            "{WIFI}resolver #2\n domain : corp.test\n nameserver[0] : 192.0.2.53\n if_index : 4 (utun2)\n"
        );
        for (snapshot, wifi_index) in [(WIFI, None), (WIFI, Some(7)), (mixed.as_str(), Some(6))] {
            let routes = parse(snapshot, &[], &known, |name| {
                if name == "en0" { wifi_index } else { None }
            })
            .unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].suffix, "corp.test");
            assert!(routes[0].interface.is_none() && routes[0].servers.is_empty());
        }
        let active = parse(&mixed, &[], &known, |name| match name {
            "en0" => Some(6),
            "utun2" => Some(4),
            _ => None,
        })
        .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].interface, NonZeroU32::new(4));
        assert_eq!(active[0].servers[0].to_string(), "192.0.2.53:53");
    }

    #[test]
    fn restrict_routes_to_live_tunnels_and_preserve_scope_order_and_port() {
        let snapshot = r#"DNS configuration
resolver #1
 search domain[0] : home.arpa
 nameserver[0] : 192.0.2.1
 if_index : 1 (en0)
resolver #2
 domain : Corp.Example.
 nameserver[0] : 10.0.0.1
 nameserver[1] : fe80::1
 nameserver[2] : 127.0.0.1
 nameserver[3] : 192.0.2.53
 port : 5353
 if_index : 4 (utun2)
resolver #3
 domain : .
 nameserver[0] : 10.0.0.2
 if_index : 4 (utun2)
resolver #4
 domain : wrong.example
 nameserver[0] : 10.0.0.3
 if_index : 8 (utun2)
resolver #5
 domain : local
 options : mdns
 if_index : 4 (utun2)
DNS configuration (for scoped queries)
resolver #1
 search domain[0] : corp.example
 search domain[1] : child.corp.example
 nameserver[0] : 10.0.0.4
 if_index : 5 (ppp0)
resolver #2
 search domain[0] : lan
 nameserver[0] : 192.0.2.1
 if_index : 1 (en0)
DNS configuration (for service-specific queries)
resolver #1
 domain : other.example
 nameserver[0] : 10.0.0.4
 if_index : 5 (ppp0)
"#;
        let routes = parse(
            snapshot,
            &["192.0.2.53:53".parse().unwrap()],
            &[],
            |name| match name {
                "utun2" => Some(4),
                "ppp0" => Some(5),
                _ => Some(1),
            },
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].suffix, "child.corp.example");
        assert_eq!(routes[0].servers[0].to_string(), "10.0.0.4:53");
        assert_eq!(routes[1].suffix, "corp.example");
        assert_eq!(
            routes[1].servers,
            [
                "10.0.0.1:5353".parse::<SocketAddr>().unwrap(),
                "[fe80::1%4]:5353".parse().unwrap()
            ]
        );
        assert!(parse(snapshot, &[], &[], |_| None).unwrap().is_empty());
    }
}
