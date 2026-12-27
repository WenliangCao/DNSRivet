//! Resolve the names exposed by networksetup in the current SystemConfiguration set.

use super::{SCUTIL, list_service_output, parse_all_services, parse_services, stdout};
use objc2_core_foundation::{CFRetained, CFString};
use objc2_system_configuration::{SCNetworkService, SCNetworkSet, SCPreferences};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Service {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Service {
    pub fn matches(&self, other: &Service) -> bool {
        match (&self.id, &other.id) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.name == other.name,
            _ => false,
        }
    }
}

impl From<&str> for Service {
    fn from(name: &str) -> Self {
        Self {
            name: name.into(),
            id: None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Network {
    pub location: String,
    /// Services exposed by `networksetup` and safe to configure by name.
    pub services: Vec<Service>,
    /// All IDs in this location, including services omitted by `networksetup`.
    pub service_ids: HashSet<String>,
    pub enabled: Vec<String>,
}

fn preferences(file: Option<&str>) -> Result<(CFRetained<SCPreferences>, String), String> {
    let file = file.map(CFString::from_str);
    let prefs = SCPreferences::new(None, &CFString::from_str("DNSRivet"), file.as_deref())
        .ok_or("cannot open network preferences")?;
    let id = SCNetworkSet::current(&prefs)
        .and_then(|set| set.set_id())
        .map(|id| id.to_string())
        .filter(|id| valid_id(id))
        .ok_or("cannot identify the current network location")?;
    Ok((prefs, id))
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

// The safe bindings return an untyped CFArray for SCNetworkSetCopyServices.
// Enumerate just the keys with scutil, then resolve every member in one
// preferences session. The plist's UserDefinedName can differ from the name
// returned by SCNetworkServiceGetName (including localized default names).
fn member_ids(file: Option<&str>, path: &str, count: usize) -> Result<HashSet<String>, String> {
    let mut child = Command::new(SCUTIL)
        .arg("--prefs")
        .args(file)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("list network service IDs: {e}"))?;
    let sent = writeln!(
        child.stdin.take().expect("piped stdin"),
        "list {path}\nquit"
    );
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    sent.map_err(|e| e.to_string())?;
    let text = stdout(&output, "list network service IDs")?;
    parse_ids(&text, path, count)
}

fn parse_ids(text: &str, path: &str, count: usize) -> Result<HashSet<String>, String> {
    let prefix = format!("{path}/");
    let mut seen = HashSet::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let id = line
            .split_once(" = ")
            .and_then(|(_, key)| key.strip_prefix(&prefix))
            .filter(|id| valid_id(id))
            .ok_or("invalid network service path")?;
        if !seen.insert(id.to_owned()) {
            return Err("duplicate network service ID".into());
        }
    }
    if count == 0 || count != seen.len() {
        return Err("incomplete network service inventory".into());
    }
    Ok(seen)
}

fn member(prefs: &SCPreferences, location: &str, id: &str) -> Result<(Service, bool), String> {
    let path = CFString::from_str(&format!("/Sets/{location}/Network/Service/{id}"));
    let link = prefs
        .path_get_link(&path)
        .ok_or("network service left the current location")?;
    if link.to_string() != format!("/NetworkServices/{id}") {
        return Err("network service link changed".into());
    }
    let service = SCNetworkService::copy(prefs, &CFString::from_str(id))
        .ok_or("cannot read network service")?;
    let name = service
        .name()
        .ok_or("network service has no name")?
        .to_string();
    Ok((
        Service {
            name,
            id: Some(id.to_owned()),
        },
        service.enabled(),
    ))
}

pub(super) fn location_id() -> Result<String, String> {
    #[cfg(test)]
    if let Some(network) = super::sim::network() {
        return network.map(|network| network.location);
    }
    preferences(None).map(|(_, id)| id)
}

pub(super) fn verify_at(
    file: Option<&str>,
    location: &str,
    service: &Service,
) -> Result<(), String> {
    #[cfg(test)]
    if let Some(network) = super::sim::network() {
        let network = network?;
        return (network.location == location && network.services.contains(service))
            .then_some(())
            .ok_or_else(|| "network changed during DNS update".into());
    }
    let (prefs, current) = preferences(file)?;
    if current != location {
        return Err("network location changed during DNS update".into());
    }
    let id = service.id.as_deref().ok_or("missing network service ID")?;
    if member(&prefs, location, id)?.0 != *service {
        return Err(format!(
            "network service {:?} changed during DNS update",
            service.name
        ));
    }
    Ok(())
}

pub(super) fn current() -> Result<Network, String> {
    #[cfg(test)]
    if let Some(network) = super::sim::network() {
        return network;
    }
    current_from(None, list_service_output)
}

// Tests can point both readers at the same private plist. networksetup only
// supports the live configuration, so its service list is supplied separately.
pub(super) fn current_from(
    file: Option<&str>,
    list: impl FnOnce() -> Result<String, String>,
) -> Result<Network, String> {
    let (prefs, location) = preferences(file)?;
    let path = format!("/Sets/{location}/Network/Service");
    let count = prefs
        .path_get_value(&CFString::from_str(&path))
        .ok_or("cannot enumerate network services")?
        .len();
    let service_ids = member_ids(file, &path, count)?;
    let mut members = Vec::with_capacity(service_ids.len());
    for id in &service_ids {
        members.push(member(&prefs, &location, id)?);
    }
    let text = list()?;
    Ok(Network {
        location,
        services: visible(&text, &members)?,
        service_ids,
        enabled: parse_services(&text),
    })
}

fn visible(text: &str, members: &[(Service, bool)]) -> Result<Vec<Service>, String> {
    let enabled = parse_services(text);
    let mut seen = HashSet::new();
    let mut services = Vec::new();
    for name in parse_all_services(text) {
        let mut candidates = members.iter().filter(|(s, _)| s.name == name);
        let (service, active) = candidates
            .next()
            .ok_or_else(|| format!("cannot identify network service {name:?}"))?;
        if candidates.next().is_some()
            || !seen.insert(&service.id)
            || *active != enabled.contains(&name)
        {
            return Err(format!("ambiguous or changed network service {name:?}"));
        }
        services.push(service.clone());
    }
    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_paths_must_cover_the_set_once_and_only_the_set() {
        let path = "/Sets/Home/Network/Service";
        let wifi = format!("  path [0] = {path}/wifi-id\n");
        assert_eq!(
            parse_ids(&wifi, path, 1).unwrap(),
            HashSet::from(["wifi-id".into()])
        );
        assert!(parse_ids(&wifi, path, 2).is_err());
        assert!(parse_ids(&wifi.repeat(2), path, 2).is_err());
        assert!(parse_ids(&wifi.replace("Home", "Work"), path, 1).is_err());
        assert!(parse_ids(&wifi.replace("wifi-id", "wifi-id/DNS"), path, 1).is_err());
        assert!(parse_ids("", path, 0).is_err());
    }

    #[test]
    fn visible_services_require_one_matching_id_and_enabled_state() {
        let entry = |name: &str, id: &str, active| {
            (
                Service {
                    name: name.into(),
                    id: Some(id.into()),
                },
                active,
            )
        };
        let mut members = vec![
            entry("Internal", "a", true),
            entry("LAN", "b", false),
            entry("Wi-Fi", "c", true),
        ];
        let text = "header\nWi-Fi\n*LAN\n";
        assert_eq!(
            visible(text, &members).unwrap(),
            [members[2].0.clone(), members[1].0.clone()]
        );
        for bad in [
            "header\nWi-Fi\nLAN",
            "header\nWi-Fi\nWi-Fi",
            "header\nUnknown",
        ] {
            assert!(visible(bad, &members).is_err());
        }
        members.push(entry("LAN", "d", false));
        assert!(visible(text, &members).is_err());
    }

    #[test]
    #[ignore = "read-only check against this Mac's network preferences"]
    fn live_service_identities() {
        let network = current().unwrap();
        assert!(!network.services.is_empty());
        assert_eq!(network, current().unwrap());
        println!("location\t{}", network.location);
        for service in network.services {
            verify_at(None, &network.location, &service).unwrap();
            println!(
                "service\t{}\t{}\t{}",
                service.id.unwrap(),
                network.enabled.contains(&service.name),
                service.name
            );
        }
    }
}
