//! Transactional macOS DNS configuration through `networksetup`.

mod identity;
#[cfg(test)]
mod sim;
mod vpn;
use identity::{Network, Service};
pub use vpn::{tunnel_indices, vpn_routes};

use super::lock::FsLock;
use crate::atomic_file;
use nix::net::if_::if_nametoindex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const SCUTIL: &str = "/usr/sbin/scutil";
pub const BACKUP_PATH: &str = "/Library/Application Support/DNSRivet/dns-backup.toml";
/// Created only after a takeover applied to every service; its absence next
/// to a backup means the takeover state is not trustworthy.
pub const MARKER_PATH: &str = "/Library/Application Support/DNSRivet/takeover-active";
const LOCK_PATH: &str = "/Library/Application Support/DNSRivet/.lock";
const PREFERENCES_PATH: &str = "/Library/Preferences/SystemConfiguration/preferences.plist";

/// Where a support file lives. Tests that simulate a Mac use a private directory.
fn support_file(path: &str) -> PathBuf {
    #[cfg(test)]
    if let Some(path) = sim::path(path) {
        return path;
    }
    path.into()
}

/// DNS-only critical section shared with the daemon watchdog. Never hold
/// this while waiting for the daemon's reassertion during CLI restart.
fn lock() -> Result<FsLock, String> {
    FsLock::acquire(&support_file(LOCK_PATH))
}

pub fn marker_exists() -> bool {
    support_file(MARKER_PATH).is_file()
}

fn create_marker() -> Result<(), String> {
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(support_file(MARKER_PATH))
        .map(|_| ())
        .map_err(|e| format!("create takeover marker {MARKER_PATH}: {e}"))
}

fn remove_marker() -> Result<(), String> {
    match std::fs::remove_file(support_file(MARKER_PATH)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove takeover marker {MARKER_PATH}: {err}")),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TakeoverState {
    NotTakenOver,
    Active,
    /// Backup without marker: a takeover attempt did not complete.
    Indeterminate,
    /// Marker without backup: restore data is gone.
    Corrupted,
}

fn classify(backup: bool, marker: bool) -> TakeoverState {
    match (backup, marker) {
        (false, false) => TakeoverState::NotTakenOver,
        (true, true) => TakeoverState::Active,
        (true, false) => TakeoverState::Indeterminate,
        (false, true) => TakeoverState::Corrupted,
    }
}

pub fn takeover_state() -> TakeoverState {
    classify(backup_exists(), marker_exists())
}

#[derive(Debug, Deserialize, Serialize)]
struct Backup {
    version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    location_id: Option<String>,
    services: Vec<ServiceDns>,
    #[serde(default)]
    fallback_servers: Vec<String>,
    /// All addresses used since takeover. None means legacy history is unknown;
    /// watchdog ticks must not promote a partial observation to complete history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    takeover_servers: Option<Vec<IpAddr>>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ServiceDns {
    #[serde(flatten)]
    service: Service,
    servers: Vec<String>,
}

impl Backup {
    fn validate(&self) -> Result<(), String> {
        match self.version {
            1 | 2
                if self.location_id.is_none()
                    && self.services.iter().all(|s| s.service.id.is_none()) =>
            {
                return Ok(());
            }
            1 | 2 => return Err("unexpected service or location ID in legacy DNS backup".into()),
            3 => (),
            version => return Err(format!("unsupported DNS backup version {version}")),
        }
        if !self.location_id.as_deref().is_some_and(identity::valid_id)
            || self.services.is_empty()
            || self.takeover_servers.as_ref().is_none_or(Vec::is_empty)
        {
            return Err("incomplete version 3 DNS backup".into());
        }
        let mut ids = HashSet::new();
        for saved in &self.services {
            let id = saved
                .service
                .id
                .as_deref()
                .filter(|id| identity::valid_id(id))
                .ok_or("invalid or missing DNS backup service ID")?;
            if !ids.insert(id) {
                return Err("duplicate DNS backup service ID".into());
            }
        }
        Ok(())
    }

    fn original(&self, service: &Service) -> Option<&ServiceDns> {
        self.services.iter().find(|s| s.service.matches(service))
    }

    fn location_key(&self) -> Option<&str> {
        self.location_id.as_deref().or(self.location.as_deref())
    }

    fn check_location(&self) -> Result<(), String> {
        if self.location_id.is_some() {
            verify_location(self, &identity::location_id()?)
        } else {
            verify_location(self, &current_location()?)
        }
    }

    fn network(&self) -> Result<Network, String> {
        let network = if self.location_id.is_some() {
            identity::current()?
        } else {
            let text = list_service_output()?;
            Network {
                location: current_location()?,
                services: parse_all_services(&text)
                    .into_iter()
                    .map(|name| Service { name, id: None })
                    .collect(),
                service_ids: HashSet::new(),
                enabled: parse_services(&text),
            }
        };
        verify_location(self, &network.location)?;
        Ok(network)
    }

    // A global saved list may include DNS from any original service. A
    // missing source invalidates its provenance, even with a reused name.
    fn fallback_location(&self) -> Result<String, String> {
        if self.location_id.is_none() {
            return current_location();
        }
        let network = self.network()?;
        self.verify_fallback_sources(&network.services)?;
        Ok(network.location)
    }

    fn verify_fallback_sources(&self, services: &[Service]) -> Result<(), String> {
        if self
            .services
            .iter()
            .any(|s| !services.iter().any(|live| live.matches(&s.service)))
        {
            return Err("network services changed since DNS takeover".into());
        }
        Ok(())
    }

    // networksetup addresses services by name. Check a fresh preferences
    // session on both sides of each write to detect changes to that mapping.
    fn write_checked(
        &self,
        file: Option<&str>,
        target: &Service,
        write: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<(), String> {
        let verify = || match &self.location_id {
            Some(location) => identity::verify_at(file, location, target),
            None => self.check_location(),
        };
        verify()?;
        write(&target.name)?;
        verify()
    }
}

pub fn backup_exists() -> bool {
    support_file(BACKUP_PATH).is_file()
}

/// Save every enabled network service's explicit DNS settings, then point all
/// of them at the local proxy. On partial failure, already-modified services
/// are rolled back before returning. The takeover-active marker is created
/// last, only once every service was switched.
pub fn take_over(server: IpAddr) -> Result<(), String> {
    let server = server.to_canonical();
    let _lock = lock()?;
    if backup_exists() {
        return Err(format!(
            "DNS backup already exists at {BACKUP_PATH}; run `dnsrivet stop` before starting again"
        ));
    }

    let network = identity::current()?;
    let location = current_location()?;
    let mut fallback_servers = match effective_dns_servers() {
        Ok(servers) => servers,
        Err(err) => {
            eprintln!("warning: could not snapshot effective system DNS: {err}");
            Vec::new()
        }
    };
    let mut services = Vec::new();
    for service in network
        .services
        .iter()
        .filter(|s| network.enabled.contains(&s.name))
    {
        let name = &service.name;
        let servers = get_dns_servers(name)?;
        fallback_servers.extend(
            servers
                .iter()
                .filter_map(|value| parse_dns_socket(value).ok()),
        );
        // Snapshotting a service that already lists the takeover address
        // would write our own loopback into the restore backup: after a later
        // `stop`, the system would point at a proxy that no longer runs.
        // Whether the entry is a stale leftover or another local DNS tool,
        // proceeding is wrong.
        if servers.iter().any(|existing| {
            parse_dns_socket(existing).is_ok_and(|addr| addr.ip().to_canonical() == server)
        }) {
            return Err(format!(
                "network service {name:?} already lists {server} as a DNS server; \
                 refusing to take over. Clear it first (sudo networksetup \
                 -setdnsservers {name:?} Empty) or remove the other local DNS tool"
            ));
        }
        services.push(ServiceDns {
            service: service.clone(),
            servers,
        });
    }
    if services.is_empty() {
        return Err("networksetup returned no enabled network services".into());
    }

    let backup = Backup {
        version: 3,
        location: Some(location),
        location_id: Some(network.location.clone()),
        services,
        takeover_servers: Some(vec![server]),
        fallback_servers: filter_fallback_servers(fallback_servers, &[server])
            .into_iter()
            .map(serialize_dns_socket)
            .collect(),
    };
    if backup.fallback_servers.is_empty() {
        eprintln!(
            "warning: no usable pre-takeover system DNS server was found; upstream exhaustion will return SERVFAIL"
        );
    }
    if backup.network()? != network {
        return Err("network services changed while saving original DNS".into());
    }
    write_backup(&backup)?;
    let expected = [server.to_string()];
    let result = apply_takeover(
        &backup.services,
        |service| set_dns_servers(&backup, service, &expected),
        || {
            verify_takeover_writes(
                &expected,
                backup.services.iter().map(|s| s.service.name.as_str()),
                get_dns_servers,
            )?;
            if backup.network()? != network {
                return Err("network services changed during DNS takeover".into());
            }
            create_marker()
        },
        |attempted| restore_dns(Some(attempted)),
    );
    flush_caches();
    result
}

fn apply_takeover(
    services: &[ServiceDns],
    mut set: impl FnMut(&Service) -> Result<(), String>,
    commit: impl FnOnce() -> Result<(), String>,
    rollback: impl FnOnce(usize) -> Result<(), String>,
) -> Result<(), String> {
    let mut attempted = 0;
    let result = services
        .iter()
        .try_for_each(|service| {
            // A command can apply a setting and still report an error.
            attempted += 1;
            set(&service.service)
        })
        .and_then(|()| commit());
    result.map_err(|err| match rollback(attempted) {
        Ok(()) => format!("{err}; DNS takeover rollback completed"),
        Err(reason) => format!("{err}; DNS takeover rollback was incomplete: {reason}"),
    })
}

/// stop/uninstall entry point: handles all four takeover states under the
/// cross-process lock and refuses to proceed when stopping would strand the
/// machine on a dead loopback resolver.
pub fn release() -> Result<bool, String> {
    let _lock = lock()?;
    if !backup_exists() {
        if marker_exists() {
            if system_points_at_loopback()? {
                return Err(
                    "a takeover marker exists without a DNS backup, and the system still \
                     resolves through a loopback address; stopping now would cut off DNS. \
                     Restore DNS manually first (for each service: sudo networksetup \
                     -setdnsservers <service> Empty), then retry"
                        .into(),
                );
            }
            remove_marker()?;
        }
        return Ok(false);
    }
    read_backup()?.check_location()?;
    // Marker first: a crash between these steps leaves backup-without-marker,
    // which `stop` can still restore from.
    remove_marker()?;
    restore_dns(None)?;
    flush_caches();
    Ok(true)
}

/// Release DNS on startup failure unless a CLI lifecycle command holds `.lifecycle.lock`.
pub fn release_on_startup_failure() -> Result<bool, String> {
    release_on_startup_failure_at(Path::new(super::lock::LIFECYCLE_LOCK_PATH), release)
}

fn release_on_startup_failure_at(
    lock_path: &Path,
    release_fn: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    FsLock::try_acquire(lock_path)?.map_or(Ok(false), |_| release_fn())
}

fn system_points_at_loopback() -> Result<bool, String> {
    if !current_loopback_dns()?.is_empty() {
        return Ok(true);
    }
    // Disabled services can later be re-enabled; do not strand them either.
    for name in list_all_services()? {
        let loopback = get_dns_servers(&name)?.iter().any(|value| {
            parse_dns_socket(value).is_ok_and(|address| address.ip().to_canonical().is_loopback())
        });
        if loopback {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Rollback writes only the attempted prefix. Both rollback and stop verify
/// the entire persisted snapshot before discarding it under the DNS lock.
fn restore_dns(rollback_count: Option<usize>) -> Result<(), String> {
    restore_at(
        &support_file(BACKUP_PATH),
        rollback_count,
        |backup| restore_services(backup, backup.network()?),
        get_dns_servers,
        set_dns_servers,
        Backup::check_location,
    )
}

// A missing name alone cannot prove deletion. Check every inventory, including
// the final one before discarding the backup. Legacy backups have no IDs.
fn restore_services(backup: &Backup, network: Network) -> Result<Vec<Service>, String> {
    for saved in &backup.services {
        if let Some(id) = &saved.service.id
            && network.service_ids.contains(id)
            && !network.services.iter().any(|s| s.matches(&saved.service))
        {
            return Err(format!(
                "backed-up service {:?} still exists in SystemConfiguration but networksetup omitted it. \
                 DNS backup retained. Retry `dnsrivet stop` when the service is listed again",
                saved.service.name
            ));
        }
    }
    Ok(network.services)
}

fn same_dns_server(a: &str, b: &str) -> bool {
    a == b
        || matches!((parse_dns_socket(a), parse_dns_socket(b)), (Ok(a), Ok(b))
            if canonical_dns_socket(a) == canonical_dns_socket(b))
}

fn same_dns_servers(expected: &[String], actual: &[String]) -> bool {
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual)
            .all(|(a, b)| same_dns_server(a, b))
}

/// Restore by ID (legacy backups by name), then verify all visible services.
/// The injected networksetup operations keep tests away from production OS state.
fn restore_at(
    backup_path: &Path,
    rollback_count: Option<usize>,
    mut list: impl FnMut(&Backup) -> Result<Vec<Service>, String>,
    mut get: impl FnMut(&str) -> Result<Vec<String>, String>,
    mut set: impl FnMut(&Backup, &Service, &[String]) -> Result<(), String>,
    mut check_location: impl FnMut(&Backup) -> Result<(), String>,
) -> Result<(), String> {
    let backup = read_backup_at(backup_path)?;
    check_location(&backup)?;
    let current_services = list(&backup)?;
    let mut errors = Vec::new();
    let attempted = rollback_count.unwrap_or(backup.services.len());
    for saved in backup.services.iter().take(attempted) {
        let Some(target) = current_services.iter().find(|s| s.matches(&saved.service)) else {
            if rollback_count.is_some() {
                errors.push(format!(
                    "network service {:?} disappeared during takeover",
                    saved.service.name
                ));
                continue;
            }
            eprintln!(
                "warning: backed-up network service {:?} is no longer present. Skipping it and checking all current services",
                saved.service.name
            );
            continue;
        };
        if let Err(err) = set(&backup, target, &saved.servers) {
            errors.push(err);
        }
    }

    // Re-list after writes: a renamed or newly added service must not escape
    // verification just because its old name was absent from the backup.
    match list(&backup) {
        Ok(services) if services.is_empty() => errors.push("no network services to verify".into()),
        Ok(services) => {
            for saved in &backup.services {
                if current_services.iter().any(|s| s.matches(&saved.service))
                    && !services.iter().any(|s| s.matches(&saved.service))
                {
                    errors.push(format!(
                        "network service {:?} disappeared during restore",
                        saved.service.name
                    ));
                }
            }
            for service in &services {
                let name = &service.name;
                match get(name) {
                    Ok(servers) if dns_may_depend_on_takeover(&backup, service, &servers) => {
                        errors.push(format!(
                            "network service {name:?} still lists DNS that may use DNSRivet: {}",
                            servers.join(", ")
                        ));
                    }
                    Ok(servers) => {
                        if let Some(original) = backup.original(service)
                            && !same_dns_servers(&original.servers, &servers)
                        {
                            errors.push(format!(
                                "network service {name:?} DNS differs from the backup after restore"
                            ));
                        }
                    }
                    Err(err) => errors.push(err),
                }
            }
            if backup.location_id.is_some() && list(&backup)? != services {
                errors.push("network services changed during restore verification".into());
            }
        }
        Err(err) => errors.push(err),
    }
    if !errors.is_empty() {
        let recovery = if backup.location_id.is_some() {
            "Check the affected services and restore any untracked service's known DNS settings manually"
        } else {
            "Restore the affected services' known DNS settings manually, or rename services back to their backed-up names"
        };
        return Err(format!(
            "refusing to stop DNSRivet: {} (backup retained at {}). {recovery}, then retry `dnsrivet stop`",
            errors.join("; "),
            backup_path.display()
        ));
    }
    check_location(&backup)?;
    std::fs::remove_file(backup_path)
        .map_err(|e| format!("remove restored DNS backup {}: {e}", backup_path.display()))
}

fn dns_may_depend_on_takeover(backup: &Backup, service: &Service, servers: &[String]) -> bool {
    if let Some(takeovers) = &backup.takeover_servers {
        return servers.iter().any(|value| {
            parse_dns_socket(value).is_ok_and(|address| {
                let ip = address.ip().to_canonical();
                takeovers
                    .iter()
                    .any(|takeover| takeover.to_canonical() == ip)
            })
        });
    }
    // Legacy backups do not identify the resolver. Only an exact original
    // list on the same service proves that loopback DNS belonged to another tool.
    let original = backup.original(service);
    let restored_original =
        original.is_some_and(|service| same_dns_servers(&service.servers, servers));
    !restored_original
        && servers.iter().any(|value| {
            parse_dns_socket(value).is_ok_and(|address| address.ip().to_canonical().is_loopback())
        })
}

#[derive(Debug, Eq, PartialEq)]
pub struct Fallback {
    pub servers: Vec<SocketAddr>,
    /// Saved at takeover because no live resolver could be read. It may be
    /// out of date, so the caller should keep probing.
    pub saved: bool,
}

/// Prefer current network DNS when restarting an active takeover. The
/// original backup is for restoration, not necessarily today's network.
pub fn fallback_servers(
    listeners: &[SocketAddr],
    managed: bool,
    route: Option<IpAddr>,
) -> Result<Fallback, String> {
    let denied: Vec<IpAddr> = listeners.iter().map(SocketAddr::ip).collect();
    let live = |servers| Fallback {
        servers: filter_fallback_servers(servers, &denied),
        saved: false,
    };
    if backup_exists() {
        let backup = match read_backup() {
            Ok(backup) => backup,
            Err(_) if !nix::unistd::geteuid().is_root() => {
                return effective_dns_servers().map(live);
            }
            Err(err) => return Err(err),
        };
        if managed && marker_exists() {
            if let Ok(servers) = effective_dns_servers() {
                let current = live(servers);
                if !current.servers.is_empty() {
                    return Ok(current);
                }
            }
            let probed = route
                .ok_or_else(|| "no current default route".to_string())
                .and_then(|source| resolvers_for_source(source, &denied, Some(&backup)));
            return probed_or_saved(&backup, probed, || backup.fallback_location(), &denied);
        }
        if backup.location_id.is_some() {
            backup.fallback_location()?;
        }
        Ok(saved_fallback(&backup, &denied))
    } else {
        effective_dns_servers().map(live)
    }
}

/// A tunnel that owns the default route has no DHCP lease to read. Within the
/// takeover's own location its saved list is still the best last resort; in
/// another location, or an unknown one, it would be the wrong network's DNS.
fn probed_or_saved(
    backup: &Backup,
    probed: Result<Vec<SocketAddr>, String>,
    location: impl FnOnce() -> Result<String, String>,
    denied: &[IpAddr],
) -> Result<Fallback, String> {
    let err = match probed {
        Ok(servers) => {
            return Ok(Fallback {
                servers,
                saved: false,
            });
        }
        Err(err) => err,
    };
    location()
        .and_then(|current| verify_location(backup, &current))
        .map_err(|reason| format!("{err}; saved DNS not used: {reason}"))?;
    log::debug!("using DNS saved at takeover: {err}");
    Ok(saved_fallback(backup, denied))
}

fn saved_fallback(backup: &Backup, denied: &[IpAddr]) -> Fallback {
    let parse = |value: &String| parse_dns_socket(value).ok();
    let mut servers: Vec<SocketAddr> = backup.fallback_servers.iter().filter_map(parse).collect();
    if servers.is_empty() {
        servers.extend(
            backup
                .services
                .iter()
                .flat_map(|service| &service.servers)
                .filter_map(parse),
        );
    }
    Fallback {
        servers: filter_fallback_servers(servers, denied),
        saved: true,
    }
}

pub enum TickOutcome {
    /// Gate not satisfied (no backup, no marker): nothing to guard.
    NotActive,
    /// Every backed-up service still points exactly at the takeover address.
    Clean {
        captured: Option<Vec<SocketAddr>>,
        capture_error: Option<String>,
    },
    /// Drift was detected and corrected.
    Reasserted {
        corrected: Vec<String>,
        /// Global DNS captured while takeover was lost — the only moment the
        /// current network's real resolvers are visible. Runtime-only; the
        /// restore backup is never rewritten.
        captured: Vec<SocketAddr>,
        capture_error: Option<String>,
    },
}

/// One watchdog cycle, run by the daemon under the cross-process lock:
/// verify that every backed-up service still lists exactly the takeover
/// address (a second resolver would leak queries around the proxy), and on
/// drift capture the currently effective DNS before reasserting.
pub fn watchdog_tick(server: IpAddr) -> Result<TickOutcome, String> {
    let _lock = lock()?;
    if !(backup_exists() && marker_exists()) {
        return Ok(TickOutcome::NotActive);
    }
    let expected = server.to_string();
    let mut backup = read_backup()?;
    let network = backup.network()?;
    let mut current = Vec::new();
    for service in &network.services {
        if backup.original(service).is_some() || network.enabled.contains(&service.name) {
            current.push((service.clone(), get_dns_servers(&service.name)?));
        }
    }
    if backup.network()? != network {
        return Err("network services changed during watchdog snapshot".into());
    }
    prepare_watchdog_backup(&mut backup, &current, server, write_backup)?;
    let current = watched_services(&backup, current, &expected);
    let drifted = services_needing_reassert(&current, &expected);
    let capture = capture_runtime_fallback(server);
    if drifted.is_empty() {
        return Ok(TickOutcome::Clean {
            captured: capture.as_ref().ok().cloned(),
            capture_error: capture.err(),
        });
    }

    // Capture before reassert: right now scutil still shows the network's
    // own resolvers; afterwards it will only show the loopback again.
    let (captured, capture_error) = match capture {
        Ok(servers) => (servers, None),
        Err(error) => (Vec::new(), Some(error)),
    };

    let mut errors = Vec::new();
    for service in &drifted {
        if let Err(err) = set_dns_servers(&backup, service, std::slice::from_ref(&expected)) {
            errors.push(err);
        }
    }
    flush_caches();
    if !errors.is_empty() {
        return Err(format!("reassert incomplete: {}", errors.join("; ")));
    }
    verify_takeover_writes(
        std::slice::from_ref(&expected),
        drifted.iter().map(|service| service.name.as_str()),
        get_dns_servers,
    )?;
    if backup.network()? != network {
        return Err("network services changed during watchdog reassertion".into());
    }
    Ok(TickOutcome::Reasserted {
        corrected: drifted
            .into_iter()
            .map(|service| service.name.clone())
            .collect(),
        captured,
        capture_error,
    })
}

/// Re-read every attempted service by name. A fresh list alone might omit a
/// service that disappeared between the write and verification.
fn verify_takeover_writes<'a>(
    expected: &[String],
    names: impl Iterator<Item = &'a str>,
    mut get: impl FnMut(&str) -> Result<Vec<String>, String>,
) -> Result<(), String> {
    for name in names {
        if !same_dns_servers(expected, &get(name)?) {
            return Err(format!(
                "network service {name:?} did not apply the takeover DNS settings"
            ));
        }
    }
    Ok(())
}

/// Read-only variant for `restart`'s verification wait.
pub fn takeover_intact(server: IpAddr) -> Result<bool, String> {
    let expected = server.to_string();
    let backup = read_backup()?;
    let network = backup.network()?;
    let intact = takeover_intact_with(
        &backup,
        &expected,
        &network.enabled,
        &network.services,
        get_dns_servers,
    )?;
    Ok(intact && backup.network()? == network)
}

fn takeover_intact_with(
    backup: &Backup,
    expected: &str,
    enabled: &[String],
    services: &[Service],
    mut get: impl FnMut(&str) -> Result<Vec<String>, String>,
) -> Result<bool, String> {
    let mut checked = false;
    for service in services {
        let servers = get(&service.name)?;
        let known = backup.original(service).is_some();
        // Unknown names may have been renamed while retaining an old takeover
        // address. Never declare a new listener verified while DNS still uses it.
        if known
            || enabled.contains(&service.name)
            || dns_may_depend_on_takeover(backup, service, &servers)
        {
            checked = true;
            if servers.len() != 1 || !same_dns_server(&servers[0], expected) {
                return Ok(false);
            }
        }
    }
    Ok(checked)
}

/// Persist restore data and address history before the watchdog changes DNS.
fn prepare_watchdog_backup(
    backup: &mut Backup,
    snapshots: &[(Service, Vec<String>)],
    server: IpAddr,
    persist: impl FnOnce(&Backup) -> Result<(), String>,
) -> Result<(), String> {
    let mut changed = add_new_service_snapshots(backup, snapshots, &server.to_string())?;
    if let Some(takeovers) = &mut backup.takeover_servers
        && !takeovers.contains(&server)
    {
        takeovers.push(server);
        changed = true;
    }
    if changed {
        persist(backup)?;
    }
    Ok(())
}

fn add_new_service_snapshots(
    backup: &mut Backup,
    snapshots: &[(Service, Vec<String>)],
    expected: &str,
) -> Result<bool, String> {
    let mut added = false;
    for (service, servers) in snapshots {
        if backup.original(service).is_some() {
            continue;
        }
        if servers
            .iter()
            .any(|server| same_dns_server(server, expected))
            || dns_may_depend_on_takeover(backup, service, servers)
        {
            log::warn!(
                "not snapshotting network service {:?}: it already lists a DNSRivet takeover address; restore its original DNS manually before stopping",
                service.name
            );
            continue;
        }
        backup.services.push(ServiceDns {
            service: service.clone(),
            servers: servers.clone(),
        });
        added = true;
    }
    Ok(added)
}

/// Services the watchdog keeps pinned to the takeover address: every
/// backed-up service, plus any service whose DNS already routes through
/// DNSRivet. The latter has no snapshot (its original DNS is unknown), but a
/// second resolver beside the takeover address would leak queries around the
/// proxy; `stop` already refuses until such a service is restored manually.
fn watched_services(
    backup: &Backup,
    current: Vec<(Service, Vec<String>)>,
    expected: &str,
) -> Vec<(Service, Vec<String>)> {
    current
        .into_iter()
        .filter(|(service, servers)| {
            backup.original(service).is_some()
                || servers.iter().any(|server| same_dns_server(server, expected))
                // Legacy backups only guess at loopback ownership; never
                // rewrite a service that may belong to another local DNS tool.
                || (backup.takeover_servers.is_some()
                    && dns_may_depend_on_takeover(backup, service, servers))
        })
        .collect()
}

fn capture_runtime_fallback(server: IpAddr) -> Result<Vec<SocketAddr>, String> {
    let current = effective_dns_servers()
        .map_err(|err| format!("could not read current system DNS: {err}"))?;
    usable_runtime_fallback(current, server)
}

fn usable_runtime_fallback(
    current: Vec<SocketAddr>,
    server: IpAddr,
) -> Result<Vec<SocketAddr>, String> {
    let usable = filter_fallback_servers(current, &[server]);
    if usable.is_empty() {
        Err("macOS exposed no non-loopback global DNS server while the takeover was active".into())
    } else {
        Ok(usable)
    }
}

/// Exact-list check: anything other than exactly `[server]` is drift, even a
/// list that still contains the server alongside a second resolver.
fn services_needing_reassert<'a>(
    current: &'a [(Service, Vec<String>)],
    server: &str,
) -> Vec<&'a Service> {
    current
        .iter()
        .filter(|(_, servers)| servers.len() != 1 || !same_dns_server(&servers[0], server))
        .map(|(service, _)| service)
        .collect()
}

/// Loopback DNS endpoints currently advertised by macOS. This lets unprivileged
/// health checks probe the active service without reading its private config.
pub fn current_loopback_dns() -> Result<Vec<SocketAddr>, String> {
    let mut seen = HashSet::new();
    Ok(effective_dns_servers()?
        .into_iter()
        .filter_map(|address| {
            let ip = address.ip().to_canonical();
            ip.is_loopback()
                .then(|| SocketAddr::new(ip, address.port()))
                .filter(|address| seen.insert(*address))
        })
        .collect())
}

fn read_backup() -> Result<Backup, String> {
    read_backup_at(&support_file(BACKUP_PATH))
}

fn read_backup_at(path: &Path) -> Result<Backup, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read DNS backup {}: {e}", path.display()))?;
    let backup: Backup =
        toml::from_str(&text).map_err(|e| format!("parse DNS backup {}: {e}", path.display()))?;
    backup.validate()?;
    Ok(backup)
}

fn effective_dns_servers() -> Result<Vec<SocketAddr>, String> {
    let output = run(SCUTIL, &["--dns"])?;
    let text = stdout(&output, "read effective system DNS")?;
    parse_scutil_global_dns(&text)
}

/// Global default resolvers only. Accepted resolver blocks must sit in the
/// section titled exactly `DNS configuration` — every `DNS configuration
/// (...)` variant (scoped or service-specific) is excluded — and must carry
/// no `domain` restriction: a split-DNS VPN resolver in the main section
/// serves only its own domain and must never become a global fallback.
fn parse_scutil_global_dns(text: &str) -> Result<Vec<SocketAddr>, String> {
    fn commit(pending: &mut Vec<SocketAddr>, domain_scoped: &mut bool, out: &mut Vec<SocketAddr>) {
        if !*domain_scoped {
            out.append(pending);
        }
        pending.clear();
        *domain_scoped = false;
    }

    let mut servers = Vec::new();
    let mut pending = Vec::new();
    let mut domain_scoped = false;
    let mut in_global = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "DNS configuration" {
            commit(&mut pending, &mut domain_scoped, &mut servers);
            in_global = true;
        } else if line.starts_with("DNS configuration (") {
            commit(&mut pending, &mut domain_scoped, &mut servers);
            in_global = false;
        } else if !in_global {
            continue;
        } else if line.starts_with("resolver #") {
            commit(&mut pending, &mut domain_scoped, &mut servers);
        } else if line.starts_with("domain") {
            // `domain : x` restricts the block; `search domain[N]` does not.
            domain_scoped = true;
        } else if line.starts_with("nameserver[")
            && let Some((_, value)) = line.split_once(':')
            && let Ok(addr) = parse_dns_socket(value.trim())
        {
            pending.push(addr);
        }
    }
    commit(&mut pending, &mut domain_scoped, &mut servers);
    Ok(servers)
}

fn parse_dns_socket(value: &str) -> Result<SocketAddr, String> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    let (address, scope) = value
        .rsplit_once('%')
        .ok_or_else(|| format!("invalid DNS server address {value:?}"))?;
    let ip = address
        .parse::<Ipv6Addr>()
        .map_err(|err| format!("invalid IPv6 DNS server address {value:?}: {err}"))?;
    let scope_id = scope.parse::<u32>().or_else(|_| {
        if_nametoindex(scope).map_err(|err| format!("unknown IPv6 DNS interface {scope:?}: {err}"))
    })?;
    Ok(SocketAddr::V6(SocketAddrV6::new(ip, 53, 0, scope_id)))
}

fn canonical_dns_socket(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(address) => address.into(),
        SocketAddr::V6(address) => match address.ip().to_canonical() {
            IpAddr::V4(ip) => SocketAddr::new(ip.into(), address.port()),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(
                ip,
                address.port(),
                address.flowinfo(),
                address.scope_id(),
            )),
        },
    }
}

fn serialize_dns_socket(address: SocketAddr) -> String {
    match address {
        SocketAddr::V4(address) => address.ip().to_string(),
        SocketAddr::V6(address) if address.scope_id() != 0 => {
            format!("{}%{}", address.ip(), address.scope_id())
        }
        SocketAddr::V6(address) => address.ip().to_string(),
    }
}

fn filter_fallback_servers(mut servers: Vec<SocketAddr>, denied: &[IpAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    servers.retain(|address| {
        let ip = address.ip().to_canonical();
        !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !denied.iter().any(|listener| listener.to_canonical() == ip)
            && seen.insert(*address)
    });
    servers
}

fn list_service_output() -> Result<String, String> {
    let text = stdout(
        &run(NETWORKSETUP, &["-listallnetworkservices"])?,
        "list network services",
    )?;
    if !text.lines().skip(1).any(|line| !line.trim().is_empty()) {
        return Err("networksetup returned no network services".into());
    }
    Ok(text)
}

fn list_all_services() -> Result<Vec<String>, String> {
    Ok(parse_all_services(&list_service_output()?))
}

fn current_location() -> Result<String, String> {
    let location = stdout(
        &run(NETWORKSETUP, &["-getcurrentlocation"])?,
        "read network location",
    )?;
    if location.trim().is_empty() {
        return Err("networksetup returned an empty network location".into());
    }
    Ok(location.trim().to_owned())
}

fn verify_location(backup: &Backup, current: &str) -> Result<(), String> {
    if let Some(original) = backup.location_key()
        && original != current
    {
        let name = backup.location.as_deref().unwrap_or(original);
        return Err(format!(
            "DNS backup belongs to network location {original:?}, current location is {current:?}. Please switch back to {name:?}, then run `sudo dnsrivet stop` before changing locations"
        ));
    }
    Ok(())
}

type Stamp = Option<(SystemTime, SystemTime)>;

/// Skips checks while the preferences are unchanged, without launching networksetup.
#[derive(Default)]
pub struct WatchdogGate {
    seen: Stamp,
    checked: Stamp,
}

impl WatchdogGate {
    /// Whether to check again. A check vouches only for the stamp read here,
    /// before it: a later stamp would hide a change made while it ran.
    pub fn is_due(&mut self) -> bool {
        self.seen = watchdog_stamp();
        self.seen.is_none() || self.seen != self.checked
    }

    pub fn passed(&mut self) {
        self.checked = self.seen;
    }
}

fn watchdog_stamp() -> Stamp {
    Some((
        std::fs::metadata(support_file(PREFERENCES_PATH))
            .ok()?
            .modified()
            .ok()?,
        std::fs::metadata(support_file(MARKER_PATH))
            .ok()?
            .modified()
            .ok()?,
    ))
}

/// Refresh the active interface without updating the restoration snapshot.
pub fn route_fallback(
    source: IpAddr,
    listeners: &[SocketAddr],
    managed: bool,
) -> Result<Vec<SocketAddr>, String> {
    let backup = if managed && takeover_state() == TakeoverState::Active {
        Some(read_backup()?)
    } else {
        None
    };
    let denied: Vec<_> = listeners.iter().map(SocketAddr::ip).collect();
    resolvers_for_source(source, &denied, backup.as_ref())
}

fn device_for_source(source: IpAddr) -> Result<String, String> {
    let interface = nix::ifaddrs::getifaddrs()
        .map_err(|e| e.to_string())?
        .find(|interface| {
            interface.address.is_some_and(|address| {
                address
                    .as_sockaddr_in()
                    .is_some_and(|addr| IpAddr::V4(addr.ip()) == source)
                    || address
                        .as_sockaddr_in6()
                        .is_some_and(|addr| IpAddr::V6(addr.ip()) == source)
            })
        })
        .ok_or_else(|| format!("no interface found for route source {source}"))?;
    Ok(interface.interface_name)
}

/// Interface-bound DNS learned locally. An unresolved link fails closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedRoute {
    pub suffix: String,
    pub interface: Option<std::num::NonZeroU32>,
    pub servers: Vec<SocketAddr>,
}

impl AsRef<str> for ScopedRoute {
    fn as_ref(&self) -> &str {
        &self.suffix
    }
}

pub const NAT64_NAME: &str = "ipv4only.arpa";

/// RFC 7050 needs the DNS64 server for this link, never a saved resolver.
/// Keep a temporary empty route while the interface is coming up.
pub fn nat64_route(source: IpAddr, listeners: &[SocketAddr]) -> ScopedRoute {
    let mut route = ScopedRoute {
        suffix: NAT64_NAME.into(),
        interface: None,
        servers: Vec::new(),
    };
    if let Ok(device) = device_for_source(source)
        && let Ok(index) = if_nametoindex(device.as_str())
        && let Some(index) = std::num::NonZeroU32::new(index)
    {
        route.interface = Some(index);
        let denied: Vec<_> = listeners.iter().map(SocketAddr::ip).collect();
        if let Ok(mut servers) = dhcp_resolvers(&device, &denied) {
            servers.retain(SocketAddr::is_ipv6);
            route.servers = servers;
        }
    }
    route
}

fn resolvers_for_source(
    source: IpAddr,
    denied: &[IpAddr],
    backup: Option<&Backup>,
) -> Result<Vec<SocketAddr>, String> {
    // A partial route loss can leave the other family's manual DNS intact.
    // Read the live global list again, never the retired runtime snapshot.
    if backup.is_none()
        && let Ok(current) = effective_dns_servers()
    {
        let live = filter_fallback_servers(current, denied);
        if !live.is_empty() {
            return Ok(live);
        }
    }
    let device = &device_for_source(source)?;
    let network = backup.and_then(|b| b.network().ok());
    let order = run(NETWORKSETUP, &["-listnetworkserviceorder"])
        .and_then(|output| stdout(&output, "map network services to interfaces"))
        .unwrap_or_default();
    let name = service_for_device(&order, device);
    let service = name.map(|name| {
        network
            .as_ref()
            .and_then(|net| net.services.iter().find(|s| s.name == name))
            .cloned()
            .unwrap_or_else(|| Service::from(name))
    });
    interface_resolvers(
        backup,
        network.as_ref().map(|net| net.location.as_str()),
        service.as_ref(),
        denied,
        get_dns_servers,
        || dhcp_resolvers(device, denied),
    )
}

fn service_for_device<'a>(order: &'a str, device: &str) -> Option<&'a str> {
    let mut current = None;
    for line in order.lines().map(str::trim) {
        if let Some((index, name)) = line.strip_prefix('(').and_then(|s| s.split_once(") ")) {
            current = index.parse::<usize>().ok().map(|_| name.trim());
        } else if let Some((_, name)) = line.rsplit_once("Device: ")
            && name.strip_suffix(')') == Some(device)
            && current.is_some()
        {
            return current;
        }
    }
    None
}

// Read-only discovery: a saved manual list is meaningful only for the same
// service in the same location. The write/restore paths still use verify_location.
fn interface_resolvers(
    backup: Option<&Backup>,
    location: Option<&str>,
    service: Option<&Service>,
    denied: &[IpAddr],
    read_manual: impl FnOnce(&str) -> Result<Vec<String>, String>,
    dhcp: impl FnOnce() -> Result<Vec<SocketAddr>, String>,
) -> Result<Vec<SocketAddr>, String> {
    if let Some(service) = service {
        let saved = backup
            .filter(|b| location.is_some() && location == b.location_key())
            .and_then(|b| b.original(service));
        let manual = match saved {
            Some(original) => original.servers.clone(),
            None => read_manual(&service.name).unwrap_or_default(),
        };
        let usable = filter_fallback_servers(
            manual
                .iter()
                .filter_map(|s| parse_dns_socket(s).ok())
                .collect(),
            denied,
        );
        if !usable.is_empty() {
            return Ok(usable);
        }
    }
    dhcp()
}

fn dhcp_resolvers(device: &str, denied: &[IpAddr]) -> Result<Vec<SocketAddr>, String> {
    let mut servers = run("/usr/sbin/ipconfig", &["getsummary", device])
        .and_then(|output| stdout(&output, "read DHCP summary"))
        .map(|text| filter_fallback_servers(parse_ipconfig_summary(&text), denied))
        .unwrap_or_default();
    if servers.is_empty() {
        let output = run(
            "/usr/sbin/ipconfig",
            &["getoption", device, "domain_name_server"],
        )?;
        let candidates = stdout(&output, "read DHCP DNS")?
            .split_whitespace()
            .filter_map(|value| parse_dns_socket(value).ok())
            .collect();
        servers = filter_fallback_servers(candidates, denied);
    }
    servers.retain_mut(|addr| {
        if let SocketAddr::V6(v6) = addr
            && v6.ip().is_unicast_link_local()
        {
            let Ok(index) = if_nametoindex(device) else {
                return false;
            };
            if v6.scope_id() != 0 && v6.scope_id() != index {
                return false;
            }
            v6.set_scope_id(index);
        }
        true
    });
    if servers.is_empty() {
        return Err("DHCP reported no usable DNS server".into());
    }
    Ok(servers)
}

fn parse_ipconfig_summary(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .filter_map(|(key, value)| {
            let key = key.trim();
            if key.starts_with("domain_name_server") || key.starts_with("DNS_SERVERS (23)") {
                return Some(value);
            }
            // macOS prints IPv6 RA option 25 as "lifetime 5400s, addr: ...".
            // Lifetime zero withdraws an advertised resolver (RFC 8106).
            if key.starts_with("rdnss option (25)") {
                let (lifetime, addresses) =
                    value.trim().strip_prefix("lifetime ")?.split_once("s,")?;
                if lifetime.parse::<u32>().ok()? != 0 {
                    return Some(addresses);
                }
            }
            None
        })
        .flat_map(|value| value.trim_matches([' ', '{', '}']).split([',', ' ', '\t']))
        .filter_map(|token| parse_dns_socket(token).ok())
        .collect()
}

fn get_dns_servers(service: &str) -> Result<Vec<String>, String> {
    let output = run(NETWORKSETUP, &["-getdnsservers", service])?;
    let text = stdout(&output, &format!("read DNS servers for {service:?}"))?;
    parse_dns_servers(service, &text)
        .ok_or_else(|| format!("unrecognized DNS server output for {service:?}: {text:?}"))
}

fn set_dns_servers(backup: &Backup, target: &Service, servers: &[String]) -> Result<(), String> {
    backup.write_checked(None, target, |service| {
        let mut args = vec!["-setdnsservers", service];
        if servers.is_empty() {
            args.push("Empty");
        } else {
            args.extend(servers.iter().map(String::as_str));
        }
        let output = run(NETWORKSETUP, &args)?;
        if !output.status.success() {
            return Err(format!(
                "set DNS servers for {service:?}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(())
    })
}

fn write_backup(backup: &Backup) -> Result<(), String> {
    write_backup_at(&support_file(BACKUP_PATH), backup)
}

fn write_backup_at(path: &Path, backup: &Backup) -> Result<(), String> {
    backup.validate()?;
    let parent = path.parent().expect("backup path has a parent");
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create support directory {}: {e}", parent.display()))?;
    let text = toml::to_string(backup).map_err(|e| format!("serialize DNS backup: {e}"))?;
    atomic_file::write(path, 0o600, |file, _| file.write_all(text.as_bytes()))
        .map_err(|e| format!("install DNS backup {}: {e}", path.display()))
}

fn run(program: &str, args: &[&str]) -> Result<Output, String> {
    #[cfg(test)]
    if let Some(output) = sim::run(program, args) {
        return Ok(output);
    }
    Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("run {program}: {e}"))
}

fn stdout(output: &Output, action: &str) -> Result<String, String> {
    if !output.status.success() {
        return Err(format!(
            "{action}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout.clone()).map_err(|e| format!("{action}: non-UTF-8 output: {e}"))
}

fn parse_services(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_string)
        .collect()
}

fn parse_all_services(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.strip_prefix('*').unwrap_or(line).trim().to_string())
        .collect()
}

fn parse_dns_servers(service: &str, text: &str) -> Option<Vec<String>> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .peekable();
    // networksetup prefixes both manual and automatic DNS on disabled services.
    // A notice alone cannot prove that a service has no DNS servers.
    lines.next_if(|line| *line == format!("(Please note: {service} is currently disabled)"));
    let first = lines.next()?;
    if first == format!("There aren't any DNS Servers set on {service}.") {
        return lines.next().is_none().then(Vec::new);
    }
    std::iter::once(first)
        .chain(lines)
        .map(|line| parse_dns_socket(line).ok().map(|_| line.to_string()))
        .collect()
}

pub fn flush_caches() {
    for (program, args) in [
        ("/usr/bin/dscacheutil", &["-flushcache"][..]),
        ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
    ] {
        match run(program, args) {
            Ok(output) if output.status.success() => {}
            Ok(output) => eprintln!(
                "warning: {program} failed while flushing DNS caches: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
            Err(err) => eprintln!("warning: {err}"),
        }
    }
}

#[cfg(test)]
mod tests {
    mod private_preferences;

    use super::*;

    #[test]
    fn parses_enabled_network_services() {
        let text = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\niPhone USB\n";
        assert_eq!(parse_services(text), ["Wi-Fi", "iPhone USB"]);
        assert_eq!(
            parse_all_services(text),
            ["Wi-Fi", "Thunderbolt Bridge", "iPhone USB"]
        );
    }

    #[test]
    fn parses_dns_server_lists_and_empty_marker() {
        assert_eq!(
            parse_dns_servers("Wi-Fi", "1.1.1.1\n2606:4700:4700::1111\n").unwrap(),
            ["1.1.1.1", "2606:4700:4700::1111"]
        );
        assert!(
            parse_dns_servers("Wi-Fi", "There aren't any DNS Servers set on Wi-Fi.\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_dns_servers("Wi-Fi", "unexpected output\n").is_none());
        assert!(parse_dns_servers("Wi-Fi", "\n").is_none());
    }

    #[test]
    fn disabled_service_notice_requires_matching_service_and_complete_dns_output() {
        let notice = "(Please note: USB LAN is currently disabled)\n";
        let empty = "There aren't any DNS Servers set on USB LAN.\n";
        let manual = format!("{notice}192.0.2.71\n192.0.2.72\n");
        let parse = |text: &str| parse_dns_servers("USB LAN", text);
        assert_eq!(parse(&manual).unwrap(), ["192.0.2.71", "192.0.2.72"]);
        assert!(parse(&format!("{notice}{empty}")).unwrap().is_empty());
        assert!(parse_dns_servers("Wi-Fi", &manual).is_none());
        assert!(parse_dns_servers("Wi-Fi", empty).is_none());
        assert!(parse(notice).is_none());
        assert!(parse(&format!("{notice}{manual}")).is_none());
        assert!(parse(&format!("{notice}{empty}127.0.0.1\n")).is_none());
        assert!(parse(&format!("{manual}unexpected output\n")).is_none());
    }

    #[test]
    fn dns_backup_round_trips_through_toml() {
        let backup = Backup {
            version: 2,
            location: None,
            location_id: None,
            services: vec![ServiceDns {
                service: "USB & Wi-Fi".into(),
                servers: vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
            }],
            fallback_servers: vec!["192.0.2.53".into()],
            takeover_servers: Some(vec!["127.0.0.1".parse().unwrap()]),
        };
        let text = toml::to_string(&backup).unwrap();
        let decoded: Backup = toml::from_str(&text).unwrap();
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.services[0].service.name, "USB & Wi-Fi");
        assert_eq!(decoded.services[0].servers.len(), 2);
        assert_eq!(decoded.fallback_servers, ["192.0.2.53"]);
        assert_eq!(
            decoded.takeover_servers,
            Some(vec!["127.0.0.1".parse().unwrap()])
        );
    }

    #[test]
    fn parses_and_filters_effective_dns_servers() {
        let text = r#"
DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  nameserver[1] : 127.0.0.1
resolver #2
  nameserver[0] : 192.168.1.1
  nameserver[1] : fe80::1%7
  nameserver[2] : 2001:db8::53
"#;
        assert_eq!(
            filter_fallback_servers(
                parse_scutil_global_dns(text).unwrap(),
                &["127.0.0.1".parse().unwrap()]
            ),
            [
                "192.168.1.1:53".parse::<SocketAddr>().unwrap(),
                "[fe80::1%7]:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse::<SocketAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn global_parser_excludes_domain_and_scoped_resolvers() {
        let text = r#"
DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.1.1
  nameserver[1] : fdfd:3b1d:1c26::1

resolver #2
  domain   : corp.example
  nameserver[0] : 10.0.0.53

resolver #3
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.9.9.9
  if_index : 12 (en0)
"#;
        assert_eq!(
            parse_scutil_global_dns(text).unwrap(),
            [
                "192.168.1.1:53".parse::<SocketAddr>().unwrap(),
                "[fdfd:3b1d:1c26::1]:53".parse::<SocketAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn parses_and_serializes_scoped_ipv6_dns_servers() {
        let address = parse_dns_socket("fe80::1%7").unwrap();
        assert_eq!(address, "[fe80::1%7]:53".parse().unwrap());
        assert_eq!(serialize_dns_socket(address), "fe80::1%7");
        assert_eq!(
            serialize_dns_socket(parse_dns_socket("2001:db8::53").unwrap()),
            "2001:db8::53"
        );
    }

    #[test]
    fn foreground_refresh_keeps_manual_ipv4_without_a_lease() {
        let denied = ["192.0.2.99".parse().unwrap()];
        let recovered = interface_resolvers(
            None,
            None,
            Some(&Service::from("Wi-Fi")),
            &denied,
            |name| {
                assert_eq!(name, "Wi-Fi");
                Ok(vec!["::1".into(), "192.0.2.99".into(), "192.0.2.53".into()])
            },
            || Err("no lease DNS".into()),
        )
        .unwrap();
        assert_eq!(recovered, ["192.0.2.53:53".parse::<SocketAddr>().unwrap()]);
        let lease = "192.0.2.31:53".parse().unwrap();
        let recovered = interface_resolvers(
            None,
            None,
            Some(&Service::from("Wi-Fi")),
            &denied,
            |_| Ok(vec!["127.0.0.1".into()]),
            || Ok(vec![lease]),
        )
        .unwrap();
        assert_eq!(recovered, [lease]);
    }

    #[test]
    fn current_interface_dns_wins_on_restart_without_mutating_restore_data() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        backup.fallback_servers = vec!["192.0.2.10".into()];
        let order = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) USB LAN\n(Hardware Port: USB, Device: en1)\n";
        let b: SocketAddr = "192.0.2.20:53".parse().unwrap();
        assert_eq!(
            interface_resolvers(
                Some(&backup),
                Some("Home"),
                service_for_device(order, "en1").map(Service::from).as_ref(),
                &[],
                |_| panic!("known service"),
                || Ok(vec![b])
            )
            .unwrap(),
            [b]
        );
        let manual: SocketAddr = "192.0.2.53:53".parse().unwrap();
        assert_eq!(
            interface_resolvers(
                Some(&backup),
                Some("Home"),
                service_for_device(order, "en0").map(Service::from).as_ref(),
                &[],
                |_| panic!("known service"),
                || panic!("manual DNS wins")
            )
            .unwrap(),
            [manual]
        );
        assert_eq!(
            interface_resolvers(
                Some(&backup),
                Some("Home"),
                service_for_device(order, "en2").map(Service::from).as_ref(),
                &[],
                |_| panic!("no mapping"),
                || Ok(vec![b])
            )
            .unwrap(),
            [b]
        );
        assert_eq!(backup.fallback_servers, ["192.0.2.10"]);
        assert_eq!(backup.services[0].servers, ["192.0.2.53"]);
        assert!(backup.services[1].servers.is_empty());
    }

    #[test]
    fn failed_probe_uses_saved_dns_only_in_the_takeover_location() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        backup.fallback_servers = vec!["127.0.0.1".into(), "192.0.2.10".into()];
        let original = toml::to_string(&backup).unwrap();
        let home = || Ok("Home".to_string());
        let live: SocketAddr = "192.0.2.20:53".parse().unwrap();
        let fallback = |servers: &[&str], saved| Fallback {
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            saved,
        };

        assert_eq!(
            probed_or_saved(&backup, Ok(vec![live]), || panic!("live DNS wins"), &[]).unwrap(),
            fallback(&["192.0.2.20:53"], false)
        );
        let no_lease = || Err("no lease on utun4".to_string());
        assert_eq!(
            probed_or_saved(&backup, no_lease(), home, &[]).unwrap(),
            fallback(&["192.0.2.10:53"], true)
        );
        for location in [Ok("Office".to_string()), Err("unreadable".to_string())] {
            let err = probed_or_saved(&backup, no_lease(), || location, &[]).unwrap_err();
            assert!(err.contains("no lease on utun4"), "{err}");
        }
        assert_eq!(toml::to_string(&backup).unwrap(), original);

        // Without a global list, fall back to the saved per-service settings.
        backup.fallback_servers.clear();
        assert_eq!(
            probed_or_saved(&backup, no_lease(), home, &[]).unwrap(),
            fallback(&["192.0.2.53:53"], true)
        );
    }

    #[test]
    fn changed_location_uses_live_manual_dns_then_dhcp_not_the_previous_location() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        let original = toml::to_string(&backup).unwrap();
        let office: SocketAddr = "192.0.2.88:53".parse().unwrap();
        for location in [Some("Office"), None] {
            let servers = interface_resolvers(
                Some(&backup),
                location,
                Some(&Service::from("Wi-Fi")),
                &[],
                |name| {
                    assert_eq!(name, "Wi-Fi");
                    Ok(vec!["127.0.0.1".into(), "192.0.2.88".into()])
                },
                || panic!("current manual DNS wins"),
            )
            .unwrap();
            assert_eq!(servers, [office]);
            let servers = interface_resolvers(
                Some(&backup),
                location,
                Some(&Service::from("Wi-Fi")),
                &[],
                |_| Ok(vec![]),
                || Ok(vec![office]),
            )
            .unwrap();
            assert_eq!(servers, [office]);
            assert!(
                interface_resolvers(
                    Some(&backup),
                    location,
                    Some(&Service::from("Wi-Fi")),
                    &[],
                    |_| Ok(vec![]),
                    || Err("no lease".into())
                )
                .is_err()
            );
        }
        assert_eq!(toml::to_string(&backup).unwrap(), original);
        assert!(verify_location(&backup, "Office").is_err());
    }

    #[test]
    fn newly_added_service_probes_manual_dns_first_and_filters_local_addresses() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        let original = toml::to_string(&backup).unwrap();
        let order = "(*) Offline\n(Hardware Port: USB, Device: en3)\n(3) New LAN\n(Hardware Port: USB, Device: en3)\n";
        let service = service_for_device(order, "en3");
        assert_eq!(service, Some("New LAN"));
        let live: SocketAddr = "192.0.2.30:53".parse().unwrap();
        let lease: SocketAddr = "192.0.2.40:53".parse().unwrap();
        let denied = ["192.0.2.99".parse().unwrap()];
        let servers = interface_resolvers(
            Some(&backup),
            Some("Home"),
            service.map(Service::from).as_ref(),
            &denied,
            |name| {
                assert_eq!(name, "New LAN");
                Ok(vec![
                    "127.0.0.1".into(),
                    "::1".into(),
                    "::ffff:127.0.0.2".into(),
                    "192.0.2.99".into(),
                    "192.0.2.30".into(),
                ])
            },
            || panic!("usable manual DNS wins"),
        )
        .unwrap();
        assert_eq!(servers, [live]);
        for manual in [
            Ok(vec![]),
            Ok(vec!["::1".into()]),
            Err("not available".into()),
        ] {
            let called = std::cell::Cell::new(false);
            let servers = interface_resolvers(
                Some(&backup),
                Some("Home"),
                service.map(Service::from).as_ref(),
                &denied,
                |_| {
                    called.set(true);
                    manual
                },
                || {
                    assert!(called.get());
                    Ok(vec![lease])
                },
            )
            .unwrap();
            assert_eq!(servers, [lease]);
        }
        assert_eq!(toml::to_string(&backup).unwrap(), original);
    }

    #[test]
    fn runtime_fallback_rejects_only_loopback_servers() {
        let error = usable_runtime_fallback(
            vec!["127.0.0.1:53".parse().unwrap()],
            "127.0.0.1".parse().unwrap(),
        )
        .unwrap_err();
        assert!(error.contains("no non-loopback"));
        assert_eq!(
            usable_runtime_fallback(
                vec!["192.0.2.53:53".parse().unwrap()],
                "127.0.0.1".parse().unwrap(),
            )
            .unwrap(),
            ["192.0.2.53:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn mapped_loopback_is_detected_as_takeover_dns() {
        let backup = Backup {
            version: 3,
            location: Some("Home".into()),
            location_id: Some("home-id".into()),
            services: vec![ServiceDns {
                service: Service {
                    name: "Wi-Fi".into(),
                    id: Some("wifi-id".into()),
                },
                servers: vec!["192.0.2.53".into()],
            }],
            fallback_servers: Vec::new(),
            takeover_servers: Some(vec!["127.0.0.1".parse().unwrap()]),
        };
        let service = Service {
            name: "Wi-Fi".into(),
            id: Some("wifi-id".into()),
        };
        assert!(dns_may_depend_on_takeover(
            &backup,
            &service,
            &["::ffff:127.0.0.1".into()]
        ));
    }

    #[test]
    fn drift_requires_exactly_the_takeover_address() {
        assert!(
            services_needing_reassert(
                &[("Ethernet".into(), vec!["0:0:0:0:0:0:0:1".into()])],
                "::1"
            )
            .is_empty()
        );
        let current = vec![
            ("Wi-Fi".into(), vec!["127.0.0.1".to_string()]),
            (
                "USB LAN".into(),
                vec!["127.0.0.1".to_string(), "8.8.8.8".to_string()],
            ),
            ("Bridge".into(), Vec::new()),
        ];
        assert_eq!(
            services_needing_reassert(&current, "127.0.0.1"),
            [&Service::from("USB LAN"), &Service::from("Bridge")]
        );
    }

    #[test]
    fn new_service_snapshots_are_added_once_before_reassertion() {
        let mut backup = Backup {
            version: 2,
            location: None,
            location_id: None,
            services: vec![ServiceDns {
                service: "Wi-Fi".into(),
                servers: vec!["192.0.2.53".into()],
            }],
            fallback_servers: Vec::new(),
            takeover_servers: None,
        };
        assert!(
            add_new_service_snapshots(
                &mut backup,
                &[
                    ("Wi-Fi".into(), vec!["192.0.2.53".into()]),
                    ("iPhone USB".into(), Vec::new()),
                ],
                "127.0.0.1"
            )
            .unwrap()
        );
        assert_eq!(backup.services.len(), 2);
        assert_eq!(backup.services[1].service.name, "iPhone USB");
        assert!(backup.services[1].servers.is_empty());
        assert!(
            !add_new_service_snapshots(
                &mut backup,
                &[("iPhone USB".into(), Vec::new())],
                "127.0.0.1"
            )
            .unwrap()
        );
        assert_eq!(backup.services.len(), 2);
    }

    #[test]
    fn watchdog_reasserts_unsnapshotted_service_that_lists_takeover_address() {
        let mut backup = restore_backup();
        let snapshots = vec![
            ("Wi-Fi".into(), vec!["127.0.0.1".into()]),
            (
                "New adapter".into(),
                vec!["127.0.0.1".into(), "192.0.2.99".into()],
            ),
            ("Other adapter".into(), vec!["192.0.2.53".into()]),
        ];
        add_new_service_snapshots(&mut backup, &snapshots[1..2], "127.0.0.1").unwrap();
        assert!(
            !backup
                .services
                .iter()
                .any(|s| s.service.name == "New adapter")
        );
        let watched = watched_services(&backup, snapshots, "127.0.0.1");
        assert_eq!(
            services_needing_reassert(&watched, "127.0.0.1"),
            [&Service::from("New adapter")]
        );
    }

    #[test]
    fn legacy_watchdog_leaves_unknown_loopback_services_alone() {
        let mut backup = restore_backup();
        backup.takeover_servers = None;
        let watched = watched_services(
            &backup,
            vec![("Other tool".into(), vec!["127.0.0.2".into()])],
            "127.0.0.1",
        );
        assert!(watched.is_empty());
    }

    #[test]
    fn unknown_takeover_service_does_not_block_other_service_snapshots() {
        let mut backup = restore_backup();
        let added = add_new_service_snapshots(
            &mut backup,
            &[
                ("Renamed Wi-Fi".into(), vec!["127.0.0.1".into()]),
                ("New adapter".into(), vec!["192.0.2.53".into()]),
            ],
            "127.0.0.1",
        )
        .unwrap();
        assert!(added);
        assert!(
            backup
                .services
                .iter()
                .any(|s| s.service.name == "New adapter")
        );
        assert!(
            !backup
                .services
                .iter()
                .any(|s| s.service.name == "Renamed Wi-Fi")
        );
    }

    struct RestoreFixture {
        root: std::path::PathBuf,
        path: std::path::PathBuf,
        dns: std::cell::RefCell<std::collections::BTreeMap<String, Vec<String>>>,
    }

    impl RestoreFixture {
        fn new(backup: &Backup, current: &[(&str, &[&str])]) -> Self {
            static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "dnsrivet-restore-test-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                seq
            ));
            std::fs::create_dir(&root).unwrap();
            let path = root.join("dns-backup.toml");
            std::fs::write(&path, toml::to_string(backup).unwrap()).unwrap();
            let dns = std::cell::RefCell::new(
                current
                    .iter()
                    .map(|(name, servers)| {
                        (
                            (*name).to_string(),
                            servers.iter().map(|server| (*server).to_string()).collect(),
                        )
                    })
                    .collect(),
            );
            Self { root, path, dns }
        }

        fn legacy_services(&self) -> Vec<Service> {
            self.dns
                .borrow()
                .keys()
                .map(|name| Service::from(name.as_str()))
                .collect()
        }

        fn restore(&self, fail_read: Option<&str>, fail_write: Option<&str>) -> Result<(), String> {
            restore_at(
                &self.path,
                None,
                |_| Ok(self.legacy_services()),
                |name| {
                    if Some(name) == fail_read {
                        Err(format!("read failed for {name}"))
                    } else {
                        Ok(self.dns.borrow()[name].clone())
                    }
                },
                |_, service, servers| {
                    let name = service.name.as_str();
                    if Some(name) == fail_write {
                        Err(format!("write failed for {name}"))
                    } else {
                        self.dns.borrow_mut().insert(name.into(), servers.to_vec());
                        Ok(())
                    }
                },
                |_| Ok(()),
            )
        }
    }

    impl Drop for RestoreFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    fn restore_backup() -> Backup {
        Backup {
            version: 2,
            location: None,
            location_id: None,
            services: vec![
                ServiceDns {
                    service: "Wi-Fi".into(),
                    servers: vec!["192.0.2.53".into()],
                },
                ServiceDns {
                    service: "USB LAN".into(),
                    servers: Vec::new(),
                },
            ],
            fallback_servers: Vec::new(),
            takeover_servers: Some(vec!["127.0.0.1".parse().unwrap()]),
        }
    }

    fn identified_backup() -> Backup {
        let mut backup = restore_backup();
        backup.version = 3;
        backup.location = Some("Home".into());
        backup.location_id = Some("home-id".into());
        backup.services[0].service.id = Some("wifi-id".into());
        backup.services[1].service.id = Some("lan-id".into());
        backup
    }

    fn identified(name: &str, id: &str) -> Service {
        Service {
            name: name.into(),
            id: Some(id.into()),
        }
    }

    #[test]
    fn verify_restore_inventories() {
        use Inventory::*;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Inventory {
            Original,
            Renamed,
            Replacement,
            Deleted,
            Hidden,
        }
        impl Inventory {
            fn visible(self) -> bool {
                matches!(self, Original | Renamed)
            }

            fn network(self) -> Network {
                let mut services = vec![identified("USB LAN", "lan-id")];
                match self {
                    Original => services.push(identified("Wi-Fi", "wifi-id")),
                    Renamed => services.push(identified("Radio", "wifi-id")),
                    Replacement => services.push(identified("Wi-Fi", "new-id")),
                    Deleted | Hidden => {}
                }
                let mut service_ids: std::collections::HashSet<_> =
                    services.iter().map(|s| s.id.clone().unwrap()).collect();
                if self == Hidden {
                    service_ids.insert("wifi-id".to_owned());
                }
                Network {
                    location: "home-id".into(),
                    services,
                    service_ids,
                    enabled: vec![],
                }
            }
        }
        let inventories = [Original, Renamed, Replacement, Deleted, Hidden];
        let mut successes = 0;
        let mut retained = 0;
        // Three independent inventories: before writing, DNS readback and
        // final re-list. The LAN service is always present, never vacuous.
        for before in inventories {
            for during in inventories {
                for after in inventories {
                    for fault in ["none", "write", "residual DNS", "moved"] {
                        let fixture = RestoreFixture::new(&identified_backup(), &[]);
                        let original = std::fs::read(&fixture.path).unwrap();
                        let mut snapshots = [before, during, after].into_iter();
                        let mut checks = 0;
                        let mut writes = Vec::new();
                        let result = restore_at(
                            &fixture.path,
                            None,
                            |backup| restore_services(backup, snapshots.next().unwrap().network()),
                            |name| {
                                Ok(if name == "USB LAN" {
                                    if fault == "residual DNS" {
                                        vec!["127.0.0.1".into()]
                                    } else {
                                        vec![]
                                    }
                                } else {
                                    vec!["192.0.2.53".into()]
                                })
                            },
                            |_, target, servers| {
                                writes.push(target.clone());
                                assert_ne!(target.id.as_deref(), Some("new-id"));
                                assert_eq!(servers.is_empty(), target.name == "USB LAN");
                                if fault == "write" {
                                    Err("write failed".into())
                                } else {
                                    Ok(())
                                }
                            },
                            |backup| {
                                checks += 1;
                                verify_location(
                                    backup,
                                    if fault == "moved" && checks == 2 {
                                        "other-id"
                                    } else {
                                        "home-id"
                                    },
                                )
                            },
                        );
                        let expected = fault == "none"
                            && before != Hidden
                            && during != Hidden
                            && during == after
                            && (!before.visible() || during.visible());
                        assert_eq!(
                            result.is_ok(),
                            expected,
                            "{before:?} {during:?} {after:?} {fault} {result:?}"
                        );
                        assert_eq!(
                            writes.len(),
                            if before == Hidden {
                                0
                            } else {
                                1 + usize::from(before.visible())
                            }
                        );
                        if expected {
                            assert_eq!(checks, 2);
                            assert!(!fixture.path.exists());
                            successes += 1;
                        } else {
                            assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
                            retained += 1;
                        }
                    }
                }
            }
        }
        assert_eq!((successes, retained), (12, 488));
    }

    #[test]
    fn same_name_replacement_keeps_its_own_dns() {
        for rollback in [None, Some(2)] {
            let fixture = RestoreFixture::new(
                &identified_backup(),
                &[("Wi-Fi", &["198.51.100.53"]), ("USB LAN", &["127.0.0.1"])],
            );
            let original = std::fs::read(&fixture.path).unwrap();
            let result = restore_at(
                &fixture.path,
                rollback,
                |_| {
                    Ok(vec![
                        identified("Wi-Fi", "new-id"),
                        identified("USB LAN", "lan-id"),
                    ])
                },
                |name| Ok(fixture.dns.borrow()[name].clone()),
                |_, target, servers| {
                    assert_eq!(target.name, "USB LAN");
                    fixture
                        .dns
                        .borrow_mut()
                        .insert(target.name.clone(), servers.to_vec());
                    Ok(())
                },
                |backup| verify_location(backup, "home-id"),
            );
            assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["198.51.100.53"]);
            assert!(fixture.dns.borrow()["USB LAN"].is_empty());
            if rollback.is_some() {
                assert!(result.unwrap_err().contains("disappeared"));
                assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
            } else {
                result.unwrap();
                assert!(!fixture.path.exists());
            }
        }
    }

    #[test]
    fn changed_id_during_restore_retains_backup_even_if_dns_matches() {
        for changed_at in [2, 3] {
            let fixture = RestoreFixture::new(&identified_backup(), &[]);
            let original = std::fs::read(&fixture.path).unwrap();
            let mut lists = 0;
            let result = restore_at(
                &fixture.path,
                None,
                |_| {
                    lists += 1;
                    let id = if lists < changed_at {
                        "wifi-id"
                    } else {
                        "new-id"
                    };
                    Ok(vec![
                        identified("Wi-Fi", id),
                        identified("USB LAN", "lan-id"),
                    ])
                },
                |name| {
                    Ok(if name == "Wi-Fi" {
                        vec!["192.0.2.53".into()]
                    } else {
                        vec![]
                    })
                },
                |_, service, _| {
                    assert_ne!(service.id.as_deref(), Some("new-id"));
                    Ok(())
                },
                |backup| verify_location(backup, "home-id"),
            );
            assert!(result.is_err());
            assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        }
    }

    #[test]
    fn malformed_or_mixed_identity_backup_cannot_revert_to_name_matching() {
        for mutate in [
            |b: &mut Backup| b.location_id = None,
            |b: &mut Backup| b.location_id = Some("../Home".into()),
            |b: &mut Backup| b.services[0].service.id = None,
            |b: &mut Backup| b.services[0].service.id = Some("lan-id".into()),
            |b: &mut Backup| b.services[0].service.id = Some(String::new()),
            |b: &mut Backup| b.takeover_servers = None,
            |b: &mut Backup| b.version = 2,
            |b: &mut Backup| b.version = 4,
        ] {
            let mut backup = identified_backup();
            mutate(&mut backup);
            let fixture = RestoreFixture::new(&backup, &[]);
            let original = std::fs::read(&fixture.path).unwrap();
            assert!(write_backup_at(&fixture.path, &backup).is_err());
            assert!(
                restore_at(
                    &fixture.path,
                    None,
                    |_| unreachable!(),
                    |_| unreachable!(),
                    |_, _, _| unreachable!(),
                    |_| unreachable!()
                )
                .is_err()
            );
            assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        }
    }

    #[test]
    fn identity_controls_saved_manual_dns_and_restart_fallback() {
        let backup = identified_backup();
        let renamed = identified("New name", "wifi-id");
        let replacement = identified("Wi-Fi", "new-id");
        let lan = identified("USB LAN", "lan-id");
        assert!(
            backup
                .verify_fallback_sources(&[renamed.clone(), lan.clone()])
                .is_ok()
        );
        assert!(
            backup
                .verify_fallback_sources(&[replacement.clone(), lan])
                .is_err()
        );
        assert!(verify_location(&backup, "Home").is_err());
        for (service, location, expected) in [
            (&renamed, "home-id", "192.0.2.53:53"),
            (&replacement, "home-id", "198.51.100.53:53"),
            (&renamed, "other-id", "198.51.100.53:53"),
            (&Service::from("Wi-Fi"), "home-id", "198.51.100.53:53"),
        ] {
            let result = interface_resolvers(
                Some(&backup),
                Some(location),
                Some(service),
                &[],
                |_| Ok(vec!["198.51.100.53".into()]),
                || unreachable!(),
            )
            .unwrap();
            assert_eq!(result, [expected.parse::<SocketAddr>().unwrap()]);
        }
    }

    #[test]
    fn legacy_renamed_service_blocks_restore_and_retains_original_backup() {
        let fixture = RestoreFixture::new(
            &restore_backup(),
            &[
                ("Renamed Wi-Fi", &["127.0.0.1"]),
                ("USB LAN", &["127.0.0.1"]),
            ],
        );
        let original = std::fs::read(&fixture.path).unwrap();
        let error = fixture.restore(None, None).unwrap_err();
        assert!(error.contains("Renamed Wi-Fi"));
        assert!(error.contains("rename services back"));
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        assert_eq!(fixture.dns.borrow()["Renamed Wi-Fi"], ["127.0.0.1"]);
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());

        // Restoring the old name is actionable recovery, not a guessed DNS list.
        let servers = fixture.dns.borrow_mut().remove("Renamed Wi-Fi").unwrap();
        fixture.dns.borrow_mut().insert("Wi-Fi".into(), servers);
        fixture.restore(None, None).unwrap();
        assert!(!fixture.path.exists());
        assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["192.0.2.53"]);
    }

    #[test]
    fn changed_takeover_address_is_persisted_and_blocks_renamed_service_restore() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("Wi-Fi", &["127.0.0.1"])]);
        let mut backup = read_backup_at(&fixture.path).unwrap();
        let next_server = "127.0.0.4".parse().unwrap();
        prepare_watchdog_backup(&mut backup, &[], next_server, |updated| {
            // DNS is still at A while the backup is made durable for B.
            assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["127.0.0.1"]);
            write_backup_at(&fixture.path, updated)
        })
        .unwrap();
        let persisted = read_backup_at(&fixture.path).unwrap();
        assert_eq!(
            persisted.takeover_servers,
            Some(vec!["127.0.0.1".parse().unwrap(), next_server])
        );
        prepare_watchdog_backup(&mut backup, &[], next_server, |_| {
            panic!("an unchanged address must not rewrite the backup")
        })
        .unwrap();

        // Simulate reassertion at B, followed by a rename before the next tick.
        fixture.dns.borrow_mut().remove("Wi-Fi");
        fixture
            .dns
            .borrow_mut()
            .insert("Renamed Wi-Fi".into(), vec![next_server.to_string()]);
        let original = std::fs::read(&fixture.path).unwrap();
        let error = fixture.restore(None, None).unwrap_err();
        assert!(error.contains("Renamed Wi-Fi"));
        assert!(error.contains("127.0.0.4"));
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        assert_eq!(fixture.dns.borrow()["Renamed Wi-Fi"], ["127.0.0.4"]);

        // A must also remain guarded: disabled/failed services can retain it.
        fixture
            .dns
            .borrow_mut()
            .insert("Renamed Wi-Fi".into(), vec!["127.0.0.1".into()]);
        assert!(
            fixture
                .restore(None, None)
                .unwrap_err()
                .contains("127.0.0.1")
        );
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
    }

    #[test]
    fn takeover_verification_observes_renamed_services_and_never_passes_vacuously() {
        let backup = restore_backup();
        let names = &["Renamed Wi-Fi".into()];
        assert!(
            !takeover_intact_with(&backup, "127.0.0.4", &[], names, |_| Ok(vec![
                "127.0.0.1".into()
            ]))
            .unwrap()
        );
        assert!(
            takeover_intact_with(&backup, "127.0.0.1", &[], names, |_| Ok(vec![
                "127.0.0.1".into()
            ]))
            .unwrap()
        );
        assert!(!takeover_intact_with(&backup, "127.0.0.1", &[], &[], |_| unreachable!()).unwrap());
        assert!(
            takeover_intact_with(&backup, "127.0.0.1", &[], names, |_| Err(
                "cannot read DNS".into()
            ))
            .is_err()
        );
    }

    #[test]
    fn takeover_verification_includes_new_enabled_services_but_not_unrelated_disabled_ones() {
        let backup = restore_backup();
        let names = &["Wi-Fi".into(), "New adapter".into()];
        let dns = |name: &str| {
            Ok(vec![
                if name == "Wi-Fi" {
                    "127.0.0.1"
                } else {
                    "192.0.2.53"
                }
                .into(),
            ])
        };
        assert!(
            !takeover_intact_with(&backup, "127.0.0.1", &["New adapter".into()], names, dns)
                .unwrap()
        );
        assert!(takeover_intact_with(&backup, "127.0.0.1", &[], names, dns).unwrap());
    }

    #[test]
    fn watchdog_cannot_reassert_after_address_history_persistence_fails() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("Wi-Fi", &["127.0.0.1"])]);
        let original = std::fs::read(&fixture.path).unwrap();
        let mut backup = read_backup_at(&fixture.path).unwrap();
        let result =
            prepare_watchdog_backup(&mut backup, &[], "127.0.0.4".parse().unwrap(), |_| {
                Err("backup write failed".into())
            })
            .map(|()| {
                fixture
                    .dns
                    .borrow_mut()
                    .insert("Wi-Fi".into(), vec!["127.0.0.4".into()]);
            });
        assert_eq!(result.unwrap_err(), "backup write failed");
        assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["127.0.0.1"]);
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
    }

    #[test]
    fn watchdog_keeps_legacy_history_unknown_and_rejects_old_untracked_loopback() {
        for version in [1, 2] {
            let mut backup = restore_backup();
            backup.version = version;
            backup.takeover_servers = None;
            let fixture = RestoreFixture::new(&backup, &[("Renamed Wi-Fi", &["127.0.0.1"])]);
            prepare_watchdog_backup(
                &mut backup,
                &[("New service".into(), vec!["198.51.100.53".into()])],
                "127.0.0.4".parse().unwrap(),
                |updated| write_backup_at(&fixture.path, updated),
            )
            .unwrap();
            assert!(
                read_backup_at(&fixture.path)
                    .unwrap()
                    .takeover_servers
                    .is_none()
            );
            assert!(
                fixture
                    .restore(None, None)
                    .unwrap_err()
                    .contains("Renamed Wi-Fi")
            );
            assert!(fixture.path.exists());
            assert!(
                prepare_watchdog_backup(
                    &mut backup,
                    &[("Renamed Wi-Fi".into(), vec!["127.0.0.1".into()])],
                    "127.0.0.4".parse().unwrap(),
                    |_| panic!("must not capture an unknown previous takeover address"),
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn watchdog_skips_unknown_restore_state_but_records_address_history() {
        let mut backup = restore_backup();
        prepare_watchdog_backup(
            &mut backup,
            &[("Renamed Wi-Fi".into(), vec!["127.0.0.1".into()])],
            "127.0.0.4".parse().unwrap(),
            |updated| {
                assert_eq!(updated.services.len(), 2);
                assert!(
                    updated
                        .takeover_servers
                        .as_ref()
                        .unwrap()
                        .contains(&"127.0.0.4".parse().unwrap())
                );
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn removed_service_is_safe_when_remaining_dns_is_restored() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("USB LAN", &["127.0.0.1"])]);
        fixture.restore(None, None).unwrap();
        assert!(!fixture.path.exists());
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());
    }

    #[test]
    fn renamed_service_with_changed_dns_is_left_untouched() {
        let fixture = RestoreFixture::new(
            &restore_backup(),
            &[
                ("Renamed Wi-Fi", &["198.51.100.53"]),
                ("USB LAN", &["127.0.0.1"]),
            ],
        );
        fixture.restore(None, None).unwrap();
        assert!(!fixture.path.exists());
        assert_eq!(fixture.dns.borrow()["Renamed Wi-Fi"], ["198.51.100.53"]);
    }

    #[test]
    fn untracked_service_with_extra_resolver_still_blocks_stop() {
        let fixture = RestoreFixture::new(
            &restore_backup(),
            &[
                ("Wi-Fi", &["127.0.0.1"]),
                ("New service", &["198.51.100.53", "127.0.0.1"]),
            ],
        );
        let error = fixture.restore(None, None).unwrap_err();
        assert!(error.contains("New service"));
        assert!(fixture.path.exists());
    }

    #[test]
    fn partial_write_and_verification_errors_retain_backup_for_retry() {
        let fixture = RestoreFixture::new(
            &restore_backup(),
            &[("Wi-Fi", &["127.0.0.1"]), ("USB LAN", &["127.0.0.1"])],
        );
        let original = std::fs::read(&fixture.path).unwrap();
        let error = fixture.restore(Some("USB LAN"), Some("Wi-Fi")).unwrap_err();
        assert!(error.contains("write failed for Wi-Fi"));
        assert!(error.contains("read failed for USB LAN"));
        assert!(error.contains("Wi-Fi\" still lists DNS"));
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());
        fixture.restore(None, None).unwrap();
        assert!(!fixture.path.exists());
    }

    #[test]
    fn takeover_checks_each_write_before_committing() {
        let backup = restore_backup();
        for second in [
            Ok(vec!["127.0.0.1".into()]),
            Ok(Vec::new()),
            Ok(vec!["127.0.0.1".into(), "192.0.2.53".into()]),
            Err("USB LAN disappeared".to_owned()),
        ] {
            let expected = ["127.0.0.1".to_owned()];
            let should_commit = second.as_deref() == Ok(expected.as_slice());
            let mut committed = false;
            let mut rolled_back = None;
            let result = apply_takeover(
                &backup.services,
                |_| Ok(()),
                || {
                    verify_takeover_writes(
                        &expected,
                        backup.services.iter().map(|s| s.service.name.as_str()),
                        |name| match name {
                            "Wi-Fi" => Ok(expected.to_vec()),
                            "USB LAN" => second.clone(),
                            _ => unreachable!(),
                        },
                    )?;
                    committed = true;
                    Ok(())
                },
                |attempted| {
                    rolled_back = Some(attempted);
                    Ok(())
                },
            );
            assert_eq!(committed, should_commit);
            assert_eq!(result.is_ok(), should_commit);
            assert_eq!(rolled_back, (!should_commit).then_some(2));
        }
    }

    #[test]
    fn disappearing_service_keeps_the_backup_during_rollback_and_restore() {
        for rollback in [Some(2), None] {
            let fixture = RestoreFixture::new(&restore_backup(), &[]);
            let original = std::fs::read(&fixture.path).unwrap();
            let mut names = vec![Service::from("Wi-Fi")];
            if rollback.is_none() {
                names.push("USB LAN".into());
            }
            let mut lists = [names, vec!["Wi-Fi".into()]].into_iter();
            let error = restore_at(
                &fixture.path,
                rollback,
                |_| Ok(lists.next().unwrap()),
                |_| Ok(vec!["192.0.2.53".into()]),
                |_, _, _| Ok(()),
                |_| Ok(()),
            )
            .unwrap_err();
            assert!(error.contains("USB LAN"));
            assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        }
    }

    #[test]
    fn rollback_includes_the_failed_write_and_keeps_the_snapshot_on_verification_failure() {
        let backup = restore_backup();
        for fail_at in [Some(0), Some(1), None] {
            for skip_restore in [false, true] {
                let fixture =
                    RestoreFixture::new(&backup, &[("Wi-Fi", &["192.0.2.53"]), ("USB LAN", &[])]);
                let original = std::fs::read(&fixture.path).unwrap();
                let result = apply_takeover(
                    &backup.services,
                    |service| {
                        let name = service.name.as_str();
                        fixture
                            .dns
                            .borrow_mut()
                            .insert(name.into(), vec!["127.0.0.1".into()]);
                        if fail_at.is_some_and(|i| backup.services[i].service.name == name) {
                            return Err("write failed after applying".into());
                        }
                        Ok(())
                    },
                    || {
                        assert!(fail_at.is_none());
                        Err("marker failed".into())
                    },
                    |attempted| {
                        assert_eq!(attempted, fail_at.map_or(2, |i| i + 1));
                        restore_at(
                            &fixture.path,
                            Some(attempted),
                            |_| Ok(fixture.legacy_services()),
                            |name| Ok(fixture.dns.borrow()[name].clone()),
                            |_, service, servers| {
                                let name = service.name.as_str();
                                assert!(
                                    backup.services[..attempted]
                                        .iter()
                                        .any(|s| s.service.name == name)
                                );
                                if !skip_restore {
                                    fixture
                                        .dns
                                        .borrow_mut()
                                        .insert(name.into(), servers.to_vec());
                                }
                                Ok(())
                            },
                            |_| Ok(()),
                        )
                    },
                );
                let error = result.unwrap_err();
                if skip_restore {
                    assert!(error.contains("incomplete"));
                    assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
                    fixture.restore(None, None).unwrap();
                } else {
                    assert!(error.contains("completed"));
                }
                assert!(!fixture.path.exists());
                assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["192.0.2.53"]);
                assert!(fixture.dns.borrow()["USB LAN"].is_empty());
            }
        }
    }

    #[test]
    fn verification_preserves_server_order_and_ipv6_scope_but_allows_equivalent_spelling() {
        let original = ["2001:0db8::1".into(), "fe80::1%3".into()];
        assert!(same_dns_servers(
            &original,
            &["2001:db8::1".into(), "fe80::1%3".into()]
        ));
        assert!(!same_dns_servers(
            &original,
            &["2001:db8::1".into(), "fe80::1%4".into()]
        ));
        assert!(!same_dns_servers(
            &original,
            &["fe80::1%3".into(), "2001:db8::1".into()]
        ));
    }

    #[test]
    fn location_change_during_verification_retains_the_backup() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        let fixture = RestoreFixture::new(&backup, &[("Wi-Fi", &["127.0.0.1"])]);
        let mut locations = ["Home", "Work"].into_iter();
        let error = restore_at(
            &fixture.path,
            None,
            |_| Ok(vec!["Wi-Fi".into()]),
            |_| Ok(vec!["192.0.2.53".into()]),
            |_, _, _| Ok(()),
            |saved| verify_location(saved, locations.next().unwrap()),
        )
        .unwrap_err();
        assert!(error.contains("Work"));
        assert!(fixture.path.exists());
    }

    #[test]
    fn restore_requires_original_manual_and_automatic_settings_even_after_successful_writes() {
        let fixture = RestoreFixture::new(
            &restore_backup(),
            &[("Wi-Fi", &[]), ("USB LAN", &["198.51.100.53"])],
        );
        let original = std::fs::read(&fixture.path).unwrap();
        let error = restore_at(
            &fixture.path,
            None,
            |_| Ok(fixture.legacy_services()),
            |name| Ok(fixture.dns.borrow()[name].clone()),
            |_, _, _| Ok(()), // A successful exit status without a settings change.
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.contains("Wi-Fi") && error.contains("USB LAN"));
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
        fixture.restore(None, None).unwrap();
        assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["192.0.2.53"]);
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());
        assert!(!fixture.path.exists());
    }

    #[test]
    fn empty_verification_cannot_discard_restore_data() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("Wi-Fi", &["127.0.0.1"])]);
        let mut lists = [vec![Service::from("Wi-Fi")], Vec::new()].into_iter();
        let result = restore_at(
            &fixture.path,
            None,
            |_| Ok(lists.next().unwrap()),
            |_| unreachable!(),
            |_, _, _| Ok(()),
            |_| Ok(()),
        );
        assert!(result.is_err());
        assert!(fixture.path.exists());
    }

    #[test]
    fn normal_restore_preserves_other_loopback_dns() {
        let mut backup = restore_backup();
        backup.services[0].servers = vec!["127.0.0.2".into(), "::1".into()];
        let fixture = RestoreFixture::new(
            &backup,
            &[
                ("Wi-Fi", &["127.0.0.1"]),
                ("USB LAN", &["127.0.0.1"]),
                ("Other tool", &["127.0.0.3"]),
            ],
        );
        fixture.restore(None, None).unwrap();
        assert!(!fixture.path.exists());
        assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["127.0.0.2", "::1"]);
        assert_eq!(fixture.dns.borrow()["Other tool"], ["127.0.0.3"]);
        assert!(fixture.dns.borrow()["USB LAN"].is_empty());
    }

    #[test]
    fn legacy_backups_preserve_proven_original_loopback_but_reject_unknown_loopback() {
        for version in [1, 2] {
            let text = format!(
                "version = {version}\n[[services]]\nname = 'Wi-Fi'\nservers = ['127.0.0.2']\n"
            );
            let backup: Backup = toml::from_str(&text).unwrap();
            assert!(backup.takeover_servers.is_none());
            let fixture = RestoreFixture::new(
                &backup,
                &[("Wi-Fi", &["127.0.0.1"]), ("Unknown", &["127.0.0.1"])],
            );
            assert!(fixture.restore(None, None).unwrap_err().contains("Unknown"));
            assert_eq!(fixture.dns.borrow()["Wi-Fi"], ["127.0.0.2"]);
            assert!(fixture.path.exists());
            fixture
                .dns
                .borrow_mut()
                .insert("Unknown".into(), vec!["198.51.100.53".into()]);
            fixture.restore(None, None).unwrap();
            assert!(!fixture.path.exists());
        }
    }

    #[test]
    fn services_appearing_during_restore_are_verified() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("Wi-Fi", &["127.0.0.1"])]);
        let mut lists = 0;
        let error = restore_at(
            &fixture.path,
            None,
            |_| {
                lists += 1;
                Ok(if lists == 1 {
                    vec!["Wi-Fi".into()]
                } else {
                    vec!["Wi-Fi".into(), "New service".into()]
                })
            },
            |name| {
                Ok(if name == "Wi-Fi" {
                    vec!["192.0.2.53".into()]
                } else {
                    vec!["127.0.0.1".into()]
                })
            },
            |_, _, _| Ok(()),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.contains("New service"));
        assert!(fixture.path.exists());
    }

    #[test]
    fn verification_list_error_retains_backup() {
        let fixture = RestoreFixture::new(&restore_backup(), &[]);
        let mut lists = 0;
        let error = restore_at(
            &fixture.path,
            None,
            |_| {
                lists += 1;
                if lists == 1 {
                    Ok(Vec::new())
                } else {
                    Err("list failed".into())
                }
            },
            |_| panic!("no service DNS should be read"),
            |_, _, _| panic!("no service DNS should be written"),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.contains("list failed"));
        assert!(fixture.path.exists());
    }

    #[test]
    fn takeover_state_matrix() {
        assert_eq!(classify(false, false), TakeoverState::NotTakenOver);
        assert_eq!(classify(true, true), TakeoverState::Active);
        assert_eq!(classify(true, false), TakeoverState::Indeterminate);
        assert_eq!(classify(false, true), TakeoverState::Corrupted);
    }
    #[test]
    fn location_mismatch_keeps_the_restore_snapshot_for_the_original_location() {
        let mut backup = restore_backup();
        backup.location = Some("Home".into());
        assert!(verify_location(&backup, "Home").is_ok());
        let error = verify_location(&backup, "Work").unwrap_err();
        assert!(error.contains("switch back to"));
        let decoded: Backup = toml::from_str(&toml::to_string(&backup).unwrap()).unwrap();
        assert_eq!(decoded.location.as_deref(), Some("Home"));
    }

    #[test]
    fn router_advertisement_dns_ignores_withdrawn_and_unrelated_options() {
        let summary = r#"
          rdnss option (25), length 24 (3):  lifetime 5400s, addr: 2001:db8::53
          rdnss option (25), length 24 (3):  lifetime 0s, addr: 2001:db8::12
          rdnss option (25), length 24 (3):  lifetime ???, addr: 2001:db8::11
          <unknown> option (7), length 8 (1): 2001:db8::9
        "#;
        assert_eq!(
            parse_ipconfig_summary(summary),
            ["[2001:db8::53]:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn parse_ipconfig_summary_extracts_multi_server_ipv4_and_dhcpv6_dns() {
        let summary = r#"
<dictionary> {
  IPv4 : <array> {
    0 : <dictionary> {
      DHCP : <dictionary> {
        router (ip_mult): {192.168.1.1}
        domain_name_server (ip_mult): {192.168.1.1, 8.8.8.8, 1.1.1.1}
      }
    }
  }
  IPv6 : <array> {
    0 : <dictionary> {
      DHCPv6 : <dictionary> {
        Options[3] = {
          SERVERID (2) Length 18: DUID UUID ABBB
          DNS_SERVERS (23) Length 32: fdfd:3b1d:1c26::1, 2001:4860:4860::8888
        }
      }
    }
  }
}
"#;
        assert_eq!(
            parse_ipconfig_summary(summary),
            [
                "192.168.1.1:53".parse::<SocketAddr>().unwrap(),
                "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
                "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                "[fdfd:3b1d:1c26::1]:53".parse::<SocketAddr>().unwrap(),
                "[2001:4860:4860::8888]:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn global_parser_skips_stale_unparseable_nameserver_entry() {
        let text = r#"
DNS configuration
resolver #1
  nameserver[0] : fe80::1%nonexistent_iface_99
  nameserver[1] : 1.1.1.1
  nameserver[2] : 8.8.8.8
"#;
        assert_eq!(
            parse_scutil_global_dns(text).unwrap(),
            [
                "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn release_on_startup_failure_skips_when_lifecycle_lock_is_held() {
        let fixture = RestoreFixture::new(&restore_backup(), &[("Wi-Fi", &["127.0.0.1"])]);
        let lock_path = fixture.root.join(".lifecycle.lock");
        let guard = FsLock::acquire(&lock_path).unwrap();

        let released = release_on_startup_failure_at(&lock_path, || {
            panic!("must not release while lifecycle lock is held")
        })
        .unwrap();
        assert!(!released);
        assert!(fixture.path.exists());

        drop(guard);
        // A child forked by a parallel test can briefly keep the lock.
        let released = (0..1000).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            release_on_startup_failure_at(&lock_path, || Ok(true)).unwrap()
        });
        assert!(released);
    }
}
