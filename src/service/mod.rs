mod launchd;
pub(crate) use launchd::is_loaded;

use crate::osdns::lock::{FsLock, LIFECYCLE_LOCK_PATH};
use crate::{atomic_file, config, osdns};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SUPPORT_DIR: &str = "/Library/Application Support/DNSRivet";
pub const CONFIG_PATH: &str = "/Library/Application Support/DNSRivet/config.toml";
pub const BINARY_PATH: &str = "/Library/Application Support/DNSRivet/dnsrivet";
pub const COMMAND_PATH: &str = "/usr/local/bin/dnsrivet";

pub fn start(
    config_path: Option<PathBuf>,
    generated_config: Option<String>,
) -> Result<String, String> {
    require_root()?;
    let _lifecycle = FsLock::acquire(Path::new(LIFECYCLE_LOCK_PATH))?;
    if launchd::is_loaded()? {
        return Err("service is already loaded; use `dnsrivet restart`".into());
    }
    match osdns::takeover_state() {
        osdns::TakeoverState::NotTakenOver => {}
        osdns::TakeoverState::Corrupted => {
            return Err(
                "a takeover-active marker exists without a DNS backup (state corrupted); \
                 run `dnsrivet stop` to clean up before starting"
                    .into(),
            );
        }
        osdns::TakeoverState::Active | osdns::TakeoverState::Indeterminate => {
            return Err(
                "a previous DNS backup is still present; run `dnsrivet stop` before starting"
                    .into(),
            );
        }
    }

    let destination = Path::new(CONFIG_PATH);
    let (replacement, loaded) = match config_candidate(config_path, generated_config)? {
        Some((bytes, loaded)) => (Some(bytes), loaded),
        None if destination.is_file() => (
            None,
            config::load(destination).map_err(|e| format!("{}: {e}", destination.display()))?,
        ),
        None => return Err(
            "no system config found; pass --config PATH or at least one --upstream TYPE=ENDPOINT"
                .into(),
        ),
    };
    let dns_ip = takeover_address(&loaded.config.listeners)?;

    // Hold all sockets until the plist is ready. This detects existing DNS
    // software and conflicts among our configured listeners before network
    // state is changed.
    let listeners = preflight_listeners(&loaded.config.listeners)?;
    let current_binary = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("resolve current executable: {e}"))?;
    let binary = install_binary(&current_binary)?;
    install_command(&binary, &current_binary)?;
    start_config_transaction(destination, replacement.as_deref(), || {
        launchd::write_plist(&binary, destination).map_err(StartFailure::Stopped)?;
        drop(listeners);

        let cleanup =
            |err: String| cleanup_failed_start(&err, launchd::bootout, launchd::remove_plist);
        bring_up(
            || launchd::set_enabled(true).and_then(|()| launchd::bootstrap()),
            || wait_for_dns(SocketAddr::new(dns_ip, 53), Duration::from_secs(15)),
            || osdns::take_over(dns_ip),
            osdns::backup_exists,
            cleanup,
        )
    })?;

    Ok(format!(
        "service started; system DNS now uses {dns_ip} (backup: {})",
        osdns::BACKUP_PATH
    ))
}

/// System DNS moves to the service only after the service has answered a query.
fn bring_up(
    register: impl FnOnce() -> Result<(), String>,
    probe: impl FnOnce() -> Result<(), String>,
    take_over: impl FnOnce() -> Result<(), String>,
    backup_exists: impl FnOnce() -> bool,
    cleanup: impl Fn(String) -> StartFailure,
) -> Result<(), StartFailure> {
    register().map_err(&cleanup)?;
    probe().map_err(|err| cleanup(format!("service started but failed its DNS probe: {err}")))?;
    take_over().map_err(|err| {
        if backup_exists() {
            StartFailure::Retain(format!(
                "DNS takeover failed and rollback was incomplete: {err}; the service was left running so any network service still using it can resolve—run `dnsrivet stop` to retry restoration"
            ))
        } else {
            cleanup(format!("DNS takeover failed: {err}"))
        }
    })
}

/// Restore system DNS while the service still answers. If that fails, leave it running.
fn restore_and_stop(
    release: impl FnOnce() -> Result<bool, String>,
    disable: impl FnOnce() -> Result<(), String>,
    bootout: impl FnOnce() -> Result<bool, String>,
) -> Result<(bool, bool), String> {
    let restored = release()?;
    disable()?;
    Ok((restored, bootout()?))
}

enum StartFailure {
    Stopped(String),
    // A live service may still depend on the replacement.
    Retain(String),
}

fn cleanup_failed_start(
    failure: &str,
    stop: impl FnOnce() -> Result<bool, String>,
    remove_plist: impl FnOnce() -> Result<(), String>,
) -> StartFailure {
    let stopped = match stop() {
        Ok(stopped) => stopped,
        Err(err) => {
            return StartFailure::Retain(format!(
                "{failure}; could not stop service: {err}; service may still be running, \
                 so the launchd plist was retained; run `dnsrivet stop` to retry"
            ));
        }
    };
    let status = if stopped {
        "service was stopped"
    } else {
        "service was not loaded"
    };
    StartFailure::Stopped(match remove_plist() {
        Ok(()) => format!("{failure}; {status}"),
        Err(err) => format!("{failure}; {status}; could not remove launchd plist: {err}"),
    })
}

pub fn stop() -> Result<String, String> {
    require_root()?;
    let _lifecycle = FsLock::acquire(Path::new(LIFECYCLE_LOCK_PATH))?;
    let managed = launchd::is_installed() || launchd::is_loaded()?;
    let disable = || {
        if managed {
            launchd::set_enabled(false)
        } else {
            Ok(())
        }
    };
    let (restored, stopped) = restore_and_stop(osdns::release, disable, launchd::bootout)?;
    Ok(match (restored, stopped) {
        (true, true) => "service stopped and system DNS restored".into(),
        (true, false) => "service was not loaded; system DNS was restored".into(),
        (false, true) => {
            "service stopped; no DNSRivet DNS backup existed, so DNS was unchanged".into()
        }
        (false, false) => "service is not loaded; DNS was unchanged".into(),
    })
}

pub fn legacy_daemon_warning() -> Option<&'static str> {
    launchd::migration_warning(Some(std::process::id()))
}

pub fn restart(
    config_path: Option<PathBuf>,
    generated_config: Option<String>,
) -> Result<String, String> {
    require_root()?;
    let _lifecycle = FsLock::acquire(Path::new(LIFECYCLE_LOCK_PATH))?;
    if !launchd::is_loaded()? {
        return Err("service is not loaded; use `dnsrivet start`".into());
    }
    if let Some(warning) = launchd::migration_warning(None) {
        eprintln!("warning: {warning}");
    }
    let addr = match prepare_restart(
        config_path,
        generated_config,
        installed_probe_address,
        refresh_installed_binary,
    )? {
        Restart::Installed(addr) => addr,
        Restart::Replacement(bytes) => return restart_with_config(&bytes),
    };
    launchd::restart().map_err(launchd::explain_if_stopped)?;
    wait_for_dns(addr, Duration::from_secs(15))?;
    // The restarted daemon reconciles the takeover itself on its immediate
    // first watchdog tick; this CLI only observes the result and never
    // touches DNS settings.
    Ok(match osdns::takeover_state() {
        osdns::TakeoverState::Active => {
            if wait_for_reassertion(addr.ip(), Duration::from_secs(15)) {
                "service restarted; DNS probe passed and takeover verified".into()
            } else {
                "service restarted and DNS probe passed, but takeover verification did not \
                 complete in time; check `dnsrivet status`"
                    .into()
            }
        }
        osdns::TakeoverState::NotTakenOver => "service restarted and DNS probe passed".into(),
        osdns::TakeoverState::Indeterminate | osdns::TakeoverState::Corrupted => {
            "service restarted and DNS probe passed, but the takeover state is inconsistent; \
             run `dnsrivet stop` then `dnsrivet start` to re-establish it"
                .into()
        }
    })
}

enum Restart {
    Installed(SocketAddr),
    Replacement(Vec<u8>),
}

fn prepare_restart(
    config_path: Option<PathBuf>,
    generated_config: Option<String>,
    installed: impl FnOnce() -> Result<SocketAddr, String>,
    refresh: impl FnOnce() -> Result<(), String>,
) -> Result<Restart, String> {
    // Either source must have a usable listener before replacing the executable.
    let plan = match config_candidate(config_path, generated_config)? {
        Some((bytes, _)) => Restart::Replacement(bytes),
        None => Restart::Installed(installed()?),
    };
    refresh()?;
    Ok(plan)
}

/// Poll until every backed-up service points exactly at the takeover address
/// again (the daemon's first watchdog tick performs the actual reassert).
fn wait_for_reassertion(server: IpAddr, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(true) = osdns::takeover_intact(server) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// One status line for the takeover. "Armed" (backup + marker) is not proof
/// that queries flow through the proxy — inside the watchdog's check window
/// the system DNS can already be drifted — so when the installed config and
/// backup are readable (root), verify the actual per-service DNS lists too.
pub(crate) fn takeover_status() -> Result<String, String> {
    report_takeover(
        osdns::takeover_state(),
        nix::unistd::geteuid().is_root(),
        installed_probe_address,
        osdns::takeover_intact,
    )
}

fn report_takeover(
    state: osdns::TakeoverState,
    root: bool,
    installed: impl FnOnce() -> Result<SocketAddr, String>,
    intact: impl FnOnce(IpAddr) -> Result<bool, String>,
) -> Result<String, String> {
    match state {
        osdns::TakeoverState::NotTakenOver => Ok("takeover: not active".into()),
        osdns::TakeoverState::Indeterminate => Err(
            "takeover: indeterminate (backup without marker); watchdog paused; run `sudo dnsrivet stop`".into()
        ),
        osdns::TakeoverState::Corrupted => Err(
            "takeover: state corrupted (marker without backup); run `sudo dnsrivet stop`".into()
        ),
        osdns::TakeoverState::Active => match installed() {
            Ok(addr) => match intact(addr.ip()) {
                Ok(true) => Ok("takeover: active".into()),
                Ok(false) => Err("takeover: armed but drifted (system DNS is not pointing at the proxy); the watchdog reasserts it within its check interval".into()),
                Err(err) => Err(format!("takeover: armed (verification failed: {err})")),
            },
            // Non-root callers may be unable to inspect a healthy takeover.
            Err(_) if !root => Ok("takeover: armed (rerun with sudo to verify the system DNS)".into()),
            Err(err) => Err(format!("takeover: armed (installed configuration unavailable: {err})")),
        },
    }
}

pub fn status() -> Result<String, String> {
    let takeover = takeover_status().unwrap_or_else(|message| message);
    if !launchd::is_loaded()? {
        return Ok(format!(
            "{}\n{takeover}",
            if launchd::is_installed() {
                "service: installed but stopped"
            } else {
                "service: not installed"
            }
        ));
    }
    loaded_status(
        takeover,
        installed_probe_address(),
        osdns::current_loopback_dns,
    )
}

fn loaded_status(
    takeover: String,
    installed: Result<SocketAddr, String>,
    loopbacks: impl FnOnce() -> Result<Vec<SocketAddr>, String>,
) -> Result<String, String> {
    let addresses = match installed {
        Ok(addr) => vec![addr],
        Err(config_err) => {
            let addresses = loopbacks()?;
            if addresses.is_empty() {
                // No readable config and no loopback resolver to probe —
                // exactly the drifted-takeover situation where diagnostics
                // matter most; report what is known instead of erroring out.
                return Ok(format!(
                    "service: loaded; DNS probe unavailable ({config_err})\n{takeover}"
                ));
            }
            addresses
        }
    };
    let mut failures = Vec::new();
    for addr in addresses {
        match wait_for_dns(addr, Duration::from_secs(2)) {
            Ok(()) => {
                let mut report =
                    format!("service: loaded; DNS probe at {addr}: healthy\n{takeover}");
                if let Some(summary) = crate::control::try_summary(None) {
                    report.push('\n');
                    report.push_str(&summary);
                }
                return Ok(report);
            }
            Err(err) => failures.push(format!("{addr}: {err}")),
        }
    }
    Ok(format!(
        "service: loaded; DNS probe failed ({})\n{takeover}",
        failures.join("; ")
    ))
}

pub fn uninstall() -> Result<String, String> {
    require_root()?;
    let _lifecycle = FsLock::acquire(Path::new(LIFECYCLE_LOCK_PATH))?;
    let managed = launchd::is_installed() || launchd::is_loaded()?;
    let disable = || {
        if managed {
            launchd::set_enabled(false)
        } else {
            Ok(())
        }
    };
    let (restored, stopped) = restore_and_stop(osdns::release, disable, launchd::bootout)?;
    launchd::remove_plist()?;
    remove_command()?;
    remove_installed_binary()?;
    // Clear the persistent launchd disabled override now that no job remains.
    if managed {
        launchd::set_enabled(true)?;
    }
    Ok(format!(
        "service uninstalled{}{}; config preserved at {CONFIG_PATH}",
        if stopped { " and stopped" } else { "" },
        if restored {
            "; system DNS restored"
        } else {
            "; DNS unchanged"
        }
    ))
}

fn require_root() -> Result<(), String> {
    if nix::unistd::geteuid().is_root() {
        Ok(())
    } else {
        Err("this command changes a system LaunchDaemon or DNS settings; rerun it with sudo".into())
    }
}

fn start_config_transaction(
    destination: &Path,
    replacement: Option<&[u8]>,
    activate: impl FnOnce() -> Result<(), StartFailure>,
) -> Result<(), String> {
    let previous = if let Some(bytes) = replacement {
        let saved = match std::fs::read(destination) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(format!(
                    "read installed config {}: {err}",
                    destination.display()
                ));
            }
        };
        write_config(destination, bytes)?;
        saved
    } else {
        None
    };
    let failure = match activate() {
        Ok(()) => return Ok(()),
        Err(StartFailure::Retain(err)) if replacement.is_some() => {
            return Err(format!("{err}; replacement configuration retained"));
        }
        Err(StartFailure::Retain(err)) => return Err(err),
        Err(StartFailure::Stopped(err)) if replacement.is_none() => return Err(err),
        Err(StartFailure::Stopped(err)) => err,
    };
    let rollback = match previous {
        Some(bytes) => write_config(destination, &bytes),
        None => std::fs::remove_file(destination).map_err(|e| e.to_string()),
    };
    match rollback {
        Ok(()) => Err(format!("{failure}; configuration change rolled back")),
        Err(err) => Err(format!(
            "{failure}; configuration rollback failed for {}: {err}",
            destination.display()
        )),
    }
}

/// A new configuration that the service can run with, not only one that parses.
fn config_candidate(
    explicit: Option<PathBuf>,
    generated: Option<String>,
) -> Result<Option<(Vec<u8>, config::Loaded)>, String> {
    let load = |text: &str| {
        let loaded = config::load_text(text)?;
        takeover_address(&loaded.config.listeners)?;
        Ok::<_, String>(loaded)
    };
    match (explicit, generated) {
        (Some(_), Some(_)) => Err("config path and generated config cannot be combined".into()),
        (Some(path), None) => {
            if !path.is_file() {
                return Err(format!("config file not found: {}", path.display()));
            }
            let bytes =
                std::fs::read(&path).map_err(|e| format!("read config {}: {e}", path.display()))?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|e| format!("{} is not UTF-8: {e}", path.display()))?;
            let loaded = load(text).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Some((bytes, loaded)))
        }
        (None, Some(text)) => {
            let loaded = load(&text)?;
            Ok(Some((text.into_bytes(), loaded)))
        }
        (None, None) => Ok(None),
    }
}

fn restart_with_config(replacement: &[u8]) -> Result<String, String> {
    let destination = Path::new(CONFIG_PATH);
    let previous = std::fs::read(destination)
        .map_err(|e| format!("read installed config {}: {e}", destination.display()))?;
    let verify_takeover = match osdns::takeover_state() {
        osdns::TakeoverState::Active => true,
        osdns::TakeoverState::NotTakenOver => false,
        _ => return Err("takeover state is inconsistent; restore it with `dnsrivet stop` before replacing the configuration".into()),
    };
    restart_config_transaction(
        &previous,
        replacement,
        |bytes| write_config(destination, bytes),
        || {
            launchd::restart()?;
            wait_for_dns(installed_probe_address()?, Duration::from_secs(15))
        },
        || {
            if verify_takeover
                && !wait_for_reassertion(installed_probe_address()?.ip(), Duration::from_secs(15))
            {
                return Err("DNS probe passed but system DNS takeover was not verified".into());
            }
            Ok(())
        },
    )
    .map_err(launchd::explain_if_stopped)
}

fn restart_config_transaction(
    previous: &[u8],
    replacement: &[u8],
    mut install: impl FnMut(&[u8]) -> Result<(), String>,
    mut reload: impl FnMut() -> Result<(), String>,
    mut verify: impl FnMut() -> Result<(), String>,
) -> Result<String, String> {
    install(replacement)?;
    let result = reload().and_then(|()| verify());
    match result {
        Ok(()) => Ok("configuration installed; service restarted and DNS checks passed".into()),
        Err(err) => {
            if let Err(rollback_write_err) = install(previous) {
                return Err(format!(
                    "new configuration failed: {err}; rollback could not restore the previous configuration: {rollback_write_err}; the replacement configuration remains installed"
                ));
            }
            let rollback = reload().and_then(|()| verify());
            match rollback {
                Ok(()) => Err(format!(
                    "new configuration failed: {err}; previous configuration restored and restarted"
                )),
                Err(rollback_err) => Err(format!(
                    "new configuration failed: {err}; previous configuration was restored but its restart failed: {rollback_err}"
                )),
            }
        }
    }
}

fn write_config(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_file::write(path, 0o600, |file, _| file.write_all(bytes))
        .map_err(|e| format!("install config {}: {e}", path.display()))
}

fn install_binary(source: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(SUPPORT_DIR)
        .map_err(|e| format!("create support directory {SUPPORT_DIR}: {e}"))?;
    install_binary_at(source, Path::new(BINARY_PATH))?;
    Ok(PathBuf::from(BINARY_PATH))
}

fn install_binary_at(source: &Path, destination: &Path) -> Result<(), String> {
    let mut source_file = std::fs::File::open(source)
        .map_err(|e| format!("read executable {}: {e}", source.display()))?;
    atomic_file::write(destination, 0o755, |file, _| {
        std::io::copy(&mut source_file, file).map(|_| ())
    })
    .map_err(|e| format!("install executable {}: {e}", destination.display()))
}

/// Refresh the daemon copy when `restart` is invoked from a package manager's
/// binary. Calls through DNSRivet's own stable link resolve to `BINARY_PATH`
/// and therefore remain a no-op.
fn refresh_installed_binary() -> Result<(), String> {
    let current = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("resolve current executable: {e}"))?;
    let installed =
        std::fs::canonicalize(BINARY_PATH).unwrap_or_else(|_| PathBuf::from(BINARY_PATH));
    if current != installed {
        install_binary(&current)?;
    }
    Ok(())
}

fn install_command(binary: &Path, invoking_binary: &Path) -> Result<(), String> {
    install_command_at(Path::new(COMMAND_PATH), binary, invoking_binary)
}

fn install_command_at(command: &Path, binary: &Path, invoking_binary: &Path) -> Result<(), String> {
    let parent = command
        .parent()
        .ok_or_else(|| format!("command path {} has no parent", command.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create command directory {}: {e}", parent.display()))?;

    match std::fs::symlink_metadata(command) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = std::fs::read_link(command)
                .map_err(|e| format!("read command link {}: {e}", command.display()))?;
            if target != binary {
                // Homebrew owns its prefix link. If that link resolves to the
                // executable which invoked `start`, leave it under Homebrew's
                // ownership instead of replacing it with DNSRivet's link.
                if paths_resolve_to_same_file(command, invoking_binary) {
                    return Ok(());
                }
                return Err(format!(
                    "refusing to replace command link {} -> {}",
                    command.display(),
                    target.display()
                ));
            }
        }
        Ok(_) => {
            if paths_resolve_to_same_file(command, invoking_binary) {
                return Ok(());
            }
            return Err(format!(
                "refusing to replace existing command path {}",
                command.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("inspect command path {}: {err}", command.display())),
    }

    let temporary = parent.join(format!(".dnsrivet-link-{}.tmp", std::process::id()));
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("remove stale command link: {err}")),
    }
    symlink(binary, &temporary)
        .map_err(|e| format!("create command link {}: {e}", temporary.display()))?;
    std::fs::rename(&temporary, command)
        .map_err(|e| format!("install command link {}: {e}", command.display()))
}

fn paths_resolve_to_same_file(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn remove_command() -> Result<(), String> {
    remove_command_at(Path::new(COMMAND_PATH), Path::new(BINARY_PATH))
}

fn remove_command_at(command: &Path, binary: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(command) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = std::fs::read_link(command)
                .map_err(|e| format!("read command link {}: {e}", command.display()))?;
            if target == binary {
                std::fs::remove_file(command)
                    .map_err(|e| format!("remove command link {}: {e}", command.display()))?;
            } else {
                eprintln!(
                    "warning: command link {} now points to {}; leaving it untouched",
                    command.display(),
                    target.display()
                );
            }
            Ok(())
        }
        Ok(_) => {
            eprintln!(
                "warning: command path {} is no longer a DNSRivet link; leaving it untouched",
                command.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("inspect command path {}: {err}", command.display())),
    }
}

fn remove_installed_binary() -> Result<(), String> {
    match std::fs::remove_file(BINARY_PATH) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove installed executable {BINARY_PATH}: {err}")),
    }
}

/// Also used by the daemon's takeover watchdog to derive the guarded address.
pub(crate) fn takeover_address(listeners: &[SocketAddr]) -> Result<IpAddr, String> {
    listeners
        .iter()
        .find(|addr| {
            let ip = addr.ip().to_canonical();
            addr.port() == 53 && ip.is_loopback() && ip.is_ipv4()
        })
        .or_else(|| {
            listeners
                .iter()
                .find(|addr| addr.port() == 53 && addr.ip().to_canonical().is_loopback())
        })
        .map(|addr| addr.ip().to_canonical())
        .ok_or_else(|| {
            "service mode requires a loopback listener on port 53 (normally 127.0.0.1:53)".into()
        })
}

struct BoundListeners {
    _udp: Vec<UdpSocket>,
    _tcp: Vec<TcpListener>,
}

fn preflight_listeners(addresses: &[SocketAddr]) -> Result<BoundListeners, String> {
    let mut udp = Vec::new();
    let mut tcp = Vec::new();
    for addr in addresses {
        udp.push(
            UdpSocket::bind(addr)
                .map_err(|e| format!("cannot start: UDP listener {addr} is unavailable: {e}"))?,
        );
        tcp.push(
            TcpListener::bind(addr)
                .map_err(|e| format!("cannot start: TCP listener {addr} is unavailable: {e}"))?,
        );
    }
    Ok(BoundListeners {
        _udp: udp,
        _tcp: tcp,
    })
}

fn installed_probe_address() -> Result<SocketAddr, String> {
    let loaded = config::load(Path::new(CONFIG_PATH)).map_err(|e| format!("{CONFIG_PATH}: {e}"))?;
    Ok(SocketAddr::new(
        takeover_address(&loaded.config.listeners)?,
        53,
    ))
}

fn wait_for_dns(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    // Keep the source port and ID stable across retries. A valid answer
    // to the first datagram may arrive after the second has gone out.
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket.connect(addr).map_err(|e| e.to_string())?;

    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u16;
    let mut query = crate::probe::QUERY.to_vec();
    query[..2].copy_from_slice(&id.to_be_bytes());
    let mut response = [0u8; 4096];
    let mut last_error = "no response".to_string();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        socket
            .set_write_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        let result = socket.send(&query).and_then(|_| {
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            if wait.is_zero() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            socket.set_read_timeout(Some(wait))?;
            socket.recv(&mut response)
        });
        match result {
            Ok(n) if n >= 2 && response[..2] == id.to_be_bytes() => {
                let reply = &response[..n];
                let result = if crate::upstream::legacy::is_truncated(reply)
                    && crate::wire::validate_response(&query, reply).is_ok()
                {
                    retry_probe_tcp(addr, &query, deadline)
                        .map_err(|err| format!("truncated UDP response, TCP retry failed: {err}"))
                } else {
                    crate::probe::check_response(reply).map_err(str::to_owned)
                };
                match result {
                    Ok(()) => return Ok(()),
                    Err(err) => last_error = err,
                }
            }
            Ok(_) => last_error = "invalid DNS probe response".into(),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(err) => last_error = err.to_string(),
        }
        // Avoid spinning when launchd has not opened the listener yet.
        std::thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(200)),
        );
    }
    Err(last_error)
}

// The service CLI is synchronous. Only a matching TC reply needs the async
// DNS transport, which checks the TCP transaction ID and question for us.
fn retry_probe_tcp(addr: SocketAddr, query: &[u8], deadline: Instant) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())?;
    runtime.block_on(async {
        let request = crate::upstream::legacy::query_tcp(addr, query);
        let reply = tokio::time::timeout_at(deadline.into(), request)
            .await
            .map_err(|_| "probe deadline expired")??;
        crate::probe::check_response(&reply).map_err(str::to_owned)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_validates_both_sources_before_refreshing_the_executable() {
        let address: SocketAddr = "127.0.0.1:53".parse().unwrap();
        for port in [0, 53, 5354] {
            let config = format!(
                "[listener.0]\nip='127.0.0.1'\nport={port}\n[upstream.0]\nendpoint='192.0.2.1'"
            );
            let refreshed = std::cell::Cell::new(false);
            let result = prepare_restart(
                None,
                Some(config.clone()),
                || panic!("read installed config"),
                || {
                    refreshed.set(true);
                    Ok(())
                },
            );
            assert_eq!(refreshed.get(), port == 53);
            match result {
                Ok(Restart::Replacement(bytes)) => assert_eq!(bytes, config.as_bytes()),
                Err(_) if port != 53 => {}
                _ => panic!("wrong plan for port {port}"),
            }
        }
        let result = prepare_restart(None, None, || Err("invalid".into()), || panic!("refreshed"));
        assert!(matches!(result, Err(e) if e == "invalid"));
        let result = prepare_restart(None, None, || Ok(address), || Ok(()));
        assert!(matches!(result, Ok(Restart::Installed(addr)) if addr == address));
        let result = prepare_restart(None, None, || Ok(address), || Err("copy".into()));
        assert!(matches!(result, Err(e) if e == "copy"));
    }

    #[test]
    fn status_distinguishes_a_marker_from_verified_takeover_and_private_config() {
        use osdns::TakeoverState::*;
        for (state, ok, detail) in [
            (NotTakenOver, true, "not active"),
            (Indeterminate, false, "watchdog paused"),
            (Corrupted, false, "marker without backup"),
        ] {
            let result = report_takeover(state, true, || unreachable!(), |_| unreachable!());
            assert_eq!(result.is_ok(), ok);
            assert!(result.unwrap_or_else(|e| e).contains(detail));
        }
        let address: SocketAddr = "127.0.0.2:53".parse().unwrap();
        for (check, active, detail) in [
            (Ok(true), true, "takeover: active"),
            (Ok(false), false, "drifted"),
            (Err("unreadable".into()), false, "verification failed"),
        ] {
            let result = report_takeover(
                Active,
                true,
                || Ok(address),
                |ip| {
                    assert_eq!(ip, address.ip());
                    check
                },
            );
            assert_eq!(result.is_ok(), active);
            assert!(result.unwrap_or_else(|e| e).contains(detail));
        }
        for root in [false, true] {
            let result =
                report_takeover(Active, root, || Err("private".into()), |_| unreachable!());
            assert_eq!(result.is_err(), root);
            let note = result.unwrap_or_else(|e| e);
            assert!(note.contains(if root { "unavailable" } else { "sudo" }));
            let report = loaded_status(note.clone(), Err("private".into()), || Ok(vec![])).unwrap();
            assert!(report.contains("loaded") && report.contains("probe unavailable"));
            assert!(report.contains(&note) && !report.contains("takeover: active"));
        }
    }

    #[test]
    fn verify_restart_transaction() {
        use std::cell::{Cell, RefCell};

        // A transaction is a prefix of write, reload, verify. Only a failure
        // after publication starts a second transaction with the old bytes.
        let prefixes = ["W", "WR", "WRV", "WRV"];
        for activate in 0..=3 {
            for restore in 0..=3 {
                let trace = RefCell::new(String::new());
                let previous = Cell::new(true);
                let step = |action: char, index: usize, rollback: bool| {
                    trace.borrow_mut().push(if rollback {
                        action.to_ascii_lowercase()
                    } else {
                        action
                    });
                    let (fail, problem) = if rollback {
                        (restore, "fault-B")
                    } else {
                        (activate, "fault-A")
                    };
                    (fail != index)
                        .then_some(())
                        .ok_or_else(|| problem.to_string())
                };
                let result = restart_config_transaction(
                    b"old",
                    b"new",
                    |bytes| {
                        assert!(bytes == b"old" || bytes == b"new");
                        let rollback = bytes == b"old";
                        step('W', 0, rollback)?;
                        previous.set(rollback);
                        Ok(())
                    },
                    || step('R', 1, previous.get()),
                    || step('V', 2, previous.get()),
                );
                let rollback = matches!(activate, 1 | 2);
                let mut expected = prefixes[activate].to_owned();
                if rollback {
                    expected += &prefixes[restore].to_ascii_lowercase();
                }
                assert_eq!(
                    *trace.borrow(),
                    expected,
                    "activate={activate} restore={restore}"
                );
                assert_eq!(previous.get(), activate == 0 || (rollback && restore != 0));
                assert_eq!(result.is_ok(), activate == 3);
                if let Err(error) = result {
                    assert!(error.contains("fault-A"), "{error}");
                    assert_eq!(
                        error.contains("fault-B"),
                        rollback && restore != 3,
                        "{error}"
                    );
                }
            }
        }
    }

    #[test]
    fn dns_probe_waits_for_a_matching_complete_answer() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut query = [0; 512];
            for case in [
                "wrong question",
                "truncated",
                "unrelated",
                "alias only",
                "valid",
            ] {
                let (n, peer) = socket.recv_from(&mut query).unwrap();
                let mut answer = query[..n].to_vec();
                answer[2] |= 0x80;
                answer[7] = 1;
                match case {
                    "wrong question" => answer[13] = b'x',
                    "truncated" => answer[2] |= 0x02,
                    _ => {}
                }
                if case == "alias only" {
                    answer
                        .extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, b'x', 0]);
                } else {
                    let owner = if case == "unrelated" { 20 } else { 12 };
                    answer.extend_from_slice(&[
                        0xc0, owner, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 192, 0, 2, 1,
                    ]);
                }
                socket.send_to(&answer, peer).unwrap();
            }
        });
        wait_for_dns(addr, Duration::from_secs(4)).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn dns_probe_rejects_trailing_bytes_after_all_declared_sections() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut query = [0; 512];
            let (n, peer) = socket.recv_from(&mut query).unwrap();
            let mut reply = probe_answer(&query[..n], 1, false);
            reply.push(0xff);
            socket.send_to(&reply, peer).unwrap();
        });
        let result = wait_for_dns(addr, Duration::from_secs(1));
        assert!(
            result.is_err(),
            "accepted response with trailing data: {result:?}"
        );
        server.join().unwrap();
    }

    fn probe_answer(query: &[u8], count: u8, truncated: bool) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] |= 0x80 | if truncated { 0x02 } else { 0 };
        reply[6..8].copy_from_slice(&u16::from(count).to_be_bytes());
        for suffix in 1..=count {
            reply
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, suffix]);
        }
        reply
    }

    fn send_truncated_probe(udp: &UdpSocket) {
        udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut query = [0; 512];
        let (n, peer) = udp.recv_from(&mut query).unwrap();
        assert_eq!(&query[2..n], &crate::probe::QUERY[2..]);
        let reply = probe_answer(&query[..n], 30, true);
        assert_eq!(reply.len(), 509);
        udp.send_to(&reply, peer).unwrap();
    }

    #[test]
    fn dns_probe_retries_truncated_udp_and_checks_the_full_tcp_answer() {
        use std::io::Read;

        let (addr, udp, tcp) = crate::test_dns::bind("127.0.0.1:0");
        let server = std::thread::spawn(move || {
            // A matching TCP frame without a terminal A, or still truncated,
            // must never mark the service ready. The third attempt succeeds.
            for (count, truncated) in [(0, false), (30, true), (31, false)] {
                send_truncated_probe(&udp);
                let (mut stream, _) = tcp.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut length = [0; 2];
                stream.read_exact(&mut length).unwrap();
                let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut query).unwrap();
                assert_eq!(&query[2..], &crate::probe::QUERY[2..]);
                let answer = probe_answer(&query, count, truncated);
                if count == 31 {
                    assert_eq!(answer.len(), 525);
                }
                stream
                    .write_all(&(answer.len() as u16).to_be_bytes())
                    .unwrap();
                stream.write_all(&answer).unwrap();
            }
        });
        wait_for_dns(addr, Duration::from_secs(3)).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn dns_probe_rejects_truncated_udp_when_tcp_is_unavailable() {
        let (addr, udp, tcp) = crate::test_dns::bind("127.0.0.1:0");
        drop(tcp);
        let server = std::thread::spawn(move || send_truncated_probe(&udp));
        let error = wait_for_dns(addr, Duration::from_millis(180)).unwrap_err();
        assert!(error.contains("TCP retry failed"), "{error}");
        server.join().unwrap();
    }

    #[test]
    fn dns_probe_tcp_reads_share_the_udp_deadline() {
        let (addr, udp, tcp) = crate::test_dns::bind("127.0.0.1:0");
        let server = std::thread::spawn(move || {
            send_truncated_probe(&udp);
            let (mut stream, _) = tcp.accept().unwrap();
            // Keep the connection open with an incomplete length prefix.
            stream.write_all(&[0]).unwrap();
            stream
        });
        let start = Instant::now();
        let error = wait_for_dns(addr, Duration::from_millis(180)).unwrap_err();
        assert!(error.contains("probe deadline expired"), "{error}");
        assert!(start.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }

    #[test]
    fn dns_probe_accepts_a_late_answer_to_the_first_attempt() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut query = [0; 512];
            let (n, peer) = socket.recv_from(&mut query).unwrap();
            let mut answer = query[..n].to_vec();
            answer[2] |= 0x80;
            answer[7] = 1;
            answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1]);
            std::thread::sleep(Duration::from_millis(1250));
            socket.send_to(&answer, peer).unwrap();
        });
        wait_for_dns(addr, Duration::from_secs(2)).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn dns_probe_clamps_the_last_wait_to_the_remaining_budget() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let start = Instant::now();
        assert!(wait_for_dns(silent.local_addr().unwrap(), Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn config_restart_rolls_back_when_probe_succeeds_but_takeover_fails() {
        use std::cell::RefCell;
        // Model A -> B: the new listener works, but renamed-service/history
        // guards prevent the watchdog from moving system DNS away from A.
        let installed = RefCell::new(b"A".to_vec());
        let running = RefCell::new(b"A".to_vec());
        let mut loads = 0;
        let error = restart_config_transaction(
            b"A",
            b"B",
            |bytes| {
                *installed.borrow_mut() = bytes.to_vec();
                Ok(())
            },
            || {
                *running.borrow_mut() = installed.borrow().clone();
                loads += 1;
                Ok(())
            },
            || {
                if *running.borrow() == b"B" {
                    Err("system DNS still points at A".into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(error.contains("system DNS still points at A"));
        assert!(error.contains("previous configuration restored and restarted"));
        assert_eq!(*installed.borrow(), b"A");
        assert_eq!(*running.borrow(), b"A");
        assert_eq!(loads, 2);
    }

    #[test]
    fn failed_rollback_write_reports_the_activation_error_and_retained_config() {
        let mut installed = b"A".to_vec();
        let mut restarts = 0;
        let message = restart_config_transaction(
            b"A",
            b"B",
            |bytes| {
                if bytes == b"A" {
                    return Err("no space left".into());
                }
                installed = bytes.to_vec();
                Ok(())
            },
            || {
                restarts += 1;
                Err("new listener failed".into())
            },
            || panic!("failed reload should skip verification"),
        )
        .unwrap_err();
        assert_eq!(installed, b"B");
        assert_eq!(restarts, 1);
        assert!(message.contains("no space left"), "{message}");
        assert!(message.contains("new listener failed"), "{message}");
        assert!(message.contains("rollback"), "{message}");
        assert!(
            message.contains("replacement configuration remains installed"),
            "{message}"
        );
    }

    #[test]
    fn verified_config_restart_keeps_replacement_and_reports_rollback_failures() {
        use std::cell::RefCell;
        for verify_ok in [true, false] {
            let installed = RefCell::new(Vec::new());
            let mut loads = 0;
            let result = restart_config_transaction(
                b"A",
                b"B",
                |bytes| {
                    *installed.borrow_mut() = bytes.to_vec();
                    Ok(())
                },
                || {
                    loads += 1;
                    if loads == 2 {
                        Err("old listener failed".into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    if verify_ok {
                        Ok(())
                    } else {
                        Err("takeover failed".into())
                    }
                },
            );
            if verify_ok {
                assert!(result.is_ok());
                assert_eq!(*installed.borrow(), b"B");
                assert_eq!(loads, 1);
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .contains("restart failed: old listener failed")
                );
                assert_eq!(*installed.borrow(), b"A");
            }
        }
    }

    #[test]
    fn binary_install_streams_large_files_and_can_replace_its_source() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "dnsrivet-binary-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let source = root.join("source");
        let destination = root.join("installed");
        let mut original = std::fs::File::create(&source).unwrap();
        for byte in 0..128u8 {
            original.write_all(&[byte; 65536]).unwrap();
        }
        drop(original);

        install_binary_at(&source, &destination).unwrap();
        install_binary_at(&destination, &destination).unwrap();
        let mut installed = std::fs::File::open(&destination).unwrap();
        let mut bytes = [0; 65536];
        for byte in 0..128u8 {
            installed.read_exact(&mut bytes).unwrap();
            assert!(bytes.iter().all(|value| *value == byte));
        }
        assert_eq!(installed.read(&mut bytes).unwrap(), 0);
        assert_eq!(
            installed.metadata().unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn start_rolls_back_only_after_a_confirmed_stop() {
        let root = std::env::temp_dir().join(format!(
            "dnsrivet-start-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.toml");
        let read = || std::fs::read(&path).unwrap();
        let old = b"# installed\r\n  ";
        let new = b"# candidate\n";
        let error = start_config_transaction(&path, Some(new), || {
            assert_eq!(read(), new);
            Err(StartFailure::Stopped("bootstrap failed".into()))
        })
        .unwrap_err();
        assert!(error.contains("bootstrap failed"));
        assert!(!path.exists());
        std::fs::write(&path, old).unwrap();
        for failure in ["bootstrap", "probe", "takeover"] {
            start_config_transaction(&path, Some(new), || {
                assert_eq!(read(), new);
                Err(cleanup_failed_start(failure, || Ok(true), || Ok(())))
            })
            .unwrap_err();
            assert_eq!(read(), old);
        }
        start_config_transaction(&path, None, || Err(StartFailure::Stopped("probe".into())))
            .unwrap_err();
        assert_eq!(read(), old);
        let error = start_config_transaction(&path, Some(new), || {
            Err(StartFailure::Retain("still running".into()))
        })
        .unwrap_err();
        assert!(error.contains("configuration retained"));
        assert_eq!(read(), new);
        start_config_transaction(&path, Some(old), || Ok(())).unwrap();
        assert_eq!(read(), old);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_start_keeps_plist_when_stopping_fails() {
        let error = cleanup_failed_start(
            "DNS takeover failed: original error",
            || Err("launchctl bootout failed".into()),
            || panic!("must retain the plist while the service may still be running"),
        );
        let StartFailure::Retain(error) = error else {
            panic!()
        };
        assert!(error.contains("DNS takeover failed: original error"));
        assert!(error.contains("launchctl bootout failed"));
        assert!(error.contains("service may still be running"));
        assert!(error.contains("plist was retained"));
        assert!(!error.contains("service was stopped"));
    }

    #[test]
    fn failed_start_removes_plist_after_confirming_service_is_stopped() {
        use std::cell::Cell;

        for stopped in [true, false] {
            let stop_finished = Cell::new(false);
            let mut removed = false;
            let error = cleanup_failed_start(
                "DNS probe failed",
                || {
                    stop_finished.set(true);
                    Ok(stopped)
                },
                || {
                    assert!(
                        stop_finished.get(),
                        "stop must finish before removing the plist"
                    );
                    removed = true;
                    Ok(())
                },
            );
            let StartFailure::Stopped(error) = error else {
                panic!()
            };
            assert!(removed);
            assert!(error.contains("DNS probe failed"));
            assert!(error.contains(if stopped {
                "service was stopped"
            } else {
                "service was not loaded"
            }));
        }
    }

    #[test]
    fn failed_start_reports_plist_removal_failure() {
        let error = cleanup_failed_start(
            "DNS probe failed",
            || Ok(true),
            || Err("permission denied".into()),
        );
        let StartFailure::Stopped(error) = error else {
            panic!()
        };
        assert!(error.contains("DNS probe failed"));
        assert!(error.contains("service was stopped"));
        assert!(error.contains("could not remove launchd plist: permission denied"));
    }

    #[test]
    fn chooses_ipv4_loopback_listener_on_port_53() {
        for ipv4 in ["127.0.0.1:53", "[::ffff:127.0.0.1]:53"] {
            let listeners = ["[::1]:53".parse().unwrap(), ipv4.parse().unwrap()];
            assert_eq!(
                takeover_address(&listeners).unwrap().to_string(),
                "127.0.0.1",
                "{ipv4}"
            );
        }
        assert!(takeover_address(&["[::ffff:192.0.2.1]:53".parse().unwrap()]).is_err());
    }

    #[test]
    fn rejects_nonstandard_service_listener() {
        assert!(takeover_address(&["127.0.0.1:5354".parse().unwrap()]).is_err());
    }

    #[test]
    fn config_candidate_needs_a_service_listener() {
        let candidate = |port| {
            let listener = format!("[listener.0]\nip = '127.0.0.1'\nport = {port}\n");
            let upstream = "[upstream.0]\ntype = 'legacy'\nendpoint = '192.0.2.1'\n";
            config_candidate(None, Some(listener + upstream)).map(|found| found.is_some())
        };
        assert_eq!(candidate(53), Ok(true));
        assert!(candidate(5353).unwrap_err().contains("port 53"));
    }

    #[test]
    fn preflight_reports_an_occupied_tcp_listener() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        let err = match preflight_listeners(&[addr]) {
            Ok(_) => panic!("preflight unexpectedly accepted an occupied TCP port"),
            Err(err) => err,
        };
        assert!(err.contains("TCP listener"));
    }

    #[test]
    fn command_link_install_and_remove_are_ownership_safe() {
        let root = std::env::temp_dir().join(format!(
            "dnsrivet-command-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let binary = root.join("installed/dnsrivet");
        let command = root.join("bin/dnsrivet");
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::write(&binary, b"binary").unwrap();

        install_command_at(&command, &binary, &binary).unwrap();
        assert_eq!(std::fs::read_link(&command).unwrap(), binary);
        remove_command_at(&command, &binary).unwrap();
        assert!(!command.exists());

        std::fs::write(&command, b"unrelated").unwrap();
        assert!(install_command_at(&command, &binary, &binary).is_err());
        remove_command_at(&command, &binary).unwrap();
        assert_eq!(std::fs::read(&command).unwrap(), b"unrelated");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn leaves_package_manager_command_link_owned_by_package_manager() {
        let root = std::env::temp_dir().join(format!(
            "dnsrivet-package-manager-command-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let package_binary = root.join("cellar/dnsrivet");
        let installed_binary = root.join("support/dnsrivet");
        let command = root.join("bin/dnsrivet");
        std::fs::create_dir_all(package_binary.parent().unwrap()).unwrap();
        std::fs::create_dir_all(installed_binary.parent().unwrap()).unwrap();
        std::fs::create_dir_all(command.parent().unwrap()).unwrap();
        std::fs::write(&package_binary, b"package binary").unwrap();
        std::fs::write(&installed_binary, b"installed binary").unwrap();
        std::os::unix::fs::symlink(&package_binary, &command).unwrap();

        install_command_at(&command, &installed_binary, &package_binary).unwrap();
        assert_eq!(std::fs::read_link(&command).unwrap(), package_binary);
        remove_command_at(&command, &installed_binary).unwrap();
        assert!(command.is_symlink());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn system_dns_never_points_at_a_service_that_is_not_answering() {
        // Each operation succeeds or fails. Track what the machine is left with.
        for outcomes in 0..32u8 {
            let ok = |bit: u8| outcomes & (1 << bit) == 0;
            let result = |bit| ok(bit).then_some(()).ok_or_else(|| "failed".to_string());
            let answering = std::cell::Cell::new(false);
            let dns = std::cell::Cell::new(false);
            let safe = || assert!(!dns.get() || answering.get(), "outcomes {outcomes:05b}");
            let started = bring_up(
                || result(0),
                || result(1).inspect(|()| answering.set(true)),
                || {
                    dns.set(true);
                    safe();
                    // A failed takeover rolls back, or keeps its backup.
                    result(2).inspect_err(|_| dns.set(!ok(3)))
                },
                || !ok(3),
                |err| {
                    answering.set(false);
                    safe();
                    StartFailure::Stopped(err)
                },
            );
            assert_eq!(started.is_ok(), ok(0) && ok(1) && ok(2));
            safe();
            let _ = restore_and_stop(
                || result(4).map(|()| dns.replace(false)),
                || Ok(()),
                || Ok(answering.replace(false)),
            );
            safe();
        }
    }
}
