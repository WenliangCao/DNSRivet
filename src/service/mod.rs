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
    generated_config: Option<(String, config::Loaded)>,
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
        launchd::set_enabled(true)
            .and_then(|()| launchd::bootstrap())
            .map_err(cleanup)?;
        let probe_addr = SocketAddr::new(dns_ip, 53);
        wait_for_dns(probe_addr, Duration::from_secs(15))
            .map_err(|err| cleanup(format!("service started but failed its DNS probe: {err}")))?;

        if let Err(err) = osdns::take_over(dns_ip) {
            if osdns::backup_exists() {
                return Err(StartFailure::Retain(format!(
                    "DNS takeover failed and rollback was incomplete: {err}; the service was left running so any network service still using {dns_ip} can resolve—run `dnsrivet stop` to retry restoration"
                )));
            }
            return Err(cleanup(format!("DNS takeover failed: {err}")));
        }
        Ok(())
    })?;

    Ok(format!(
        "service started; system DNS now uses {dns_ip} (backup: {})",
        osdns::BACKUP_PATH
    ))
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
    let restored = osdns::release()?;
    let managed = launchd::is_installed() || launchd::is_loaded()?;
    if managed {
        launchd::set_enabled(false)?;
    }
    let stopped = launchd::bootout()?;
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
    generated_config: Option<(String, config::Loaded)>,
) -> Result<String, String> {
    require_root()?;
    let _lifecycle = FsLock::acquire(Path::new(LIFECYCLE_LOCK_PATH))?;
    if !launchd::is_loaded()? {
        return Err("service is not loaded; use `dnsrivet start`".into());
    }
    if let Some(warning) = launchd::migration_warning(None) {
        eprintln!("warning: {warning}");
    }
    if config_path.is_some() || generated_config.is_some() {
        let destination = Path::new(CONFIG_PATH);
        return restart_with_replacement(
            config_candidate(config_path, generated_config),
            || {
                std::fs::read(destination)
                    .map_err(|e| format!("read installed config {}: {e}", destination.display()))
            },
            osdns::takeover_state(),
            refresh_installed_binary,
            |bytes| write_config(destination, bytes),
            || {
                launchd::restart()?;
                wait_for_dns(installed_probe_address()?, Duration::from_secs(15))
            },
            |verify_takeover| {
                if verify_takeover
                    && !wait_for_reassertion(
                        installed_probe_address()?.ip(),
                        Duration::from_secs(15),
                    )
                {
                    return Err("DNS probe passed but system DNS takeover was not verified".into());
                }
                Ok(())
            },
        );
    }
    refresh_installed_binary()?;
    launchd::restart()?;
    let addr = installed_probe_address()?;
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
    match osdns::takeover_state() {
        osdns::TakeoverState::NotTakenOver => Ok("takeover: not active".into()),
        osdns::TakeoverState::Indeterminate => Err(
            "takeover: indeterminate (backup without marker); watchdog paused; run `sudo dnsrivet stop`".into()
        ),
        osdns::TakeoverState::Corrupted => Err(
            "takeover: state corrupted (marker without backup); run `sudo dnsrivet stop`".into()
        ),
        osdns::TakeoverState::Active => match installed_probe_address() {
            Ok(addr) => match osdns::takeover_intact(addr.ip()) {
                Ok(true) => Ok("takeover: active".into()),
                Ok(false) => Err("takeover: armed but drifted (system DNS is not pointing at the proxy); the watchdog reasserts it within its check interval".into()),
                Err(err) => Err(format!("takeover: armed (verification failed: {err})")),
            },
            // Non-root callers may be unable to inspect a healthy takeover.
            Err(_) if !nix::unistd::geteuid().is_root() => Ok("takeover: armed (rerun with sudo to verify the system DNS)".into()),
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
    let addresses = match installed_probe_address() {
        Ok(addr) => vec![addr],
        Err(config_err) => {
            let addresses = osdns::current_loopback_dns()?;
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
                return Ok(format!(
                    "service: loaded; DNS probe at {addr}: healthy\n{takeover}"
                ));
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
    let restored = osdns::release()?;
    let managed = launchd::is_installed() || launchd::is_loaded()?;
    if managed {
        launchd::set_enabled(false)?;
    }
    let stopped = launchd::bootout()?;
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

fn config_candidate(
    explicit: Option<PathBuf>,
    generated: Option<(String, config::Loaded)>,
) -> Result<Option<(Vec<u8>, config::Loaded)>, String> {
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
            let loaded = config::load_text(text).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Some((bytes, loaded)))
        }
        (None, Some((text, loaded))) => Ok(Some((text.into_bytes(), loaded))),
        (None, None) => Ok(None),
    }
}

fn prepare_config_restart(
    candidate: Result<Option<(Vec<u8>, config::Loaded)>, String>,
    read_previous: impl FnOnce() -> Result<Vec<u8>, String>,
    takeover_state: osdns::TakeoverState,
) -> Result<(Vec<u8>, Vec<u8>, bool), String> {
    let (replacement, loaded) =
        candidate?.expect("replacement requested when a config source is present");
    takeover_address(&loaded.config.listeners)?;
    let verify_takeover = match takeover_state {
        osdns::TakeoverState::Active => true,
        osdns::TakeoverState::NotTakenOver => false,
        osdns::TakeoverState::Indeterminate | osdns::TakeoverState::Corrupted => {
            return Err(
                "takeover state is inconsistent; restore it with `dnsrivet stop` before replacing the configuration"
                    .into(),
            );
        }
    };
    let previous = read_previous()?;
    Ok((previous, replacement, verify_takeover))
}

/// Complete all read-only candidate, listener, takeover-state, and backup
/// checks before modifying the installed binary or configuration.
fn restart_with_replacement(
    candidate: Result<Option<(Vec<u8>, config::Loaded)>, String>,
    read_previous: impl FnOnce() -> Result<Vec<u8>, String>,
    takeover_state: osdns::TakeoverState,
    refresh_binary: impl FnOnce() -> Result<(), String>,
    install: impl FnMut(&[u8]) -> Result<(), String>,
    reload: impl FnMut() -> Result<(), String>,
    mut verify: impl FnMut(bool) -> Result<(), String>,
) -> Result<String, String> {
    let (previous, replacement, verify_takeover) =
        prepare_config_restart(candidate, read_previous, takeover_state)?;
    refresh_binary()?;
    restart_config_transaction(&previous, &replacement, install, reload, || {
        verify(verify_takeover)
    })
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
            if let Err(restore_err) = install(previous) {
                return Err(format!(
                    "new configuration failed: {err}; could not restore previous configuration: {restore_err}"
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
    refresh_installed_binary_at(&current, Path::new(BINARY_PATH))
}

fn refresh_installed_binary_at(current: &Path, destination: &Path) -> Result<(), String> {
    let installed =
        std::fs::canonicalize(destination).unwrap_or_else(|_| destination.to_path_buf());
    if current != installed {
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create support directory {}: {e}", parent.display()))?;
        }
        install_binary_at(current, destination)?;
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
        .find(|addr| addr.port() == 53 && addr.ip().is_loopback() && addr.is_ipv4())
        .or_else(|| {
            listeners
                .iter()
                .find(|addr| addr.port() == 53 && addr.ip().is_loopback())
        })
        .map(SocketAddr::ip)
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
    let mut query = Vec::from(id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    query.extend_from_slice(&[3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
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
            Ok(n)
                if n >= 12
                    && response[..2] == id.to_be_bytes()
                    && response[2] & 0x80 != 0
                    && response[3] & 0x0f == 0
                    && u16::from_be_bytes([response[6], response[7]]) != 0 =>
            {
                return Ok(());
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let listeners = ["[::1]:53".parse().unwrap(), "127.0.0.1:53".parse().unwrap()];
        assert_eq!(
            takeover_address(&listeners).unwrap().to_string(),
            "127.0.0.1"
        );
    }

    #[test]
    fn rejects_nonstandard_service_listener() {
        assert!(takeover_address(&["127.0.0.1:5354".parse().unwrap()]).is_err());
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
    fn restart_rejects_invalid_replacement_before_touching_binary_config_or_service() {
        use std::cell::Cell;

        let root = std::env::temp_dir().join(format!(
            "dnsrivet-restart-preflight-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let pkg_bin = root.join("cellar-dnsrivet");
        let installed_bin = root.join("installed-dnsrivet");
        let bad_toml = root.join("bad.toml");
        let fg_toml = root.join("foreground.toml");
        let good_toml = root.join("good.toml");
        std::fs::write(&pkg_bin, b"new-binary").unwrap();
        std::fs::write(&installed_bin, b"old-binary").unwrap();
        std::fs::write(&bad_toml, b"[upstream.0]\nendpoint = [\n").unwrap();
        std::fs::write(
            &fg_toml,
            b"[listener.0]\nip = '127.0.0.1'\nport = 5353\n[upstream.0]\nendpoint = 'https://dns.example/dns-query'\n",
        )
        .unwrap();
        std::fs::write(
            &good_toml,
            b"[listener.0]\nip = '127.0.0.1'\nport = 53\n[upstream.0]\nendpoint = 'https://dns.example/dns-query'\n",
        )
        .unwrap();

        let fg_quick = config::quick_toml(
            &["127.0.0.1:5353".into()],
            &["https://dns.example/dns-query".into()],
            &[],
            None,
            None,
            false,
        )
        .unwrap();

        let cases = [
            (
                "missing file",
                config_candidate(Some(root.join("missing.toml")), None),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Active,
                "config file not found",
            ),
            (
                "invalid toml file",
                config_candidate(Some(bad_toml), None),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Active,
                "TOML parse error",
            ),
            (
                "foreground-only listener file",
                config_candidate(Some(fg_toml), None),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Active,
                "loopback listener on port 53",
            ),
            (
                "foreground-only quick config",
                config_candidate(None, Some(fg_quick)),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Active,
                "loopback listener on port 53",
            ),
            (
                "indeterminate takeover state",
                config_candidate(Some(good_toml.clone()), None),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Indeterminate,
                "takeover state is inconsistent",
            ),
            (
                "corrupted takeover state",
                config_candidate(Some(good_toml.clone()), None),
                Ok(b"old".to_vec()),
                osdns::TakeoverState::Corrupted,
                "takeover state is inconsistent",
            ),
            (
                "unreadable previous config",
                config_candidate(Some(good_toml), None),
                Err("read installed config: permission denied".into()),
                osdns::TakeoverState::Active,
                "permission denied",
            ),
        ];

        for (label, candidate, previous, state, expected_err) in cases {
            let refreshes = Cell::new(0usize);
            let writes = Cell::new(0usize);
            let reloads = Cell::new(0usize);
            let verifies = Cell::new(0usize);
            let err = restart_with_replacement(
                candidate,
                || previous,
                state,
                || {
                    refreshes.set(refreshes.get() + 1);
                    refresh_installed_binary_at(&pkg_bin, &installed_bin)
                },
                |_| {
                    writes.set(writes.get() + 1);
                    Ok(())
                },
                || {
                    reloads.set(reloads.get() + 1);
                    Ok(())
                },
                |_| {
                    verifies.set(verifies.get() + 1);
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(
                err.contains(expected_err),
                "{label}: expected {expected_err:?} in {err:?}"
            );
            assert_eq!(refreshes.get(), 0, "{label}: binary refresh ran");
            assert_eq!(writes.get(), 0, "{label}: config write ran");
            assert_eq!(reloads.get(), 0, "{label}: reload ran");
            assert_eq!(verifies.get(), 0, "{label}: verify ran");
            assert_eq!(
                std::fs::read(&installed_bin).unwrap(),
                b"old-binary",
                "{label}: installed binary modified"
            );
        }

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restart_accepts_ipv4_and_ipv6_loopback_53_and_handles_binary_refresh_and_rollback() {
        use std::cell::{Cell, RefCell};

        let root = std::env::temp_dir().join(format!(
            "dnsrivet-restart-valid-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let pkg_bin = root.join("cellar-dnsrivet");
        let installed_bin = root.join("installed-dnsrivet");
        std::fs::write(&pkg_bin, b"v2-binary").unwrap();
        std::fs::write(&installed_bin, b"v1-binary").unwrap();

        for (listener, state, expected_verify, same_path) in [
            ("127.0.0.1:53", osdns::TakeoverState::Active, true, true),
            ("[::1]:53", osdns::TakeoverState::NotTakenOver, false, false),
        ] {
            let (text, loaded) = config::quick_toml(
                &[listener.into()],
                &["https://dns.example/dns-query".into()],
                &[],
                None,
                None,
                false,
            )
            .unwrap();
            let source = if same_path { &installed_bin } else { &pkg_bin };
            let installed_cfg = RefCell::new(Vec::new());
            let verified_with = Cell::new(None);
            let reloads = Cell::new(0usize);
            restart_with_replacement(
                config_candidate(None, Some((text.clone(), loaded))),
                || Ok(b"old-config".to_vec()),
                state,
                || refresh_installed_binary_at(source, &installed_bin),
                |bytes| {
                    *installed_cfg.borrow_mut() = bytes.to_vec();
                    Ok(())
                },
                || {
                    reloads.set(reloads.get() + 1);
                    Ok(())
                },
                |verify_takeover| {
                    verified_with.set(Some(verify_takeover));
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(*installed_cfg.borrow(), text.as_bytes());
            assert_eq!(reloads.get(), 1);
            assert_eq!(verified_with.get(), Some(expected_verify));
            assert_eq!(
                std::fs::read(&installed_bin).unwrap(),
                if same_path {
                    b"v1-binary".as_slice()
                } else {
                    b"v2-binary".as_slice()
                }
            );
        }

        // Rollback write failure must preserve both the original failure and the restore error.
        let mut writes = 0usize;
        let err = restart_config_transaction(
            b"old",
            b"new",
            |_| {
                writes += 1;
                if writes == 1 {
                    Ok(())
                } else {
                    Err("disk full".into())
                }
            },
            || Err("DNS probe timed out".into()),
            || Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("DNS probe timed out"));
        assert!(err.contains("disk full"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_candidate_reuses_validated_quick_config_and_rejects_combined_sources() {
        let (text, loaded) = config::quick_toml(
            &["127.0.0.1:53".into()],
            &["https://dns.example/dns-query".into()],
            &[],
            None,
            None,
            false,
        )
        .unwrap();
        let expected_listeners = loaded.config.listeners.clone();
        let (bytes, reused) = config_candidate(None, Some((text.clone(), loaded)))
            .unwrap()
            .unwrap();
        assert_eq!(bytes, text.as_bytes());
        assert_eq!(reused.config.listeners, expected_listeners);

        let err =
            config_candidate(Some(PathBuf::from("other.toml")), Some((text, reused))).unwrap_err();
        assert!(err.contains("cannot be combined"));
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
}
