#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::disallowed_methods))]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

mod atomic_file;
mod cli;
mod config;
mod control;
mod doctor;
mod logger;
mod metrics;
#[allow(clippy::disallowed_methods)] // Callers on the reactor use spawn_blocking.
mod osdns;
mod probe;
mod proxy;
#[allow(clippy::disallowed_methods)] // Command line only.
mod service;
#[cfg(test)]
mod test_dns;
mod upstream;
mod wire;

/// Darwin CLOCK_MONOTONIC advances during sleep, unlike the uptime clock
/// used by std::time::Instant. Wall-clock corrections cannot rewind it.
/// Keep ordinary network deadlines on Instant.
const TTL_CLOCK: nix::time::ClockId = nix::time::ClockId::CLOCK_MONOTONIC;

fn ttl_now() -> std::time::Duration {
    nix::time::clock_gettime(TTL_CLOCK)
        .expect("CLOCK_MONOTONIC is available on supported macOS versions")
        .into()
}

fn main() -> ExitCode {
    let cmd = match cli::parse() {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {}", logger::redact(&err.to_string()));
            eprintln!("{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };

    match cmd {
        cli::Command::Help => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        cli::Command::Version => {
            println!("DNSRivet {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        cli::Command::Run {
            config,
            verbose,
            control_socket,
            quick,
        } => run(config, verbose, control_socket, quick),
        cli::Command::Start { config, quick } => service_result(
            generated_text(&quick).and_then(|generated| service::start(config, generated)),
        ),
        cli::Command::Stop => service_result(service::stop()),
        cli::Command::Restart { config, quick } => service_result(
            generated_text(&quick).and_then(|generated| service::restart(config, generated)),
        ),
        cli::Command::Doctor { config } => service_result(doctor::run(config)),
        cli::Command::Status => service_result(service::status()),
        cli::Command::Stats { socket, json } => {
            service_result(control::request_stats(socket.as_deref(), json))
        }
        cli::Command::CacheFlush { socket } => {
            service_result(control::request_flush(socket.as_deref()))
        }
        cli::Command::Uninstall => service_result(service::uninstall()),
        cli::Command::ConfigInit {
            output,
            force,
            quick,
        } => service_result(config_init(output, force, &quick)),
        cli::Command::ConfigExplain { config, domain } => service_result(
            load_config_file(config).and_then(|(loaded, _)| loaded.config.explain(&domain)),
        ),
        cli::Command::ConfigCheck { config } => service_result(config_check(config)),
    }
}

fn service_result(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(message) => {
            println!("{}", logger::redact(&message));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {}", logger::redact(&err));
            ExitCode::FAILURE
        }
    }
}

fn run(
    config: Option<PathBuf>,
    verbose: bool,
    control_socket: Option<PathBuf>,
    quick: cli::QuickArgs,
) -> ExitCode {
    let managed = std::env::var("DNSRIVET_SERVICE").is_ok_and(|value| value == "1");
    if !managed
        && nix::unistd::geteuid().is_root()
        && config.as_deref() == Some(std::path::Path::new(service::CONFIG_PATH))
        && let Some(warning) = service::legacy_daemon_warning()
    {
        // Old plists direct stderr to the daemon log. Warn even if the
        // configuration or configured log file will not open.
        eprintln!("warning: {warning}");
    }
    let result = run_inner(config, verbose, control_socket, quick, managed);
    if managed && result != ExitCode::SUCCESS && nix::unistd::geteuid().is_root() {
        match osdns::release_on_startup_failure() {
            Ok(true) => eprintln!("service startup failed; original system DNS restored"),
            Ok(false) => {}
            Err(err) => eprintln!(
                "service startup failed; could not restore system DNS: {err}; run `sudo dnsrivet stop`"
            ),
        }
    }
    result
}

fn run_inner(
    config: Option<PathBuf>,
    verbose: bool,
    control_socket: Option<PathBuf>,
    quick: cli::QuickArgs,
    managed: bool,
) -> ExitCode {
    let (loaded, source) = match quick_toml(&quick) {
        Ok(Some((_, loaded))) => (loaded, "command-line quick configuration".into()),
        Ok(None) => match load_config_file(config) {
            Ok(loaded) => loaded,
            Err(err) => {
                eprintln!("error: {}", logger::redact(&err));
                return ExitCode::FAILURE;
            }
        },
        Err(err) => {
            eprintln!("error: {}", logger::redact(&err));
            return ExitCode::FAILURE;
        }
    };

    let level = if verbose {
        log::LevelFilter::Debug
    } else {
        loaded.config.service.log_level
    };
    if let Err(err) = logger::init(level, loaded.config.service.log_path.as_deref()) {
        eprintln!("error: {}", logger::redact(&err));
        return ExitCode::FAILURE;
    }

    log::info!(
        "DNSRivet {} starting, config: {}",
        env!("CARGO_PKG_VERSION"),
        source
    );
    for warning in &loaded.warnings {
        log::warn!("{warning}");
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            log::error!("failed to build tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(proxy::serve(loaded.config, control_socket, managed)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log::error!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn generated_text(quick: &cli::QuickArgs) -> Result<Option<String>, String> {
    Ok(quick_toml(quick)?.map(|(text, _)| text))
}

fn quick_toml(quick: &cli::QuickArgs) -> Result<Option<(String, config::Loaded)>, String> {
    if quick.is_empty() {
        return Ok(None);
    }
    config::quick_toml(
        &quick.listeners,
        &quick.upstreams,
        &quick.split_dns,
        quick.timeout_ms,
        quick.cache_size,
        quick.no_cache,
    )
    .map(Some)
}

fn config_init(path: PathBuf, force: bool, quick: &cli::QuickArgs) -> Result<String, String> {
    let text = generated_text(quick)?.expect("config init requires quick options");
    write_local_config(&path, text.as_bytes(), force)?;
    Ok(format!("configuration written to {}", path.display()))
}

fn load_config_file(explicit: Option<PathBuf>) -> Result<(config::Loaded, String), String> {
    let path = resolve_config_path(explicit)?;
    let loaded = config::load(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((loaded, path.display().to_string()))
}

fn config_check(explicit: Option<PathBuf>) -> Result<String, String> {
    let (loaded, source) = load_config_file(explicit)?;
    let mut message = format!(
        "configuration valid: {source} ({} listener(s), {} upstream(s))",
        loaded.config.listeners.len(),
        loaded.config.upstreams.len()
    );
    for warning in loaded.warnings {
        message.push_str("\nwarning: ");
        message.push_str(&warning);
    }
    Ok(message)
}

fn write_local_config(path: &std::path::Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if path.symlink_metadata().is_ok() && !force {
        return Err(format!(
            "refusing to replace {}; use --force to overwrite it",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    if !parent.is_dir() {
        return Err(format!(
            "config destination directory does not exist: {}",
            parent.display()
        ));
    }
    let result = if force {
        atomic_file::write(path, 0o600, |file, _| file.write_all(bytes))
    } else {
        atomic_file::write_new(path, 0o600, |file, _| file.write_all(bytes))
    };
    result.map_err(|err| {
        if !force && err.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "refusing to replace {}; use --force to overwrite it",
                path.display()
            )
        } else {
            format!("install config {}: {err}", path.display())
        }
    })
}

/// --config wins; otherwise try ./dnsrivet.toml (dev convenience), then the
/// system location used by the launchd service.
fn resolve_config_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("config file not found: {}", path.display()));
    }
    let candidates = [
        PathBuf::from("dnsrivet.toml"),
        PathBuf::from("/Library/Application Support/DNSRivet/config.toml"),
    ];
    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err(format!(
        "no config file found (tried {}); pass one with --config",
        candidates.map(|p| p.display().to_string()).join(", ")
    ))
}

#[cfg(test)]
mod audit_tests {
    use super::{cli, config, config_init};
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn ttl_time_uses_the_darwin_clock_that_includes_sleep() {
        use nix::time::{ClockId, clock_gettime};
        // Uptime and elapsed time can coincide on a machine that never slept.
        // Check the OS binding as well as a real reading between two samples.
        assert_eq!(super::TTL_CLOCK, ClockId::CLOCK_MONOTONIC);
        let read = || std::time::Duration::from(clock_gettime(ClockId::CLOCK_MONOTONIC).unwrap());
        let before = read();
        let measured = super::ttl_now();
        assert!((before..=read()).contains(&measured));
    }

    #[test]
    fn config_init_without_force_never_replaces_a_concurrent_writer() {
        let root = std::env::temp_dir().join(format!(
            "dnsrivet-config-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let mut observed = None;

        for iteration in 0..50 {
            let destination = root.join(format!("config-{iteration}.toml"));
            let barrier = Arc::new(Barrier::new(3));
            let outcome = thread::scope(|scope| {
                let mut workers = Vec::new();
                for endpoint in ["192.0.2.1", "192.0.2.2"] {
                    let path = destination.clone();
                    let gate = barrier.clone();
                    workers.push(scope.spawn(move || {
                        gate.wait();
                        let quick = cli::QuickArgs {
                            upstreams: vec![format!("legacy={endpoint}")],
                            ..cli::QuickArgs::default()
                        };
                        config_init(path, false, &quick)
                    }));
                }
                barrier.wait();
                workers
                    .into_iter()
                    .map(|worker| worker.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let successes = outcome.iter().filter(|result| result.is_ok()).count();
            let bytes = std::fs::read_to_string(&destination).unwrap();
            let complete = config::load_text(&bytes).is_ok();
            if successes != 1 || !complete {
                observed = Some((iteration, successes, bytes));
            }
            let _ = std::fs::remove_file(destination);
            if observed.is_some() {
                break;
            }
        }

        let _ = std::fs::remove_dir(&root);
        assert!(observed.is_none(), "config init race: {observed:?}");
    }
}
