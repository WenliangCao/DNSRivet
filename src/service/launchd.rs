use crate::atomic_file;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

pub const LABEL: &str = "io.github.wenliangcao.dnsrivet";
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/io.github.wenliangcao.dnsrivet.plist";
const LAUNCHCTL: &str = "/bin/launchctl";

pub fn write_plist(binary: &Path, config: &Path) -> Result<(), String> {
    if !binary.is_absolute() || !config.is_absolute() {
        return Err("launchd binary and config paths must be absolute".into());
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open("/var/log/dnsrivet.log")
        .map_err(|e| format!("open service log: {e}"))?;
    log.set_permissions(std::fs::Permissions::from_mode(0o640))
        .map_err(|e| format!("secure service log: {e}"))?;
    let plist = render_plist(binary, config);
    atomic_file::write(Path::new(PLIST_PATH), 0o644, |file, temporary| {
        file.write_all(plist.as_bytes())?;
        let output = Command::new("/usr/bin/plutil")
            .args(["-lint", "--"])
            .arg(temporary)
            .output()?;
        if !output.status.success() {
            return Err(std::io::Error::other(format!(
                "invalid generated launchd plist: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    })
    .map_err(|e| format!("install launchd plist {PLIST_PATH}: {e}"))
}

pub fn remove_plist() -> Result<(), String> {
    match std::fs::remove_file(PLIST_PATH) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("remove launchd plist {PLIST_PATH}: {err}")),
    }
}

pub fn bootstrap() -> Result<(), String> {
    checked(
        Command::new(LAUNCHCTL)
            .args(["bootstrap", "system", PLIST_PATH])
            .output(),
        "bootstrap launchd service",
    )
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    checked(
        Command::new(LAUNCHCTL)
            .args([
                if enabled { "enable" } else { "disable" },
                &format!("system/{LABEL}"),
            ])
            .output(),
        if enabled {
            "enable launchd service"
        } else {
            "disable launchd service"
        },
    )
}

pub fn is_installed() -> bool {
    Path::new(PLIST_PATH).is_file()
}

pub fn bootout() -> Result<bool, String> {
    if !is_loaded()? {
        return Ok(false);
    }
    checked(
        Command::new(LAUNCHCTL)
            .args(["bootout", &format!("system/{LABEL}")])
            .output(),
        "stop launchd service",
    )?;
    Ok(true)
}

// Restarting a pre-0.4.2 job from its old plist does not add the launchd
// environment marker. This check is diagnostic only; it must never enable DNS writes.
pub fn migration_warning(daemon_pid: Option<u32>) -> Option<&'static str> {
    let plist = std::fs::read_to_string(PLIST_PATH).ok()?;
    migration_warning_for(&plist, daemon_pid, || {
        let output = Command::new(LAUNCHCTL)
            .args(["print", &format!("system/{LABEL}")])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let status = String::from_utf8_lossy(&output.stdout);
        job_pid(&status)
    })
}

fn job_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.trim().strip_prefix("pid = ")?.parse().ok())
}

fn migration_warning_for(
    plist: &str,
    daemon_pid: Option<u32>,
    loaded_pid: impl FnOnce() -> Option<u32>,
) -> Option<&'static str> {
    if !plist.contains(LABEL) || plist.contains("<key>DNSRIVET_SERVICE</key>") {
        return None;
    }
    // A foreground run can use the installed binary and config. Only warn
    // inside the daemon if launchd confirms this process owns the job.
    if let Some(pid) = daemon_pid
        && loaded_pid() != Some(pid)
    {
        return None;
    }
    Some(
        "legacy launchd plist: the DNS watchdog is disabled; run `sudo dnsrivet stop` then `sudo dnsrivet start` once to refresh the service",
    )
}

const BOOTSTRAP_ATTEMPTS: u32 = 20;
const BOOTSTRAP_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Restart the job by booting it out and back in, as `start` does. launchd
/// keeps a job's launch constraint from its registration, so after the
/// executable is replaced (`restart` from another binary, or a package
/// upgrade) `kickstart -k` spawns the new binary once, the spawn fails with a
/// Launch Constraint Violation, and KeepAlive throttling defers the next spawn
/// by 10 seconds while DNS goes unanswered. Re-registering spawns it at once.
/// Without the plist there is nothing to re-register from, so kickstart.
pub fn restart() -> Result<(), String> {
    restart_with(
        is_installed(),
        is_loaded()?,
        |args, action| checked(Command::new(LAUNCHCTL).args(args).output(), action),
        std::thread::sleep,
    )
}

fn restart_with(
    reregister: bool,
    loaded: bool,
    mut launchctl: impl FnMut(&[&str], &str) -> Result<(), String>,
    mut pause: impl FnMut(Duration),
) -> Result<(), String> {
    let target = format!("system/{LABEL}");
    if !reregister {
        return launchctl(&["kickstart", "-k", &target], "restart launchd service");
    }
    if loaded {
        launchctl(&["bootout", &target], "stop launchd service")?;
    }
    // A bootstrap issued right after bootout can race the job's teardown.
    let mut last = String::new();
    for attempt in 0..BOOTSTRAP_ATTEMPTS {
        if attempt > 0 {
            pause(BOOTSTRAP_RETRY_DELAY);
        }
        match launchctl(
            &["bootstrap", "system", PLIST_PATH],
            "re-register launchd service",
        ) {
            Ok(()) => return Ok(()),
            Err(err) => last = err,
        }
    }
    Err(last)
}

/// Add recovery steps to a final restart error if the job is no longer registered.
pub fn explain_if_stopped(err: String) -> String {
    explain_restart_error(err, is_loaded())
}

fn explain_restart_error(err: String, loaded: Result<bool, String>) -> String {
    // An unanswered question is not evidence that the service stopped.
    if loaded != Ok(false) {
        return err;
    }
    format!(
        "{err}; the service is stopped: run `sudo dnsrivet stop` to restore system DNS, then `sudo dnsrivet start`"
    )
}

pub fn is_loaded() -> Result<bool, String> {
    loaded_from_output(
        Command::new(LAUNCHCTL)
            .args(["print", &format!("system/{LABEL}")])
            .output(),
    )
}

fn loaded_from_output(output: std::io::Result<Output>) -> Result<bool, String> {
    output
        .map(|output| output.status.success())
        .map_err(|err| format!("query launchd service {LABEL}: {err}"))
}

fn checked(output: std::io::Result<Output>, action: &str) -> Result<(), String> {
    let output = output.map_err(|e| format!("{action}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let detail = if output.stderr.is_empty() {
        String::from_utf8_lossy(&output.stdout)
    } else {
        String::from_utf8_lossy(&output.stderr)
    };
    Err(format!("{action}: {}", detail.trim()))
}

fn render_plist(binary: &Path, config: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>run</string>
        <string>--config</string>
        <string>{}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict><key>DNSRIVET_SERVICE</key><string>1</string></dict>
    <key>SoftResourceLimits</key>
    <dict><key>NumberOfFiles</key><integer>4096</integer></dict>
    <key>Umask</key>
    <integer>23</integer>
    <key>WorkingDirectory</key>
    <string>/Library/Application Support/DNSRivet</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/dnsrivet.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/dnsrivet.log</string>
</dict>
</plist>
"#,
        xml_escape(&binary.display().to_string()),
        xml_escape(&config.display().to_string())
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loaded_query_preserves_normal_exit_statuses() {
        use std::os::unix::process::ExitStatusExt;

        for (status, loaded) in [(0, true), (1, false)] {
            let output = Output {
                status: std::process::ExitStatus::from_raw(status << 8),
                stdout: Vec::new(),
                stderr: Vec::new(),
            };
            assert_eq!(loaded_from_output(Ok(output)).unwrap(), loaded);
        }
    }

    #[test]
    fn loaded_query_reports_execution_errors() {
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let error =
                loaded_from_output(Err(std::io::Error::new(kind, "launchctl execution failed")))
                    .unwrap_err();
            assert!(error.contains("query launchd service"));
            assert!(error.contains(LABEL));
            assert!(error.contains("launchctl execution failed"));
        }
    }

    fn scripted_restart(
        reregister: bool,
        mut results: Vec<Result<(), String>>,
    ) -> (Result<(), String>, Vec<String>, u32) {
        let mut calls = Vec::new();
        let mut pauses = 0;
        results.reverse();
        let result = restart_with(
            reregister,
            true,
            |args, action| {
                calls.push(args.join(" "));
                results
                    .pop()
                    .unwrap_or(Ok(()))
                    .map_err(|e| format!("{action}: {e}"))
            },
            |delay| {
                assert_eq!(delay, BOOTSTRAP_RETRY_DELAY);
                pauses += 1;
            },
        );
        (result, calls, pauses)
    }

    #[test]
    fn rollback_can_register_the_old_config_after_bootstrap_exhaustion() {
        use std::cell::Cell;

        let replacement = Cell::new(false);
        let mut loaded = true;
        let mut failed_registrations = 0;
        let mut old_registrations = 0;
        let mut verifications = 0;
        // Execute both production state machines. Inject only the external
        // effects. Registration works again as soon as A is restored.
        let message = super::super::restart_config_transaction(
            b"A",
            b"B",
            |bytes| {
                replacement.set(bytes == b"B");
                Ok(())
            },
            || {
                restart_with(
                    true,
                    loaded,
                    |args, _| match args[0] {
                        "bootout" if loaded => {
                            loaded = false;
                            Ok(())
                        }
                        "bootout" => Err("job is already unloaded".into()),
                        "bootstrap" if replacement.get() => {
                            failed_registrations += 1;
                            Err("registration temporarily unavailable".into())
                        }
                        "bootstrap" => {
                            old_registrations += 1;
                            loaded = true;
                            Ok(())
                        }
                        other => panic!("unexpected launchctl command {other}"),
                    },
                    |_| {},
                )
            },
            || {
                verifications += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(failed_registrations, BOOTSTRAP_ATTEMPTS);
        assert!(!replacement.get());
        assert_eq!(
            (loaded, old_registrations, verifications),
            (true, 1, 1),
            "{message}"
        );
        assert!(!message.contains("the service is stopped"), "{message}");
    }

    #[test]
    fn restart_falls_back_to_kickstart_without_a_plist() {
        let (result, calls, pauses) = scripted_restart(false, vec![]);
        assert!(result.is_ok());
        assert_eq!(calls, [format!("kickstart -k system/{LABEL}")]);
        assert_eq!(pauses, 0);
    }

    #[test]
    fn restart_reregisters_the_job_instead_of_kickstarting() {
        let (result, calls, pauses) = scripted_restart(true, vec![]);
        assert!(result.is_ok());
        assert_eq!(
            calls,
            [
                format!("bootout system/{LABEL}"),
                format!("bootstrap system {PLIST_PATH}"),
            ]
        );
        assert_eq!(pauses, 0);
    }

    #[test]
    fn reregistration_retries_a_bootstrap_that_races_the_bootout() {
        let busy = || Err("Bootstrap failed: 5: Input/output error".to_string());
        let (result, calls, pauses) = scripted_restart(true, vec![Ok(()), busy(), busy(), Ok(())]);
        assert!(result.is_ok());
        assert_eq!(calls.len(), 4);
        assert!(calls[1..].iter().all(|call| call.starts_with("bootstrap")));
        assert_eq!(pauses, 2);
    }

    #[test]
    fn failed_reregistration_explains_how_to_recover() {
        let mut results = vec![Ok(())];
        results.extend((0..BOOTSTRAP_ATTEMPTS).map(|_| Err("Input/output error".to_string())));
        let (result, calls, pauses) = scripted_restart(true, results);
        let error = result.unwrap_err();
        assert_eq!(error, "re-register launchd service: Input/output error");
        assert_eq!(explain_restart_error(error.clone(), Ok(true)), error);
        let unknown = Err("query launchd".into());
        assert_eq!(explain_restart_error(error.clone(), unknown), error);
        let stopped = explain_restart_error(error.clone(), Ok(false));
        assert!(stopped.starts_with(&error));
        assert!(stopped.contains("sudo dnsrivet stop") && stopped.contains("sudo dnsrivet start"));
        assert_eq!(calls.len() as u32, 1 + BOOTSTRAP_ATTEMPTS);
        assert_eq!(pauses, BOOTSTRAP_ATTEMPTS - 1);
    }

    #[test]
    fn failed_bootout_leaves_the_job_alone() {
        let (result, calls, _) =
            scripted_restart(true, vec![Err("Operation not permitted".into())]);
        assert_eq!(
            result.unwrap_err(),
            "stop launchd service: Operation not permitted"
        );
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn plist_escapes_paths_and_contains_required_service_keys() {
        let plist = render_plist(Path::new("/tmp/a&b"), Path::new("/tmp/<config>"));
        assert!(plist.contains("/tmp/a&amp;b"));
        assert!(plist.contains("/tmp/&lt;config&gt;"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains(LABEL));
    }

    #[test]
    fn only_restart_and_the_legacy_job_itself_get_migration_instructions() {
        let current = render_plist(
            Path::new("/usr/bin/dnsrivet"),
            Path::new("/tmp/config.toml"),
        );
        let old = current.replace("<key>DNSRIVET_SERVICE</key><string>1</string>", "");
        let status = "system/io.github.wenliangcao.dnsrivet = {\n\tpid = 246\n}\n";
        let restart =
            migration_warning_for(&old, None, || panic!("restart already checked the job"))
                .unwrap();
        assert!(restart.contains("sudo dnsrivet stop") && restart.contains("sudo dnsrivet start"));
        assert_eq!(
            migration_warning_for(&old, Some(246), || job_pid(status)),
            Some(restart)
        );
        assert_eq!(
            migration_warning_for(&old, Some(123), || job_pid(status)),
            None
        );
        assert_eq!(migration_warning_for(&old, Some(123), || None), None);
        assert_eq!(migration_warning_for(&current, None, || panic!()), None);
        assert_eq!(
            migration_warning_for(&current, Some(246), || panic!()),
            None
        );
    }

    #[test]
    fn generated_plist_passes_plutil() {
        let plist = render_plist(Path::new("/tmp/dnsrivet"), Path::new("/tmp/config.toml"));
        let path =
            std::env::temp_dir().join(format!("dnsrivet-plist-{}.plist", std::process::id()));
        std::fs::write(&path, plist).unwrap();
        let output = Command::new("/usr/bin/plutil")
            .args(["-lint", "--", path.to_str().unwrap()])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(path);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
