use crate::atomic_file;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};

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

// Re-kickstarting a pre-0.4.2 job does not add the launchd environment
// marker. This check is diagnostic only; it must never enable DNS writes.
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

pub fn restart() -> Result<(), String> {
    checked(
        Command::new(LAUNCHCTL)
            .args(["kickstart", "-k", &format!("system/{LABEL}")])
            .output(),
        "restart launchd service",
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
