//! Minimal zero-dependency logger: UTC timestamps to stderr or a file.
//! (tracing/env_logger are deliberately avoided for binary size.)

use log::{LevelFilter, Log, Metadata, Record};
use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

enum Sink {
    Stderr,
    File(File),
}

struct Logger {
    level: LevelFilter,
    sink: Mutex<Sink>,
}

/// Keep the diagnostic prefix, but never print a URL or its continuation.
/// Dependency errors may include a URL in quotes or with unescaped whitespace.
pub fn redact(message: &str) -> Cow<'_, str> {
    let Some((before, _)) = message.split_once("://") else {
        return Cow::Borrowed(message);
    };
    let prefix = before
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    Cow::Owned(format!("{prefix}[redacted]"))
}

pub(crate) fn escape_control_characters(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            escaped.extend(character.escape_unicode());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.level
            && (metadata.target().starts_with("dnsrivet") || metadata.level() == log::Level::Error)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let mut line = escape_control_characters(&format!(
            "{} {:5} {}: {}",
            timestamp(),
            record.level(),
            record.target(),
            record.args()
        ));
        if let Cow::Owned(safe) = redact(&line) {
            line = safe;
        }
        line.push('\n');
        let mut sink = self.sink.lock().unwrap();
        let _ = match &mut *sink {
            Sink::Stderr => std::io::stderr().write_all(line.as_bytes()),
            Sink::File(f) => f.write_all(line.as_bytes()),
        };
    }

    fn flush(&self) {
        if let Sink::File(f) = &mut *self.sink.lock().unwrap() {
            let _ = f.flush();
        }
    }
}

pub fn init(level: LevelFilter, path: Option<&str>) -> Result<(), String> {
    let sink = match path {
        None => Sink::Stderr,
        Some(p) => {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o640)
                .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
                .open(p)
                .map_err(|e| format!("cannot open log file {p}: {e}"))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o640))
                .map_err(|e| format!("secure log file {p}: {e}"))?;
            Sink::File(file)
        }
    };
    log::set_boxed_logger(Box::new(Logger {
        level,
        sink: Mutex::new(sink),
    }))
    .map_err(|e| e.to_string())?;
    log::set_max_level(level);
    Ok(())
}

fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let (days, tod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
        now.subsec_millis()
    )
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn redact_url_in_transport_errors() {
        assert_eq!(
            redact("dial failed: HtTpS://user:key@id.example/a b?secret#fragment"),
            "dial failed: [redacted]"
        );
        assert_eq!(redact("retry after 5s"), "retry after 5s");
    }

    #[test]
    fn escape_terminal_controls_in_diagnostics() {
        assert_eq!(
            escape_control_characters("resolver\x1b[2J\r\n\u{7f}\u{85}"),
            r"resolver\u{1b}[2J\u{d}\u{a}\u{7f}\u{85}"
        );
    }

    #[test]
    fn init_rejects_symlink_log_path() {
        let dir = std::env::temp_dir().join(format!("dnsrivet-logger-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("target.log");
        std::fs::write(&target, b"existing").unwrap();
        let link = dir.join("symlink.log");
        symlink(&target, &link).unwrap();

        let err = init(LevelFilter::Info, Some(link.to_str().unwrap())).unwrap_err();
        assert!(err.contains("cannot open log file"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"existing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_records_stay_on_one_line_without_controls_or_urls() {
        let path = std::env::temp_dir().join(format!("dnsrivet-log-line-{}", std::process::id()));
        let logger = Logger {
            level: LevelFilter::Info,
            sink: Mutex::new(Sink::File(File::create(&path).unwrap())),
        };
        logger.log(
            &Record::builder()
                .level(log::Level::Warn)
                .target("dnsrivet::test")
                .args(format_args!(
                    "bad\x1b[2J\r\n\u{7f}\u{9b}name: https://id.example/key\nforged"
                ))
                .build(),
        );
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let line = written.strip_suffix('\n').unwrap();
        assert!(!line.contains(char::is_control), "{line:?}");
        assert!(
            line.ends_with(
                r"WARN  dnsrivet::test: bad\u{1b}[2J\u{d}\u{a}\u{7f}\u{9b}name: [redacted]"
            ),
            "{line:?}"
        );
    }
}
