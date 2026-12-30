//! Minimal local Unix domain socket control plane (`stats`, `cache flush`).
//!
//! - Managed service binds `/Library/Application Support/DNSRivet/control.sock`
//!   with mode `0600` (root-only, zero non-privileged attack surface).
//! - Exposes only aggregate counters, upstream health, and route counts — never
//!   queried domain names or private endpoint URLs.
//! - Zero external dependencies and zero idle wakeups (kqueue `accept`).

use crate::metrics::Snapshot as MetricsSnapshot;
use crate::upstream::stats::UpstreamSnapshot;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub const DEFAULT_SOCKET_PATH: &str = "/Library/Application Support/DNSRivet/control.sock";
const MAX_CONTROL_CONNS: usize = 8;
const MAX_CMD_LEN: usize = 256;
const MAX_CONTROL_RESPONSE: usize = 256 * 1024;
const MAX_CONTROL_STATUS_LINE_LEN: usize = 256;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

pub struct StatusSnapshot {
    pub version: &'static str,
    pub cache_enabled: bool,
    pub cache_entries: usize,
    pub cache_capacity: usize,
    pub serve_stale_ttl: u32,
    pub system_fallback_enabled: bool,
    pub fallback_active: bool,
    pub system_fallback_queries: u64,
    pub split_rules: usize,
    pub scoped_routes: usize,
    pub metrics: MetricsSnapshot,
    pub upstreams: Vec<UpstreamSnapshot>,
}

pub trait Controller: Send + Sync + 'static {
    fn snapshot(&self) -> StatusSnapshot;
    fn flush_cache(&self) -> usize;
}

pub struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn bind(path: &Path) -> Result<(UnixListener, SocketGuard), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create control socket directory {}: {e}", parent.display()))?;
    }
    // Serialize stale-socket cleanup and binding across processes. The lock
    // file must remain in place so every binder locks the same inode. Never
    // wait for it: this runs on the only runtime thread, after the DNS
    // listeners are up, and the control socket is optional.
    let _bind_lock =
        crate::osdns::lock::FsLock::try_acquire(&bind_lock_path(path))?.ok_or_else(|| {
            format!(
                "control socket {} is being bound by another process",
                path.display()
            )
        })?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to replace non-socket path at {}",
                path.display()
            ));
        }
        // Probe before unlinking so a second instance never steals an active socket.
        match StdUnixStream::connect(path) {
            Ok(_) => {
                return Err(format!(
                    "control socket {} is already in use by another DNSRivet instance",
                    path.display()
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(path)
                    .map_err(|e| format!("remove stale control socket {}: {e}", path.display()))?;
            }
            Err(err) => {
                return Err(format!(
                    "control socket {} already exists and cannot be probed ({err})",
                    path.display()
                ));
            }
        }
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| format!("bind control socket {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = std::fs::remove_file(path);
        format!("secure control socket {}: {e}", path.display())
    })?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        let _ = std::fs::remove_file(path);
        format!("stat control socket {}: {e}", path.display())
    })?;
    Ok((
        listener,
        SocketGuard {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        },
    ))
}

fn bind_lock_path(path: &Path) -> PathBuf {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

pub async fn serve(listener: UnixListener, controller: Arc<dyn Controller>) {
    let permits = Arc::new(Semaphore::new(MAX_CONTROL_CONNS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let controller = controller.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                tokio::time::timeout(IO_TIMEOUT, handle_conn(stream, controller.as_ref())).await;
        });
    }
}

async fn handle_conn(mut stream: UnixStream, controller: &dyn Controller) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.split();
    let mut reader = TokioBufReader::new(read_half.take((MAX_CMD_LEN + 1) as u64));
    let mut buf = Vec::with_capacity(64);
    reader.read_until(b'\n', &mut buf).await?;
    if buf.len() > MAX_CMD_LEN {
        write_half.write_all(b"ERR command too long\n").await?;
        return write_half.shutdown().await;
    }
    let line = String::from_utf8_lossy(&buf);
    let reply = match line.trim() {
        "STATS" => format!("OK\n{}", format_stats_text(&controller.snapshot())),
        "STATS JSON" => format!("OK\n{}\n", format_stats_json(&controller.snapshot())),
        "SUMMARY" => format!("OK\n{}\n", format_summary_line(&controller.snapshot())),
        "FLUSH" => {
            let removed = controller.flush_cache();
            format!("OK flushed {removed} cache entry(ies)\n")
        }
        _ => "ERR unknown command\n".into(),
    };
    write_half.write_all(reply.as_bytes()).await?;
    write_half.shutdown().await
}

fn send_command(socket: &Path, command: &str) -> Result<String, String> {
    let mut stream = StdUnixStream::connect(socket).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => format!(
            "permission denied connecting to {} (run with sudo)",
            socket.display()
        ),
        _ => format!(
            "cannot connect to control socket {} ({e}); is DNSRivet running?",
            socket.display()
        ),
    })?;
    let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
    stream
        .write_all(format!("{command}\n").as_bytes())
        .map_err(|e| format!("write control request: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut header = String::new();
    let header_len = reader
        .by_ref()
        .take((MAX_CONTROL_STATUS_LINE_LEN + 1) as u64)
        .read_line(&mut header)
        .map_err(|e| format!("read control response: {e}"))?;
    if header_len > MAX_CONTROL_STATUS_LINE_LEN {
        return Err("control response header too large".into());
    }
    let header = header.trim_end_matches(['\r', '\n']);
    if let Some(err) = header.strip_prefix("ERR ") {
        return Err(err.to_owned());
    }
    if header == "OK" {
        return read_control_body(&mut reader);
    }
    if let Some(rest) = header.strip_prefix("OK ") {
        return Ok(rest.to_owned());
    }
    Err("invalid response from control socket".into())
}

fn read_control_body(reader: &mut impl Read) -> Result<String, String> {
    let mut body = String::new();
    reader
        .take((MAX_CONTROL_RESPONSE + 1) as u64)
        .read_to_string(&mut body)
        .map_err(|e| format!("read control body: {e}"))?;
    if body.len() > MAX_CONTROL_RESPONSE {
        return Err(format!(
            "control response exceeds {} bytes",
            MAX_CONTROL_RESPONSE
        ));
    }
    Ok(body.trim_end_matches('\n').to_owned())
}

pub fn request_stats(socket: Option<&Path>, json: bool) -> Result<String, String> {
    let path = socket.unwrap_or_else(|| Path::new(DEFAULT_SOCKET_PATH));
    send_command(path, if json { "STATS JSON" } else { "STATS" })
}

pub fn request_flush(socket: Option<&Path>) -> Result<String, String> {
    let path = socket.unwrap_or_else(|| Path::new(DEFAULT_SOCKET_PATH));
    send_command(path, "FLUSH")
}

pub fn try_summary(socket: Option<&Path>) -> Option<String> {
    let path = socket.unwrap_or_else(|| Path::new(DEFAULT_SOCKET_PATH));
    send_command(path, "SUMMARY").ok()
}

fn format_summary_line(s: &StatusSnapshot) -> String {
    let m = &s.metrics;
    format!(
        "runtime: up {}s, {} queries (cache {:.1}% hit, {}/{} entries, {} stale)",
        m.uptime_secs,
        m.total_queries(),
        m.cache_hit_rate_pct(),
        s.cache_entries,
        s.cache_capacity,
        m.cache_stale_hits,
    )
}

fn format_stats_text(s: &StatusSnapshot) -> String {
    let m = &s.metrics;
    let mut out = String::new();
    out.push_str(&format!(
        "DNSRivet {} (uptime {}s)\n",
        s.version, m.uptime_secs
    ));
    out.push_str(&format!(
        "Queries      {} total ({} UDP, {} TCP, {} SERVFAIL, {} local errors, {} dropped)\n",
        m.total_queries(),
        m.queries_udp,
        m.queries_tcp,
        m.servfail_sent,
        m.local_errors,
        m.dropped_inflight,
    ));
    if s.cache_enabled {
        out.push_str(&format!(
            "Cache        {}/{} entries, {:.1}% hit ({} hits, {} misses, {} coalesced, stale {}s/{} rescues)\n",
            s.cache_entries,
            s.cache_capacity,
            m.cache_hit_rate_pct(),
            m.cache_hits,
            m.cache_misses,
            m.cache_coalesced,
            s.serve_stale_ttl,
            m.cache_stale_hits,
        ));
    } else {
        out.push_str("Cache        disabled\n");
    }
    let fallback = if !s.system_fallback_enabled {
        "disabled"
    } else if s.fallback_active {
        "active"
    } else {
        "standby"
    };
    out.push_str(&format!(
        "Routing      {} manual split rule(s) ({} hits), {} scoped route(s) ({} hits), fallback {fallback} ({} queries)\n",
        s.split_rules,
        m.split_manual,
        s.scoped_routes,
        m.split_scoped,
        s.system_fallback_queries,
    ));
    out.push_str(&format!(
        "Events       {} route events, {} vnode events\n",
        m.kernel_route_events, m.kernel_vnode_events,
    ));
    out.push_str("Upstreams:\n");
    for up in &s.upstreams {
        let srtt = up
            .srtt_ms
            .map_or_else(|| "-".into(), |v| format!("{v:.2}ms"));
        let last = up
            .last_rtt_ms
            .map_or_else(|| "-".into(), |v| format!("{v:.2}ms"));
        out.push_str(&format!(
            "  {:<18} {:<6} {:<9} srtt={:<9} last={:<9} ok={} err={} servfail={} hedge_wins={}\n",
            crate::logger::escape_control_characters(&up.name),
            up.proto,
            up.state,
            srtt,
            last,
            up.ok,
            up.err,
            up.servfail,
            up.hedges_won
        ));
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_opt_f64(v: Option<f64>) -> String {
    v.map_or_else(|| "null".into(), |x| format!("{x:.3}"))
}

fn format_stats_json(s: &StatusSnapshot) -> String {
    let m = &s.metrics;
    let mut ups = String::from("[");
    for (i, up) in s.upstreams.iter().enumerate() {
        if i > 0 {
            ups.push(',');
        }
        ups.push_str(&format!(
            "{{\"name\":{},\"proto\":{},\"state\":{},\"srtt_ms\":{},\"last_rtt_ms\":{},\"ok\":{},\"err\":{},\"servfail\":{},\"hedges_won\":{}}}",
            json_escape(&up.name),
            json_escape(up.proto),
            json_escape(up.state),
            format_opt_f64(up.srtt_ms),
            format_opt_f64(up.last_rtt_ms),
            up.ok,
            up.err,
            up.servfail,
            up.hedges_won,
        ));
    }
    ups.push(']');
    format!(
        "{{\"version\":{},\"uptime_secs\":{},\"queries\":{{\"total\":{},\"udp\":{},\"tcp\":{},\"servfail_sent\":{},\"local_errors\":{},\"dropped_inflight\":{}}},\"cache\":{{\"enabled\":{},\"entries\":{},\"capacity\":{},\"hits\":{},\"misses\":{},\"hit_rate_pct\":{:.2},\"coalesced\":{},\"serve_stale_ttl\":{},\"stale_hits\":{}}},\"routing\":{{\"split_rules\":{},\"split_manual\":{},\"scoped_routes\":{},\"split_scoped\":{},\"fallback_active\":{},\"system_fallback\":{}}},\"events\":{{\"route\":{},\"vnode\":{}}},\"upstreams\":{}}}",
        json_escape(s.version),
        m.uptime_secs,
        m.total_queries(),
        m.queries_udp,
        m.queries_tcp,
        m.servfail_sent,
        m.local_errors,
        m.dropped_inflight,
        s.cache_enabled,
        s.cache_entries,
        s.cache_capacity,
        m.cache_hits,
        m.cache_misses,
        m.cache_hit_rate_pct(),
        m.cache_coalesced,
        s.serve_stale_ttl,
        m.cache_stale_hits,
        s.split_rules,
        m.split_manual,
        s.scoped_routes,
        m.split_scoped,
        s.fallback_active,
        s.system_fallback_queries,
        m.kernel_route_events,
        m.kernel_vnode_events,
        ups,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct DummyController {
        flushes: AtomicUsize,
    }

    #[test]
    fn rejects_control_responses_larger_than_the_client_bound() {
        let body = vec![b'x'; MAX_CONTROL_RESPONSE + 1];
        let error = read_control_body(&mut Cursor::new(body)).unwrap_err();
        assert!(error.contains("exceeds"), "{error}");
    }

    impl Controller for DummyController {
        fn snapshot(&self) -> StatusSnapshot {
            StatusSnapshot {
                version: "test",
                cache_enabled: true,
                cache_entries: 12,
                cache_capacity: 4096,
                serve_stale_ttl: 300,
                system_fallback_enabled: true,
                fallback_active: false,
                system_fallback_queries: 0,
                split_rules: 1,
                scoped_routes: 0,
                metrics: crate::metrics::Metrics::new().snapshot(),
                upstreams: vec![UpstreamSnapshot {
                    name: "up0".into(),
                    proto: "doh",
                    state: "warm",
                    srtt_ms: Some(12.5),
                    last_rtt_ms: Some(11.0),
                    ok: 7,
                    err: 1,
                    servfail: 0,
                    hedges_won: 0,
                }],
            }
        }

        fn flush_cache(&self) -> usize {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            12
        }
    }

    #[tokio::test]
    async fn control_socket_uses_0600_and_serves_stats_and_flush() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros()
            % 1_000_000;
        let sock_path =
            std::env::temp_dir().join(format!("dr-{}-{stamp}.sock", std::process::id()));
        let (listener, guard) = bind(&sock_path).unwrap();
        let mode = std::fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "control socket must be strictly 0600");

        let ctrl = Arc::new(DummyController {
            flushes: AtomicUsize::new(0),
        });
        let server = tokio::spawn(serve(listener, ctrl.clone()));

        let path = sock_path.clone();
        let stats = tokio::task::spawn_blocking(move || request_stats(Some(&path), false))
            .await
            .unwrap()
            .unwrap();
        assert!(stats.contains("12/4096 entries") && stats.contains("up0"));

        let path = sock_path.clone();
        let json = tokio::task::spawn_blocking(move || request_stats(Some(&path), true))
            .await
            .unwrap()
            .unwrap();
        assert!(json.contains("\"entries\":12") && json.contains("\"ok\":7"));

        let path = sock_path.clone();
        let flushed = tokio::task::spawn_blocking(move || request_flush(Some(&path)))
            .await
            .unwrap()
            .unwrap();
        assert!(flushed.contains("flushed 12"));
        assert_eq!(ctrl.flushes.load(Ordering::Relaxed), 1);

        // Unknown command (including removed RELOAD) must return ERR.
        let path = sock_path.clone();
        let err = tokio::task::spawn_blocking(move || send_command(&path, "RELOAD"))
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.contains("unknown command"));

        // Oversized command must be rejected cleanly without unbounded buffering.
        let path = sock_path.clone();
        let long_cmd = "A".repeat(MAX_CMD_LEN + 64);
        let err = tokio::task::spawn_blocking(move || send_command(&path, &long_cmd))
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.contains("command too long"));

        server.abort();
        drop(guard);
        assert!(!sock_path.exists());
        std::fs::remove_file(bind_lock_path(&sock_path)).unwrap();
    }

    #[test]
    fn stats_escape_upstream_terminal_control_characters() {
        let controller = DummyController {
            flushes: AtomicUsize::new(0),
        };
        let mut snapshot = controller.snapshot();
        snapshot.upstreams[0].name = "\u{001b}[2Jspoofed\r\n\u{007f}\u{0085}".into();

        let text = format_stats_text(&snapshot);
        assert!(text.contains(r"\u{1b}[2Jspoofed\u{d}\u{a}\u{7f}\u{85}"));
        for control in ['\u{001b}', '\r', '\u{007f}', '\u{0085}'] {
            assert!(!text.contains(control));
        }

        let json = format_stats_json(&snapshot);
        assert!(json.contains(r#""name":"\u001b[2Jspoofed\r\n\u007f\u0085""#));
        for control in ['\u{001b}', '\r', '\n', '\u{007f}', '\u{0085}'] {
            assert!(!json.contains(control));
        }
    }

    #[tokio::test]
    async fn control_client_rejects_oversized_response_status_line() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path =
            std::env::temp_dir().join(format!("dr-header-{}-{stamp}.sock", std::process::id()));
        let (listener, guard) = bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = TokioBufReader::new(read_half);
            let mut command = Vec::new();
            reader.read_until(b'\n', &mut command).await.unwrap();
            let mut response = vec![b'X'; MAX_CONTROL_STATUS_LINE_LEN + 1];
            response.push(b'\n');
            write_half.write_all(&response).await.unwrap();
        });

        let path = sock_path.clone();
        let err = tokio::task::spawn_blocking(move || send_command(&path, "STATS"))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err, "control response header too large");
        server.await.unwrap();
        drop(guard);
        assert!(!sock_path.exists());
        std::fs::remove_file(bind_lock_path(&sock_path)).unwrap();
    }

    #[tokio::test]
    async fn second_instance_cannot_steal_active_control_socket() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros()
            % 1_000_000;
        let sock_path =
            std::env::temp_dir().join(format!("dr2-{}-{stamp}.sock", std::process::id()));
        let (listener1, guard1) = bind(&sock_path).unwrap();
        let ctrl = Arc::new(DummyController {
            flushes: AtomicUsize::new(0),
        });
        let server = tokio::spawn(serve(listener1, ctrl));

        // A child forked by a parallel test can briefly keep the bind lock.
        let lock_path = bind_lock_path(&sock_path);
        while crate::osdns::lock::FsLock::try_acquire(&lock_path)
            .unwrap()
            .is_none()
        {
            std::thread::sleep(Duration::from_millis(1));
        }

        // Second instance binding the same live path must fail without unlinking it.
        let err = bind(&sock_path)
            .err()
            .expect("second bind on active socket must fail");
        assert!(err.contains("already in use"), "got: {err}");

        // First instance's control socket remains fully functional.
        let path = sock_path.clone();
        let stats = tokio::task::spawn_blocking(move || request_stats(Some(&path), false))
            .await
            .unwrap()
            .unwrap();
        assert!(stats.contains("12/4096 entries"));

        // Another instance's socket at this path is not ours to remove.
        std::fs::rename(&sock_path, sock_path.with_extension("old")).unwrap();
        let successor = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        server.abort();
        drop(guard1);
        assert!(sock_path.exists());
        drop(successor);
        std::fs::remove_file(sock_path.with_extension("old")).unwrap();
        std::fs::remove_file(&sock_path).unwrap();
        std::fs::remove_file(bind_lock_path(&sock_path)).unwrap();
    }

    #[test]
    fn concurrent_stale_socket_binders_never_both_succeed() {
        for attempt in 0..32 {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sock_path = std::env::temp_dir().join(format!(
                "dr-race-{}-{stamp}-{attempt}.sock",
                std::process::id()
            ));
            let stale = StdUnixListener::bind(&sock_path).unwrap();
            drop(stale);
            // A child forked by a parallel test can briefly keep the listener open.
            while StdUnixStream::connect(&sock_path).is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }

            let barrier = Arc::new(Barrier::new(2));
            let binders = (0..2)
                .map(|_| {
                    let path = sock_path.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap()
                            .block_on(async { bind(&path) })
                    })
                })
                .collect::<Vec<_>>();
            let results = binders
                .into_iter()
                .map(|binder| binder.join().unwrap())
                .collect::<Vec<_>>();
            let successes = results.iter().filter(|result| result.is_ok()).count();
            assert_eq!(successes, 1, "attempt {attempt}");
            drop(results);
            assert!(!sock_path.exists(), "attempt {attempt}");
            let lock_path = bind_lock_path(&sock_path);
            std::fs::remove_file(lock_path).unwrap();
        }
    }

    #[tokio::test]
    async fn bind_neither_waits_for_nor_follows_a_foreign_lock_file() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dr-lock-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();

        let held = dir.join("held.sock");
        let lock = std::fs::File::create(bind_lock_path(&held)).unwrap();
        lock.lock().unwrap();
        // Release even if a regression blocks the reactor in flock. The
        // observed bind result, never an external suite timeout, is evidence.
        let (finished, release) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _ = release.recv_timeout(std::time::Duration::from_secs(5));
            drop(lock);
        });
        let result = bind(&held);
        drop(finished);
        holder.join().unwrap();
        let err = result.err().expect("contended bind must fail immediately");
        assert!(err.contains("being bound by another process"), "{err}");
        drop(bind(&held).unwrap());

        let linked = dir.join("linked.sock");
        let target = dir.join("target");
        std::os::unix::fs::symlink(&target, bind_lock_path(&linked)).unwrap();
        assert!(bind(&linked).is_err());
        assert!(!target.exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
