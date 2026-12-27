//! Event-driven macOS kernel notifications for network routes and filesystem vnodes.
//!
//! Replaces 1 Hz route polling and 120s preference-drift polling with kqueue
//! notifications on Tokio's existing single-threaded reactor:
//! - [`RouteWatcher`]: Darwin `AF_ROUTE` raw socket pushing route, interface, and
//!   address changes in <1 ms (works unprivileged).
//! - [`VnodeWatcher`]: Nested `kqueue` (`EVFILT_VNODE`) watching directories such as
//!   `/Library/Preferences/SystemConfiguration` and `/private/var/run` for atomic
//!   plist/resolv.conf replacements, paired with [`file_fingerprint`] to filter
//!   unrelated directory churn (e.g. `.pid`/`.sock` files in `/private/var/run`).

use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
use socket2::{Domain, Socket, Type};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Sliding window for detecting persistent kernel-watcher errors (e.g. closed/invalid fd).
const WATCHER_ERROR_WINDOW: Duration = Duration::from_secs(1);
const WATCHER_MAX_ERRORS: usize = 3;

/// Distinguishes transient watcher errors (e.g. `ENOBUFS` on an `AF_ROUTE` socket)
/// from persistent failure (3 errors within 1 second) so event loops degrade cleanly
/// to periodic polling instead of busy-spinning CPU.
#[derive(Default)]
pub(crate) struct ErrorLimiter {
    recent: [Option<Instant>; WATCHER_MAX_ERRORS],
}

impl ErrorLimiter {
    pub const fn new() -> Self {
        Self {
            recent: [None; WATCHER_MAX_ERRORS],
        }
    }

    pub fn record_ok(&mut self) {
        self.recent.fill(None);
    }

    /// Record an error at `now`. Returns `true` when persistent errors reach
    /// the threshold and the caller should drop the watcher and fall back to polling.
    pub fn record_error(&mut self, now: Instant) -> bool {
        // Only the last three consecutive errors can trigger the fallback.
        self.recent.rotate_left(1);
        self.recent[WATCHER_MAX_ERRORS - 1] = Some(now);
        self.recent[0]
            .is_some_and(|first| now.saturating_duration_since(first) <= WATCHER_ERROR_WINDOW)
    }
}

/// Outcome of polling an optional kernel event watcher with automatic fallback.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WatchStep {
    /// Healthy notification from the kernel watcher.
    Event,
    /// Transient error (e.g. `ENOBUFS`): re-check state, keep watcher alive.
    TransientError,
    /// Persistent error (3 within 1s): watcher has been dropped; caller must fall back to polling.
    Disabled(String),
}

/// Classify a watcher result, resetting error tracking on success and disabling
/// the watcher on persistent failure.
pub(crate) fn handle_watcher_result<W>(
    watcher: &mut Option<W>,
    limiter: &mut ErrorLimiter,
    result: io::Result<usize>,
    now: Instant,
) -> WatchStep {
    match result {
        Ok(_) => {
            limiter.record_ok();
            WatchStep::Event
        }
        Err(err) => {
            if limiter.record_error(now) {
                *watcher = None;
                WatchStep::Disabled(err.to_string())
            } else {
                WatchStep::TransientError
            }
        }
    }
}

/// Metadata identity of a file used to filter unrelated directory vnode events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: Option<SystemTime>,
}

pub(crate) fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime: meta.modified().ok(),
    })
}

/// Non-blocking Darwin `PF_ROUTE` socket registered directly on Tokio's kqueue reactor.
pub(crate) struct RouteWatcher {
    fd: AsyncFd<Socket>,
}

impl RouteWatcher {
    /// Open an `AF_ROUTE` raw socket. Succeeds without root on macOS.
    // `tokio::io::unix::AsyncFd::with_interest` is deprecated in favor of `unsafe fn
    // AsyncFd::register_with_interest` (tokio#8587). Under `#![forbid(unsafe_code)]`,
    // `with_interest` is the only safe constructor; `Socket` owns a valid open fd for
    // the full lifetime of `AsyncFd`.
    #[allow(deprecated)]
    pub fn open() -> io::Result<Self> {
        let sock = Socket::new(Domain::from(nix::libc::AF_ROUTE), Type::RAW, None)?;
        sock.set_nonblocking(true)?;
        // We only read kernel notifications; shut down the write half cleanly.
        let _ = sock.shutdown(std::net::Shutdown::Write);
        Ok(Self {
            fd: AsyncFd::with_interest(sock, Interest::READABLE)?,
        })
    }

    /// Wait until the kernel delivers at least one routing/interface message, then
    /// drain all currently queued messages without allocating.
    pub async fn wait_change(&self) -> io::Result<usize> {
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 2048];
        loop {
            let mut guard = self.fd.readable().await?;
            let mut count = 0usize;
            let result = guard.try_io(|inner| {
                let sock = inner.get_ref();
                loop {
                    match sock.recv(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => count += 1,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => return Err(err),
                    }
                }
                if count == 0 {
                    Err(ErrorKind::WouldBlock.into())
                } else {
                    Ok(count)
                }
            });
            match result {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }
}

struct KqHandle(Kqueue);

impl AsRawFd for KqHandle {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

/// Non-blocking `kqueue` (`EVFILT_VNODE`) directory watcher integrated into Tokio's reactor.
pub(crate) struct VnodeWatcher {
    kq: AsyncFd<KqHandle>,
    _target: File,
}

impl VnodeWatcher {
    // `tokio::io::unix::AsyncFd::with_interest` is deprecated in favor of `unsafe fn
    // AsyncFd::register_with_interest` (tokio#8587). Under `#![forbid(unsafe_code)]`,
    // `with_interest` is the only safe constructor; `KqHandle(Kqueue)` owns a valid
    // open fd for the full lifetime of `AsyncFd`.
    #[allow(deprecated)]
    pub fn watch(path: &Path) -> io::Result<Self> {
        let target = File::open(path)?;
        let kq = Kqueue::new().map_err(io::Error::from)?;
        let event = KEvent::new(
            target.as_raw_fd() as usize,
            EventFilter::EVFILT_VNODE,
            EvFlags::EV_ADD | EvFlags::EV_ENABLE | EvFlags::EV_CLEAR,
            FilterFlag::NOTE_WRITE
                | FilterFlag::NOTE_EXTEND
                | FilterFlag::NOTE_ATTRIB
                | FilterFlag::NOTE_RENAME
                | FilterFlag::NOTE_DELETE
                | FilterFlag::NOTE_LINK,
            0,
            0,
        );
        kq.kevent(&[event], &mut [], None)
            .map_err(io::Error::from)?;
        Ok(Self {
            kq: AsyncFd::with_interest(KqHandle(kq), Interest::READABLE)?,
            _target: target,
        })
    }

    /// Wait until at least one filesystem change occurs on the watched vnode, then
    /// drain all pending kevents without blocking the reactor.
    pub async fn wait_change(&self) -> io::Result<usize> {
        let zero = nix::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut events = [KEvent::new(
            0,
            EventFilter::EVFILT_VNODE,
            EvFlags::empty(),
            FilterFlag::empty(),
            0,
            0,
        ); 8];
        loop {
            let mut guard = self.kq.readable().await?;
            let result = guard.try_io(|inner| {
                let mut total = 0usize;
                loop {
                    match inner.get_ref().0.kevent(&[], &mut events, Some(zero)) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(err) => return Err(io::Error::from(err)),
                    }
                }
                if total == 0 {
                    Err(ErrorKind::WouldBlock.into())
                } else {
                    Ok(total)
                }
            });
            match result {
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn route_watcher_opens_unprivileged_on_macos() {
        let watcher = RouteWatcher::open().expect("AF_ROUTE socket must open without root");
        let idle = tokio::time::timeout(Duration::from_millis(50), watcher.wait_change()).await;
        assert!(
            idle.is_err(),
            "route watcher should block cleanly while idle"
        );
    }

    #[test]
    fn watcher_counts_consecutive_errors_across_a_window_boundary() {
        for times in [
            &[900, 1100, 1300][..],
            &[0, 900, 1100, 1300],
            &[0, 500, 1000],
            &[0, 500, 1001],
        ] {
            let mut watcher = Some(());
            let mut limiter = ErrorLimiter::new();
            let start = Instant::now();
            for (index, &ms) in times.iter().enumerate() {
                let result = handle_watcher_result(
                    &mut watcher,
                    &mut limiter,
                    Err(io::Error::other("watch failed")),
                    start + Duration::from_millis(ms),
                );
                let expected = index >= 2 && ms - times[index - 2] <= 1000;
                assert_eq!(
                    matches!(result, WatchStep::Disabled(_)),
                    expected,
                    "{times:?} at {ms}ms"
                );
                assert_eq!(watcher.is_none(), expected);
            }
        }
    }

    #[test]
    fn watcher_success_resets_consecutive_errors() {
        let mut watcher = Some(());
        let mut limiter = ErrorLimiter::new();
        let now = Instant::now();
        let mut step = |result| handle_watcher_result(&mut watcher, &mut limiter, result, now);
        let failure = || Err(io::Error::other("watch failed"));
        assert_eq!(step(failure()), WatchStep::TransientError);
        assert_eq!(step(failure()), WatchStep::TransientError);
        assert_eq!(step(Ok(1)), WatchStep::Event);
        assert_eq!(step(failure()), WatchStep::TransientError);
        assert_eq!(step(failure()), WatchStep::TransientError);
        assert!(matches!(step(failure()), WatchStep::Disabled(_)));
        assert!(watcher.is_none());
    }

    #[tokio::test]
    async fn vnode_watcher_detects_atomic_file_replacement_and_fingerprint_filters_noise() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "dnsrivet-vnode-test-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("resolv.conf");
        std::fs::write(&target, b"nameserver 1.1.1.1\n").unwrap();
        let initial = file_fingerprint(&target).unwrap();

        let watcher = VnodeWatcher::watch(&dir).expect("watch temp dir");

        // Unrelated noise file triggers directory event, but fingerprint stays identical.
        let noise = dir.join("other.pid");
        let n_writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            std::fs::write(&noise, b"12345").unwrap();
        });
        assert!(
            tokio::time::timeout(Duration::from_secs(1), watcher.wait_change())
                .await
                .unwrap()
                .unwrap()
                >= 1
        );
        n_writer.await.unwrap();
        assert_eq!(file_fingerprint(&target), Some(initial));

        // Atomic replacement of target changes its inode/fingerprint.
        let tmp = dir.join("resolv.conf.tmp");
        let t_copy = target.clone();
        let r_writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            std::fs::write(&tmp, b"nameserver 8.8.8.8\n").unwrap();
            std::fs::rename(&tmp, &t_copy).unwrap();
        });
        assert!(
            tokio::time::timeout(Duration::from_secs(1), watcher.wait_change())
                .await
                .unwrap()
                .unwrap()
                >= 1
        );
        r_writer.await.unwrap();
        assert_ne!(file_fingerprint(&target), Some(initial));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persistent_watcher_errors_disable_watcher_and_fall_back_without_spinning() {
        let mut watcher = Some(());
        let mut limiter = ErrorLimiter::new();
        let mut watcher_calls = 0usize;
        let mut poll_ticks = 0usize;
        let mut cadence = Duration::from_secs(60);
        let fallback_cadence = Duration::from_millis(20);
        let mut next_tick = Instant::now() + cadence;

        // Drive the exact select pattern used by refresh_loop / watchdog_loop with
        // an injected always-failing watcher. After 3 errors within 1s, the watcher
        // must be dropped and the loop must fall back to periodic polling cleanly.
        let started = Instant::now();
        while poll_ticks < 2 {
            tokio::select! {
                res = async {
                    if watcher.is_some() {
                        watcher_calls += 1;
                        Err::<usize, io::Error>(io::Error::from_raw_os_error(nix::libc::EBADF))
                    } else {
                        std::future::pending().await
                    }
                } => {
                    match handle_watcher_result(&mut watcher, &mut limiter, res, Instant::now()) {
                        WatchStep::Event | WatchStep::TransientError => {}
                        WatchStep::Disabled(_) => {
                            cadence = fallback_cadence;
                            next_tick = Instant::now() + cadence;
                        }
                    }
                }
                () = tokio::time::sleep_until(next_tick.into()) => {
                    poll_ticks += 1;
                    next_tick = Instant::now() + cadence;
                }
            }
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "fallback polling loop stalled"
            );
        }

        assert!(watcher.is_none(), "broken watcher must be dropped");
        assert_eq!(
            watcher_calls, WATCHER_MAX_ERRORS,
            "broken watcher must not spin past threshold"
        );
        assert_eq!(poll_ticks, 2);
        assert!(
            started.elapsed() >= fallback_cadence * 2 - Duration::from_millis(5),
            "fallback loop must pace by polling interval instead of spinning"
        );

        // Also verify transient errors spaced >1s apart do not trip the limiter.
        let mut transient_watcher = Some(());
        let mut transient_limiter = ErrorLimiter::new();
        let t0 = Instant::now();
        for step in 0..5 {
            let step_out = handle_watcher_result(
                &mut transient_watcher,
                &mut transient_limiter,
                Err(io::Error::from_raw_os_error(nix::libc::ENOBUFS)),
                t0 + Duration::from_secs(step * 2),
            );
            assert_eq!(step_out, WatchStep::TransientError);
        }
        assert!(transient_watcher.is_some());
    }
}
