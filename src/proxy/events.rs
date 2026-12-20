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
use std::time::SystemTime;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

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
    #[allow(deprecated)] // Crate uses #![forbid(unsafe_code)]; `Socket` owns a valid fd for AsyncFd's lifetime.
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
    #[allow(deprecated)] // Crate uses #![forbid(unsafe_code)]; `Kqueue` owns a valid fd for AsyncFd's lifetime.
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
}
