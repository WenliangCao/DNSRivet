//! Atomic file replacement in directories controlled by the caller.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Write and validate privately, then publish the complete file in one step.
/// The parent directory must be trusted: this does not defend against a caller
/// that can rename directories or replace entries while the write is in flight.
pub fn write(
    destination: &Path,
    mode: u32,
    contents: impl FnOnce(&mut File, &Path) -> io::Result<()>,
) -> io::Result<()> {
    publish(
        destination,
        mode,
        contents,
        |from, to| std::fs::rename(from, to),
        sync_directory,
    )
}

/// Write a new file and fail atomically if the destination already exists.
pub fn write_new(
    destination: &Path,
    mode: u32,
    contents: impl FnOnce(&mut File, &Path) -> io::Result<()>,
) -> io::Result<()> {
    write_new_with(destination, mode, contents, |from, to| {
        std::fs::hard_link(from, to)
    })
}

fn write_new_with(
    destination: &Path,
    mode: u32,
    contents: impl FnOnce(&mut File, &Path) -> io::Result<()>,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    publish(
        destination,
        mode,
        contents,
        |from, to| match link(from, to) {
            Err(err) if err.raw_os_error() == Some(nix::libc::ENOTSUP) => copy_new(from, to, mode),
            result => result,
        },
        sync_directory,
    )
}

fn sync_directory(parent: &Path) -> io::Result<()> {
    File::open(parent)?.sync_all()
}

/// A failed directory sync happens after publication. Reporting that as a
/// failed installation would invite the caller to roll back a committed file.
fn publish(
    destination: &Path,
    mode: u32,
    contents: impl FnOnce(&mut File, &Path) -> io::Result<()>,
    install: impl FnOnce(&Path, &Path) -> io::Result<()>,
    sync: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut temporary = TemporaryFile::new(destination)?;
    contents(&mut temporary.file, &temporary.path)?;
    temporary
        .file
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    temporary.file.sync_all()?;

    let parent = temporary.path.parent().map(Path::to_path_buf);
    install(&temporary.path, destination)?;
    drop(temporary);
    if let Some(parent) = parent
        && let Err(err) = sync(&parent)
    {
        log::warn!("sync parent directory {}: {err}", parent.display());
    }
    Ok(())
}

/// For filesystems without hard links, such as exFAT. Creation is exclusive as
/// well, but a reader or a crash can observe a partly written file.
fn copy_new(source: &Path, destination: &Path, mode: u32) -> io::Result<()> {
    let mut source = File::open(source)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(destination)?;
    io::copy(&mut source, &mut file)
        .and_then(|_| file.sync_all())
        .inspect_err(|_| {
            // This call created the file, so no other writer's data is lost.
            let _ = std::fs::remove_file(destination);
        })
}

struct TemporaryFile {
    file: File,
    path: PathBuf,
}

impl TemporaryFile {
    fn new(destination: &Path) -> io::Result<Self> {
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for attempt in 0..16 {
            let path = parent.join(format!(
                ".dnsrivet-{}-{nonce}-{attempt}.tmp",
                std::process::id()
            ));
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok(Self { file, path }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::other("could not create a unique temporary file"))
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            // The wall clock can return the same value to parallel tests.
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "dnsrivet-atomic-test-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn assert_no_temporary_files(&self) {
            for entry in std::fs::read_dir(&self.0).unwrap() {
                assert!(
                    !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".tmp")
                );
            }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parent_sync_follows_publication_and_cannot_undo_it() {
        for replace in [false, true] {
            for exists in [false, true] {
                let directory = TestDirectory::new();
                let destination = directory.0.join("settings");
                if exists {
                    std::fs::write(&destination, b"old").unwrap();
                }
                let mut synced = false;
                let result = publish(
                    &destination,
                    0o600,
                    |file, _| file.write_all(b"new"),
                    |from, to| {
                        if replace {
                            std::fs::rename(from, to)
                        } else {
                            std::fs::hard_link(from, to)
                        }
                    },
                    |parent| {
                        assert_eq!(parent, directory.0);
                        directory.assert_no_temporary_files();
                        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
                        synced = true;
                        Err(io::Error::other("directory sync failed"))
                    },
                );
                let committed = replace || !exists;
                assert_eq!(result.is_ok(), committed);
                assert_eq!(synced, committed);
                assert_eq!(
                    std::fs::read(&destination).unwrap(),
                    if committed { b"new" } else { b"old" }
                );
                directory.assert_no_temporary_files();
            }
        }
    }

    #[test]
    fn writes_privately_then_installs_with_requested_permissions() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("binary");
        std::fs::write(&destination, b"old").unwrap();
        write(&destination, 0o755, |file, path| {
            assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::read(&destination)?, b"old");
            assert_ne!(path, destination);
            file.write_all(b"new")
        })
        .unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        directory.assert_no_temporary_files();
    }

    #[test]
    fn failed_write_preserves_original_and_removes_temporary_file() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("config");
        std::fs::write(&destination, b"original").unwrap();
        let error = write(&destination, 0o600, |file, _| {
            file.write_all(b"incomplete")?;
            Err(io::Error::other("injected write failure"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "injected write failure");
        assert_eq!(std::fs::read(&destination).unwrap(), b"original");
        directory.assert_no_temporary_files();
    }

    #[test]
    fn failed_commit_preserves_destination_and_removes_temporary_file() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("config");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("existing"), b"original").unwrap();
        assert!(
            write(&destination, 0o600, |file, _| {
                file.write_all(b"replacement")
            })
            .is_err()
        );
        assert_eq!(
            std::fs::read(destination.join("existing")).unwrap(),
            b"original"
        );
        directory.assert_no_temporary_files();
    }

    #[test]
    fn replacement_does_not_follow_destination_symlinks() {
        let directory = TestDirectory::new();
        let target = directory.0.join("target");
        let destination = directory.0.join("config");
        std::fs::write(&target, b"unrelated").unwrap();
        symlink(&target, &destination).unwrap();
        write(&destination, 0o600, |file, _| {
            file.write_all(b"replacement")
        })
        .unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), b"replacement");
        assert_eq!(std::fs::read(target).unwrap(), b"unrelated");
        directory.assert_no_temporary_files();
    }

    #[test]
    fn concurrent_writers_publish_complete_independent_files() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("config");
        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|scope| {
            for value in 0u8..8 {
                let destination = &destination;
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    write(destination, 0o600, |file, _| {
                        file.write_all(&[value; 8192])?;
                        barrier.wait();
                        file.write_all(&[value; 8192])
                    })
                    .unwrap();
                });
            }
        });
        let bytes = std::fs::read(destination).unwrap();
        assert_eq!(bytes.len(), 16384);
        assert!(bytes[0] < 8);
        assert!(bytes.iter().all(|byte| *byte == bytes[0]));
        directory.assert_no_temporary_files();
    }

    #[test]
    fn concurrent_new_writers_have_one_winner_and_never_replace_it() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("config");
        let barrier = Arc::new(Barrier::new(3));
        let results = std::thread::scope(|scope| {
            let workers = [b"first config".as_slice(), b"second config".as_slice()]
                .into_iter()
                .map(|contents| {
                    let barrier = Arc::clone(&barrier);
                    let destination = &destination;
                    scope.spawn(move || {
                        write_new(destination, 0o600, |file, _| {
                            file.write_all(contents)?;
                            barrier.wait();
                            Ok(())
                        })
                    })
                })
                .collect::<Vec<_>>();
            barrier.wait();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        let installed = std::fs::read(&destination).unwrap();
        assert!(installed == b"first config" || installed == b"second config");
        assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
        directory.assert_no_temporary_files();
    }

    #[test]
    fn new_file_without_hard_link_support_is_still_exclusive() {
        let directory = TestDirectory::new();
        let destination = directory.0.join("config");
        let write = |bytes: &'static [u8]| {
            write_new_with(
                &destination,
                0o600,
                |file, _| file.write_all(bytes),
                |_, _| Err(io::Error::from_raw_os_error(nix::libc::ENOTSUP)),
            )
        };
        write(b"first").unwrap();
        let mode = std::fs::metadata(&destination)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            write(b"second").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"first");
        directory.assert_no_temporary_files();
    }
}
