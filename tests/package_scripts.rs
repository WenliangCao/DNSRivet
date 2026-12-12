use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "dnsrivet-pkg-test-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn package_scripts_reject_other_volumes_before_touching_the_running_system() {
    // Both scripts must exit at their volume guard; no root privileges or
    // installed paths are involved, and postinstall must never reach launchctl.
    for script in ["preinstall", "postinstall"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("packaging/macos/scripts")
            .join(script);
        for volume in ["/Volumes/Other Mac", "/Volumes/Other Mac/", "/tmp"] {
            let output = Command::new("/bin/sh")
                .arg(&path)
                .args(["DNSRivet.pkg", "/", volume])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{script} accepted {volume}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("current startup volume"),
                "{script}: {output:?}"
            );
            assert!(output.stdout.is_empty());
        }
    }
}

#[test]
fn installed_package_reports_a_failed_restart_without_failing_installation() {
    let root = TempRoot::new("postinstall-restart");
    let binary = root.0.join("dnsrivet");
    let launchctl = root.0.join("launchctl");
    for (path, code) in [(&binary, 1), (&launchctl, 0)] {
        std::fs::write(path, format!("#!/bin/sh\nexit {code}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let source = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/macos/scripts/postinstall"),
    )
    .unwrap();
    let isolated = source
        .replace(
            "/Library/Application Support/DNSRivet/dnsrivet",
            binary.to_str().unwrap(),
        )
        .replace("/usr/local/bin", root.0.join("bin").to_str().unwrap())
        .replace("/bin/launchctl", launchctl.to_str().unwrap());
    let script = root.0.join("postinstall");
    std::fs::write(&script, isolated).unwrap();
    let output = Command::new("/bin/sh")
        .arg(script)
        .args(["DNSRivet.pkg", "/", "/"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("was installed"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("sudo dnsrivet stop"));
    assert_eq!(
        std::fs::read_link(root.0.join("bin/dnsrivet")).unwrap(),
        binary
    );
}

#[test]
fn postinstall_leaves_existing_regular_file_and_dangling_symlink_untouched() {
    for existing_kind in ["regular", "dangling_symlink"] {
        let root = TempRoot::new("postinstall-existing");
        let bin_dir = root.0.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let command_path = bin_dir.join("dnsrivet");
        let managed = root.0.join("managed/dnsrivet");
        let launchctl = root.0.join("launchctl");
        std::fs::write(&launchctl, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o755)).unwrap();

        if existing_kind == "regular" {
            std::fs::write(&command_path, b"custom").unwrap();
        } else {
            symlink(root.0.join("missing-target"), &command_path).unwrap();
        }

        let source = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/macos/scripts/postinstall"),
        )
        .unwrap();
        let isolated = source
            .replace(
                "/Library/Application Support/DNSRivet/dnsrivet",
                managed.to_str().unwrap(),
            )
            .replace("/usr/local/bin", bin_dir.to_str().unwrap())
            .replace("/bin/launchctl", launchctl.to_str().unwrap());
        let script = root.0.join("postinstall");
        std::fs::write(&script, isolated).unwrap();

        let output = Command::new("/bin/sh")
            .arg(&script)
            .args(["DNSRivet.pkg", "/", "/"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{existing_kind} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        if existing_kind == "regular" {
            assert_eq!(std::fs::read(&command_path).unwrap(), b"custom");
        } else {
            assert_eq!(
                std::fs::read_link(&command_path).unwrap(),
                root.0.join("missing-target")
            );
        }
    }
}

#[test]
fn preinstall_detects_arm_and_intel_homebrew_and_allows_managed_upgrade() {
    let preinstall_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/macos/scripts/preinstall"),
    )
    .unwrap();

    let run_isolated = |setup: &dyn Fn(&Path, &Path, &Path)| {
        let root = TempRoot::new("preinstall");
        let command_path = root.0.join("usr/local/bin/dnsrivet");
        let managed = root.0.join("support/dnsrivet");
        let arm_brew = root.0.join("opt/homebrew/bin/dnsrivet");
        std::fs::create_dir_all(command_path.parent().unwrap()).unwrap();
        std::fs::create_dir_all(managed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(arm_brew.parent().unwrap()).unwrap();
        setup(&command_path, &managed, &arm_brew);

        let isolated = preinstall_src
            .replace("/usr/local/bin/dnsrivet", command_path.to_str().unwrap())
            .replace(
                "/Library/Application Support/DNSRivet/dnsrivet",
                managed.to_str().unwrap(),
            )
            .replace("/opt/homebrew/bin/dnsrivet", arm_brew.to_str().unwrap());
        let script = root.0.join("preinstall");
        std::fs::write(&script, isolated).unwrap();
        Command::new("/bin/sh")
            .arg(&script)
            .args(["DNSRivet.pkg", "/", "/"])
            .output()
            .unwrap()
    };

    let intel_rel = run_isolated(&|cmd, _, _| {
        symlink("../Cellar/dnsrivet/0.4.2/bin/dnsrivet", cmd).unwrap();
    });
    assert!(!intel_rel.status.success());
    assert!(String::from_utf8_lossy(&intel_rel.stderr).contains("Homebrew"));

    let intel_abs = run_isolated(&|cmd, _, _| {
        symlink("/usr/local/Cellar/dnsrivet/0.4.2/bin/dnsrivet", cmd).unwrap();
    });
    assert!(!intel_abs.status.success());
    assert!(String::from_utf8_lossy(&intel_abs.stderr).contains("Homebrew"));

    let arm = run_isolated(&|_, _, arm_brew| {
        std::fs::write(arm_brew, b"brew").unwrap();
    });
    assert!(!arm.status.success());
    assert!(String::from_utf8_lossy(&arm.stderr).contains("Homebrew"));

    let upgrade = run_isolated(&|cmd, managed, _| {
        symlink(managed, cmd).unwrap();
    });
    assert!(upgrade.status.success());

    let unrelated = run_isolated(&|cmd, _, _| {
        std::fs::write(cmd, b"other").unwrap();
    });
    assert!(!unrelated.status.success());
    assert!(String::from_utf8_lossy(&unrelated.stderr).contains("Refusing to replace"));
}

#[test]
fn shell_scripts_pass_posix_syntax_check() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "packaging/macos/scripts/preinstall",
        "packaging/macos/scripts/postinstall",
        "scripts/build-release.sh",
        "scripts/release-helpers.sh",
        "scripts/notarize-release.sh",
    ] {
        let output = Command::new("/bin/sh")
            .arg("-n")
            .arg(manifest_dir.join(rel))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{rel} syntax error: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn homebrew_version_check_and_render_require_three_numeric_components() {
    let dir = TempRoot::new("formula");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/render-homebrew-formula.sh");
    let output = dir.0.join("dnsrivet.rb");
    for version in [
        "",
        ".",
        "...",
        ".1.2",
        "1..2",
        "1.2.",
        "1",
        "1.2",
        "1.2.3.4",
        "v1.2.3",
        "1.2.3-rc1",
        "1.2.3\n",
        "0.4.3",
        "12.34.56",
    ] {
        let valid = matches!(version, "0.4.3" | "12.34.56");
        let check = Command::new(&script)
            .args(["--check-version", version])
            .output()
            .unwrap();
        let render = Command::new(&script)
            .arg(version)
            .arg("a".repeat(64))
            .arg(&output)
            .output()
            .unwrap();
        for result in [check, render] {
            assert_eq!(result.status.success(), valid, "{version:?} {result:?}");
        }
        assert_eq!(output.exists(), valid);
        if valid {
            assert!(
                std::fs::read_to_string(&output)
                    .unwrap()
                    .contains(&format!("v{version}"))
            );
            std::fs::remove_file(&output).unwrap();
        }
    }
}

fn release_helper(command: &str) -> Command {
    let mut shell = Command::new("/bin/sh");
    shell
        .arg("-c")
        .arg(format!(r#"set -eu; . "$1"; shift; {command} "$@""#))
        .arg("release-test")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/release-helpers.sh"));
    shell
}

#[test]
fn release_version_check_invokes_the_actual_cli_and_rejects_mismatches() {
    for (expected, success) in [(env!("CARGO_PKG_VERSION"), true), ("wrong-version", false)] {
        let output = release_helper("verify_native_version")
            .arg(env!("CARGO_BIN_EXE_dnsrivet"))
            .arg(expected)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{output:?}");
    }
}

#[test]
fn release_checks_both_slices_with_one_architecture_per_call() {
    let dir = TempRoot::new("lipo");
    let lipo = dir.0.join("lipo");
    std::fs::write(
        &lipo,
        r#"#!/bin/sh
set -eu
[ "$#" -eq 3 ] && [ "$1" = "test universal" ] && [ "$2" = "-verify_arch" ] || exit 2
case "$3" in
    arm64|x86_64) [ "$3" != "$MISSING_ARCH" ] ;;
    *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&lipo, std::fs::Permissions::from_mode(0o755)).unwrap();
    for missing in ["", "arm64", "x86_64"] {
        let output = release_helper("verify_universal_architectures")
            .arg(&lipo)
            .arg("test universal")
            .env("MISSING_ARCH", missing)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            missing.is_empty(),
            "{missing:?} {output:?}"
        );
    }
}

#[test]
fn release_selects_one_cargo_binary_and_propagates_build_failures() {
    let dir = TempRoot::new("cargo");
    let cargo = dir.0.join("fake cargo");
    std::fs::write(
        &cargo,
        r#"#!/bin/sh
set -eu
case " $* " in
    *" --target aarch64-apple-darwin --bin dnsrivet --message-format=json "*) ;;
    *) exit 9 ;;
esac
printf '%s\n' "$MESSAGES"
exit "$BUILD_STATUS"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ignored = r#"{"reason":"compiler-artifact","target":{"name":"other","kind":["bin"]},"executable":"/other"}
{"reason":"compiler-artifact","target":{"name":"dnsrivet","kind":["lib"]},"executable":"/lib"}
{"reason":"compiler-artifact","target":{"name":"dnsrivet","kind":["bin"]},"executable":null}
{"reason":"build-finished","success":true}"#;
    let binary = r#"{"reason":"compiler-artifact","target":{"name":"dnsrivet","kind":["bin"]},"executable":"/custom output/dnsrivet","fresh":true}"#;
    let run = |messages: &str, code: &str| {
        release_helper("release_executable")
            .arg(&cargo)
            .arg("aarch64-apple-darwin")
            .arg(dir.0.join("messages.json"))
            .env("MESSAGES", messages)
            .env("BUILD_STATUS", code)
            .output()
            .unwrap()
    };
    let valid = run(&format!("{ignored}\n{binary}"), "0");
    assert!(valid.status.success(), "{valid:?}");
    assert_eq!(valid.stdout, b"/custom output/dnsrivet\n");
    for messages in [ignored.to_string(), format!("{binary}\n{binary}")] {
        let rejected = run(&messages, "0");
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("expected exactly one"));
        assert!(rejected.stdout.is_empty());
    }
    let failure = run(binary, "17");
    assert_eq!(failure.status.code(), Some(17));
    assert!(failure.stdout.is_empty());
}

#[test]
fn build_release_defers_sha256sums_until_after_notarization() {
    let build = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/build-release.sh"),
    )
    .unwrap();
    assert!(!build.contains("shasum"));
    assert!(!build.contains("> SHA256SUMS"));
}

#[test]
fn notarize_release_validates_pair_invalidates_stale_checksums_and_writes_atomically() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = TempRoot::new("notarize");
    let scripts_dir = root.0.join("scripts");
    let bin_dir = root.0.join("bin");
    let dist_dir = root.0.join("dist");
    let other_dir = root.0.join("other");
    let zip_stage = root.0.join("zip-stage/dnsrivet-test");
    for dir in [&scripts_dir, &bin_dir, &dist_dir, &other_dir, &zip_stage] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let fake_bin = zip_stage.join("dnsrivet");
    std::fs::write(&fake_bin, b"#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let archive = dist_dir.join("dnsrivet-v0.4.3-macos-universal2.zip");
    let zip_status = Command::new("/usr/bin/zip")
        .args(["-qry", archive.to_str().unwrap(), "dnsrivet-test"])
        .current_dir(root.0.join("zip-stage"))
        .status()
        .unwrap();
    assert!(zip_status.success());

    let package = dist_dir.join("DNSRivet-v0.4.3.pkg");
    let other_archive = other_dir.join("dnsrivet-v0.4.3-macos-universal2.zip");
    std::fs::write(&package, b"pre-staple-pkg-bytes").unwrap();
    std::fs::copy(&archive, &other_archive).unwrap();

    let log_path = root.0.join("calls.log");
    let xcrun = bin_dir.join("xcrun");
    let spctl = bin_dir.join("spctl");
    let codesign = bin_dir.join("codesign");
    std::fs::write(
        &xcrun,
        format!(
            r#"#!/bin/sh
set -eu
printf 'xcrun %s\n' "$*" >> '{}'
if [ "$1" = "stapler" ] && [ "$2" = "staple" ]; then
    printf '%s' "-stapled-ticket" >> "$3"
fi
"#,
            log_path.display()
        ),
    )
    .unwrap();
    std::fs::write(
        &spctl,
        format!(
            r#"#!/bin/sh
set -eu
printf 'spctl %s\n' "$*" >> '{}'
case "$*" in
    *"--type execute"*)
        if [ "${{REJECT_EXECUTE:-0}}" = "1" ]; then
            echo "rejected by Gatekeeper" >&2
            exit 3
        fi
        echo "the code is valid but does not seem to be an app" >&2
        exit 3
        ;;
esac
"#,
            log_path.display()
        ),
    )
    .unwrap();
    std::fs::write(
        &codesign,
        format!(
            "#!/bin/sh\nset -eu\nprintf 'codesign %s\\n' \"$*\" >> '{}'\n",
            log_path.display()
        ),
    )
    .unwrap();
    for stub in [&xcrun, &spctl, &codesign] {
        std::fs::set_permissions(stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::fs::copy(
        manifest_dir.join("scripts/release-helpers.sh"),
        scripts_dir.join("release-helpers.sh"),
    )
    .unwrap();
    let isolated_notarize =
        std::fs::read_to_string(manifest_dir.join("scripts/notarize-release.sh"))
            .unwrap()
            .replace("/usr/bin/xcrun", xcrun.to_str().unwrap())
            .replace("/usr/sbin/spctl", spctl.to_str().unwrap())
            .replace("/usr/bin/codesign", codesign.to_str().unwrap());
    let script = scripts_dir.join("notarize-release.sh");
    std::fs::write(&script, isolated_notarize).unwrap();

    let run_notarize = |pkg: &Path, zip: &Path, reject_execute: bool| {
        let _ = std::fs::remove_file(&log_path);
        Command::new("/bin/sh")
            .arg(&script)
            .arg(pkg)
            .arg(zip)
            .env("DNSRIVET_NOTARY_PROFILE", "test-profile")
            .env("REJECT_EXECUTE", if reject_execute { "1" } else { "0" })
            .output()
            .unwrap()
    };

    // 1. Mismatched directories and swapped arguments fail before any xcrun call.
    let diff_dir = run_notarize(&package, &other_archive, false);
    assert!(!diff_dir.status.success());
    assert!(String::from_utf8_lossy(&diff_dir.stderr).contains("same release directory"));
    assert!(!log_path.exists());

    let swapped = run_notarize(&archive, &package, false);
    assert!(!swapped.status.success());
    assert!(String::from_utf8_lossy(&swapped.stderr).contains(".pkg"));
    assert!(!log_path.exists());

    // 2. Unrelated or symlinked SHA256SUMS is rejected without touching it or calling xcrun.
    let checksums = dist_dir.join("SHA256SUMS");
    let unrelated = format!("{}  other-file.tar.gz\n", "a".repeat(64));
    std::fs::write(&checksums, &unrelated).unwrap();
    let rejected = run_notarize(&package, &archive, false);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("unrelated SHA256SUMS"));
    assert_eq!(std::fs::read_to_string(&checksums).unwrap(), unrelated);
    assert!(!log_path.exists());

    std::fs::remove_file(&checksums).unwrap();
    let target = root.0.join("elsewhere");
    std::fs::write(&target, b"keep").unwrap();
    symlink(&target, &checksums).unwrap();
    let sym_rejected = run_notarize(&package, &archive, false);
    assert!(!sym_rejected.status.success());
    assert!(String::from_utf8_lossy(&sym_rejected.stderr).contains("non-regular"));
    assert!(!log_path.exists());
    std::fs::remove_file(&checksums).unwrap();

    // 3. Rerun with a stale owned SHA256SUMS that fails Gatekeeper after stapling:
    //    the stale manifest must be gone instead of mismatching the stapled PKG.
    let stale_sums = Command::new("/usr/bin/shasum")
        .args([
            "-a",
            "256",
            archive.file_name().unwrap().to_str().unwrap(),
            package.file_name().unwrap().to_str().unwrap(),
        ])
        .current_dir(&dist_dir)
        .output()
        .unwrap();
    assert!(stale_sums.status.success());
    std::fs::write(&checksums, &stale_sums.stdout).unwrap();

    let failed_gatekeeper = run_notarize(&package, &archive, true);
    assert!(!failed_gatekeeper.status.success());
    assert!(
        !checksums.exists(),
        "stale SHA256SUMS must not remain after stapling"
    );

    // 4. Successful notarization writes a verified 0644 SHA256SUMS matching post-staple bytes.
    let ok = run_notarize(&package, &archive, false);
    assert!(
        ok.status.success(),
        "notarize failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(checksums.is_file());
    assert_eq!(
        std::fs::metadata(&checksums).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let verify = Command::new("/usr/bin/shasum")
        .args(["-a", "256", "-c", "SHA256SUMS"])
        .current_dir(&dist_dir)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "SHA256SUMS verification failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    // No leftover temp manifest files.
    let entries: Vec<_> = std::fs::read_dir(&dist_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.iter().all(|name| !name.starts_with(".SHA256SUMS")),
        "unexpected temp files in dist: {entries:?}"
    );
}

#[test]
fn write_release_checksums_refuses_to_publish_partial_manifest_when_either_artifact_fails() {
    for missing in ["pkg", "zip"] {
        let dir = TempRoot::new(&format!("partial-sums-{missing}"));
        let zip_name = "dnsrivet-v0.4.3-macos-universal2.zip";
        let pkg_name = "DNSRivet-v0.4.3.pkg";
        if missing != "zip" {
            std::fs::write(dir.0.join(zip_name), b"zip-bytes").unwrap();
        }
        if missing != "pkg" {
            std::fs::write(dir.0.join(pkg_name), b"pkg-bytes").unwrap();
        }
        let output = release_helper("write_release_checksums")
            .arg(&dir.0)
            .arg(zip_name)
            .arg(pkg_name)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "missing {missing} unexpectedly published a manifest: {output:?}"
        );
        assert!(
            !dir.0.join("SHA256SUMS").exists(),
            "missing {missing} left a partial SHA256SUMS behind"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".SHA256SUMS"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "missing {missing} left temp files: {leftovers:?}"
        );
    }

    // Both artifacts present: succeeds with a 2-line verified 0644 manifest.
    let dir = TempRoot::new("complete-sums");
    let zip_name = "dnsrivet-v0.4.3-macos-universal2.zip";
    let pkg_name = "DNSRivet-v0.4.3.pkg";
    std::fs::write(dir.0.join(zip_name), b"zip-bytes").unwrap();
    std::fs::write(dir.0.join(pkg_name), b"pkg-bytes").unwrap();
    let ok = release_helper("write_release_checksums")
        .arg(&dir.0)
        .arg(zip_name)
        .arg(pkg_name)
        .output()
        .unwrap();
    assert!(ok.status.success(), "{ok:?}");
    let checksums = dir.0.join("SHA256SUMS");
    let contents = std::fs::read_to_string(&checksums).unwrap();
    assert_eq!(contents.lines().count(), 2);
    assert_eq!(
        std::fs::metadata(&checksums).unwrap().permissions().mode() & 0o777,
        0o644
    );
}
