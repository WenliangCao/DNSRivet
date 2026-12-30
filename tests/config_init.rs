#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "../src/test_dns.rs"]
mod test_dns;

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "dnsrivet-config-init-test-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn init(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
            .args([
                "config",
                "init",
                "--upstream",
                "doh=https://1.1.1.1/dns-query",
            ])
            .args(extra)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_init_identifies_the_rejected_control_option() {
    let directory = TestDirectory::new();
    for args in [
        &["--json"][..],
        &["--socket", "test.sock"],
        &["--control-socket", "test.sock"],
    ] {
        let output = directory.init(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(!directory.0.join("dnsrivet.toml").exists());
        let stderr = String::from_utf8(output.stderr).unwrap();
        // The general help printed below the error lists all options.
        let reason = stderr.lines().next().unwrap();
        assert!(reason.contains(args[0]), "{args:?} produced {reason:?}");
    }
}

#[tokio::test]
async fn disabled_system_fallback_logs_once_per_outage() {
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = TestDirectory::new();
    let (addr, udp, tcp) = test_dns::bind_tokio("127.0.0.1:0");
    let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    std::fs::write(
        dir.0.join("dnsrivet.toml"),
        format!(
            "[service]\nsystem_fallback = false\ncache_enable = false\nlog_path = 'events.log'\n\
             [listener.0]\nip = '127.0.0.1'\nport = {}\n\
             [upstream.0]\nendpoint = '{}'\ntimeout = 100\n\
             [upstream.1]\nendpoint = '{}'\ntimeout = 30\n",
            addr.port(),
            primary.local_addr().unwrap(),
            backup.local_addr().unwrap()
        ),
    )
    .unwrap();
    drop((udp, tcp));
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
            .args(["run", "--config", "dnsrivet.toml"])
            .env_remove("DNSRIVET_SERVICE")
            .current_dir(&dir.0)
            .spawn()
            .unwrap(),
    );
    let log = || std::fs::read_to_string(dir.0.join("events.log")).unwrap_or_default();
    timeout(Duration::from_secs(5), async {
        while !log().contains("listening on") {
            assert!(daemon.0.try_wait().unwrap().is_none(), "{}", log());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // A SERVFAIL from the primary is not a recovery. Only a good answer
    // ends the episode and allows the next outage to produce another warning.
    client.connect(addr).await.unwrap();
    let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
    let mut expected = Vec::new();
    let outage = "WARN  dnsrivet::upstream: all configured upstreams failed \
                  (upstream.0: timeout after 100ms; upstream.1: timeout after 30ms); \
                  system DNS fallback disabled; returning SERVFAIL";
    let recovery =
        "INFO  dnsrivet::upstream: configured DNS upstreams recovered after a SERVFAIL episode";
    for _ in 0..2 {
        for (rcode, event) in [
            (None, Some(outage)),
            (None, None),
            (Some(2), None),
            (None, None),
            (Some(0), Some(recovery)),
            (Some(0), None),
        ] {
            client.send(query).await.unwrap();
            let mut buf = [0; 512];
            let (n, peer) = timeout(Duration::from_secs(2), primary.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if let Some(rcode) = rcode {
                buf[2] |= 0x80;
                buf[3] = 0x80 | rcode;
                primary.send_to(&buf[..n], peer).await.unwrap();
            }
            timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf[3] & 15, rcode.unwrap_or(2));
            expected.extend(event);
            let events = log();
            let actual: Vec<_> = events
                .lines()
                .filter(|line| line.contains(" dnsrivet::upstream: "))
                .map(|line| line.split_once(' ').unwrap().1)
                .collect();
            assert_eq!(actual, expected, "{events}");
        }
    }
}

#[test]
fn default_relative_output_is_private_valid_and_requires_force_to_replace() {
    let directory = TestDirectory::new();
    let output = directory.init(&[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "configuration written to dnsrivet.toml\n"
    );
    let path = directory.0.join("dnsrivet.toml");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let check = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
        .args(["config", "check"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");

    std::fs::write(&path, b"existing configuration").unwrap();
    let refused = directory.init(&[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("use --force"));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing configuration");

    let forced = directory.init(&["--force"]);
    assert!(forced.status.success(), "{forced:?}");
    assert_ne!(std::fs::read(&path).unwrap(), b"existing configuration");
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn dangling_output_symlink_is_preserved_without_force() {
    let directory = TestDirectory::new();
    let path = directory.0.join("dnsrivet.toml");
    let target = directory.0.join("missing-config");
    symlink(&target, &path).unwrap();
    let refused = directory.init(&[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("use --force"));
    assert_eq!(std::fs::read_link(&path).unwrap(), target);
    assert!(!target.exists());

    let forced = directory.init(&["--force"]);
    assert!(forced.status.success(), "{forced:?}");
    assert!(!path.is_symlink());
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn config_init_supports_split_dns_and_check_rejects_self_loop() {
    let directory = TestDirectory::new();
    let init = directory.init(&[
        "--split-dns",
        "corp.local=10.0.0.53",
        "--split-dns",
        "home.arpa=system",
        "--split-dns",
        "internal.example=upstream.0",
    ]);
    assert!(init.status.success(), "{init:?}");

    let written = std::fs::read_to_string(directory.0.join("dnsrivet.toml")).unwrap();
    assert!(written.contains("[split_dns]"), "{written}");
    assert!(written.contains("corp.local"), "{written}");

    let check = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
        .args(["config", "check"])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");

    let bad_path = directory.0.join("bad.toml");
    std::fs::write(
        &bad_path,
        "[listener.0]\nip = \"127.0.0.1\"\nport = 53\n\
         [upstream.0]\nendpoint = \"1.1.1.1\"\n\
         [split_dns]\n\"corp.local\" = \"127.0.0.1:53\"\n",
    )
    .unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
        .args(["config", "check", "--config"])
        .arg(&bad_path)
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[test]
fn config_check_and_quick_init_agree_on_static_listener_conflicts() {
    let dir = TestDirectory::new();
    let config = dir.0.join("candidate.toml");
    let listener = "[listener.0]\nip = '127.0.0.1'\nport = 5354\n";
    for (extra, args, section) in [
        (
            "[listener.1]\nip = '127.0.0.1'\nport = 5354\n[upstream.0]\nendpoint = '192.0.2.1'\n",
            ["--listen", "127.0.0.1:5354"],
            "[listener.1]",
        ),
        (
            "[upstream.0]\nendpoint = '192.0.2.1'\n[upstream.1]\nendpoint = '127.0.0.1:5354'\n",
            ["--upstream", "legacy=127.0.0.1:5354"],
            "[upstream.1]",
        ),
    ] {
        std::fs::write(&config, format!("{listener}{extra}")).unwrap();
        let check = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
            .args(["config", "check", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        let init = dir.init(&["--listen", "127.0.0.1:5354", args[0], args[1]]);
        for output in [check, init] {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(section),
                "{output:?}"
            );
        }
        assert!(!dir.0.join("dnsrivet.toml").exists());
    }
    std::fs::write(&config, format!("{listener}[upstream.0]\nendpoint = 'tls://resolver.example:5354'\nbootstrap_ip = '127.0.0.1'\n")).unwrap();
    let bootstrap = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
        .args(["config", "check", "--config"])
        .arg(config)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&bootstrap.stderr).contains("points at a local listener"),
        "{bootstrap:?}"
    );
    let other_port = dir.init(&[
        "--listen",
        "127.0.0.1:5354",
        "--upstream",
        "legacy=127.0.0.1:5355",
    ]);
    assert!(other_port.status.success(), "{other_port:?}");
}

#[test]
fn config_check_preserves_legacy_display_names_until_a_rule_uses_them() {
    let dir = TestDirectory::new();
    let path = dir.0.join("legacy.toml");
    for name in ["Cloudflare", "1.1.1.1", "System", "upstream.1"] {
        let base = format!(
            "[upstream.0]\nname = {name:?}\nendpoint = '192.0.2.1'\n\
                            [upstream.1]\nname = 'Cloudflare'\nendpoint = '192.0.2.2'\n"
        );
        for (rule, valid) in [
            (String::new(), true),
            ("[split_dns]\n".to_string(), true),
            (
                "[split_dns]\n'corp.test' = 'upstream.0'\n".to_string(),
                true,
            ),
            (format!("[split_dns]\n'corp.test' = {name:?}\n"), false),
        ] {
            std::fs::write(&path, format!("{base}{rule}")).unwrap();
            let result = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
                .args(["config", "check", "--config"])
                .arg(&path)
                .output()
                .unwrap();
            assert_eq!(result.status.success(), valid, "{name} {rule:?} {result:?}");
            if !valid {
                let error = String::from_utf8_lossy(&result.stderr);
                assert!(
                    error.contains("ambiguous") && error.contains("[upstream.0]"),
                    "{error}"
                );
                if matches!(name, "Cloudflare" | "upstream.1") {
                    assert!(error.contains("[upstream.1]"), "{error}");
                }
            }
        }
    }
}

#[test]
fn config_errors_omit_endpoint_credentials_and_toml_source() {
    let dir = TestDirectory::new();
    for line in [
        "endpoint = 'resolver.example/private-id?key=secret'",
        "endpoint = 'https://user:secret@resolver.example/profile'",
        "endpoint = 'https://resolver.example/private-id?key=secret",
        "endpoint = 'resolver.example/private-id?key=secret",
        "endpoint = ['resolver.example/secret']",
        "endpoint = 'resolver.example/secret'\ntype = 'dot'",
    ] {
        std::fs::write(
            dir.0.join("dnsrivet.toml"),
            format!("[upstream.0]\n{line}\n"),
        )
        .unwrap();
        let check = Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
            .args(["config", "check"])
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(!check.status.success());
        let error = String::from_utf8_lossy(&check.stderr);
        assert!(
            !error.contains("secret") && !error.contains("private-id"),
            "{error}"
        );
    }
}

#[test]
fn config_explain_uses_longest_suffix_and_keeps_profiles_private() {
    let dir = TestDirectory::new();
    std::fs::write(
        dir.0.join("dnsrivet.toml"),
        r#"
[upstream.2]
endpoint = 'https://dns.example/secret'
[upstream.10]
name = 'corporate'
endpoint = 'tls://private.example'
[split_dns]
'corp.example' = 'corporate'
'vpn.corp.example' = '10.0.0.53'
'home.arpa' = 'system'
"#,
    )
    .unwrap();
    let explain = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dnsrivet"))
            .args(["config", "explain"])
            .args(args)
            .current_dir(&dir.0)
            .output()
            .unwrap()
    };
    for (name, matched, target, cache) in [
        (
            "App.VPN.corp.EXAMPLE.",
            "vpn.corp.example",
            "10.0.0.53:53",
            "bypass",
        ),
        (
            "_ldap._tcp.corp.example",
            "corp.example",
            "upstream.10",
            "eligible",
        ),
        ("home.arpa", "home.arpa", "system", "bypass"),
        (
            "notcorp.example",
            "default",
            "upstream.2 -> upstream.10",
            "eligible",
        ),
    ] {
        let output = explain(&[name]);
        assert!(output.status.success(), "{output:?}");
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(
            report.contains(&format!("Matched      {matched}\n")),
            "{report}"
        );
        assert!(
            report.contains(&format!("Target       {target}\n")),
            "{report}"
        );
        assert!(
            report.contains(&format!("Cache        {cache}\n")),
            "{report}"
        );
        assert!(!report.contains("secret") && !report.contains("private.example"));
    }
    for args in [&[][..], &["a..b"], &["a", "b"], &["a", "--no-cache"]] {
        assert!(!explain(args).status.success());
    }
}
