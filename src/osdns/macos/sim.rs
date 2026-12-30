//! A Mac's DNS settings in memory. The takeover code runs unchanged down to the
//! commands it launches, and any one of those steps can fail, lie or be the last
//! thing the process does.

use super::*;
use std::cell::RefCell;
use std::os::unix::process::ExitStatusExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::process::ExitStatus;

const PROXY: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// Fails without effect.
    Refuse,
    /// Takes effect, then reports an error.
    Misreport,
    /// Reports success without effect.
    Ignore,
    /// The process dies before or after the step.
    DieBefore,
    DieAfter,
    /// Someone else changes this Mac just before the step.
    Rewrite,
    AddService,
    SwapNames,
    MoveLocation,
}

#[derive(Clone, Debug, PartialEq)]
struct Port {
    name: &'static str,
    id: &'static str,
    enabled: bool,
    servers: Vec<String>,
}

fn port(name: &'static str, id: &'static str, enabled: bool, servers: &[&str]) -> Port {
    let servers = servers.iter().map(|s| s.to_string()).collect();
    Port {
        name,
        id,
        enabled,
        servers,
    }
}

struct Mac {
    dir: PathBuf,
    location: &'static str,
    ports: Vec<Port>,
    fault: Option<(usize, Fault)>,
    step: usize,
    /// The last step that read the service inventory.
    inventory: usize,
}

thread_local! {
    static MAC: RefCell<Option<Mac>> = const { RefCell::new(None) };
}

fn with<T>(f: impl FnOnce(&mut Mac) -> T) -> T {
    MAC.with(|mac| f(mac.borrow_mut().as_mut().expect("a simulated Mac")))
}

pub(super) fn path(path: &str) -> Option<PathBuf> {
    let name = Path::new(path).file_name()?;
    MAC.with(|mac| Some(mac.borrow().as_ref()?.dir.join(name)))
}

impl Mac {
    fn touch(&self) {
        let path = self.dir.join("preferences.plist");
        std::fs::write(path, format!("{:?}", self.ports)).unwrap();
    }

    /// Advance one step and return the fault that strikes it.
    fn advance(&mut self) -> Option<Fault> {
        self.step += 1;
        let (at, fault) = self.fault?;
        if at != self.step {
            return None;
        }
        match fault {
            Fault::Rewrite => self.ports[0].servers = vec!["192.0.2.66".into()],
            Fault::AddService => self.ports.push(port("Dock", "D", true, &["192.0.2.9"])),
            Fault::SwapNames => {
                let last = self.ports.len() - 1;
                let name = self.ports[last].name;
                self.ports[last].name = self.ports[last - 1].name;
                self.ports[last - 1].name = name;
            }
            Fault::MoveLocation => self.location = "OTHER",
            _ => return Some(fault),
        }
        self.touch();
        None
    }

    fn command(&mut self, program: &str, args: &[&str], effect: bool) -> String {
        let named = |name: &str| self.ports.iter().position(|p| p.name == name).unwrap();
        match (program, args) {
            (SCUTIL, ["--dns"]) => {
                let active = self.ports.iter().find(|p| p.enabled).unwrap();
                let mut text = String::from("DNS configuration\n\nresolver #1\n");
                let dhcp = ["192.0.2.53".to_string()];
                let servers = match active.servers.as_slice() {
                    [] => &dhcp,
                    servers => servers,
                };
                for (index, server) in servers.iter().enumerate() {
                    text.push_str(&format!("  nameserver[{index}] : {server}\n"));
                }
                text
            }
            (NETWORKSETUP, ["-listallnetworkservices"]) => {
                let mut text = String::from("An asterisk (*) denotes a disabled service.\n");
                for port in &self.ports {
                    text.push_str(if port.enabled { "" } else { "*" });
                    text.push_str(port.name);
                    text.push('\n');
                }
                text
            }
            (NETWORKSETUP, ["-getcurrentlocation"]) => format!("{}\n", self.location),
            (NETWORKSETUP, ["-getdnsservers", name]) => {
                let port = &self.ports[named(name)];
                let mut text = String::new();
                if !port.enabled {
                    text = format!("(Please note: {name} is currently disabled)\n");
                }
                if port.servers.is_empty() {
                    text.push_str(&format!("There aren't any DNS Servers set on {name}.\n"));
                }
                text + &port.servers.join("\n")
            }
            (NETWORKSETUP, ["-setdnsservers", name, servers @ ..]) => {
                if effect {
                    let index = named(name);
                    self.ports[index].servers = match servers {
                        ["Empty"] => Vec::new(),
                        servers => servers.iter().map(|s| s.to_string()).collect(),
                    };
                    self.touch();
                }
                String::new()
            }
            ("/usr/sbin/ipconfig", ["getsummary", _]) => {
                "  rdnss option (25) : lifetime 5400s, addr: fe80::1\n".into()
            }
            ("/usr/bin/dscacheutil" | "/usr/bin/killall", _) => String::new(),
            _ => panic!("unexpected command {program} {args:?}"),
        }
    }
}

struct Died;

fn die() -> ! {
    // No hook, no message: the process is simply gone.
    resume_unwind(Box::new(Died))
}

pub(super) fn run(program: &str, args: &[&str]) -> Option<Output> {
    let (fault, stdout) = MAC.with(|mac| {
        let mut mac = mac.borrow_mut();
        let mac = mac.as_mut()?;
        let fault = mac.advance();
        let effect = !matches!(
            fault,
            Some(Fault::Refuse | Fault::Ignore | Fault::DieBefore)
        );
        Some((fault, mac.command(program, args, effect)))
    })?;
    if matches!(fault, Some(Fault::DieBefore | Fault::DieAfter)) {
        die();
    }
    let failed = matches!(fault, Some(Fault::Refuse | Fault::Misreport));
    Some(Output {
        status: ExitStatus::from_raw(if failed { 1 << 8 } else { 0 }),
        stdout: stdout.into_bytes(),
        stderr: if failed {
            b"injected".to_vec()
        } else {
            Vec::new()
        },
    })
}

pub(super) fn network() -> Option<Result<Network, String>> {
    let (fault, network) = MAC.with(|mac| {
        let mut mac = mac.borrow_mut();
        let mac = mac.as_mut()?;
        let fault = mac.advance();
        mac.inventory = mac.step;
        let service = |port: &Port| Service {
            name: port.name.into(),
            id: Some(port.id.into()),
        };
        let enabled = mac.ports.iter().filter(|p| p.enabled);
        let network = Network {
            location: mac.location.into(),
            services: mac.ports.iter().map(service).collect(),
            service_ids: mac.ports.iter().map(|p| p.id.to_string()).collect(),
            enabled: enabled.map(|p| p.name.to_string()).collect(),
        };
        Some((fault, network))
    })?;
    match fault {
        Some(Fault::DieBefore | Fault::DieAfter) => die(),
        Some(Fault::Refuse | Fault::Misreport) => Some(Err("injected".into())),
        _ => Some(Ok(network)),
    }
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        MAC.with(|mac| *mac.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn boot(ports: Vec<Port>) -> Guard {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("dnsrivet-sim-{}-{id}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mac = Mac {
        dir: dir.clone(),
        location: "HOME",
        ports,
        fault: None,
        step: 0,
        inventory: 0,
    };
    mac.touch();
    MAC.with(|slot| *slot.borrow_mut() = Some(mac));
    Guard(dir)
}

fn typical() -> Vec<Port> {
    vec![
        port("Wi-Fi", "A", true, &["192.0.2.1"]),
        port("Ethernet", "B", true, &[]),
        port("USB LAN", "C", false, &["192.0.2.7"]),
    ]
}

fn ports() -> Vec<Port> {
    with(|mac| mac.ports.clone())
}

fn uses_proxy(port: &Port) -> bool {
    port.servers.iter().any(|s| s == "127.0.0.1")
}

/// Run `operation` with `fault` at its `at`th step. None means that it died.
fn strike<T>(at: usize, fault: Fault, operation: impl FnOnce() -> T) -> (Option<T>, usize) {
    with(|mac| (mac.step, mac.fault) = (0, Some((at, fault))));
    let result = match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(result) => Some(result),
        Err(panic) if panic.is::<Died>() => None,
        Err(panic) => resume_unwind(panic),
    };
    let steps = with(|mac| {
        mac.fault = None;
        mac.step
    });
    (result, steps)
}

const FAILURES: [Fault; 5] = [
    Fault::Refuse,
    Fault::Misreport,
    Fault::Ignore,
    Fault::DieBefore,
    Fault::DieAfter,
];

/// Visit every step of `operation` with every one of `faults`.
fn at_every_step(faults: &[Fault], mut case: impl FnMut(usize, Fault) -> usize) {
    for &fault in faults {
        let mut at = 1;
        while case(at, fault) >= at {
            at += 1;
        }
        assert!(at > 5, "{fault:?} struck only {at} steps");
    }
}

/// Nothing may point at the proxy once the way back is gone.
fn assert_recoverable(context: &str) {
    assert!(
        backup_exists() || !ports().iter().any(uses_proxy),
        "{context}: no backup, but DNS still uses the proxy: {:?}",
        ports()
    );
}

#[test]
fn one_failure_during_takeover_can_always_be_undone() {
    at_every_step(&FAILURES, |at, fault| {
        let _mac = boot(typical());
        let (result, steps) = strike(at, fault, || take_over(PROXY));
        let context = format!("{fault:?} at step {at}, {result:?}");
        assert_recoverable(&context);
        if let Some(Ok(())) = result {
            assert_eq!(takeover_state(), TakeoverState::Active, "{context}");
            assert!(ports()[..2].iter().all(uses_proxy), "{context}");
        }
        release().unwrap_or_else(|err| panic!("{context}: {err}"));
        assert_eq!(ports(), typical(), "{context}");
        assert_eq!(takeover_state(), TakeoverState::NotTakenOver, "{context}");
        steps
    });
}

#[test]
fn one_failure_during_release_can_always_be_retried() {
    at_every_step(&FAILURES, |at, fault| {
        let _mac = boot(typical());
        take_over(PROXY).unwrap();
        let (result, steps) = strike(at, fault, release);
        let context = format!("{fault:?} at step {at}, {result:?}");
        assert_recoverable(&context);
        if let Some(Ok(_)) = result {
            assert_eq!(ports(), typical(), "{context}");
        }
        release().unwrap_or_else(|err| panic!("{context}: {err}"));
        assert_eq!(ports(), typical(), "{context}");
        steps
    });
}

#[test]
fn interrupted_restore_is_safe_to_interrupt_again() {
    // After each fault, kill the retried restore immediately after the same
    // step (if still reached). A final clean restore must be idempotent.
    let mut interrupted_twice = 0;
    at_every_step(&FAILURES, |at, first| {
        let _mac = boot(typical());
        take_over(PROXY).unwrap();
        let (result, steps) = strike(at, first, release);
        let context = format!("{first:?} at {at}, {result:?}");
        assert_recoverable(&context);
        if backup_exists() {
            let (retry, _) = strike(at, Fault::DieAfter, release);
            interrupted_twice += usize::from(retry.is_none());
            assert_recoverable(&format!("{context}, retry {retry:?}"));
        }
        release().unwrap_or_else(|e| panic!("{context}: {e}"));
        assert_eq!(ports(), typical(), "{context}");
        assert_eq!(takeover_state(), TakeoverState::NotTakenOver);
        assert!(!release().unwrap(), "{context}");
        assert_eq!(ports(), typical(), "{context}");
        steps
    });
    assert!(interrupted_twice > 0);
}

#[test]
fn a_takeover_never_commits_a_changed_network() {
    at_every_step(&[Fault::AddService, Fault::MoveLocation], |at, fault| {
        let _mac = boot(typical());
        let (result, steps) = strike(at, fault, || take_over(PROXY));
        // Changes after the last inventory are for the watchdog to find.
        if at <= with(|mac| mac.inventory) && at > 1 {
            assert!(result.unwrap().is_err(), "{fault:?} at step {at}");
        }
        assert_recoverable(&format!("{fault:?} at step {at}"));
        steps
    });
}

#[test]
fn a_takeover_refuses_to_save_its_own_address_as_the_original() {
    for address in ["127.0.0.1", "::ffff:127.0.0.1"] {
        let mut before = typical();
        before[1].servers = vec!["192.0.2.2".into(), address.into()];
        let _mac = boot(before.clone());
        assert!(take_over(PROXY).is_err(), "{address}");
        assert_eq!(ports(), before);
        assert_eq!(takeover_state(), TakeoverState::NotTakenOver);
    }
}

#[test]
fn release_in_another_location_keeps_the_takeover_guarded() {
    let _mac = boot(typical());
    take_over(PROXY).unwrap();
    with(|mac| mac.location = "OTHER");
    assert!(release().is_err());
    assert_eq!(takeover_state(), TakeoverState::Active);
}

#[test]
fn release_without_a_backup_never_strands_the_machine() {
    for index in 0..3 {
        let _mac = boot(typical());
        create_marker().unwrap();
        with(|mac| mac.ports[index].servers = vec!["127.0.0.1".into()]);
        assert!(release().is_err(), "service {index}");
        with(|mac| mac.ports = typical());
        assert_eq!(release(), Ok(false));
        assert_eq!(takeover_state(), TakeoverState::NotTakenOver);
    }
}

#[test]
fn a_watchdog_tick_reports_a_repair_that_did_not_apply() {
    at_every_step(&FAILURES, |at, fault| {
        let _mac = boot(typical());
        take_over(PROXY).unwrap();
        with(|mac| mac.ports[1].servers = vec!["192.0.2.66".into()]);
        let (result, steps) = strike(at, fault, || watchdog_tick(PROXY));
        if let Some(Ok(TickOutcome::Reasserted { .. })) = result {
            assert!(ports()[..2].iter().all(uses_proxy), "{fault:?} at {at}");
        }
        assert_recoverable(&format!("{fault:?} at step {at}"));
        steps
    });
}

#[test]
fn a_watchdog_tick_never_saves_one_service_under_another() {
    let extra = [
        port("Dock", "D", true, &["192.0.2.9"]),
        port("Phone", "E", true, &["192.0.2.8"]),
    ];
    at_every_step(&[Fault::SwapNames], |at, fault| {
        let _mac = boot(typical());
        take_over(PROXY).unwrap();
        with(|mac| mac.ports.extend(extra.clone()));
        let (_, steps) = strike(at, fault, || watchdog_tick(PROXY));
        watchdog_tick(PROXY).unwrap();
        release().unwrap();
        for original in &extra {
            let now = ports().into_iter().find(|p| p.id == original.id).unwrap();
            assert_eq!(now.servers, original.servers, "swapped at step {at}");
        }
        steps
    });
}

#[test]
fn a_change_during_a_watchdog_check_is_found_by_the_next_one() {
    at_every_step(&[Fault::Rewrite], |at, fault| {
        let _mac = boot(typical());
        take_over(PROXY).unwrap();
        let mut gate = WatchdogGate::default();
        let mut tick = || {
            if gate.is_due() && watchdog_tick(PROXY).is_ok() {
                gate.passed();
            }
        };
        let (_, steps) = strike(at, fault, &mut tick);
        tick();
        tick();
        assert!(
            uses_proxy(&ports()[0]),
            "rewritten at step {at}: {:?}",
            ports()
        );
        steps
    });
}

#[test]
fn a_link_local_resolver_keeps_the_interface_it_was_learned_on() {
    let _mac = boot(typical());
    let index = if_nametoindex("lo0").unwrap();
    let expected = SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, index);
    assert_eq!(
        dhcp_resolvers("lo0", &[]),
        Ok(vec![SocketAddr::V6(expected)])
    );
}
