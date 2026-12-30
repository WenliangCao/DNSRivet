//! Adapt the Cargo artifact to the implementation-independent executable contract.
use std::process::Command;

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous test outside the reactor"
)]
fn foreground_contract() {
    let status = Command::new("python3")
        .args(["-I", "-B", "verification/foreground.py"])
        .arg(env!("CARGO_BIN_EXE_dnsrivet"))
        .status()
        .expect("run the DNS contract with Python 3.11+");
    assert!(status.success(), "foreground contract failed with {status}");
}
