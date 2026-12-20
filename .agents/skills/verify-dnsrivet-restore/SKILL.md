---
name: verify-dnsrivet-restore
description: "Use when changing macOS network service IDs, DNS backup retention or restoration in src/osdns/macos.rs."
---

# Verify DNS restoration

Run `scripts/verify-proxy-fill.sh osdns/macos --negative` from the repo root.

`verify_restore_inventories` runs restore_at with restore_services and
verify_location against a temporary backup. A stable LAN service ensures the
successful path writes at least once. A second service is original, renamed,
replaced by name, deleted or hidden from networksetup. All three inventory
reads vary independently. With a normal run, a write error, residual DNS or
a location change this gives 500 cases. A replacement must never inherit the
old service's settings. A hidden ID, changed final inventory or failed write
must keep the original backup bytes. Losing the backup leaves no retry path.

For example, removing the final inventory check lets a service disappear after
readback and still deletes the backup. Compare the expected writes with the
actual IDs and the saved bytes first. This uses the real file handling and
injected OS calls. It neither changes system DNS nor proves recovery across
power loss or concurrent operating system updates after the last read.

## Maintenance

Last checked against `572208d` on macOS with huacnlee/cargo 0.103.0-3.
If a check fails, replay the failing trace on unmodified production code.
Compare the oracle with the protocol and the documented bounds. Preserve a
real counterexample. If behavior intentionally changes, update the oracle,
bounds and production mutation in verification/check.py together. Advance
this reference only after reviewing the diff and rerunning the positive and
negative cases.
