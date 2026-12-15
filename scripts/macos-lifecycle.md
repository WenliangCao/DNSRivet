# macOS DNS lifecycle checks

The default Rust test suite exercises service renames, reuse of a name by a
different service, incomplete service lists and a location change during
restore. Run `cargo test --locked --bin dnsrivet private_preferences` to
exercise these cases. The tests use real
SystemConfiguration sessions and `scutil --prefs` on a temporary plist,
simulate `networksetup` in memory and never change system DNS. They verify
that a failed restore preserves the backup and a retry restores each service's
ordered DNS list. They also check that a backed-up ID omitted by `networksetup`
blocks restoration until the service is visible again or its ID leaves the
location. The full cycle below also exercises launchd and live writes.

`check-macos-dns.swift` is read-only. It uses SystemConfiguration to compare
location and service IDs, names, enabled state, ordered manual DNS lists,
automatic DNS and the current global DNS addresses. It checks the services
visible in `networksetup -listallnetworkservices`, including disabled ones.
The Swift toolchain is only needed for these checks. Run its offline tests
with `swift scripts/check-macos-dns.swift self-test`. For a read-only check
of the Rust inventory, run `cargo test --locked --bin dnsrivet live_service_identities -- --ignored --nocapture`
and compare the location ID and each service ID, name and enabled state with
the Swift snapshot. Keep both outputs private.

## Full cycle on a disposable Mac or VM

The service commands below change system DNS and install a LaunchDaemon.
Use a clean machine with a console, a VM snapshot or equivalent recovery
path, no existing DNSRivet installation or backup, and a stable default
route. Include an automatic service, a service with two ordered DNS servers,
and a disabled service. Keep the same network and location for the full cycle.
Use a working `dnsrivet.toml` with a single `127.0.0.1:53` listener. Keep the
snapshots private because they contain local service names and addresses.

```sh
umask 077
run_dir=$(mktemp -d)
swiftc -warnings-as-errors scripts/check-macos-dns.swift -o "$run_dir/check"
bin=./target/release/dnsrivet
"$bin" doctor --config dnsrivet.toml
"$run_dir/check" snapshot > "$run_dir/before.json"
sudo "$bin" start --config dnsrivet.toml
sudo "$bin" status
"$run_dir/check" active "$run_dir/before.json" 127.0.0.1
sudo "$bin" restart
"$run_dir/check" active "$run_dir/before.json" 127.0.0.1
sudo "$bin" stop
"$run_dir/check" snapshot > "$run_dir/after.json"
"$run_dir/check" restored "$run_dir/before.json"
"$bin" status
```

Check each result before advancing. A successful `status` exit alone does
not establish health. Require a healthy probe and active takeover while
running, then a stopped job, inactive takeover and no `dns-backup.toml` or
`takeover-active` under `/Library/Application Support/DNSRivet` after stop.
If a comparison fails, capture another snapshot and `status` before retrying.
Allow for asynchronous publication of the global DNS state. Preserve the
first failure and time to convergence. If recovery fails, keep the backup and
running daemon, correct the affected service or location and retry `stop`.

Also sample fresh names in a controlled wildcard zone with the native
resolver throughout the cycle. Record the first failed lookup and the first
correct answer after it with monotonic timestamps. Check the upstream log for
the expected path. A DNS snapshot alone cannot establish reachability or
detect a cached answer. Save the macOS build, binary digest, command results,
snapshots and observed outage intervals for each run.

Repeat the cycle with the disabled service set first to automatic DNS and
then to two ordered manual addresses. On macOS, `networksetup -getdnsservers`
can print a disabled-service notice before either result. In both runs
`status` must verify takeover and `stop` must leave the disabled service
unchanged and remove the backup and marker.

Measure a restart immediately after start and another after the job has
passed the minimum runtime reported by `launchctl print`. Record the longest
native lookup as well as failed lookups. A successful answer can arrive
several seconds after the query.

## Repeat from a clean baseline for each case

Start each case with a fresh version 3 backup. For a deliberate rename,
`restored-renamed BEFORE OLD_NAME NEW_NAME` changes just one expected display
name in memory and still checks every ID, enabled state and DNS list. For
replacement tests, choose a secondary service so global DNS stays stable.
Give the enabled replacement a distinct manual DNS list and save a snapshot
as `OBSERVED` before the watchdog acts. After stop, run `restored-replaced
BEFORE OBSERVED NAME` for deletion and recreation, or `restored-replaced
BEFORE OBSERVED NAME NEW_NAME` when the original survives under `NEW_NAME`.
This check uses only the new ID's settings from `OBSERVED`. It requires the
original global resolver and DNS of every surviving ID from `BEFORE`. The
strict `restored` check against `BEFORE` must still report that the set of
IDs changed.

| Event while active | Required evidence |
| --- | --- |
| Restart with a valid replacement config whose test resolver always returns NXDOMAIN for `example.com` | `restart --config` fails, the previous config is restored byte for byte, and its probe and active comparison pass. |
| Add a second resolver to an enabled service | The watchdog restores the single listener. Record elapsed time, then verify the original snapshot after stop. |
| Rename a service retaining the listener, then stop | Stop succeeds. `"$run_dir/check" restored-renamed "$run_dir/before.json" "$old_name" "$new_name"` verifies the original DNS under the new name. |
| Delete and recreate a secondary service with the same name and different DNS | Stop once before watchdog adoption and repeat after adoption. The replacement keeps or recovers its own DNS in both runs. Check that every remaining original ID recovers its own list. |
| Rename a service and reuse its name for a new service | Wait for the watchdog to take over both, restart, then stop. The original ID under its new name and the new ID under the old name each regain their own DNS. |
| Add an enabled service already using the listener | The watchdog cannot infer its original DNS. Stop fails with the backup retained. Restore the new service's known settings, retry stop and verify the other services. |
| Change network location, then stop | Snapshot the other location before and after the rejected stop. Its DNS and the original backup must remain unchanged. Switch back, retry and compare with the original snapshot. Repeat the location switches with DNSRivet stopped to measure disruptions from the switches alone. |
| Interrupt the CLI during restoration with the backup still present | The next stop completes recovery. Verify the snapshot and that launchd is no longer serving DNSRivet. |
| Sleep, wake, change networks, connect or disconnect a VPN, reboot, or upgrade macOS | Measure the first correct native answer and confirm the expected resolver for public and private names. Return to the original network before the final comparison. Record intentional service, DHCP and route changes separately. |

For an upgrade test, start with the previous release and leave services and
location unchanged. Upgrade and restart. Verify that the original backup
version and service settings survive, then stop and compare with the original
snapshot. Start with the new binary, check that the backup now has version 3
and matching IDs, and verify a second stop before testing a downgrade.

## VPN discovery and explicit rules

Use distinct answers and query logs for the default resolver, a controlled
tunnel resolver and an explicit split rule below the tunnel suffix. Enable
`vpn_split_dns` and confirm the suffix and tunnel index in `scutil --dns`.
Use test names safe to send to any of the three resolvers.

1. Query the listener directly over UDP and TCP as well as through the native
   resolver. macOS can send native queries straight to a supplemental resolver.
   Repeat a name with a positive TTL through the listener and check that each
   request reaches the tunnel peer.
2. Withdraw the suffix and disconnect the tunnel. Confirm that fresh names
   under the withdrawn suffix resume default routing. Reconnect and measure
   the time to the first tunnel answer, including the path of earlier queries.
3. Throughout both transitions, send fresh names under the explicit rule
   directly to the listener. Verify that only the configured upstream receives
   them. Remove the test tunnel, stop DNSRivet and verify the original snapshot.
