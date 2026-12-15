# macOS DNS lifecycle checks

`check-macos-dns.swift` is read-only. It uses SystemConfiguration to compare
location and service IDs, names, enabled state, ordered manual DNS lists,
automatic DNS and the current global DNS addresses. It checks the services
visible in `networksetup -listallnetworkservices`, including disabled ones.
The Swift toolchain is only needed for these checks. Run its offline tests
with `swift scripts/check-macos-dns.swift self-test`.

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

## Repeat from a clean baseline for each case

| Event while active | Required evidence |
| --- | --- |
| Restart with a valid replacement config whose test resolver always returns NXDOMAIN for `example.com` | `restart --config` fails, the previous config is restored byte for byte, and its probe and active comparison pass. |
| Add a second resolver to an enabled service | The watchdog restores the single listener. Record elapsed time, then verify the original snapshot after stop. |
| Rename a service retaining the listener, then stop | Stop fails with backup retained. Restore the original name and retry. The restored comparison must pass. |
| Delete and recreate a service with the same name | The comparison must detect a different ID. Record the new service's own DNS before and after stop. A write of the old service's DNS to the replacement is a failure. Current backups identify services by name. |
| Change network location, then stop | Stop refuses to restore into the other location. Switch back and retry, then compare with the original snapshot. |
| Interrupt the CLI during restoration with the backup still present | The next stop completes recovery. Verify the snapshot and that launchd is no longer serving DNSRivet. |
| Sleep, wake, change networks, connect or disconnect a VPN, reboot, or upgrade macOS | Measure the first correct native answer and confirm the expected resolver for public and private names. Return to the original network before the final comparison. Record intentional service, DHCP and route changes separately. |
