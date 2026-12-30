#!/usr/bin/env python3
"""Replay individual past defects against their registered behavioral witnesses."""
import argparse
import csv
import json
from pathlib import Path
import re

from runner import Mutation, ROOT, mutate, resolve, tests

# (id, defect class, fix, file, current expression, reverted expression)
HISTORY = [
    # Answers that do not answer the question.
    ('class-mismatch', 'answer', 'acc71d4', 'wire', 'if rr.class != query_class {', 'if false {'),
    ('cname-conflict', 'answer', 'acc71d4', 'wire', "                != target\n", "                != target\n                && false\n"),
    ('foreign-soa', 'answer', 'acc71d4', 'wire', 'Some(zones.iter().all(|zone| {', 'Some(zones.iter().all(|zone| true || {'),
    ('stray-owner', 'answer', 'acc71d4', 'wire', 'if !owners.is_empty() || !dnames.is_empty() {', 'if false {'),
    ('nxdomain-answer', 'answer', '1ee4462', 'wire', 'if rcode == 3 && has_requested_answer {', 'if false {'),
    ('bad-a-length', 'answer', 'f3d6c1a', 'wire', 'TYPE_A if rr.rdlen != 4 => return None,', ''),
    ('bad-aaaa-length', 'answer', 'f3d6c1a', 'wire', 'TYPE_AAAA if rr.rdlen != 16 => return None,', ''),
    ('duplicate-alias-ttl', 'answer', '90517d5', 'wire', '*lifetime = (*lifetime).min(ttl);', 'let _ = lifetime;'),
    ('bootstrap-owner', 'answer', '13ff7ae', 'wire', 'if reachable.contains(&owner) {', 'if true {'),
    ('bootstrap-trailing', 'answer', '68d3c59', 'wire', 'if offset != response.len() {', 'if false {'),
    ('bootstrap-alias-ttl', 'answer', 'fc90698', 'wire', 'ttl = ttl.min(alias_ttl);', 'let _ = alias_ttl;'),
    ('bootstrap-ext-rcode', 'answer', '80f9ad8', 'wire', 'rcode |= u16::from(response[rr.ttl_offset]) << 4;', 'let _ = rr.ttl_offset;'),
    ('ttl-sign-bit', 'answer', 'dafd014', 'wire', 'if ttl > i32::MAX as u32 { 0 } else { ttl }', 'ttl'),
    ('forward-pointer', 'answer', 'be28a26', 'wire', 'pointer >= cursor || jumps >= 128', 'pointer == cursor || jumps >= 128'),
    ('z-bit-rejected', 'answer', '6912c50', 'wire', 'message[3] & 0x8f != 0', 'message[3] & 0xcf != 0'),
    ('negative-ttl-cap', 'answer', 'b47b2b0', 'wire', '.map_or(86_400, |soa| soa.min(MAX_NEGATIVE_TTL))', '.map_or(86_400, |soa| soa)'),
    ('probe-trailing', 'answer', '68d3c59', 'probe', 'if offset != bytes.len() {', 'if false {'),
    ('probe-class', 'answer', '39e0050', 'probe', 'if rr.class != 1 {', 'if false {'),
    ('doh-206', 'answer', 'bf7a823', 'upstream/encrypted/doh', '|| parts.status == StatusCode::PARTIAL_CONTENT', ''),
    ('doh-content-type', 'answer', 'bf7a823', 'upstream/encrypted/doh', '.get_all(header::CONTENT_TYPE)\n        .iter()', '.get(header::CONTENT_TYPE)\n        .into_iter()'),
    ('doh-body-bound', 'resource', '866f262', 'upstream/encrypted/doh', 'if bytes.len() + chunk.len() > MAX_DNS_MESSAGE {', 'if false {'),
    ('fallback-ttl', 'answer', 'da27657', 'upstream/mod', 'crate::wire::cap_all_ttls(&mut response, FALLBACK_TTL_CAP);', 'let _ = (&mut response, FALLBACK_TTL_CAP);'),
    # Connections across sleep, route changes and races.
    ('sleep-renewal', 'network', '88cd68e', 'upstream/encrypted', 'if slept <= RENEW_AFTER_SLEEP || (', 'if true || slept <= RENEW_AFTER_SLEEP || ('),
    ('route-renewal', 'network', '88cd68e', 'upstream/encrypted', 'if from == Some(to) {', 'if true || from == Some(to) {'),
    ('superseded-retry', 'network', '3938462', 'upstream/encrypted', 'let redial = lease.reused && !retried', 'let redial = self.state.lock().unwrap().generation == lease.generation && lease.reused && !retried'),
    ('stale-deadline', 'network', '9db7d5a', 'upstream/encrypted', 'let stale = !retried && lease.went_stale();', 'let stale = false && !retried && lease.went_stale();'),
    ('responsive-kept', 'network', '8bef986', 'upstream/encrypted', 'if !stale && responsive && state.generation == lease.generation {', 'if false && !stale && responsive && state.generation == lease.generation {'),
    ('route-wake-filter', 'network', 'ea324f1', 'upstream/encrypted', 'if lease.path.is_none() || lease.went_stale() {', 'if true || lease.path.is_none() || lease.went_stale() {'),
    ('last-good-ip', 'network', '88cd68e', 'upstream/encrypted', '        self.last_good_ip = None;\n', ''),
    ('warm-after-sleep', 'network', '88cd68e', 'upstream/encrypted', 'if now.slept_since(last_used) > RENEW_AFTER_SLEEP {', 'if false {'),
    ('bootstrap-pause-reset', 'network', 'abc8b6f', 'upstream/bootstrap', 'slot.failure = None;\n                slot.active = None;', 'slot.active = None;'),
    ('route-purges-stale', 'network', '618692c', 'proxy/cache', 'if check_route || self.stale_ttl > 0 {', 'if check_route {'),
    ('system-retry-cancel', 'network', 'e983be4', 'upstream/mod', '_ = updates.changed() => return None,', '_ = updates.changed(), if false => return None,'),
    ('route-retires-system', 'network', 'e983be4', 'proxy/mod', '        self.manager.set_system_fallback(Vec::new());\n', ''),
    ('route-wakes-queries', 'network', 'ea324f1', 'proxy/mod', '        self.manager.notify_route_change();\n', ''),
    ('route-retires-cache', 'network', 'a13374e', 'proxy/mod', '        self.route_changed();\n', ''),
    ('old-scan-dropped', 'network', '828f33d', 'proxy/network', 'if started == self.link_generation {', 'if true {'),
    ('old-probe-dropped', 'network', 'e983be4', 'proxy/network', 'if started != self.generation {', 'if false {'),
    ('watchdog-old-route', 'network', 'fa14e21', 'proxy/mod', 'if self.route.source().is_some()', 'if true || self.route.source().is_some()'),
    ('watchdog-round-trip', 'network', '224d088', 'proxy/mod', '&& matches!(self.routes.has_changed(), Ok(false))', ''),
    ('sleep-clock', 'network', '3c01948', 'main', '= nix::time::ClockId::CLOCK_MONOTONIC;', '= nix::time::ClockId::from_raw(nix::libc::CLOCK_UPTIME_RAW);'),
    # Racing, budgets and overload.
    ('stagger-spin', 'budget', '285d9df', 'upstream/encrypted', 'stagger_at.filter(|_| set.len() < MAX_CONCURRENT_DIALS)', 'stagger_at'),
    ('overload-plaintext', 'budget', '2b5f49e', 'upstream/mod', 'ConfiguredOutcome::Incomplete => ForwardDecision::Failed,', 'ConfiguredOutcome::Incomplete => ForwardDecision::FallbackNeeded,'),
    ('exhausted-vs-failed', 'budget', '2b5f49e', 'upstream/mod', '} else if self.unanswered == configured {', '} else if true {'),
    ('missing-completion', 'budget', '02f1ae2', 'upstream/mod', 'log::debug!("upstream attempt aborted: {err}");', 'failures.unanswered += 1; log::debug!("upstream attempt aborted: {err}");'),
    ('unbounded-race', 'budget', 'e970c50', 'upstream/mod', 'if entry.timeout_ms > 0 && racer.is_some_and(|racer| racer.timeout_ms > 0) {', 'if racer.is_some() {'),
    ('partial-servfail', 'budget', '91f4397', 'upstream/mod', 'if self.reusable == configured {', 'if true {'),
    ('pioneer-detach', 'budget', '36c4435', 'upstream/mod', 'attempts.detach_all();', ''),
    ('watcher-spin', 'budget', '0f84c49', 'proxy/events', '.is_some_and(|first| now.saturating_duration_since(first) <= WATCHER_ERROR_WINDOW)', '.is_some_and(|_| false)'),
    ('recv-error-spin', 'budget', '0f84c49', 'proxy/mod', '    tokio::time::sleep(Duration::from_millis(50)).await;\n}', '}'),
    # Ownership and restoration of the system DNS settings.
    ('loopback-snapshot', 'takeover', 'ad5bcc6', 'osdns/macos', 'parse_dns_socket(existing).is_ok_and(|addr| addr.ip().to_canonical() == server)', 'parse_dns_socket(existing).is_ok_and(|_| false)'),
    ('rollback-count', 'takeover', '617599c', 'osdns/macos', '            attempted += 1;\n            set(&service.service)\n', '            set(&service.service)?;\n            attempted += 1;\n            Ok(())\n'),
    ('commit-recheck', 'takeover', 'bd2cdb4', 'osdns/macos', '            if backup.network()? != network {\n                return Err("network services changed during DNS takeover".into());\n            }\n            create_marker()', '            create_marker()'),
    ('release-location', 'takeover', 'bd2cdb4', 'osdns/macos', '    read_backup()?.check_location()?;\n', ''),
    ('stranded-loopback', 'takeover', '0ba9aaa', 'osdns/macos', 'if system_points_at_loopback()? {', 'if false {'),
    ('restore-errors', 'takeover', '617599c', 'osdns/macos', 'if !errors.is_empty() {\n        let recovery', 'if false {\n        let recovery'),
    ('restore-final-location', 'takeover', 'bd2cdb4', 'osdns/macos', '    check_location(&backup)?;\n    std::fs::remove_file(backup_path)', '    std::fs::remove_file(backup_path)'),
    ('watchdog-persist', 'takeover', 'ad5bcc6', 'osdns/macos', 'persist(backup)?;', 'let _ = persist;'),
    ('watchdog-snapshot', 'takeover', 'bd2cdb4', 'osdns/macos', '    if backup.network()? != network {\n        return Err("network services changed during watchdog snapshot".into());\n    }\n', ''),
    ('watchdog-verify', 'takeover', '617599c', 'osdns/macos', '    verify_takeover_writes(\n        std::slice::from_ref(&expected),\n        drifted.iter().map(|service| service.name.as_str()),\n        get_dns_servers,\n    )?;\n', ''),
    ('exact-server-list', 'takeover', 'aa2988f', 'osdns/macos', '.filter(|(_, servers)| servers.len() != 1 || !same_dns_server(&servers[0], server))', '.filter(|(_, servers)| !servers.iter().any(|s| same_dns_server(s, server)))'),
    ('split-dns-as-global', 'takeover', '0ba9aaa', 'osdns/macos', 'domain_scoped = true;', 'domain_scoped = false;'),
    ('link-local-scope', 'takeover', 'fe38d7f', 'osdns/macos', '            v6.set_scope_id(index);\n', ''),
    ('withdrawn-rdnss', 'takeover', 'fe38d7f', 'osdns/macos', 'if lifetime.parse::<u32>().ok()? != 0 {', 'if lifetime.parse::<u32>().is_ok() {'),
    ('startup-lifecycle', 'takeover', 'c05c1f0', 'osdns/macos', 'FsLock::try_acquire(lock_path)?.map_or(Ok(false), |_| release_fn())', '{\n        let _ = lock_path;\n        release_fn()\n    }'),
    ('disabled-notice', 'takeover', 'a6a6f39', 'osdns/macos', '    lines.next_if(|line| *line == format!("(Please note: {service} is currently disabled)"));\n', ''),
    ('unparsed-dns-output', 'takeover', 'a6a6f39', 'osdns/macos', '.map(|line| parse_dns_socket(line).ok().map(|_| line.to_string()))', '.map(|line| Some(line.to_string()))'),
    ('restart-kickstart', 'takeover', '498eb36', 'service/launchd', 'if !reregister {', 'if true || !reregister {'),
    ('rollback-register', 'takeover', '0edc6a5', 'service/launchd', '    if loaded {\n        launchctl(&["bootout", &target]', '    if loaded || true {\n        launchctl(&["bootout", &target]'),
    ('live-service-kept', 'takeover', 'e04533d', 'service/mod', 'return StartFailure::Retain(format!(\n                "{failure}; could not stop', 'return StartFailure::Stopped(format!(\n                "{failure}; could not stop'),
    ('config-rollback', 'takeover', 'e04533d', 'service/mod', 'if let Err(rollback_write_err) = install(previous) {', 'if let Err(rollback_write_err) = install(replacement) {'),
    ('service-listener', 'takeover', '40f78a9', 'service/mod', '        takeover_address(&loaded.config.listeners)?;\n        Ok::<_, String>(loaded)', '        Ok::<_, String>(loaded)'),
    ('stop-restores-first', 'takeover', '0ba9aaa', 'service/mod', '    let restored = release()?;\n    disable()?;\n    Ok((restored, bootout()?))', '    disable()?;\n    let stopped = bootout()?;\n    Ok((release()?, stopped))'),
    ('takeover-after-probe', 'takeover', '0293cd7', 'service/mod', '    probe().map_err(|err| cleanup(format!("service started but failed its DNS probe: {err}")))?;\n', '    let _ = probe;\n'),
    ('probe-any-answer', 'takeover', '0293cd7', 'service/mod', 'crate::probe::check_response(reply).map_err(str::to_owned)', 'Ok::<(), String>(())'),
    ('foreground-watchdog', 'takeover', '86f1c3d', 'proxy/mod', '    if !managed {\n        return None;\n    }\n', '    let _ = managed;\n'),
    ('watchdog-stamp', 'takeover', '08bb1e7', 'osdns/macos', 'self.checked = self.seen;', 'self.checked = watchdog_stamp();'),
    # Private data in logs and errors.
    ('log-redaction', 'privacy', '09e13f6', 'logger', '        if let Cow::Owned(safe) = redact(&line) {\n            line = safe;\n        }\n', ''),
    ('log-escaping', 'privacy', '1303b4a', 'logger', 'let mut line = escape_control_characters(&format!(', 'let mut line = std::convert::identity(format!('),
    ('tls-detail', 'privacy', '58b6291', 'upstream/encrypted', 'return classify_rustls_error(tls_err);', 'return Box::leak(tls_err.to_string().into_boxed_str());'),
    ('toml-source', 'privacy', '09e13f6', 'config', 'format!("TOML parse error on line {line}")', 'format!("{err} {line}")'),
    ('endpoint-in-error', 'privacy', '09e13f6', 'config', 'format!("{ctx} invalid endpoint host")', 'format!("{ctx} invalid endpoint host {hostport}")'),
    ('false-stopped', 'privacy', '3de8290', 'service/launchd', 'if loaded != Ok(false) {', 'if loaded == Ok(true) {'),
    # Counters.
    ('disabled-fallback-warning', 'metrics', '5989b9e', 'upstream/mod', 'if !self.fallback_failed.swap(true, Ordering::Relaxed) {', 'if false {'),
    ('servfail-hit-fast', 'metrics', '2825cf7', 'proxy/mod', '            count_client_servfail(metrics, response);\n            return None;', '            return None;'),
    ('servfail-hit-split', 'metrics', '2825cf7', 'proxy/mod', '\n        count_client_servfail(metrics, response);\n        return None;', '\n        return None;'),
    ('servfail-coalesced', 'metrics', '2825cf7', 'proxy/mod', '            count_client_servfail(metrics, &reply);\n', ''),
    ('servfail-moved', 'metrics', '2825cf7', 'proxy/mod', '            count_client_servfail(metrics, &response);\n            return Some(response);', '            return Some(response);'),
    ('blocked-recount', 'metrics', '0ee846c', 'proxy/mod', '(!blocked).then_some(&*resolver.metrics)', 'Some(&*resolver.metrics)'),
    # Files, locks and sockets.
    ('init-overwrite', 'files', 'af7ab2f', 'atomic_file', 'std::fs::hard_link(from, to)', 'std::fs::rename(from, to)'),
    ('init-no-hardlink', 'files', '99ed1a4', 'atomic_file', 'if err.raw_os_error() == Some(nix::libc::ENOTSUP)', 'if false && err.raw_os_error() == Some(nix::libc::ENOTSUP)'),
    ('lock-symlink', 'files', '43d8349', 'osdns/lock', '        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())\n', ''),
    ('log-symlink', 'files', 'c05c1f0', 'logger', '                .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())\n', ''),
    ('bind-lock-waits', 'files', '43d8349', 'control', 'crate::osdns::lock::FsLock::try_acquire(&bind_lock_path(path))?', 'crate::osdns::lock::FsLock::acquire(&bind_lock_path(path)).map(Some)?'),
    ('foreign-socket', 'files', 'e5d2c3d', 'control', '            && meta.ino() == self.ino\n', ''),
    ('directory-sync', 'files', '8b6c700', 'atomic_file', '&& let Err(err) = sync(&parent)', '&& false && let Err(err) = sync(&parent)'),
    ('mapped-listener', 'files', 'dd4b72c', 'config', '        let ip = ip.to_canonical();\n        if !ip.is_loopback()', '        if !ip.is_loopback()'),
    ('mapped-self-dial', 'files', '694b806', 'upstream/mod', '(listener.ip().to_canonical() == ip ||', '(listener.ip() == addr.ip() ||'),
    ('config-field-list', 'files', '8fe095f', 'config', '                    | "serve_stale_ttl"\n', ''),
    ('split-odd-query', 'privacy', 'a46a969', 'proxy/mod', '= rules.match_query(query)', '= None::<SplitTarget>'),
    # Defects a fix introduced.
    ('zero-ttl-queue', 'regression', '067884a', 'upstream/bootstrap', '} => return Ok(ips),\n                    Plan::Refresh { stale: None, .. } => guard,', '} => {\n                        let _ = ips;\n                        guard\n                    }\n                    Plan::Refresh { stale: None, .. } => guard,'),
    ('late-servfail', 'regression', '0551034', 'proxy/mod', '                        && fresh[3] & 15 != 2\n', ''),
    ('late-failure-overwrites', 'regression', '91f4397', 'proxy/cache', '        if failure\n            && entries', '        if false && failure\n            && entries'),
    ('candidate-quadratic', 'regression', '7ccc1f0', 'upstream/bootstrap', 'if unique == 16 && ips.len() > 32 {', 'if false {'),
]


def regressions():
    cases = {}
    with (ROOT / 'verification/regressions.tsv').open() as source:
        for row in csv.DictReader(source, delimiter='\t'):
            key = row['id']
            if (key in cases or not re.fullmatch('[a-z0-9-]+', key) or not row['guarantee'].strip()
                    or not row['area'] or not row['checks'].split() or None in row):
                raise SystemExit(f'Invalid or duplicate regression: {row}')
            cases[key] = row['checks'].split()
    if not cases:
        raise SystemExit('No historical regressions')
    return cases


def variants(cases, names=()):
    edits = []
    seen = set()
    for name, _, key, module, old, new in HISTORY:
        if name in seen or key not in cases:
            raise SystemExit(f'Duplicate or unregistered historical mutation {name}: {key}')
        seen.add(name)
        if not names or name in names:
            path = Path(module) if module.startswith('scripts/') else Path(f'src/{module}.rs')
            edit = Mutation(name, path, old, new, tuple(cases[key]))
            edit.source()
            edits.append(edit)
    if not edits or (names and len(names) != len(edits)):
        raise SystemExit(f'Empty, unknown or repeated mutation selection: {names}')
    return edits


def check_regressions(cases, ran):
    for names in cases.values():
        resolve(names, ran)
    print(f'{len(cases)} regressions have executed witnesses')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('names', nargs='*')
    parser.add_argument('--check', action='store_true', help='only check registry and edit anchors')
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    cases = regressions()
    edits = variants(cases, args.names)
    if args.check:
        print(f'{len(edits)} past defects still have a distinct production mutation')
        return
    ran = tests(ROOT)
    check_regressions(cases, ran)
    failures = mutate(edits, ran)
    if args.json:
        results = [dict(name=name, kind=kind, fix=key, tests=failures[name],
                        state='caught' if failures[name] else 'survived')
                   for name, kind, key, *_ in HISTORY if name in failures]
        args.json.write_text(json.dumps(results, indent=1) + '\n')
    survivors = [name for name, failed in failures.items() if not failed]
    if survivors:
        raise SystemExit(f'Undetected historical regressions: {survivors}')
    print(f'{len(edits)} historical mutations detected')


if __name__ == '__main__':
    main()
