"""Check that each verification property detects a broken production operation."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]

# Each edit must match once, before the test module. Changes to the production
# expression force a review here. Never patch the assertion or its oracle.
CONTROLS = {
    'proxy/cache': {
        'fill_lifetimes': ('self.pending.lock().unwrap().remove(self.key);', 'let _ = self.key;'),
        'cache_age': ('elapsed >= u64::from(entry.ttl)', 'elapsed > u64::from(entry.ttl)'),
        'cached_udp_truncation': ('wire.len() > meta.udp_size',
                                  'wire.len() >= meta.udp_size'),
        'route_cache': ('let route_dependent = split || failure;', 'let route_dependent = split;'),
        'arena_lru': (
            'if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {',
            'if false {',
        ),
        'serve_stale': (
            'if !entry.positive || entry.route_dependent {',
            'if false {',
        ),
    },
    'proxy/mod': {
        'duplicate_reuse_requires_a_cacheable_reply': (
            '&& cached_reply(cache, meta, query, client_tcp, &mut reply)', '&& false'),
        'waiter_rechecks_route_after_fill_or_timeout': ('if !current {', 'if false {'),
        'buffered_query_boundaries': ('&& payload[2] & 0x80 == 0', ''),
        'interleaved_tcp_reads': ('read_buf.copy_within(*read_pos..*read_end, 0);', ''),
        'tcp_write_timeout': ('tokio::time::timeout(TCP_IDLE_TIMEOUT, writer.write_all(remaining)).await??;',
                              'let _ = writer.write(remaining).await?;'),
        'tcp_miss_batching_and_permits': (
            'let res = write_all_timed(writer, frame).await;\n    frame.clear();\n    permits.clear();',
            'permits.clear();\n    let res = write_all_timed(writer, frame).await;\n    frame.clear();',
        ),
    },
    'wire': {
        'key_fields': ('bytes[..n].make_ascii_lowercase();', 'bytes[..n + 4].make_ascii_lowercase();'),
        'question_comparison': ('&& sent_fields == echoed_fields', ''),
        'suffix_boundaries': ('p.is_empty() || p.ends_with(b".")', 'p.is_empty()'),
        'suffix_table': (
            'len_mask[wire_len >> 6] |= 1u64 << (wire_len & 63);',
            'len_mask[wire_len >> 6] |= 1u64 << ((wire_len + 1) & 63);',
        ),
        'ttl_offset_aging': (
            'wire[off..off + 4].copy_from_slice(&ttl.saturating_sub(elapsed).to_be_bytes());',
            'wire[off..off + 4].copy_from_slice(&ttl.to_be_bytes());',
        ),
        'encrypted_query_validation': ('&& valid_edns_options(message, rr.rdata_offset, rr.end)', ''),
    },
    'probe': {
        'alias_conflicts': ('&& previous != answer', '&& false'),
        'answer_readers_agree': ('Answer::Alias(target) => owner = target,',
                                 'Answer::Alias(_) => return Err("alias"),'),
    },
    'upstream/mod': {
        'fallback_evidence': ('self.unanswered += 1;', 'self.unanswered += 0;'),
        'request_storage': ('query.clone()', 'Bytes::copy_from_slice(query)'),
        'saturated_dispatch': ('has_encrypted: needs_tls,', 'has_encrypted: false,'),
    },
    'upstream/legacy': {
        'udp_transactions': ('buf[..2].copy_from_slice(&query[..2]);', 'buf[..2].fill(0);'),
        'udp_payload': ('IoSlice::new(&query[2..])', 'IoSlice::new(&query[3..])'),
    },
    'upstream/bootstrap': {
        'candidate_order': ('ips.sort_by_key(IpAddr::is_ipv6);', 'ips.sort_by_key(|_| false);'),
        'bootstrap_snapshots': ('return Plan::Answer(Ok(entry.ips.clone()));',
                                'return Plan::Answer(Ok(Arc::from(&*entry.ips)));'),
        'bootstrap_reset': ('slot.active = None;', ''),
    },
    'upstream/encrypted': {
        'connection_generations': ('self.generation == generation && self.exchange.is_some()',
                                   'self.exchange.is_some()'),
        'probe_ownership': ('self.claim(NO_PIONEER);', ''),
        'cooldown_route': ('path.checked = now;', ''),
    },
    'upstream/encrypted/doh': {
        'http_age': ('wire::cap_negative_ttl(&mut bytes, u32::MAX);', ''),
    },
    'upstream/encrypted/dot': {
        'dot_mux': ('if let std::collections::hash_map::Entry::Vacant(slot) = self.pending.entry(id) {\n                slot.insert(tx);',
                    'if true {\n                self.pending.insert(id, tx);'),
    },
    'upstream/encrypted/doq': {
        'doq_short_response_stop': (
            'if resp_len < 12 {\n            let _ = recv.stop(DOQ_PROTOCOL_ERROR.into());',
            'if resp_len < 12 {\n            let _ = recv.stop(3u32.into());',
        ),
    },
    'osdns/macos': {
        'restore_inventories': ('if backup.location_id.is_some() && list(&backup)? != services {',
                                'if false {'),
    },
    'service/mod': {
        'restart_transaction': ('let rollback = reload().and_then(|()| verify());',
                                'let rollback = reload();'),
    },
}


def run(root, names, broken=False):
    version = subprocess.check_output(['cargo', '-V'], cwd=root, text=True)
    if 'huacnlee/cargo' not in version and 'GITHUB_ACTIONS' not in os.environ:
        raise SystemExit(f'expected huacnlee/cargo, got {version}')
    pattern = names[0] if len(names) == 1 else 'verify_'
    if len({name.rsplit('::', 1)[0] for name in names}) == 1 and len(names) > 1:
        pattern = names[0].rsplit('::', 1)[0] + '::verify_'
    result = subprocess.run(
        ['cargo', 'test', '--locked', '--bin', 'dnsrivet', pattern, '--', '--format', 'pretty'],
        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    lines = result.stdout.splitlines()
    expected = 'FAILED' if broken else 'ok'
    if (result.returncode != (101 if broken else 0)
            or any(f'test {test} ... {expected}' not in lines for test in names)):
        raise SystemExit(result.stdout + f'\nExpected {expected} for {names}')
    if not broken:
        for line in lines:
            if line.startswith('test ') and '::verify_' in line and line.split()[1] not in names:
                raise SystemExit(f'Add the missing negative control for {line}')
    if broken:
        panic = next(line for line in lines if 'panicked at' in line)
        print(f'DETECTED {panic}', flush=True)
    else:
        print(next(line for line in lines if line.startswith('test result:')), flush=True)


def validate_documented_count():
    count = sum(len(mutations) for mutations in CONTROLS.values())
    guide = ' '.join((ROOT / 'verification/README.md').read_text().split())
    expected = (
        f'The primary correctness evidence comes from the {count} production Rust verification '
        f'properties (with {count} negative-control mutations in `verification/check.py`) that'
    )
    if expected not in guide:
        raise SystemExit(
            'Update verification/README.md property and negative-control counts to match '
            'verification/check.py'
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('module', nargs='?', choices=list(CONTROLS))
    parser.add_argument('--negative', action='store_true', help='also run each change on a scratch copy')
    args = parser.parse_args()
    validate_documented_count()
    edits = {}
    for module, mutations in CONTROLS.items():
        if args.module and module != args.module:
            continue
        prefix = module.removesuffix('/mod').replace('/', '::')
        for name, (old, new) in mutations.items():
            edits[f'{prefix}::tests::verify_{name}'] = (Path(f'src/{module}.rs'), old, new)
    names = list(edits)
    run(ROOT, names)
    if not args.negative:
        return
    # Only delete files we copy. Leave Cargo-managed output alone.
    gitdir = subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=ROOT, text=True)
    scratch = Path(gitdir.strip()) / 'dnsrivet-checks'
    scratch.mkdir(exist_ok=True)
    # Claim only a fresh source directory, even when another suite is running.
    source = scratch / 'src'
    source.mkdir()
    try:
        for file in ['Cargo.toml', 'Cargo.lock', 'example.config.toml']:
            shutil.copyfile(ROOT / file, scratch / file)
        shutil.copytree(ROOT / 'src', source, dirs_exist_ok=True)
        for name, (file, old, new) in edits.items():
            code = (ROOT / file).read_text()
            if code.count(old) != 1 or old not in code.partition('mod tests {')[0]:
                raise SystemExit(f'Review {name} against {file}. Production expression changed.')
            (scratch / file).write_text(code.replace(old, new))
            run(scratch, [name], broken=True)
            (scratch / file).write_text(code)
        run(scratch, names)
    finally:
        shutil.rmtree(source)
        for file in ['Cargo.toml', 'Cargo.lock', 'example.config.toml']:
            (scratch / file).unlink(missing_ok=True)


if __name__ == '__main__':
    main()
