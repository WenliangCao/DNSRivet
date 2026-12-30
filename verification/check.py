"""Check that each verification property detects its own production mutation."""
import argparse
from pathlib import Path

import history
from runner import Mutation, ROOT, cargo, mutate, tests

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
        'scoped_servfail_failover': ('&& response[3] & 15 != 2', ''),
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


def controls(module=None):
    edits = []
    for path, mutations in CONTROLS.items():
        if module and path != module:
            continue
        prefix = path.removesuffix('/mod').replace('/', '::')
        for name, (old, new) in mutations.items():
            test = f'{prefix}::tests::verify_{name}'
            edit = Mutation(test, Path(f'src/{path}.rs'), old, new, (test,))
            edit.source()
            edits.append(edit)
    if not edits:
        raise SystemExit('No verification properties selected')
    return edits


def check_properties(edits, ran):
    expected = {edit.name for edit in edits}
    actual = {name for name in ran if name.split('::')[-1].startswith('verify_')}
    if expected != actual:
        raise SystemExit(f'Properties missing or without a control: {sorted(expected ^ actual)}')
    print(f'{len(expected)} properties executed with registered negative controls')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('module', nargs='?', choices=list(CONTROLS))
    parser.add_argument('--negative', action='store_true', help='also run each mutation')
    parser.add_argument('--suite', action='store_true', help='lint and run all targets and contracts')
    parser.add_argument('--history', action='store_true', help='also replay historical regressions')
    args = parser.parse_args()
    if args.module and (args.suite or args.history):
        parser.error('select a single module or the repository suite')
    edits = controls(args.module)
    selected = edits.copy() if args.negative else []
    if args.suite or args.history:
        cases = history.regressions()
        variants = history.variants(cases)
        for command in [('fmt', '--check'), ('clippy', '--all-targets', '--locked', '--', '-D', 'warnings')]:
            status, output = cargo(ROOT, *command)
            if status:
                raise SystemExit(output)
        ran = tests(ROOT)
        history.check_regressions(cases, ran)
        if args.history:
            selected.extend(variants)
    else:
        prefix = edits[0].name.rsplit('::', 1)[0] + '::verify_' if args.module else 'verify_'
        ran = tests(ROOT, pattern=prefix)
    check_properties(edits, ran)
    if selected:
        results = mutate(selected, ran)
        survivors = [name for name, failed in results.items() if not failed]
        if survivors:
            raise SystemExit(f'Undetected negative controls: {survivors}')
        print(f'{len(selected)} mutations detected by registered witnesses')


if __name__ == '__main__':
    main()
