use crate::ttl_now;
use crate::wire::{self, OwnedQueryMeta, QueryKey, QueryMeta};
use lru::LruCache;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

struct Entry {
    response: Box<[u8]>,
    /// TTLs in response and ttl are relative to this whole-second boundary.
    aged_at: Duration,
    ttl: u32,
    route_dependent: bool,
}

struct Entries {
    lru: LruCache<Arc<[u8]>, Entry>,
    // Conservative after replacement, expiry or scoped eviction. False
    // means no entry depends on the route, so a scan would do nothing.
    may_depend_on_route: bool,
}

// A leader never publishes wire data to waiters. Dropping its guard closes
// the channel and asks them to retry the normal cache, even on cancellation.
// Only a contended name needs a channel. The listener permits bound the map.
type Pending = Mutex<HashMap<Arc<[u8]>, Option<watch::Sender<()>>>>;

pub(super) struct Fill<'a> {
    pending: &'a Pending,
    key: &'a [u8],
}

impl Drop for Fill<'_> {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(self.key);
    }
}

pub struct Cache {
    pending: Pending,
    pub split_negative_ttl: Option<u32>,
    generation: AtomicU64,
    entries: Option<Mutex<Entries>>,
}

impl Cache {
    pub fn new(enabled: bool, capacity: usize) -> Self {
        let entries = enabled.then(|| {
            let capacity = NonZeroUsize::new(capacity.max(1)).expect("capacity is at least one");
            Mutex::new(Entries {
                lru: LruCache::new(capacity),
                may_depend_on_route: false,
            })
        });
        Self {
            pending: Pending::default(),
            entries,
            split_negative_ttl: None,
            generation: AtomicU64::new(0),
        }
    }

    pub(super) fn begin_fill<'a>(
        &'a self,
        meta: &'a OwnedQueryMeta,
    ) -> Result<Fill<'a>, watch::Receiver<()>> {
        let key = meta.as_key().key();
        let mut pending = self.pending.lock().unwrap();
        if let Some(signal) = pending.get_mut(key) {
            return Err(signal
                .get_or_insert_with(|| watch::Sender::new(()))
                .subscribe());
        }
        pending.insert(meta.shared_key(), None);
        Ok(Fill {
            pending: &self.pending,
            key,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// On a detected network change retire even default-route failures. Leave
    /// unrelated positive and RFC 2308 answers in place.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        if let Some(entries) = &self.entries {
            let mut entries = entries.lock().unwrap();
            if std::mem::take(&mut entries.may_depend_on_route) {
                entries.lru.retain(|_, entry| !entry.route_dependent);
            }
        }
    }

    /// Scoped requests track their effective route separately. Evict affected
    /// entries without retiring unrelated in-flight split queries.
    pub fn evict(&self, rules: &[impl AsRef<str>]) {
        if rules.is_empty() {
            return;
        }
        if let Some(entries) = &self.entries {
            entries
                .lock()
                .unwrap()
                .lru
                .retain(|key, _| wire::match_key_suffix(key, rules).is_none());
        }
    }

    pub fn query_meta(&self, query: &[u8]) -> Option<QueryMeta> {
        self.entries.as_ref()?;
        wire::parse_query_meta(query)
    }

    /// Copy a hit into caller-owned storage; a miss leaves it unchanged.
    pub fn get_into<'a>(
        &self,
        meta: impl Into<QueryKey<'a>>,
        request_id: [u8; 2],
        tcp: bool,
        response: &mut Vec<u8>,
    ) -> bool {
        self.get_into_at(meta.into(), request_id, tcp, response, ttl_now)
    }

    fn get_into_at<'a>(
        &self,
        meta: impl Into<QueryKey<'a>>,
        request_id: [u8; 2],
        tcp: bool,
        response: &mut Vec<u8>,
        now: impl FnOnce() -> Duration,
    ) -> bool {
        let meta = meta.into();
        let Some(entries) = &self.entries else {
            return false;
        };
        let mut entries = entries.lock().unwrap();
        let Some(entry) = entries.lru.get_mut(meta.key()) else {
            return false;
        };
        let elapsed = now().saturating_sub(entry.aged_at).as_secs();
        if elapsed >= u64::from(entry.ttl) {
            entries.lru.pop(meta.key());
            return false;
        }
        // Age the canonical entry once per whole second, not every client copy.
        // Preserve the fractional second; resetting to now would extend TTLs.
        if elapsed > 0 {
            if !wire::adjust_ttls(&mut entry.response, elapsed) {
                entries.lru.pop(meta.key());
                return false;
            }
            entry.ttl -= elapsed as u32; // elapsed < ttl above
            entry.aged_at += Duration::from_secs(elapsed);
        }
        response.clear();
        if !tcp && entry.response.len() > meta.udp_size {
            // Store accepts a single uncompressed question and normalizes
            // empty OPTs to the key's DO bit. The whole question and minimal
            // OPT always fit (12 + 255 + 4 + 11 <= 512). No RR scan needed.
            response.extend_from_slice(&entry.response[..12 + meta.qname().len() + 4]);
            response[2] |= 0x02;
            response[6..12].fill(0);
            if meta.edns() {
                response[11] = 1;
                let control = if meta.do_bit() { 0x8000 } else { 0 };
                response.extend_from_slice(&wire::minimal_opt(control));
            }
        } else {
            response.extend_from_slice(&entry.response);
        }
        drop(entries);
        response[..2].copy_from_slice(&request_id);
        true
    }

    #[cfg(test)]
    fn get(&self, meta: &QueryMeta, request_id: [u8; 2]) -> Option<Vec<u8>> {
        let mut response = Vec::new();
        self.get_into(meta.as_key(), request_id, true, &mut response)
            .then_some(response)
    }

    #[cfg(test)]
    pub fn insert(&self, meta: &QueryMeta, response: &[u8]) {
        self.store_key(meta.as_key(), Arc::from(meta.key()), response, false);
    }

    pub fn store(&self, meta: &OwnedQueryMeta, response: &[u8], split: bool) {
        self.store_key(meta.as_key(), meta.shared_key(), response, split);
    }

    fn store_key(&self, meta: QueryKey<'_>, owned_key: Arc<[u8]>, response: &[u8], split: bool) {
        if response.len() > 4096
            || response.get(4..6) != Some(&[0, 1])
            || !response
                .get(12..12 + meta.qname().len())
                .is_some_and(|name| name.eq_ignore_ascii_case(meta.qname()))
        {
            return;
        }
        let Some(entries) = &self.entries else {
            return;
        };
        let Some(policy) = wire::cache_policy(response, meta.qtype()) else {
            return;
        };
        if policy.opt_offset.is_some() && !meta.edns() {
            return;
        }
        let mut stored: Box<[u8]> = response.into();
        stored[..2].fill(0);
        if let Some(offset) = policy.opt_offset {
            // Every hit shares the same EDNS presence and DO bit. Replace the
            // upstream OPT once without shifting any compression targets.
            let opt = wire::minimal_opt(if meta.do_bit() { 0x8000 } else { 0 });
            stored[offset..offset + opt.len()].copy_from_slice(&opt);
        }
        // RFC 2308 §§5–6: age the negative TTL, not the upstream SOA's
        // original TTL. Never rewrite SOA.MINIMUM or a positive SOA answer.
        let ttl = policy.ttl;
        for offset in policy.negative_soa_ttls {
            stored[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
        }
        let mut entries = entries.lock().unwrap();
        // A concurrent miss may already have succeeded. A late failure must
        // neither replace that result nor refresh another failure's deadline.
        let failure = stored[3] & 15 == 2;
        if failure && entries.lru.contains(meta.key()) {
            return;
        }
        // Manual rules are immutable for the lifetime of a resolver. A
        // configured split answer or a cached failure dies with this route.
        let route_dependent = split || failure;
        entries.may_depend_on_route |= route_dependent;
        entries.lru.put(
            owned_key,
            Entry {
                route_dependent,
                response: stored,
                aged_at: ttl_now(),
                ttl,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn query(id: u16) -> Vec<u8> {
        let mut message = Vec::from(id.to_be_bytes());
        message.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        message.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        message
    }

    fn response(id: u16, ttl: u32) -> Vec<u8> {
        response_with_records(id, ttl, 1)
    }

    fn response_with_records(id: u16, ttl: u32, count: u16) -> Vec<u8> {
        let mut message = query(id);
        message[2] = 0x81;
        message[3] = 0x80;
        message[6..8].copy_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&[0, 4, 1, 1, 1, 1]);
        }
        message
    }

    fn edns_query(id: u16, udp_size: u16) -> Vec<u8> {
        let mut message = query(id);
        message[11] = 1;
        message.extend_from_slice(&[0, 0, 41]);
        message.extend_from_slice(&udp_size.to_be_bytes());
        message.extend_from_slice(&[0; 6]);
        message
    }

    #[test]
    fn servfail_expires_at_one_second_and_cannot_replace_a_better_answer() {
        let cache = Cache::new(true, 2);
        let q = query(1);
        let meta = wire::parse_query_meta(&q).unwrap();
        let failure = wire::servfail_response(&q);
        cache.insert(&meta, &failure);
        let start = cache
            .entries
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .lru
            .peek(meta.key())
            .unwrap()
            .aged_at;
        let mut output = Vec::new();
        assert!(cache.get_into_at(&meta, [0, 2], true, &mut output, || start
            + Duration::from_millis(999)));
        assert_eq!(output, wire::servfail_response(&query(2)));
        cache.insert(&meta, &failure);
        assert!(
            !cache.get_into_at(&meta, [0, 3], true, &mut output, || start
                + Duration::from_secs(1))
        );

        cache.insert(&meta, &failure);
        let success = response(1, 60);
        cache.insert(&meta, &success);
        cache.insert(&meta, &failure);
        assert_eq!(cache.get(&meta, [0, 1]).unwrap(), success);
        let disabled = Cache::new(false, 2);
        disabled.insert(&meta, &failure);
        assert!(disabled.get(&meta, [0, 1]).is_none());
    }

    #[test]
    fn verify_fill_lifetimes() {
        // All orderings of enter/drop for three clients, each on one of
        // two keys. Re-entering a freed key must never reopen old waiters.
        let mut other = query(1);
        other[13] = b'b';
        let keys = [
            wire::parse_query_meta(&query(1)).unwrap().into_owned(),
            wire::parse_query_meta(&other).unwrap().into_owned(),
        ];
        let mut traces = 0;
        for mut order in 0..6usize.pow(6) {
            let actions: [usize; 6] = std::array::from_fn(|_| {
                let a = order % 6;
                order /= 6;
                a
            });
            let mut seen = 0;
            if !actions.iter().all(|&a| {
                let valid = seen & (1 << a) == 0 && (a < 3 || seen & (1 << (a - 3)) != 0);
                seen |= 1 << a;
                valid
            }) {
                continue;
            }
            for assignment in 0..8usize {
                let cache = Cache::new(true, 2);
                let mut clients = [None, None, None];
                let mut owner = [None; 2];
                let mut waiting_for = [None; 3];
                for action in actions {
                    let id = action % 3;
                    let k = (assignment >> id) & 1;
                    if action < 3 {
                        let result = cache.begin_fill(&keys[k]);
                        assert_eq!(
                            result.is_ok(),
                            owner[k].is_none(),
                            "{actions:?} keys={assignment}"
                        );
                        waiting_for[id] = owner[k];
                        owner[k].get_or_insert(id);
                        clients[id] = Some(result);
                    } else {
                        drop(clients[id].take());
                        if owner[k] == Some(id) {
                            owner[k] = None;
                        }
                    }
                    for (i, client) in clients.iter().enumerate() {
                        if let Some(Err(rx)) = client {
                            let leader = waiting_for[i].unwrap();
                            assert_eq!(
                                rx.has_changed().is_err(),
                                clients[leader].is_none(),
                                "{actions:?} keys={assignment}"
                            );
                        }
                    }
                    assert_eq!(
                        cache.pending.lock().unwrap().len(),
                        owner.iter().flatten().count()
                    );
                }
                traces += 1;
            }
        }
        assert_eq!(traces, 720);
    }

    #[test]
    fn restores_each_clients_id() {
        let cache = Cache::new(true, 2);
        let first = query(1);
        let meta = wire::parse_query_meta(&first).unwrap();
        cache.insert(&meta, &response(1, 60));
        let got = cache.get(&meta, 0xabcdu16.to_be_bytes()).unwrap();
        assert_eq!(&got[..2], &0xabcdu16.to_be_bytes());
    }

    #[test]
    fn fresh_cache_hits_preserve_every_byte_except_the_id() {
        let mut client = edns_query(1, 4096);
        client[26] = 0x80;
        let meta = wire::parse_query_meta(&client).unwrap();
        let cache = Cache::new(true, 2);
        let mut original = response_with_records(1, 120, 32);
        original[11] = 1;
        original.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        cache.insert(&meta, &original);

        let request_id = [0xab, 0xcd];
        let got = cache.get(&meta, request_id).unwrap();
        original[..2].copy_from_slice(&request_id);
        assert_eq!(got, original);
    }

    #[test]
    fn cached_opt_uses_local_capacity_and_client_do_bit_only() {
        let mut reply = response(1, 120);
        reply[11] = 1;
        reply.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0x80, 1, 0, 0]);
        let cache = Cache::new(true, 3);
        let plain = wire::parse_query_meta(&query(1)).unwrap();
        cache.insert(&plain, &reply);
        assert!(cache.get(&plain, [0, 2]).is_none());
        for flags in [0, 0x80] {
            let mut client = edns_query(1, 1232);
            client[26] = flags;
            let meta = wire::parse_query_meta(&client).unwrap();
            cache.insert(&meta, &reply);
            let hit = cache.get(&meta, [0, 2]).unwrap();
            assert!(hit.ends_with(&[0, 0, 41, 16, 0, 0, 0, flags, 0, 0, 0]));
        }
        assert!(reply.ends_with(&[0, 0, 41, 2, 0, 0, 0, 0x80, 1, 0, 0]));
    }

    #[test]
    fn repeated_hits_reuse_output_storage_and_misses_leave_it_unchanged() {
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        let cache = Cache::new(true, 2);
        cache.insert(&meta, &response(1, 60));
        let mut output = Vec::with_capacity(512);
        let allocation = output.as_ptr();
        for id in 0..100u16 {
            assert!(cache.get_into(&meta, id.to_be_bytes(), true, &mut output));
            assert_eq!(output.as_ptr(), allocation);
            assert_eq!(&output[..2], &id.to_be_bytes());
        }
        let before = output.clone();
        assert!(!Cache::new(false, 1).get_into(&meta, [0, 0], true, &mut output));
        assert_eq!(output, before);
    }

    #[test]
    fn verify_cached_udp_truncation() {
        // The reference path gets the full normalized response first and
        // then walks the records with the generic truncator used on misses.
        let mut checked = 0;
        for labels in [vec![1], vec![63, 63, 63, 61]] {
            let mut name = Vec::new();
            for length in labels {
                name.push(length);
                name.resize(name.len() + usize::from(length), b'a');
            }
            for (edns, dnssec, opt) in [
                (false, false, false),
                (true, false, false),
                (true, false, true),
                (true, true, false),
                (true, true, true),
            ] {
                for count in [1, 31, 32, 76, 77, 238] {
                    let mut reply = response_with_records(1, 120, count);
                    reply.splice(12..14, name.iter().copied());
                    if opt {
                        reply[11] = 1;
                        reply.extend_from_slice(&wire::minimal_opt(0x8001));
                    }
                    let n = reply.len() as u16;
                    let cache = Cache::new(true, 1);
                    for size in [0, 511, 512, 513, 1232, n - 1, n, n + 1, 4096, u16::MAX] {
                        let mut client = if edns {
                            edns_query(0xabcd, size)
                        } else {
                            query(0xabcd)
                        };
                        if dnssec {
                            let do_index = client.len() - 4;
                            client[do_index] = 0x80;
                        }
                        client.splice(12..14, name.iter().copied());
                        client[13] = b'A';
                        let meta = wire::parse_query_meta(&client).unwrap();
                        cache.insert(&meta, &reply);
                        let mut expected = cache.get(&meta, [0xab, 0xcd]).unwrap();
                        expected[13] = b'A';
                        let mut actual = vec![0x42; 1024];
                        for tcp in [true, false] {
                            if !tcp {
                                wire::truncate_to(&mut expected, meta.udp_size, &client);
                            }
                            assert!(super::super::cached_reply(
                                &cache,
                                &meta,
                                &client,
                                tcp,
                                &mut actual
                            ));
                            assert_eq!(actual, expected, "size={size} n={n} tcp={tcp} opt={opt}");
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 1200);
    }

    #[test]
    fn verify_route_cache() {
        // Induction over all ordered LRU states (capacity 2, domains a/b/c,
        // success or SERVFAIL). Only c is a configured split. The oracle
        // filters a plain vector, without consulting any invalidation hints.
        let rows = (*b"abc").map(|name| {
            let mut q = query(1);
            q[13] = name;
            let mut answer = response(1, 60);
            answer[13] = name;
            (
                wire::parse_query_meta(&q).unwrap().into_owned(),
                [answer, wire::servfail_response(&q)],
            )
        });
        let mut states = vec![vec![]];
        for key in 0..3 {
            for failure in [false, true] {
                let row = (key, failure);
                states.push(vec![row]);
                for other in (0..3).filter(|&other| other != key) {
                    for second in [false, true] {
                        states.push(vec![row, (other, second)]);
                    }
                }
            }
        }
        let mut transitions = 0;
        for state in &states {
            for dirty in [false, true] {
                if !dirty && state.iter().any(|&(key, fail)| key == 2 || fail) {
                    continue;
                }
                for action in 0..16 {
                    let cache = Cache::new(true, 2);
                    let entries = cache.entries.as_ref().unwrap();
                    let store = |index: usize, fail: bool| {
                        let (meta, answers) = &rows[index];
                        cache.store(meta, &answers[usize::from(fail)], index == 2);
                    };
                    if dirty {
                        store(2, false);
                        cache.evict(&["c"]);
                    }
                    for &(idx, fail) in state.iter().rev() {
                        store(idx, fail);
                    }
                    assert_eq!(entries.lock().unwrap().may_depend_on_route, dirty);
                    let mut expected = state.clone();
                    let idx = action % 3;
                    let remove = |v: &mut Vec<(usize, bool)>| v.retain(|&(k, _)| k != idx);
                    match action {
                        0..=5 => {
                            let fail = action >= 3;
                            store(idx, fail);
                            if !fail || !expected.iter().any(|&(k, _)| k == idx) {
                                remove(&mut expected);
                                expected.insert(0, (idx, fail));
                                expected.truncate(2);
                            }
                        }
                        6..=11 => {
                            let expire = action >= 9;
                            let mut answer = Vec::new();
                            let hit =
                                cache.get_into_at(&rows[idx].0, [0, 1], true, &mut answer, || {
                                    if expire {
                                        Duration::MAX
                                    } else {
                                        Duration::ZERO
                                    }
                                });
                            let row = expected.iter().find(|&&(k, _)| k == idx).copied();
                            assert_eq!(hit, row.is_some() && !expire);
                            remove(&mut expected);
                            if let Some(row) = row.filter(|_| hit) {
                                assert_eq!(answer, rows[idx].1[usize::from(row.1)]);
                                expected.insert(0, row);
                            }
                        }
                        12..=14 => {
                            cache.evict(&[["a", "b", "c"][idx]]);
                            remove(&mut expected);
                        }
                        _ => {
                            cache.invalidate();
                            expected.retain(|&(k, fail)| k != 2 && !fail);
                            assert_eq!(cache.generation(), 1);
                        }
                    }
                    let entries = entries.lock().unwrap();
                    let actual: Vec<_> = entries
                        .lru
                        .iter()
                        .map(|(key, entry)| {
                            let k = usize::from(key[1] - b'a');
                            let fail = entry.response[3] & 15 == 2;
                            assert_eq!(entry.route_dependent, k == 2 || fail);
                            assert!(!entry.route_dependent || entries.may_depend_on_route);
                            (k, fail)
                        })
                        .collect();
                    assert_eq!(actual, expected, "{state:?} {dirty} {action}");
                    transitions += 1;
                }
            }
        }
        assert_eq!(transitions, (31 + 5) * 16);
    }

    #[test]
    fn verify_cache_age() {
        // The oracle always ages from insertion, never from the previous hit.
        let meta = wire::parse_query_meta(&edns_query(1, 1232)).unwrap();
        let opt = wire::minimal_opt(0);
        let mut hits = 0;
        let mut expired = 0;
        let gaps = [
            0,
            1,
            499_999_999,
            500_000_000,
            999_999_999,
            1_000_000_000,
            1_000_000_001,
            1_500_000_000,
            10_000_000_000,
            3_600_000_000_000,
            86_400_000_000_000,
        ];
        for ttl in [1, 2, 3, 60, 86_400, i32::MAX as u32] {
            let lifetime = Duration::from_secs(ttl.min(86_400).into());
            let mut answer = response_with_records(1, ttl, 2);
            let second = answer.len() - 10;
            answer[second..second + 4].copy_from_slice(&(i32::MAX as u32).to_be_bytes());
            answer[11] = 1;
            answer.extend_from_slice(&opt);
            let cache = Cache::new(true, 1);
            let entries = cache.entries.as_ref().unwrap();
            for sequence in 0..gaps.len().pow(3) {
                cache.insert(&meta, &answer);
                let start = entries
                    .lock()
                    .unwrap()
                    .lru
                    .peek(meta.key())
                    .unwrap()
                    .aged_at;
                let mut elapsed = Duration::ZERO;
                let mut output = vec![0xab];
                for step in 0..3 {
                    let gap = gaps[sequence / gaps.len().pow(step) % gaps.len()];
                    elapsed += Duration::from_nanos(gap);
                    let before = output.clone();
                    let hit =
                        cache.get_into_at(&meta, [0, 1], true, &mut output, || start + elapsed);
                    assert_eq!(hit, elapsed < lifetime, "{ttl} {sequence} {step}");
                    if !hit {
                        assert_eq!(output, before);
                        assert!(entries.lock().unwrap().lru.is_empty());
                        expired += 1;
                        continue;
                    }
                    let mut expected = answer.clone();
                    for (at, initial) in [(second - 16, ttl), (second, i32::MAX as u32)] {
                        let remaining = initial - elapsed.as_secs() as u32;
                        expected[at..at + 4].copy_from_slice(&remaining.to_be_bytes());
                    }
                    assert_eq!(output, expected);
                    let entries = entries.lock().unwrap();
                    let entry = entries.lru.peek(meta.key()).unwrap();
                    assert_eq!(
                        entry.aged_at + Duration::from_secs(entry.ttl.into()),
                        start + lifetime
                    );
                    hits += 1;
                }
            }
        }
        assert_eq!(hits + expired, 6 * 11usize.pow(3) * 3);
        assert!(hits > 0 && expired > 0);
    }

    #[test]
    fn disabled_cache_is_a_noop() {
        let cache = Cache::new(false, 2);
        let query = query(1);
        let meta = wire::parse_query_meta(&query).unwrap();
        cache.insert(&meta, &response(1, 60));
        assert!(cache.get(&meta, [0, 1]).is_none());
    }

    #[test]
    fn malformed_records_never_enter_the_cache() {
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        let cache = Cache::new(true, 2);
        let complete = response(1, 120);
        for end in 0..complete.len() {
            cache.insert(&meta, &complete[..end]);
            assert!(cache.get(&meta, [0, 1]).is_none());
        }
    }

    #[test]
    fn separates_queries_that_can_produce_different_answers() {
        let query = edns_query(1, 4096);
        let meta = wire::parse_query_meta(&query).unwrap();
        let cache = Cache::new(true, 2);
        cache.insert(&meta, &response(1, 60));
        assert!(cache.get(&meta, [0, 1]).is_some());

        let cases = [
            ("QNAME", 13, b'b'),
            ("QTYPE", 16, 28),
            ("QCLASS", 18, 3),
            ("DO", 26, 0x80),
            ("AD", 3, 0x20),
            ("CD", 3, 0x10),
        ];
        for (field, offset, value) in cases {
            let mut different = query.clone();
            different[offset] = value;
            let meta = wire::parse_query_meta(&different).unwrap();
            assert!(cache.get(&meta, [0, 2]).is_none(), "different {field}");
        }
    }

    #[test]
    fn reuses_answers_across_udp_payload_sizes() {
        let large = wire::parse_query_meta(&edns_query(1, 4096)).unwrap();
        let small = wire::parse_query_meta(&edns_query(2, 512)).unwrap();
        assert_eq!(large.udp_size, 4096);
        assert_eq!(small.udp_size, 512);

        let cache = Cache::new(true, 2);
        cache.insert(&large, &response(1, 60));
        let got = cache.get(&small, [0, 2]).unwrap();
        assert_eq!(&got[..2], &[0, 2]);
    }

    #[test]
    fn edns_and_non_edns_clients_never_share_wire_responses() {
        let plain = wire::parse_query_meta(&query(1)).unwrap();
        let edns = wire::parse_query_meta(&edns_query(2, 1232)).unwrap();
        let mut with_opt = response(2, 60);
        with_opt[11] = 1;
        with_opt.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);

        for edns_first in [false, true] {
            let cache = Cache::new(true, 2);
            if edns_first {
                cache.insert(&edns, &with_opt);
                assert!(cache.get(&plain, [0, 3]).is_none());
            } else {
                cache.insert(&plain, &response(1, 60));
                assert!(cache.get(&edns, [0, 3]).is_none());
            }
            cache.insert(&plain, &response(1, 60));
            cache.insert(&edns, &with_opt);
            assert_eq!(cache.get(&plain, [0, 4]).unwrap()[11], 0);
            assert_eq!(cache.get(&edns, [0, 5]).unwrap()[11], 1);
        }
    }

    #[test]
    fn negative_soa_counts_down_from_the_actual_cache_lifetime() {
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        for (rcode, cname) in [(3, false), (0, false), (3, true), (0, true)] {
            let mut answer = query(1);
            answer[2] = 0x81;
            answer[3] = 0x80 | rcode;
            if cname {
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 120, 0, 3, 1, b'b', 0]);
            }
            answer[9] = 1;
            answer.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1]);
            let soa = answer.len();
            answer.extend_from_slice(&300u32.to_be_bytes());
            answer.extend_from_slice(&[0, 24, 0xc0, 12, 0xc0, 12]);
            answer.extend_from_slice(&[0; 16]);
            answer.extend_from_slice(&60u32.to_be_bytes());
            let cache = Cache::new(true, 1);
            cache.insert(&meta, &answer);
            let inserted = cache
                .entries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .lru
                .peek(meta.key())
                .unwrap()
                .aged_at;
            let mut hit = Vec::new();
            for age in [0, 2, 59] {
                assert!(cache.get_into_at(&meta, [0, 2], true, &mut hit, || inserted
                    + Duration::from_secs(age)));
                assert_eq!(&hit[soa..soa + 4], &(60 - age as u32).to_be_bytes());
                assert_eq!(&hit[soa + 4..], &answer[soa + 4..]);
            }
            assert_eq!(&answer[soa..soa + 4], &300u32.to_be_bytes());
            assert!(
                !cache.get_into_at(&meta, [0, 3], true, &mut hit, || inserted
                    + Duration::from_secs(60))
            );
        }
    }

    #[test]
    fn short_negative_answers_expire_and_zero_ttl_never_enters_cache() {
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        for ttl in [0u32, 1] {
            let mut negative = query(1);
            negative[2] = 0x81;
            negative[3] = 0x83;
            negative[9] = 1;
            negative.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
            negative.extend_from_slice(&ttl.to_be_bytes());
            negative.extend_from_slice(&[0, 24, 0xc0, 0x0c, 0xc0, 0x0c]);
            negative.extend_from_slice(&[0; 16]);
            negative.extend_from_slice(&ttl.to_be_bytes());
            let cache = Cache::new(true, 1);
            cache.insert(&meta, &negative);
            if ttl > 0 {
                assert!(cache.get(&meta, [0, 2]).is_some());
                cache
                    .entries
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .lru
                    .get_mut(meta.key())
                    .unwrap()
                    .aged_at = ttl_now() - Duration::from_secs(1);
            }
            assert!(cache.get(&meta, [0, 3]).is_none());
        }
    }

    #[test]
    fn ages_shared_ttls_once_without_sharing_client_mutations() {
        let mut client = edns_query(1, 1232);
        client[26] = 0x80;
        let meta = wire::parse_query_meta(&client).unwrap();
        let mut original = response(1, 120);
        original[11] = 1;
        let opt = [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0];
        original.extend_from_slice(&opt);
        let cache = Cache::new(true, 2);
        cache.insert(&meta, &original);

        for (id, ttl) in [([0x12, 0x34], 100), ([0xab, 0xcd], 80)] {
            let aged_at = ttl_now() - Duration::from_millis(20_500);
            cache
                .entries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .lru
                .get_mut(meta.key())
                .unwrap()
                .aged_at = aged_at;
            let mut got = cache.get(&meta, id).unwrap();
            assert_eq!(&got[..2], &id);
            assert_eq!(wire::cache_ttl(&got, 1), Some(ttl));
            assert_eq!(&got[got.len() - opt.len()..], &opt);
            let again = cache.get(&meta, [0, 7]).unwrap();
            assert_eq!(&again[2..], &got[2..], "must not age twice in one second");
            got.fill(0);
            let mut entries = cache.entries.as_ref().unwrap().lock().unwrap();
            let entry = entries.lru.get(meta.key()).unwrap();
            assert_eq!(&entry.response[..2], &[0, 0]);
            assert_eq!(&entry.response[2..], &again[2..]);
            assert_eq!(entry.aged_at, aged_at + Duration::from_secs(20));
        }
    }

    #[test]
    #[ignore = "manual cached response benchmark for TCP and small UDP clients"]
    fn benchmark_cached_reply() {
        use std::hint::black_box;
        for count in [1, 32, 250] {
            for edns in [false, true] {
                let q = if edns { edns_query(1, 512) } else { query(1) };
                let meta = wire::parse_query_meta(&q).unwrap();
                let cache = Cache::new(true, 1);
                let answer = response_with_records(1, 120, count);
                cache.insert(&meta, &answer);
                for tcp in [false, true] {
                    let mut output = Vec::new();
                    let mut samples = [0.; 7];
                    for sample in &mut samples {
                        let start = std::time::Instant::now();
                        for _ in 0..20_000 {
                            assert!(super::super::cached_reply(
                                &cache,
                                black_box(&meta),
                                black_box(&q),
                                black_box(tcp),
                                &mut output,
                            ));
                            black_box(&output);
                        }
                        *sample = start.elapsed().as_nanos() as f64 / 20_000.;
                    }
                    assert_eq!(output[2] & 2 != 0, !tcp && answer.len() > 512);
                    samples.sort_by(f64::total_cmp);
                    println!(
                        "RRs={count} EDNS={edns} TCP={tcp} capacity={} median={:.1} ns",
                        output.capacity(),
                        samples[3]
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "manual cache invalidation benchmark"]
    fn benchmark_route_change() {
        use std::hint::black_box;
        use std::time::Instant;

        const N: usize = 4096;
        let rules = (0..512)
            .map(|i| format!("r{i:03}.test"))
            .collect::<Vec<_>>();
        for (size, split, scoped) in [
            (0, 0, false),
            (512, 0, false),
            (512, N / 16, false),
            (1, 0, true),
            (512, 0, true),
            (512, N / 16, true),
        ] {
            let rules = &rules[..size];
            let cache = Cache::new(true, N);
            let mut rows = Vec::new();
            for i in 0..N {
                let mut name = format!("n{i:04}").into_bytes();
                name.insert(0, 5);
                name.extend_from_slice(if i < split {
                    b"\x04r123\x04test"
                } else {
                    b"\x04host\x04test"
                });
                let mut q = query(1);
                q.splice(12..14, name.iter().copied());
                assert_eq!(wire::match_domain_suffix(&q, rules).is_some(), i < split);
                let mut answer = response(1, 60);
                answer.splice(12..14, name);
                let meta = cache.query_meta(&q).unwrap().into_owned();
                cache.store(&meta, &answer, i < split);
                if i < split {
                    rows.push((meta, answer));
                }
            }
            let mut samples = [0u128; 51];
            for time in &mut samples {
                let start = Instant::now();
                if scoped {
                    black_box(&cache).evict(rules);
                } else {
                    black_box(&cache).invalidate();
                }
                *time = start.elapsed().as_nanos();
                assert_eq!(
                    cache.entries.as_ref().unwrap().lock().unwrap().lru.len(),
                    N - split
                );
                for (meta, answer) in &rows {
                    cache.store(meta, answer, true);
                }
            }
            samples.sort_unstable();
            println!(
                "invalidate scoped={scoped} entries={N} rules={} split={split} median={} ns p95={} ns",
                rules.len(),
                samples[25],
                samples[48]
            );
        }
    }

    #[test]
    #[ignore = "manual lookup benchmark including query parsing and output reuse"]
    fn benchmark_cache_lookup() {
        use std::hint::black_box;
        let cache = Cache::new(true, 4096);
        let mut output = Vec::with_capacity(4096);
        for labels in [vec![5, 7], vec![63, 63, 63, 61]] {
            let mut q = query(1);
            let mut name = Vec::new();
            for len in labels {
                name.push(len);
                name.resize(name.len() + usize::from(len), b'A');
            }
            q.splice(12..14, name);
            let mut reply = response(1, 120);
            reply.splice(12..15, q[12..q.len() - 4].iter().copied());
            cache.insert(&cache.query_meta(&q).unwrap(), &reply);
            let mut samples = [0.0; 7];
            for sample in &mut samples {
                let start = std::time::Instant::now();
                for _ in 0..250_000 {
                    let meta = cache.query_meta(black_box(&q)).unwrap();
                    assert!(cache.get_into(&meta, [0, 2], true, &mut output));
                    black_box(&output);
                }
                *sample = start.elapsed().as_nanos() as f64 / 250_000.0;
            }
            samples.sort_by(f64::total_cmp);
            println!("parse + hit bytes={} median={:.1} ns", q.len(), samples[3]);
        }
    }

    /// Run with `cargo test --release benchmark_cache_hits -- --ignored --nocapture`.
    #[test]
    #[ignore = "manual cache hot-path benchmark"]
    fn benchmark_cache_hits() {
        use std::hint::black_box;

        const ITERATIONS: usize = 100_000;
        const SAMPLES: usize = 7;
        println!(
            "cache entry metadata: {} bytes",
            std::mem::size_of::<Entry>()
        );
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        for records in [1, 32] {
            for age in [0, 20] {
                let mut samples = [0.0; SAMPLES];
                for sample in &mut samples {
                    let cache = Cache::new(true, 1);
                    cache.insert(&meta, &response_with_records(1, 120, records));
                    cache
                        .entries
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .lru
                        .get_mut(meta.key())
                        .unwrap()
                        .aged_at = ttl_now() - Duration::from_secs(age);
                    let start = std::time::Instant::now();
                    for _ in 0..ITERATIONS {
                        black_box(
                            cache
                                .get(black_box(&meta), black_box([0xab, 0xcd]))
                                .unwrap(),
                        );
                    }
                    let elapsed = start.elapsed();
                    assert!(
                        elapsed < Duration::from_secs(1),
                        "sample crossed a TTL tick"
                    );
                    *sample = elapsed.as_nanos() as f64 / ITERATIONS as f64;
                }
                samples.sort_by(f64::total_cmp);
                println!(
                    "records={records} age={age}s median={:.1} ns/hit min={:.1} max={:.1}",
                    samples[SAMPLES / 2],
                    samples[0],
                    samples[SAMPLES - 1]
                );
            }
        }
    }
    #[test]
    fn oversized_answers_are_not_cached() {
        let cache = Cache::new(true, 2);
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        cache.insert(&meta, &response_with_records(1, 60, 300));
        assert!(cache.get(&meta, [0, 1]).is_none());
    }
}
