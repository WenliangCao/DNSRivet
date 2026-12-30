use crate::ttl_now;
use crate::wire::{self, OwnedQueryMeta, QueryKey, QueryMeta, SuffixTable};
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

const NONE: u32 = u32::MAX;
/// TTL stamped onto serve-stale outage replies, aligned with the 5s system
/// fallback cap so macOS mDNSResponder never retains stale answers past recovery.
pub const STALE_REPLY_TTL: u32 = 5;

#[inline]
fn copy_cached_reply(
    entry: &Entry,
    meta: QueryKey<'_>,
    tcp: bool,
    stale_ttl: Option<u32>,
    response: &mut Vec<u8>,
) {
    response.clear();
    let wire = entry.wire();
    if !tcp && wire.len() > meta.udp_size {
        // Store accepts a single uncompressed question and normalizes
        // empty OPTs to the key's DO bit. The whole question and minimal
        // OPT always fit (12 + 255 + 4 + 11 <= 512). No RR scan needed.
        response.extend_from_slice(&wire[..12 + meta.qname().len() + 4]);
        response[2] |= 0x02;
        response[6..12].fill(0);
        if meta.edns() {
            response[11] = 1;
            let control = if meta.do_bit() { 0x8000 } else { 0 };
            response.extend_from_slice(&wire::minimal_opt(control));
        }
    } else {
        response.extend_from_slice(wire);
        if let Some(ttl) = stale_ttl {
            wire::set_ttl_offsets(response, entry.ttl_offsets_bytes(), ttl);
        }
    }
}

struct Entry {
    /// Wire response `[..resp_len]` followed by native-endian `u16` RR TTL
    /// offsets `[resp_len..]` for O(R) aging without DNS wire re-parsing.
    slab: Box<[u8]>,
    /// TTLs in response and ttl are relative to this whole-second boundary.
    aged_at: Duration,
    ttl: u32,
    resp_len: u16,
    route_dependent: bool,
    positive: bool,
}

impl Entry {
    #[inline]
    fn wire(&self) -> &[u8] {
        &self.slab[..usize::from(self.resp_len)]
    }

    #[inline]
    fn ttl_offsets_bytes(&self) -> &[u8] {
        &self.slab[usize::from(self.resp_len)..]
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tag: u32,
    slot: u32,
}

impl Bucket {
    const EMPTY: Self = Self { tag: 0, slot: NONE };
}

enum NodeSlot {
    Occupied {
        key: Arc<[u8]>,
        hash: u64,
        entry: Entry,
        prev: u32,
        next: u32,
    },
    Vacant {
        next_free: u32,
    },
}

/// Safe, contiguous arena-backed LRU cache with SipHash (`RandomState`) open
/// addressing and backward-shift deletion (no tombstones; LRU links live in
/// the contiguous `nodes` vec, while each entry owns an `Arc<[u8]>` key and a
/// boxed response slab).
struct ArenaLru {
    nodes: Vec<NodeSlot>,
    table: Vec<Bucket>,
    capacity: usize,
    len: usize,
    head: u32,
    tail: u32,
    free_head: u32,
    hasher: RandomState,
}

impl ArenaLru {
    fn new(capacity: usize) -> Self {
        Self::with_hasher(capacity, RandomState::new())
    }

    fn with_hasher(capacity: usize, hasher: RandomState) -> Self {
        Self {
            nodes: Vec::new(),
            table: Vec::new(),
            capacity: capacity.max(1),
            len: 0,
            head: NONE,
            tail: NONE,
            free_head: NONE,
            hasher,
        }
    }

    #[inline]
    fn hash_key(&self, key: &[u8]) -> u64 {
        let mut h = self.hasher.build_hasher();
        h.write(key);
        h.finish()
    }

    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) -> usize {
        let removed = self.len;
        self.nodes.clear();
        self.table.clear();
        self.len = 0;
        self.head = NONE;
        self.tail = NONE;
        self.free_head = NONE;
        removed
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn node_hash(&self, slot: u32) -> u64 {
        match &self.nodes[slot as usize] {
            NodeSlot::Occupied { hash, .. } => *hash,
            NodeSlot::Vacant { .. } => unreachable!("bucket points to vacant slot"),
        }
    }

    #[inline]
    fn find_bucket(&self, key: &[u8], hash: u64) -> Option<(usize, u32)> {
        if self.table.is_empty() {
            return None;
        }
        let mask = self.table.len() - 1;
        let tag = (hash >> 32) as u32;
        let mut pos = (hash as usize) & mask;
        loop {
            let b = self.table[pos];
            if b.slot == NONE {
                return None;
            }
            if b.tag == tag
                && let NodeSlot::Occupied { key: k, .. } = &self.nodes[b.slot as usize]
                && &**k == key
            {
                return Some((pos, b.slot));
            }
            pos = (pos + 1) & mask;
        }
    }

    #[inline]
    fn find_slot_bucket(&self, slot: u32, hash: u64) -> usize {
        let mask = self.table.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let b = self.table[pos];
            if b.slot == slot {
                return pos;
            }
            debug_assert!(b.slot != NONE, "occupied slot missing from hash table");
            pos = (pos + 1) & mask;
        }
    }

    #[inline]
    fn insert_bucket(&mut self, hash: u64, slot: u32) {
        let mask = self.table.len() - 1;
        let tag = (hash >> 32) as u32;
        let mut pos = (hash as usize) & mask;
        while self.table[pos].slot != NONE {
            pos = (pos + 1) & mask;
        }
        self.table[pos] = Bucket { tag, slot };
    }

    #[inline]
    fn remove_bucket(&mut self, mut hole: usize) {
        let mask = self.table.len() - 1;
        let mut cur = (hole + 1) & mask;
        loop {
            let b = self.table[cur];
            if b.slot == NONE {
                self.table[hole] = Bucket::EMPTY;
                return;
            }
            let ideal = (self.node_hash(b.slot) as usize) & mask;
            if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {
                self.table[hole] = b;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }

    fn grow_table(&mut self) {
        let next_size = (self.table.len() * 2).max(16);
        self.table = vec![Bucket::EMPTY; next_size];
        let mut cur = self.head;
        while cur != NONE {
            let (hash, next) = match &self.nodes[cur as usize] {
                NodeSlot::Occupied { hash, next, .. } => (*hash, *next),
                NodeSlot::Vacant { .. } => unreachable!("list points to vacant slot"),
            };
            self.insert_bucket(hash, cur);
            cur = next;
        }
    }

    #[inline]
    fn detach(&mut self, idx: u32) {
        let (prev, next) = match &mut self.nodes[idx as usize] {
            NodeSlot::Occupied { prev, next, .. } => {
                let p = *prev;
                let n = *next;
                *prev = NONE;
                *next = NONE;
                (p, n)
            }
            NodeSlot::Vacant { .. } => unreachable!("detach vacant slot"),
        };
        if prev != NONE {
            if let NodeSlot::Occupied { next: pn, .. } = &mut self.nodes[prev as usize] {
                *pn = next;
            }
        } else {
            self.head = next;
        }
        if next != NONE {
            if let NodeSlot::Occupied { prev: np, .. } = &mut self.nodes[next as usize] {
                *np = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    #[inline]
    fn attach_front(&mut self, idx: u32) {
        let old_head = self.head;
        if let NodeSlot::Occupied { prev, next, .. } = &mut self.nodes[idx as usize] {
            *prev = NONE;
            *next = old_head;
        }
        if old_head != NONE {
            if let NodeSlot::Occupied { prev, .. } = &mut self.nodes[old_head as usize] {
                *prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    #[inline]
    fn move_to_front(&mut self, idx: u32) {
        if idx == self.head {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    #[inline]
    fn remove_at(&mut self, bucket_pos: usize, slot: u32) {
        self.remove_bucket(bucket_pos);
        self.detach(slot);
        self.nodes[slot as usize] = NodeSlot::Vacant {
            next_free: self.free_head,
        };
        self.free_head = slot;
        self.len -= 1;
    }

    #[cfg(test)]
    #[inline]
    fn contains(&self, key: &[u8]) -> bool {
        let hash = self.hash_key(key);
        self.find_bucket(key, hash).is_some()
    }

    #[inline]
    fn peek(&self, key: &[u8]) -> Option<&Entry> {
        let hash = self.hash_key(key);
        let (_, slot) = self.find_bucket(key, hash)?;
        match &self.nodes[slot as usize] {
            NodeSlot::Occupied { entry, .. } => Some(entry),
            NodeSlot::Vacant { .. } => None,
        }
    }

    #[cfg(test)]
    fn get(&mut self, key: &[u8]) -> Option<&Entry> {
        let hash = self.hash_key(key);
        let (_, slot) = self.find_bucket(key, hash)?;
        self.move_to_front(slot);
        match &self.nodes[slot as usize] {
            NodeSlot::Occupied { entry, .. } => Some(entry),
            NodeSlot::Vacant { .. } => None,
        }
    }

    #[cfg(test)]
    fn get_mut(&mut self, key: &[u8]) -> Option<&mut Entry> {
        let hash = self.hash_key(key);
        let (_, slot) = self.find_bucket(key, hash)?;
        self.move_to_front(slot);
        match &mut self.nodes[slot as usize] {
            NodeSlot::Occupied { entry, .. } => Some(entry),
            NodeSlot::Vacant { .. } => None,
        }
    }

    #[inline]
    fn entry_mut(&mut self, slot: u32) -> &mut Entry {
        match &mut self.nodes[slot as usize] {
            NodeSlot::Occupied { entry, .. } => entry,
            NodeSlot::Vacant { .. } => unreachable!("occupied slot expected"),
        }
    }

    fn put(&mut self, key: Arc<[u8]>, entry: Entry) {
        let hash = self.hash_key(&key);
        if let Some((_, slot)) = self.find_bucket(&key, hash) {
            if let NodeSlot::Occupied { entry: e, .. } = &mut self.nodes[slot as usize] {
                *e = entry;
            }
            self.move_to_front(slot);
            return;
        }
        if self.len == self.capacity {
            let victim = self.tail;
            let victim_hash = self.node_hash(victim);
            let victim_pos = self.find_slot_bucket(victim, victim_hash);
            self.remove_bucket(victim_pos);
            self.detach(victim);
            self.nodes[victim as usize] = NodeSlot::Occupied {
                key,
                hash,
                entry,
                prev: NONE,
                next: NONE,
            };
            self.attach_front(victim);
            self.insert_bucket(hash, victim);
            return;
        }
        if (self.len + 1) * 2 > self.table.len() {
            self.grow_table();
        }
        let slot = if self.free_head != NONE {
            let reused = self.free_head;
            if let NodeSlot::Vacant { next_free } = self.nodes[reused as usize] {
                self.free_head = next_free;
            }
            self.nodes[reused as usize] = NodeSlot::Occupied {
                key,
                hash,
                entry,
                prev: NONE,
                next: NONE,
            };
            reused
        } else {
            let idx = self.nodes.len() as u32;
            self.nodes.push(NodeSlot::Occupied {
                key,
                hash,
                entry,
                prev: NONE,
                next: NONE,
            });
            idx
        };
        self.attach_front(slot);
        self.insert_bucket(hash, slot);
        self.len += 1;
    }

    fn retain(&mut self, mut keep: impl FnMut(&[u8], &Entry) -> bool) {
        let mut cur = self.head;
        while cur != NONE {
            let (should_keep, hash, next) = match &self.nodes[cur as usize] {
                NodeSlot::Occupied {
                    key,
                    hash,
                    entry,
                    next,
                    ..
                } => (keep(key, entry), *hash, *next),
                NodeSlot::Vacant { .. } => unreachable!("list points to vacant slot"),
            };
            if !should_keep {
                let bpos = self.find_slot_bucket(cur, hash);
                self.remove_at(bpos, cur);
            }
            cur = next;
        }
    }

    #[cfg(test)]
    fn iter(&self) -> ArenaLruIter<'_> {
        ArenaLruIter {
            lru: self,
            cur: self.head,
        }
    }
}

#[cfg(test)]
struct ArenaLruIter<'a> {
    lru: &'a ArenaLru,
    cur: u32,
}

#[cfg(test)]
impl<'a> Iterator for ArenaLruIter<'a> {
    type Item = (&'a [u8], &'a Entry);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == NONE {
            return None;
        }
        match &self.lru.nodes[self.cur as usize] {
            NodeSlot::Occupied {
                key, entry, next, ..
            } => {
                self.cur = *next;
                Some((key, entry))
            }
            NodeSlot::Vacant { .. } => unreachable!("list points to vacant slot"),
        }
    }
}

struct Entries {
    lru: ArenaLru,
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
    pub stale_ttl: u32,
    // Cache mutations retire in-flight fill eligibility without affecting replies.
    generation: AtomicU64,
    // Route changes still cancel split queries selected on the old route.
    route_generation: AtomicU64,
    entries: Option<Mutex<Entries>>,
}

impl Cache {
    pub fn new(enabled: bool, capacity: usize) -> Self {
        let entries = enabled.then(|| {
            Mutex::new(Entries {
                lru: ArenaLru::new(capacity),
                may_depend_on_route: false,
            })
        });
        Self {
            pending: Pending::default(),
            entries,
            split_negative_ttl: None,
            stale_ttl: 0,
            generation: AtomicU64::new(0),
            route_generation: AtomicU64::new(0),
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

    pub fn route_generation(&self) -> u64 {
        self.route_generation.load(Ordering::Relaxed)
    }

    pub fn clear(&self) -> usize {
        self.generation.fetch_add(1, Ordering::Relaxed);
        let Some(entries) = &self.entries else {
            return 0;
        };
        let mut entries = entries.lock().unwrap();
        entries.may_depend_on_route = false;
        entries.lru.clear()
    }

    pub fn len_and_capacity(&self) -> (usize, usize) {
        let Some(entries) = &self.entries else {
            return (0, 0);
        };
        let entries = entries.lock().unwrap();
        (entries.lru.len(), entries.lru.capacity)
    }

    /// On a detected network change retire route-dependent entries, cached
    /// failures, and any expired serve-stale entries. Leave fresh unrelated
    /// default-route positive and RFC 2308 answers in place.
    pub fn invalidate(&self) {
        self.invalidate_at(ttl_now());
    }

    fn invalidate_at(&self, now: Duration) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        self.route_generation.fetch_add(1, Ordering::Relaxed);
        if let Some(entries) = &self.entries {
            let mut entries = entries.lock().unwrap();
            let check_route = std::mem::take(&mut entries.may_depend_on_route);
            if check_route || self.stale_ttl > 0 {
                entries.lru.retain(|_, entry| {
                    !entry.route_dependent
                        && now.saturating_sub(entry.aged_at).as_secs() < u64::from(entry.ttl)
                });
            }
        }
    }

    /// Scoped requests track their effective route separately. Evict affected
    /// entries without retiring unrelated in-flight split queries.
    pub fn evict(&self, rules: &[impl AsRef<str>]) {
        if rules.is_empty() {
            return;
        }
        let Some(entries) = &self.entries else {
            return;
        };
        let table = SuffixTable::new(rules);
        if table.is_empty() {
            return;
        }
        entries
            .lock()
            .unwrap()
            .lru
            .retain(|key, _| table.match_key(key).is_none());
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
        let hash = entries.lru.hash_key(meta.key());
        let Some((bpos, slot)) = entries.lru.find_bucket(meta.key(), hash) else {
            return false;
        };
        let entry = entries.lru.entry_mut(slot);
        let elapsed = now().saturating_sub(entry.aged_at).as_secs();
        if elapsed >= u64::from(entry.ttl) {
            let keep_stale = self.stale_ttl > 0
                && entry.positive
                && !entry.route_dependent
                && elapsed < u64::from(entry.ttl) + u64::from(self.stale_ttl);
            if !keep_stale {
                entries.lru.remove_at(bpos, slot);
            }
            return false;
        }
        // Age the canonical entry once per whole second, not every client copy.
        // Preserve the fractional second; resetting to now would extend TTLs.
        if elapsed > 0 {
            let resp_len = usize::from(entry.resp_len);
            wire::age_ttl_offsets(&mut entry.slab, resp_len, elapsed);
            entry.ttl -= elapsed as u32; // elapsed < ttl above
            entry.aged_at += Duration::from_secs(elapsed);
        }
        copy_cached_reply(entry, meta, tcp, None, response);
        entries.lru.move_to_front(slot);
        drop(entries);
        response[..2].copy_from_slice(&request_id);
        true
    }

    /// Outage-only serve-stale lookup for default-route positive answers within
    /// `stale_ttl` seconds of expiry. Stamps all non-OPT RR TTLs to
    /// [`STALE_REPLY_TTL`] (5s) and never promotes the entry in LRU.
    pub fn get_stale_into<'a>(
        &self,
        meta: impl Into<QueryKey<'a>>,
        request_id: [u8; 2],
        tcp: bool,
        response: &mut Vec<u8>,
    ) -> bool {
        self.get_stale_into_at(meta.into(), request_id, tcp, response, ttl_now)
    }

    fn get_stale_into_at<'a>(
        &self,
        meta: QueryKey<'a>,
        request_id: [u8; 2],
        tcp: bool,
        response: &mut Vec<u8>,
        now: impl FnOnce() -> Duration,
    ) -> bool {
        if self.stale_ttl == 0 {
            return false;
        }
        let Some(entries) = &self.entries else {
            return false;
        };
        let mut entries = entries.lock().unwrap();
        let hash = entries.lru.hash_key(meta.key());
        let Some((bpos, slot)) = entries.lru.find_bucket(meta.key(), hash) else {
            return false;
        };
        let entry = entries.lru.entry_mut(slot);
        if !entry.positive || entry.route_dependent {
            return false;
        }
        let elapsed = now().saturating_sub(entry.aged_at).as_secs();
        if elapsed < u64::from(entry.ttl) {
            return false;
        }
        let stale_limit = u64::from(entry.ttl) + u64::from(self.stale_ttl);
        if elapsed >= stale_limit {
            entries.lru.remove_at(bpos, slot);
            return false;
        }
        copy_cached_reply(entry, meta, tcp, Some(STALE_REPLY_TTL), response);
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
        self.store_key_at(meta, owned_key, response, split, ttl_now());
    }

    fn store_key_at(
        &self,
        meta: QueryKey<'_>,
        owned_key: Arc<[u8]>,
        response: &[u8],
        split: bool,
        now: Duration,
    ) {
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
        let ttl_offsets = policy.ttl_offsets.as_slice();
        let mut stored = Vec::with_capacity(response.len() + ttl_offsets.len() * 2);
        stored.extend_from_slice(response);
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
        for &offset in ttl_offsets {
            stored.extend_from_slice(&offset.to_ne_bytes());
        }
        let slab: Box<[u8]> = stored.into_boxed_slice();
        let mut entries = entries.lock().unwrap();
        // A concurrent miss may already have succeeded. A late failure must
        // neither replace a fresh entry nor refresh another fresh failure's
        // deadline, but it may overwrite an expired stale entry.
        let failure = slab[3] & 15 == 2;
        if failure
            && entries.lru.peek(meta.key()).is_some_and(|existing| {
                now.saturating_sub(existing.aged_at).as_secs() < u64::from(existing.ttl)
            })
        {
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
                positive: policy.positive,
                slab,
                aged_at: now,
                ttl,
                resp_len: response.len() as u16,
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
    fn flush_retires_cache_fills_without_invalidating_the_selected_route() {
        let cache = Cache::new(false, 2);
        let cache_generation = cache.generation();
        let route_generation = cache.route_generation();

        assert_eq!(cache.clear(), 0);
        assert_eq!(cache.generation(), cache_generation + 1);
        assert_eq!(cache.route_generation(), route_generation);

        cache.invalidate();
        assert_eq!(cache.generation(), cache_generation + 2);
        assert_eq!(cache.route_generation(), route_generation + 1);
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
    fn addresses_require_both_the_declared_and_actual_width() {
        for (kind, width) in [(1u16, 4), (28, 16)] {
            let mut q = query(1);
            q[15..17].copy_from_slice(&kind.to_be_bytes());
            let meta = wire::parse_query_meta(&q).unwrap();
            for declared in (0u16..=17).chain([255, 4096, u16::MAX]) {
                for actual in 0..=17 {
                    let mut answer = response(1, 300);
                    answer[15..17].copy_from_slice(&kind.to_be_bytes());
                    answer[q.len() + 2..q.len() + 4].copy_from_slice(&kind.to_be_bytes());
                    answer[q.len() + 10..q.len() + 12].copy_from_slice(&declared.to_be_bytes());
                    answer.resize(q.len() + 12 + actual, 0);
                    let cache = Cache::new(true, 2);
                    cache.insert(&meta, &answer);
                    assert_eq!(
                        cache.get(&meta, [0, 2]).is_some(),
                        actual == width && usize::from(declared) == width,
                        "kind={kind}, declared={declared}, actual={actual}"
                    );
                    if kind == 28 && actual == 15 && declared == 15 {
                        // Original #49 also echoed an A question for the AAAA key.
                        answer[15..17].copy_from_slice(&1u16.to_be_bytes());
                        cache.insert(&meta, &answer);
                        assert!(cache.get(&meta, [0, 2]).is_none());
                    }
                }
            }
        }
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
                            let fail = entry.wire()[3] & 15 == 2;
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
            assert_eq!(&entry.wire()[..2], &[0, 0]);
            assert_eq!(&entry.wire()[2..], &again[2..]);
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
    fn verify_arena_lru() {
        // Exhaustively verify ArenaLru against an independent MRU-ordered Vec
        // model across capacities 1..=4, key updates, gets, pops, evictions,
        // retains, and forced hash-bucket collisions with wrap-around deletions.
        fn make_entry(val: u32) -> Entry {
            Entry {
                slab: Box::from([0u8, 0, 0x81, 0x80]),
                aged_at: Duration::ZERO,
                ttl: val,
                resp_len: 4,
                route_dependent: val & 1 == 1,
                positive: true,
            }
        }

        fn check_invariants(lru: &ArenaLru, model: &[(Vec<u8>, u32)]) {
            assert_eq!(lru.len(), model.len());
            assert!(lru.len() <= lru.capacity);
            // Forward MRU -> LRU walk matches model exactly.
            let mut forward = Vec::new();
            let mut cur = lru.head;
            let mut prev_expected = NONE;
            while cur != NONE {
                match &lru.nodes[cur as usize] {
                    NodeSlot::Occupied {
                        key,
                        entry,
                        prev,
                        next,
                        ..
                    } => {
                        assert_eq!(*prev, prev_expected);
                        forward.push((key.to_vec(), entry.ttl));
                        prev_expected = cur;
                        cur = *next;
                    }
                    NodeSlot::Vacant { .. } => panic!("forward walk reached vacant node"),
                }
            }
            assert_eq!(prev_expected, lru.tail);
            assert_eq!(forward, model);

            // Reverse LRU -> MRU walk matches reverse model exactly.
            let mut reverse = Vec::new();
            let mut cur = lru.tail;
            let mut next_expected = NONE;
            while cur != NONE {
                match &lru.nodes[cur as usize] {
                    NodeSlot::Occupied {
                        key,
                        entry,
                        prev,
                        next,
                        ..
                    } => {
                        assert_eq!(*next, next_expected);
                        reverse.push((key.to_vec(), entry.ttl));
                        next_expected = cur;
                        cur = *prev;
                    }
                    NodeSlot::Vacant { .. } => panic!("reverse walk reached vacant node"),
                }
            }
            assert_eq!(next_expected, lru.head);
            reverse.reverse();
            assert_eq!(reverse, model);

            // Freelist + live nodes partition `lru.nodes` with zero leaks.
            let mut free_count = 0usize;
            let mut f = lru.free_head;
            while f != NONE {
                free_count += 1;
                assert!(free_count <= lru.nodes.len());
                match lru.nodes[f as usize] {
                    NodeSlot::Vacant { next_free } => f = next_free,
                    NodeSlot::Occupied { .. } => panic!("freelist reached occupied node"),
                }
            }
            assert_eq!(free_count + lru.len(), lru.nodes.len());

            // Hash table contains every live slot once and resolves every key.
            let non_empty = lru.table.iter().filter(|b| b.slot != NONE).count();
            assert_eq!(non_empty, lru.len());
            for (k, v) in model {
                assert!(lru.contains(k));
                assert_eq!(lru.peek(k).map(|e| e.ttl), Some(*v));
            }
        }

        // 1. Exhaustive short operation sequences on capacities 1..=3.
        let keys: [Arc<[u8]>; 4] = [
            Arc::from(b"k0".as_slice()),
            Arc::from(b"k1".as_slice()),
            Arc::from(b"k2".as_slice()),
            Arc::from(b"k3".as_slice()),
        ];
        // Actions: 0..4 put(k), 4..8 get(k), 8..12 remove(k), 12 retain even, 13 retain none.
        let ops = [0usize, 1, 2, 3, 4, 5, 8, 9, 12];
        let mut traces = 0usize;
        for cap in 1..=3usize {
            for a in ops {
                for b in ops {
                    for c in ops {
                        let mut lru = ArenaLru::new(cap);
                        let mut model: Vec<(Vec<u8>, u32)> = Vec::new();
                        for (step, op) in [a, b, c].into_iter().enumerate() {
                            let val = (step as u32) + 1;
                            if op < 4 {
                                let k = &keys[op];
                                lru.put(Arc::clone(k), make_entry(val));
                                model.retain(|(mk, _)| mk.as_slice() != &**k);
                                model.insert(0, (k.to_vec(), val));
                                if model.len() > cap {
                                    model.pop();
                                }
                            } else if op < 8 {
                                let k = &keys[op - 4];
                                let got = lru.get_mut(k).map(|e| e.ttl);
                                let pos = model.iter().position(|(mk, _)| mk.as_slice() == &**k);
                                let expected = pos.map(|i| {
                                    let item = model.remove(i);
                                    model.insert(0, item.clone());
                                    item.1
                                });
                                assert_eq!(got, expected);
                            } else if op < 12 {
                                let k = &keys[op - 8];
                                let h = lru.hash_key(k);
                                if let Some((bpos, slot)) = lru.find_bucket(k, h) {
                                    lru.remove_at(bpos, slot);
                                }
                                model.retain(|(mk, _)| mk.as_slice() != &**k);
                            } else {
                                lru.retain(|_, e| !e.route_dependent);
                                model.retain(|(_, v)| v & 1 == 0);
                            }
                            check_invariants(&lru, &model);
                        }
                        traces += 1;
                    }
                }
            }
        }
        assert_eq!(traces, 3 * ops.len().pow(3));

        // 2. Forced wrap-around collision chains in a 16-bucket table:
        // insert keys whose low 4 hash bits land at 14, 15, 0, 1, then delete
        // every subset order to stress backward-shift wrap-around.
        let mut bucket_keys: [Vec<Arc<[u8]>>; 16] = std::array::from_fn(|_| Vec::new());
        let hasher = RandomState::new();
        for n in 0u32..4000 {
            let k: Arc<[u8]> = Arc::from(format!("wrap-{n}").into_bytes());
            let mut h = hasher.build_hasher();
            h.write(&k);
            let b = (h.finish() as usize) & 15;
            if bucket_keys[b].len() < 4 {
                bucket_keys[b].push(k);
            }
        }
        let cluster: Vec<Arc<[u8]>> = [14, 15, 0, 1]
            .into_iter()
            .flat_map(|b| bucket_keys[b].iter().take(2).cloned())
            .collect();
        assert_eq!(cluster.len(), 8);
        for delete_first in 0..cluster.len() {
            let mut lru = ArenaLru::with_hasher(8, hasher.clone());
            let mut model = Vec::new();
            for (i, k) in cluster.iter().enumerate() {
                lru.put(Arc::clone(k), make_entry(i as u32 + 1));
                model.insert(0, (k.to_vec(), i as u32 + 1));
                check_invariants(&lru, &model);
            }
            for step in 0..cluster.len() {
                let k = &cluster[(delete_first + step) % cluster.len()];
                let h = lru.hash_key(k);
                let (bpos, slot) = lru.find_bucket(k, h).expect("key must remain findable");
                lru.remove_at(bpos, slot);
                model.retain(|(mk, _)| mk.as_slice() != &**k);
                check_invariants(&lru, &model);
            }
            assert!(lru.is_empty());
        }
    }

    #[test]
    fn oversized_answers_are_not_cached() {
        let cache = Cache::new(true, 2);
        let meta = wire::parse_query_meta(&query(1)).unwrap();
        cache.insert(&meta, &response_with_records(1, 60, 300));
        assert!(cache.get(&meta, [0, 1]).is_none());
    }
    #[test]
    fn verify_serve_stale() {
        // Exhaustively verify serve-stale eligibility, 5s TTL stamping, grace
        // boundary, non-promotion, and route-change eviction across positive,
        // split-route, negative (NXDOMAIN), and SERVFAIL entries.
        let q = query(1);
        let meta = wire::parse_query_meta(&q).unwrap().into_owned();
        let positive_wire = response(1, 60);
        let servfail_wire = wire::servfail_response(&q);
        let mut neg_wire = q.clone();
        neg_wire[2] = 0x81;
        neg_wire[3] = 0x83; // NXDOMAIN
        neg_wire[8..10].copy_from_slice(&1u16.to_be_bytes());
        // Minimal SOA RR with TTL 60 and MINIMUM 60.
        neg_wire.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
        neg_wire.extend_from_slice(&60u32.to_be_bytes());
        neg_wire.extend_from_slice(&22u16.to_be_bytes());
        neg_wire.extend_from_slice(&[0, 0]); // mname=., rname=.
        neg_wire.extend_from_slice(&[0; 16]); // serial/refresh/retry/expire
        neg_wire.extend_from_slice(&60u32.to_be_bytes()); // MINIMUM

        for (kind, wire, split, expect_stale) in [
            ("default-positive", &positive_wire, false, true),
            ("split-positive", &positive_wire, true, false),
            ("negative", &neg_wire, false, false),
            ("servfail", &servfail_wire, false, false),
        ] {
            let mut cache = Cache::new(true, 4);
            cache.stale_ttl = 300;
            cache.store(&meta, wire, split);
            let start = cache
                .entries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .lru
                .peek(meta.as_key().key())
                .unwrap()
                .aged_at;
            let mut out = Vec::new();
            assert!(
                !cache.get_stale_into_at(meta.as_key(), [0, 5], true, &mut out, || {
                    start + Duration::from_secs(59)
                }),
                "{kind}: fresh entries must not be returned as stale"
            );
            // Direct stale lookup on an untouched expired entry MUST enforce
            // eligibility itself (only default-route positive entries qualify).
            let got_direct = cache.get_stale_into_at(meta.as_key(), [0, 6], true, &mut out, || {
                start + Duration::from_secs(60)
            });
            assert_eq!(
                got_direct, expect_stale,
                "{kind}: direct stale lookup eligibility mismatch"
            );
            // After fresh expiry (60s), normal lookup MUST miss.
            assert!(
                !cache.get_into_at(meta.as_key(), [0, 7], true, &mut out, || {
                    start + Duration::from_secs(60)
                }),
                "{kind}: expired entry must miss fresh lookup"
            );
            // Within grace window (60 + 299s), only default positive qualifies.
            let got = cache.get_stale_into_at(meta.as_key(), [0, 8], true, &mut out, || {
                start + Duration::from_secs(359)
            });
            assert_eq!(got, expect_stale, "{kind}: stale eligibility mismatch");
            if expect_stale {
                assert_eq!(&out[..2], &[0, 8]);
                let ttl_off = q.len() + 6;
                assert_eq!(
                    u32::from_be_bytes(out[ttl_off..ttl_off + 4].try_into().unwrap()),
                    STALE_REPLY_TTL
                );
                // Beyond ttl + stale_ttl (360s), stale entry MUST be evicted.
                assert!(
                    !cache.get_stale_into_at(meta.as_key(), [0, 9], true, &mut out, || {
                        start + Duration::from_secs(360)
                    })
                );
            }
            // Route change MUST purge expired stale entries immediately.
            let mut cache2 = Cache::new(true, 4);
            cache2.stale_ttl = 300;
            cache2.store(&meta, wire, split);
            let start2 = cache2
                .entries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .lru
                .peek(meta.as_key().key())
                .unwrap()
                .aged_at;
            cache2.invalidate_at(start2 + Duration::from_secs(60));
            assert!(
                !cache2.get_stale_into_at(meta.as_key(), [0, 10], true, &mut out, || {
                    start2 + Duration::from_secs(61)
                }),
                "{kind}: stale entry must not survive route change"
            );
        }

        // Two-route-change regression: an entry still fresh on route change #1
        // that expires untouched before route change #2 MUST be purged on #2.
        let mut cache3 = Cache::new(true, 4);
        cache3.stale_ttl = 300;
        let t0 = Duration::from_secs(100);
        cache3.store_key_at(meta.as_key(), meta.shared_key(), &positive_wire, false, t0);
        cache3.invalidate_at(t0 + Duration::from_secs(10));
        cache3.invalidate_at(t0 + Duration::from_secs(70));
        let mut out = Vec::new();
        assert!(
            !cache3.get_stale_into_at(meta.as_key(), [0, 11], true, &mut out, || {
                t0 + Duration::from_secs(71)
            }),
            "entry expiring between two route changes must not survive as stale"
        );

        // Fresh positive entry resists SERVFAIL overwrite, while an expired stale
        // entry is replaced by the 1s SERVFAIL failure cache.
        let mut cache4 = Cache::new(true, 4);
        cache4.stale_ttl = 300;
        cache4.store_key_at(meta.as_key(), meta.shared_key(), &positive_wire, false, t0);
        cache4.store_key_at(
            meta.as_key(),
            meta.shared_key(),
            &servfail_wire,
            false,
            t0 + Duration::from_secs(10),
        );
        assert!(
            cache4.get_into_at(meta.as_key(), [0, 12], true, &mut out, || {
                t0 + Duration::from_secs(10)
            })
        );
        assert_eq!(
            out[3] & 15,
            0,
            "fresh positive must not be replaced by SERVFAIL"
        );

        // After 61s the positive entry is stale; SERVFAIL now enters the 1s failure cache.
        cache4.store_key_at(
            meta.as_key(),
            meta.shared_key(),
            &servfail_wire,
            false,
            t0 + Duration::from_secs(61),
        );
        assert!(
            cache4.get_into_at(meta.as_key(), [0, 13], true, &mut out, || {
                t0 + Duration::from_secs(61)
            })
        );
        assert_eq!(
            out[3] & 15,
            2,
            "SERVFAIL must overwrite expired stale entry"
        );
    }
}
