//! Small DNS wire helpers used on the cache, routing, and encrypted transport
//! hot paths.
//!
//! Deliberately parses only the wire fields needed for cache safety, TTL
//! aging, UDP response truncation, suffix routing, and RFC 5452 / RFC 8484
//! validation without allocating a full DNS message tree.

#![cfg_attr(kani, feature(stmt_expr_attributes, proc_macro_hygiene))]

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_DNAME: u16 = 39;
const TYPE_OPT: u16 = 41;
const TYPE_RRSIG: u16 = 46;
const TYPE_ANY: u16 = 255;
// Bound negative caching to ten minutes, even for long-lived zone SOAs.
pub const MAX_NEGATIVE_TTL: u32 = 600;

#[derive(Debug)]
enum KeyBytes {
    Small([u8; 64]),
    Large([u8; 255 + 4 + 1]),
}

/// A canonical, length-delimited wire name, QTYPE, QCLASS and flags. Keep
/// lookup storage on the stack. Convert to `OwnedQueryMeta` only on a miss.
#[derive(Debug)]
pub struct QueryMeta {
    bytes: KeyBytes,
    name_len: u8,
    pub udp_size: usize,
}

/// Compact heap-backed cache key retained by in-flight misses so a pending
/// task does not carry a 260-byte inline buffer across `.await` points.
#[derive(Debug, Clone)]
pub struct OwnedQueryMeta {
    key: std::sync::Arc<[u8]>,
    name_len: u8,
    pub udp_size: u16,
}

/// Borrowed view over either a stack `QueryMeta` or an `OwnedQueryMeta`.
#[derive(Clone, Copy, Debug)]
pub struct QueryKey<'a> {
    key: &'a [u8],
    name_len: u8,
    pub udp_size: usize,
}

impl QueryMeta {
    pub fn as_key(&self) -> QueryKey<'_> {
        QueryKey {
            key: self.key(),
            name_len: self.name_len,
            udp_size: self.udp_size,
        }
    }

    pub fn into_owned(self) -> OwnedQueryMeta {
        OwnedQueryMeta {
            key: std::sync::Arc::from(self.key()),
            name_len: self.name_len,
            udp_size: self.udp_size as u16,
        }
    }

    #[inline]
    pub fn key(&self) -> &[u8] {
        let slice = match &self.bytes {
            KeyBytes::Small(buf) => &buf[..],
            KeyBytes::Large(buf) => &buf[..],
        };
        &slice[..self.name_len as usize + 5]
    }

    #[inline]
    pub fn qname(&self) -> &[u8] {
        &self.key()[..self.name_len as usize]
    }

    #[cfg(test)]
    pub fn qtype(&self) -> u16 {
        let key = self.key();
        let n = self.name_len as usize;
        u16::from_be_bytes([key[n], key[n + 1]])
    }
}

impl OwnedQueryMeta {
    pub fn as_key(&self) -> QueryKey<'_> {
        QueryKey {
            key: &self.key,
            name_len: self.name_len,
            udp_size: usize::from(self.udp_size),
        }
    }

    pub fn shared_key(&self) -> std::sync::Arc<[u8]> {
        std::sync::Arc::clone(&self.key)
    }
}

impl<'a> From<&'a QueryMeta> for QueryKey<'a> {
    fn from(meta: &'a QueryMeta) -> Self {
        meta.as_key()
    }
}

impl<'a> From<&'a OwnedQueryMeta> for QueryKey<'a> {
    fn from(meta: &'a OwnedQueryMeta) -> Self {
        meta.as_key()
    }
}

impl<'a> QueryKey<'a> {
    pub fn key(self) -> &'a [u8] {
        self.key
    }

    pub fn qname(self) -> &'a [u8] {
        &self.key[..self.name_len as usize]
    }

    pub fn qtype(self) -> u16 {
        let n = self.name_len as usize;
        u16::from_be_bytes([self.key[n], self.key[n + 1]])
    }

    pub fn edns(self) -> bool {
        self.key[self.name_len as usize + 4] & 0x40 != 0
    }

    pub fn do_bit(self) -> bool {
        self.key[self.name_len as usize + 4] & 0x80 != 0
    }
}

/// Return the uncompressed QNAME, including the root. Length octets are
/// bounded independently of the enclosing packet, even for long TCP replies.
fn plain_name(message: &[u8]) -> Option<&[u8]> {
    let name = message.get(HEADER_LEN..)?;
    let mut i = 0;
    while i < 255 {
        match *name.get(i)? {
            0 => return Some(&name[..=i]),
            n @ 1..=63 => i += 1 + usize::from(n),
            _ => return None,
        }
    }
    None
}

/// Only conventional recursive queries can share replies. Never follow
/// compression pointers here, since the question is echoed in place on hits.
#[inline]
pub fn parse_query_meta(message: &[u8]) -> Option<QueryMeta> {
    if message.get(4..10)? != [0, 1, 0, 0, 0, 0] || message[2] != 1 || message[3] & 0xcf != 0 {
        return None;
    }
    let name = plain_name(message)?;
    let n = name.len();
    let end = HEADER_LEN + n + 4;
    let question = message.get(HEADER_LEN..end)?;
    let edns = parse_edns(message, end)?;
    if !edns.cacheable {
        return None;
    }
    let mut storage = if n + 5 <= 64 {
        KeyBytes::Small([0; 64])
    } else {
        KeyBytes::Large([0; 255 + 4 + 1])
    };
    let bytes = match &mut storage {
        KeyBytes::Small(buf) => &mut buf[..],
        KeyBytes::Large(buf) => &mut buf[..],
    };
    bytes[..n + 4].copy_from_slice(question);
    bytes[..n].make_ascii_lowercase();
    // Only ASCII letters fold. Label lengths are <= 63. QTYPE/QCLASS must
    // stay binary even when one of their octets looks like an ASCII letter.
    bytes[n + 4] =
        (message[3] & 0x30) | (u8::from(edns.present) << 6) | ((edns.control >> 8) as u8 & 0x80);
    Some(QueryMeta {
        bytes: storage,
        name_len: n as u8,
        udp_size: edns.udp_size,
    })
}

struct EdnsMeta {
    udp_size: usize,
    control: u32,
    present: bool,
    cacheable: bool,
}

fn parse_edns(message: &[u8], mut offset: usize) -> Option<EdnsMeta> {
    let mut meta = EdnsMeta {
        udp_size: 512,
        control: 0,
        present: false,
        cacheable: true,
    };
    #[cfg_attr(kani, kani::loop_invariant(offset <= message.len()))]
    for _ in 0..read_u16(message, 10)? {
        let owner = offset;
        let rr = parse_rr(message, offset)?;
        offset = rr.end;
        if rr.kind != TYPE_OPT {
            meta.cacheable = false;
            continue;
        }
        if meta.present {
            return None;
        }
        meta.present = true;
        meta.udp_size = usize::from(rr.class).clamp(512, 4096);
        meta.control = read_u32(message, rr.ttl_offset)?;
        meta.cacheable &= message[owner] == 0 && rr.rdlen == 0 && meta.control >> 16 == 0;
    }
    (offset == message.len()).then_some(meta)
}

/// A bounded local error with no records copied from an unsupported query.
pub fn error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut response = vec![0; HEADER_LEN];
    if query.len() >= HEADER_LEN {
        response[..2].copy_from_slice(&query[..2]);
        response[2] = (query[2] & 0x79) | 0x80;
        response[3] = 0x80 | rcode;
    }
    response
}

/// Build a SERVFAIL response echoing only a single valid question section.
/// Strips client EDNS options (such as 8-byte RFC 7873 cookies) and trailing records.
pub fn servfail_response(query: &[u8]) -> Vec<u8> {
    if read_u16(query, 4) == Some(1)
        && let Some(end) = questions_end(query)
    {
        let mut response = query[..end].to_vec();
        response[2] = (query[2] & 0x79) | 0x80;
        response[3] = 0x82;
        response[6..12].fill(0);
        return response;
    }
    error_response(query, 2)
}

/// Extract the client's advertised UDP payload size even when the query must
/// bypass the cache (for example because it carries EDNS COOKIE or padding).
pub fn udp_payload_size(message: &[u8]) -> usize {
    message_edns(message).map_or(512, |edns| edns.udp_size)
}

fn message_edns(message: &[u8]) -> Option<EdnsMeta> {
    let mut offset = questions_end(message)?;
    let answers = usize::from(read_u16(message, 6)?);
    let authorities = usize::from(read_u16(message, 8)?);
    for _ in 0..answers + authorities {
        offset = parse_rr(message, offset)?.end;
    }
    parse_edns(message, offset)
}

/// Decrease every resource-record TTL by the number of whole seconds elapsed.
/// OPT's TTL-shaped field contains EDNS flags and must never be modified.
pub fn adjust_ttls(message: &mut [u8], elapsed_secs: u64) -> bool {
    if message.len() < HEADER_LEN {
        return false;
    }
    let Some(mut offset) = questions_end(message) else {
        return false;
    };
    let count = match total_rr_count(message) {
        Some(count) => count,
        None => return false,
    };
    let elapsed = elapsed_secs.min(u64::from(u32::MAX)) as u32;

    for _ in 0..count {
        let Some(rr) = parse_rr(message, offset) else {
            return false;
        };
        if rr.kind != TYPE_OPT {
            message[rr.ttl_offset..rr.ttl_offset + 4]
                .copy_from_slice(&rr.ttl.saturating_sub(elapsed).to_be_bytes());
        }
        offset = rr.end;
    }
    offset == message.len()
}

/// Age prevalidated non-OPT RR TTL fields stored as native-endian `u16`
/// offsets immediately after `slab[..resp_len]` without re-parsing the wire.
#[inline]
pub fn age_ttl_offsets(slab: &mut [u8], resp_len: usize, elapsed_secs: u64) {
    let elapsed = elapsed_secs.min(u64::from(u32::MAX)) as u32;
    let (wire, offsets) = slab.split_at_mut(resp_len);
    for &pair in offsets.as_chunks::<2>().0 {
        let off = usize::from(u16::from_ne_bytes(pair));
        let ttl = u32::from_be_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
        wire[off..off + 4].copy_from_slice(&ttl.saturating_sub(elapsed).to_be_bytes());
    }
}

/// Stamp prevalidated non-OPT RR TTL fields in `wire` to `ttl` (used for
/// serve-stale replies without mutating the cached slab or re-parsing).
#[inline]
pub fn set_ttl_offsets(wire: &mut [u8], offsets: &[u8], ttl: u32) {
    let be = ttl.to_be_bytes();
    for &pair in offsets.as_chunks::<2>().0 {
        let off = usize::from(u16::from_ne_bytes(pair));
        if off + 4 <= wire.len() {
            wire[off..off + 4].copy_from_slice(&be);
        }
    }
}

/// Inline storage for up to 8 RR TTL offsets so normal positive answers need
/// no temporary heap allocation during `cache_policy`.
pub struct TtlOffsets {
    inline: [u16; 8],
    len: usize,
    overflow: Vec<u16>,
}

impl TtlOffsets {
    fn new() -> Self {
        Self {
            inline: [0; 8],
            len: 0,
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, offset: u16) {
        if self.overflow.is_empty() && self.len < self.inline.len() {
            self.inline[self.len] = offset;
            self.len += 1;
        } else {
            if self.overflow.is_empty() {
                self.overflow.reserve(self.len + 8);
                self.overflow.extend_from_slice(&self.inline[..self.len]);
            }
            self.overflow.push(offset);
            self.len += 1;
        }
    }

    pub fn as_slice(&self) -> &[u16] {
        if self.overflow.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.overflow
        }
    }
}

pub struct CachePolicy {
    pub ttl: u32,
    /// True only for positive NOERROR answers (eligible for serve-stale;
    /// excludes NXDOMAIN, NODATA, and SERVFAIL).
    pub positive: bool,
    // Keep offsets for cache normalization and the optional split TTL cap.
    // Normal positive responses need no heap allocation here.
    pub negative_soa_ttls: Vec<usize>,
    /// Only a single empty, root-owned EDNS(0) OPT can be rebuilt in place.
    pub opt_offset: Option<usize>,
    /// Prevalidated non-OPT RR TTL offsets within `message` (for O(R) aging).
    pub ttl_offsets: TtlOffsets,
}

#[cfg(test)]
pub fn cache_ttl(message: &[u8], query_type: u16) -> Option<u32> {
    cache_policy(message, query_type).map(|policy| policy.ttl)
}

/// Reuse only a complete SERVFAIL with a question and at most an empty OPT.
/// Never replay diagnostic options, signed messages or partial answers.
pub fn servfail_policy(message: &[u8]) -> Option<CachePolicy> {
    if message.len() < HEADER_LEN
        || message[2] & 0xfa != 0x80 // QR, standard QUERY, no TC
        || message[3] & 0x0f != 2
        || message[4..10] != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let offset = questions_end(message)?;
    let edns = parse_edns(message, offset)?;
    edns.cacheable.then_some(CachePolicy {
        ttl: 1, // RFC 9520 §3.2 minimum, independent of negative SOA TTLs.
        positive: false,
        negative_soa_ttls: Vec::new(),
        opt_offset: edns.present.then_some(offset),
        ttl_offsets: TtlOffsets::new(),
    })
}

/// Determine how long a final configured-upstream response is safe to cache.
///
/// The whole packet expires with its first ordinary record. Negative answers
/// also obey RFC 2308, including SOA.MINIMUM, and the local ten-minute limit.
pub fn cache_policy(message: &[u8], query_type: u16) -> Option<CachePolicy> {
    if message.get(3)? & 0x0f == 2 {
        return servfail_policy(message);
    }
    let records = response_ttls(message, query_type, message.len() <= 4096)?;
    // Admission only. A rejected reply still goes to the client, so the TTL
    // caps built on response_ttls must keep working for it.
    if !answers_question(message, query_type, records.negative.is_some())? {
        return None;
    }
    let limit = records
        .negative
        .map_or(86_400, |soa| soa.min(MAX_NEGATIVE_TTL));
    let ttl = records.packet_ttl.min(limit);
    (ttl > 0).then_some(CachePolicy {
        ttl,
        positive: records.negative.is_none(),
        negative_soa_ttls: records.soa_offsets,
        opt_offset: records.opt_offset,
        ttl_offsets: records.ttl_offsets,
    })
}

/// Whether every record supports storing this reply under its question: the
/// class and type fit, each owner has consistent data and is reachable from
/// QNAME, and a negative answer carries the SOA of a zone involved.
fn answers_question(message: &[u8], query_type: u16, negative: bool) -> Option<bool> {
    // DNSSEC records may share the owner of a CNAME: SIG, KEY and NXT
    // (RFC 2535), then RRSIG and NSEC (RFC 4034).
    const DNSSEC: [u16; 5] = [24, 25, 30, TYPE_RRSIG, 47];
    let answers = usize::from(read_u16(message, 6)?);
    let authorities = usize::from(read_u16(message, 8)?);
    let mut offset = questions_end(message)?;
    let query_class = read_u16(message, offset - 2)?;
    let qname = read_name(message, HEADER_LEN)?.0;
    let mut has_requested_answer = false;
    // The CNAME target of each answer owner, or None for other data.
    let mut targets = HashMap::new();
    let mut owners = HashSet::new();
    let mut dnames = HashSet::new();
    let mut zones = Vec::new();

    for index in 0..total_rr_count(message)? {
        let owner = read_name(message, offset)?.0;
        let rr = parse_rr(message, offset)?;
        offset = rr.end;
        if rr.kind == TYPE_OPT {
            continue; // Its class field holds the UDP payload size.
        }
        if rr.class != query_class {
            return Some(false);
        }
        if index >= answers {
            if index < answers + authorities && rr.kind == TYPE_SOA {
                zones.push(owner);
            }
            continue;
        }
        let requested = rr.kind == query_type || query_type == TYPE_ANY;
        has_requested_answer |= requested;
        if !requested && !matches!(rr.kind, TYPE_CNAME | TYPE_DNAME | TYPE_RRSIG) {
            return Some(false);
        }
        let target = if rr.kind == TYPE_CNAME {
            let (target, end) = read_name(message, rr.rdata_offset)?;
            if end != rr.end {
                return None;
            }
            Some(target)
        } else {
            None
        };
        // RFC 2181 §10.1: a CNAME owner has a single target and no other data.
        if !DNSSEC.contains(&rr.kind)
            && *targets
                .entry(owner.clone())
                .or_insert_with(|| target.clone())
                != target
        {
            return Some(false);
        }
        let signs_dname = rr.kind == TYPE_RRSIG
            && rr.rdlen >= 2
            && read_u16(message, rr.rdata_offset) == Some(TYPE_DNAME);
        if rr.kind == TYPE_DNAME || signs_dname {
            dnames.insert(owner);
        } else {
            owners.insert(owner);
        }
    }

    // Follow the aliases, which may be in any order. Each step consumes one,
    // so the walk is linear and ends on a loop.
    let mut name = qname.clone();
    loop {
        owners.remove(&name);
        if !dnames.is_empty() {
            // A DNAME redirects the names below its owner (RFC 6672).
            for ancestor in name_and_ancestors(&name) {
                dnames.remove(ancestor);
            }
        }
        match targets.remove(&name).flatten() {
            Some(target) => name = target,
            None => break,
        }
    }
    if !owners.is_empty() || !dnames.is_empty() {
        return Some(false);
    }
    if !negative {
        // An alias alone, without an SOA, does not answer the question.
        return Some(has_requested_answer);
    }
    // Aliases often cross zones. The SOA may be that of QNAME or that of the
    // name the chain ends at (RFC 2308 §2).
    Some(zones.iter().all(|zone| {
        name_and_ancestors(&qname)
            .chain(name_and_ancestors(&name))
            .any(|ancestor| ancestor == zone)
    }))
}

/// A canonical wire name followed by each of its parents, down to the root.
fn name_and_ancestors(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(name), |name| {
        let label = usize::from(name[0]);
        (label != 0).then(|| &name[1 + label..])
    })
}

struct ResponseTtls {
    // Packet expiry is independent of the first split reply's SOA cap.
    packet_ttl: u32,
    negative: Option<u32>,
    soa_offsets: Vec<usize>,
    opt_offset: Option<usize>,
    ttl_offsets: TtlOffsets,
}

/// Validate the complete message before exposing offsets for in-place edits.
fn response_ttls(message: &[u8], query_type: u16, collect_ttls: bool) -> Option<ResponseTtls> {
    if message.len() < HEADER_LEN || message[2] & 0x80 == 0 || message[2] & 0x02 != 0 {
        return None;
    }
    let rcode = message[3] & 0x0f;
    if !matches!(rcode, 0 | 3) {
        return None;
    }

    let answers = read_u16(message, 6)? as usize;
    let authorities = read_u16(message, 8)? as usize;
    let additionals = read_u16(message, 10)? as usize;
    let mut offset = questions_end(message)?;
    let mut packet_ttl = u32::MAX;
    let mut opt_offset = None;
    let mut soa_min: Option<u32> = None;
    let mut soa_offsets = Vec::new();
    let mut ttl_offsets = TtlOffsets::new();
    let mut has_requested_answer = false;

    for index in 0..answers + authorities + additionals {
        let rr = parse_rr(message, offset)?;
        match rr.kind {
            TYPE_A if rr.rdlen != 4 => return None,
            TYPE_AAAA if rr.rdlen != 16 => return None,
            _ => {}
        }
        if rr.kind == TYPE_OPT {
            if index < answers + authorities
                || opt_offset.is_some()
                || message[offset] != 0
                || read_u16(message, rr.ttl_offset)? != 0
            {
                return None;
            }
            opt_offset = Some(offset);
            // Options belong to this transaction. Still finish validation so
            // the first split reply can have its negative SOA TTL capped.
            if rr.rdlen != 0 {
                packet_ttl = 0;
            }
        } else {
            packet_ttl = packet_ttl.min(rr.ttl);
            if collect_ttls && let Ok(off) = u16::try_from(rr.ttl_offset) {
                ttl_offsets.push(off);
            }
        }
        // Additional SIG(0) or TSIG authenticates the message, including TTLs.
        if index >= answers + authorities && matches!(rr.kind, 24 | 250) {
            return None;
        }
        let in_answer = index < answers;
        let in_authority = index >= answers && index < answers + authorities;

        if in_answer {
            // No record has type ANY. Any ordinary record answers that query.
            has_requested_answer |= rr.kind == query_type || query_type == TYPE_ANY;
        }
        if in_authority && rr.kind == TYPE_SOA {
            let minimum = soa_minimum(message, &rr)?;
            soa_offsets.push(rr.ttl_offset);
            let negative = rr.ttl.min(minimum);
            soa_min = Some(soa_min.map_or(negative, |ttl| ttl.min(negative)));
        }
        offset = rr.end;
    }
    if offset != message.len() {
        return None;
    }
    if rcode == 3 && has_requested_answer {
        return None;
    }

    let negative = if rcode == 3 || (soa_min.is_some() && !has_requested_answer) {
        Some(soa_min?)
    } else {
        if answers == 0 {
            return None; // Empty responses and referrals have no answer to cache.
        }
        soa_offsets.clear();
        None
    };
    Some(ResponseTtls {
        packet_ttl,
        negative,
        soa_offsets,
        opt_offset,
        ttl_offsets,
    })
}

/// Cap the first split reply as well as future cache hits, preserving SOA.MINIMUM.
pub fn cap_negative_ttl(message: &mut [u8], cap: u32) {
    if read_u16(message, 4) != Some(1) || read_u16(message, 8) == Some(0) {
        return;
    }
    let Some(qtype) = skip_name(message, HEADER_LEN).and_then(|end| read_u16(message, end)) else {
        return;
    };
    if let Some(records) = response_ttls(message, qtype, false)
        && let Some(soa) = records.negative
    {
        let ttl = soa.min(cap).to_be_bytes();
        for offset in records.soa_offsets {
            message[offset..offset + 4].copy_from_slice(&ttl);
        }
    }
}

/// Cap every non-OPT RR header TTL in a validated response (positive or negative)
/// to `cap` seconds, preserving `SOA.MINIMUM` and leaving responses with
/// additional `SIG(0)` or `TSIG` records untouched.
pub fn cap_all_ttls(message: &mut [u8], cap: u32) {
    if read_u16(message, 4) != Some(1) {
        return;
    }
    let Some(qtype) = skip_name(message, HEADER_LEN).and_then(|end| read_u16(message, end)) else {
        return;
    };
    let Some(records) = response_ttls(message, qtype, true) else {
        return;
    };
    for &offset in records.ttl_offsets.as_slice() {
        let off = usize::from(offset);
        let ttl = u32::from_be_bytes(message[off..off + 4].try_into().unwrap());
        let normalized = if ttl & 0x8000_0000 == 0 { ttl } else { 0 };
        let capped = normalized.min(cap);
        if capped != ttl {
            message[off..off + 4].copy_from_slice(&capped.to_be_bytes());
        }
    }
}

/// Root owner, local 4096-byte receive capacity and no EDNS options.
pub fn minimal_opt(control: u32) -> [u8; 11] {
    let mut opt = [0, 0, TYPE_OPT as u8, 0x10, 0, 0, 0, 0, 0, 0, 0];
    opt[5..9].copy_from_slice(&control.to_be_bytes());
    opt
}

/// Set TC and retain the question and a minimal negotiated OPT (RFC 6891 §7).
/// A clipped upstream datagram may lack its OPT; never echo client options.
pub fn truncate_to(message: &mut Vec<u8>, limit: usize, query: &[u8]) {
    if message.len() <= limit || message.len() < HEADER_LEN {
        return;
    }
    let control = message_edns(query)
        .filter(|client| client.present)
        .map(|client| {
            message_edns(message)
                .filter(|server| server.present)
                .map_or(client.control & 0x8000, |server| server.control)
        });
    let reserve = if control.is_some() && limit >= HEADER_LEN + 11 {
        11
    } else {
        0
    };
    message[2] |= 0x02;
    message[6..12].fill(0);
    match questions_end(message) {
        Some(end) if end <= limit - reserve => message.truncate(end),
        _ => {
            message[4..6].fill(0);
            message.truncate(HEADER_LEN);
        }
    }
    if let Some(control) = control
        && reserve != 0
    {
        message[11] = 1;
        message.extend_from_slice(&minimal_opt(control));
    }
}

/// Why an upstream response was rejected as an answer to a given query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationError {
    TooShort,
    NotAResponse,
    OpcodeMismatch,
    QdCountMismatch,
    QuestionMismatch,
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ValidationError::TooShort => "response shorter than a DNS header",
            ValidationError::NotAResponse => "QR flag not set",
            ValidationError::OpcodeMismatch => "opcode differs from the query",
            ValidationError::QdCountMismatch => "QDCOUNT differs from the query",
            ValidationError::QuestionMismatch => "question differs from the query",
        })
    }
}

/// RFC 5452 §4.2: accept a response only when it matches the outstanding
/// query — QR set, same opcode, same QDCOUNT, and (for single-question
/// queries) the same canonicalized QNAME/QTYPE/QCLASS. DNS IDs are
/// deliberately not compared here: encrypted transports pin them to 0 on the
/// wire, so ID equality is enforced by the legacy transport alone.
///
/// A query with QDCOUNT = 0 (for example an RFC 7873 cookie probe) degrades
/// to count equality; there is no question to compare.
pub fn validate_response(query: &[u8], response: &[u8]) -> Result<(), ValidationError> {
    if query.len() < HEADER_LEN || response.len() < HEADER_LEN {
        return Err(ValidationError::TooShort);
    }
    if response[2] & 0x80 == 0 {
        return Err(ValidationError::NotAResponse);
    }
    if (query[2] ^ response[2]) & 0x78 != 0 {
        return Err(ValidationError::OpcodeMismatch);
    }
    if response[4..6] != query[4..6] {
        return Err(ValidationError::QdCountMismatch);
    }
    if query[4..6] != [0, 1] {
        return Ok(());
    }
    match questions_match(query, response) {
        Some(true) => Ok(()),
        _ => Err(ValidationError::QuestionMismatch),
    }
}

/// Compare expanded QNAME/QTYPE/QCLASS without allocating canonical names.
fn questions_match(query: &[u8], response: &[u8]) -> Option<bool> {
    // A plain question can be compared in place. Identical wire bytes also
    // certify the echoed label boundaries and the full four binary fields.
    let mut expanded = [0u8; 255];
    let (name, query_end) = if let Some(name) = plain_name(query) {
        let end = HEADER_LEN + name.len() + 4;
        if response.get(HEADER_LEN..end) == Some(query.get(HEADER_LEN..end)?) {
            return Some(true);
        }
        (name, end - 4)
    } else {
        let mut n = 0;
        let end = walk_name(query, HEADER_LEN, |label| {
            expanded[n..n + label.len()].copy_from_slice(label);
            n += label.len();
        })?;
        (&expanded[..n], end)
    };
    let sent_fields = query.get(query_end..query_end + 4)?;
    let mut echoed_len = 0;
    let mut matches = true;
    let response_end = walk_name(response, HEADER_LEN, |label| {
        matches &= name
            .get(echoed_len..echoed_len + label.len())
            .is_some_and(|sent| sent == label || sent.eq_ignore_ascii_case(label));
        echoed_len += label.len();
    })?;
    let echoed_fields = response.get(response_end..response_end + 4)?;
    Some(matches && name.len() == echoed_len && sent_fields == echoed_fields)
}

/// Validate a DNS query intended for encrypted forwarding without allocating
/// a parsed message tree. Returns `Err(1)` (FORMERR) for malformed wire syntax
/// and `Err(4)` (NOTIMP) for well-formed queries outside the stub-query shape
/// (one standard QUERY question, no answer/authority/non-OPT records).
pub fn validate_encrypted_query(message: &[u8]) -> Result<(), u8> {
    const FORMERR: u8 = 1;
    const NOTIMP: u8 = 4;
    if message.len() < HEADER_LEN {
        return Err(FORMERR);
    }
    // AA, TC, RA and RCODE have no meaning in a query. Leave the reserved Z
    // bit to the upstream: RFC 8906 expects servers to ignore it.
    let bad_flags = message[2] & 0x06 != 0 || message[3] & 0x8f != 0;
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    let ancount = u16::from_be_bytes([message[6], message[7]]);
    let nscount = u16::from_be_bytes([message[8], message[9]]);
    let arcount = u16::from_be_bytes([message[10], message[11]]);

    // Hot path: uncompressed single standard QUERY with 0 or 1 root OPT.
    if message[2] & 0xf8 == 0
        && !bad_flags
        && qdcount == 1
        && ancount == 0
        && nscount == 0
        && arcount <= 1
        && let Some(name) = plain_name(message)
    {
        let end = HEADER_LEN + name.len() + 4;
        if arcount == 0 && end == message.len() {
            return Ok(());
        }
        if arcount == 1
            && message.get(end) == Some(&0)
            && let Some(rr) = parse_rr(message, end)
            && rr.kind == TYPE_OPT
            && rr.end == message.len()
            && valid_edns_options(message, rr.rdata_offset, rr.end)
        {
            return Ok(());
        }
    }

    let mut offset = HEADER_LEN;
    for _ in 0..qdcount {
        offset = skip_name(message, offset)
            .and_then(|end| end.checked_add(4))
            .ok_or(FORMERR)?;
        if offset > message.len() {
            return Err(FORMERR);
        }
    }
    for _ in 0..usize::from(ancount) + usize::from(nscount) {
        offset = parse_rr(message, offset).ok_or(FORMERR)?.end;
    }
    let mut seen_opt = false;
    let mut has_non_opt_ar = false;
    for _ in 0..arcount {
        let owner = offset;
        let rr = parse_rr(message, offset).ok_or(FORMERR)?;
        if rr.kind == TYPE_OPT {
            if seen_opt
                || message[owner] != 0
                || !valid_edns_options(message, rr.rdata_offset, rr.end)
            {
                return Err(FORMERR);
            }
            seen_opt = true;
        } else {
            has_non_opt_ar = true;
        }
        offset = rr.end;
    }
    if offset != message.len() {
        return Err(FORMERR);
    }
    if message[2] & 0xf8 != 0 || qdcount != 1 || ancount != 0 || nscount != 0 || has_non_opt_ar {
        return Err(NOTIMP);
    }
    // Only now is this a standard query. NOTIFY, for one, may set AA.
    if bad_flags {
        return Err(FORMERR);
    }
    Ok(())
}

/// Encode a standard recursive IN query with ID 0 for `host` and `qtype`.
pub fn encode_query(host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    let mut message = Vec::with_capacity(HEADER_LEN + trimmed.len() + 6);
    message.extend_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    if !trimmed.is_empty() {
        let mut wire_len = 1usize; // terminating root label
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(format!("invalid hostname: {host}"));
            }
            wire_len += 1 + label.len();
            if wire_len > 255 {
                return Err(format!("invalid hostname: {host}"));
            }
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&[0, 1]); // IN
    Ok(message)
}

/// Extract requested IN A or AAAA addresses and their minimum RFC 2181 TTL.
pub fn parse_bootstrap_ips(response: &[u8]) -> Result<(Vec<std::net::IpAddr>, u32), String> {
    if response.len() < HEADER_LEN {
        return Err("response shorter than DNS header".into());
    }
    let mut rcode = u16::from(response[3] & 0x0f);
    let answers = usize::from(u16::from_be_bytes([response[6], response[7]]));
    let authorities = usize::from(u16::from_be_bytes([response[8], response[9]]));
    let additionals = usize::from(u16::from_be_bytes([response[10], response[11]]));
    if read_u16(response, 4) != Some(1) {
        return Err("bootstrap response must have one question".into());
    }
    let (mut name, question_fields) =
        read_name(response, HEADER_LEN).ok_or_else(|| "malformed DNS question".to_string())?;
    let query_type = read_u16(response, question_fields)
        .filter(|kind| matches!(*kind, 1 | 28))
        .ok_or_else(|| "unsupported bootstrap query type".to_string())?;
    if read_u16(response, question_fields + 2) != Some(1) {
        return Err("bootstrap question class must be IN".into());
    }
    let mut offset = question_fields + 4;
    let mut records = Vec::new();
    let mut aliases: HashMap<Vec<u8>, (Vec<u8>, u32)> = HashMap::new();
    for _ in 0..answers {
        let (owner, _) =
            read_name(response, offset).ok_or_else(|| "malformed DNS answer".to_string())?;
        let rr = parse_rr(response, offset).ok_or_else(|| "malformed DNS answer".to_string())?;
        if rr.class == 1 {
            match rr.kind {
                1 if query_type == 1 => {
                    if rr.rdlen != 4 {
                        return Err("invalid A record length".into());
                    }
                    let octets: [u8; 4] = response[rr.rdata_offset..rr.rdata_offset + 4]
                        .try_into()
                        .unwrap();
                    records.push((
                        owner,
                        std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
                        rfc2181_ttl(rr.ttl),
                    ));
                }
                28 if query_type == 28 => {
                    if rr.rdlen != 16 {
                        return Err("invalid AAAA record length".into());
                    }
                    let octets: [u8; 16] = response[rr.rdata_offset..rr.rdata_offset + 16]
                        .try_into()
                        .unwrap();
                    records.push((
                        owner,
                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                        rfc2181_ttl(rr.ttl),
                    ));
                }
                5 => {
                    let (target, end) = read_name(response, rr.rdata_offset)
                        .ok_or_else(|| "malformed DNS CNAME".to_string())?;
                    if end != rr.end {
                        return Err("malformed DNS CNAME".into());
                    }
                    // Equivalent aliases can have different TTLs. Keep the
                    // first target for conflicting data, as before.
                    let ttl = rfc2181_ttl(rr.ttl);
                    aliases
                        .entry(owner)
                        .and_modify(|(selected, lifetime)| {
                            if *selected == target {
                                *lifetime = (*lifetime).min(ttl);
                            }
                        })
                        .or_insert((target, ttl));
                }
                _ => {}
            }
        }
        offset = rr.end;
    }
    // Each step consumes an alias, so the walk is linear and ends on a loop.
    // An address lives no longer than the aliases that lead to it.
    let mut ttl = u32::MAX;
    let mut reachable = HashSet::new();
    while let Some((target, alias_ttl)) = aliases.remove(&name) {
        ttl = ttl.min(alias_ttl);
        reachable.insert(std::mem::replace(&mut name, target));
    }
    reachable.insert(name);
    let mut ips = Vec::new();
    for (owner, ip, record_ttl) in records {
        if reachable.contains(&owner) {
            ips.push(ip);
            ttl = ttl.min(record_ttl);
        }
    }
    for _ in 0..authorities {
        offset = parse_rr(response, offset)
            .ok_or_else(|| "malformed DNS authority".to_string())?
            .end;
    }
    for _ in 0..additionals {
        let rr =
            parse_rr(response, offset).ok_or_else(|| "malformed DNS additional".to_string())?;
        if rr.kind == TYPE_OPT {
            rcode |= u16::from(response[rr.ttl_offset]) << 4;
        }
        offset = rr.end;
    }
    if offset != response.len() {
        return Err("trailing data after declared DNS sections".into());
    }
    if rcode != 0 {
        let name = match rcode {
            1 => "FormErr",
            2 => "ServFail",
            3 => "NXDomain",
            4 => "NotImp",
            5 => "Refused",
            _ => "DNS error",
        };
        return Err(name.into());
    }
    Ok((ips, ttl))
}

fn valid_edns_options(message: &[u8], mut pos: usize, end: usize) -> bool {
    while pos < end {
        if end - pos < 4 {
            return false;
        }
        let len = usize::from(u16::from_be_bytes([message[pos + 2], message[pos + 3]]));
        pos += 4;
        if len > end - pos {
            return false;
        }
        pos += len;
    }
    true
}

/// Classify RFC 7050 independently of cache eligibility. An unsupported
/// discovery message gets a local DNS error, never a public lookup.
pub fn nat64_discovery(query: &[u8]) -> Result<bool, u8> {
    const FORMERR: u8 = 1;
    const NOTIMP: u8 = 4;
    const NAME: &[u8] = b"\x08ipv4only\x04arpa\0";
    let (name, end) = read_name(query, HEADER_LEN).ok_or(FORMERR)?;
    if name != NAME || query.get(end..end + 4).ok_or(FORMERR)? != [0, 28, 0, 1] {
        return Ok(false);
    }
    if query[2] & 0xf8 != 0
        || query[4..10] != [0, 1, 0, 0, 0, 0]
        || !query[HEADER_LEN..end].eq_ignore_ascii_case(NAME)
    {
        return Err(FORMERR);
    }
    let offset = end + 4;
    match read_u16(query, 10).ok_or(FORMERR)? {
        0 if offset == query.len() => return Ok(true),
        0 => return Err(FORMERR),
        1 => {}
        _ => return Err(NOTIMP),
    }
    let opt = parse_rr(query, offset).ok_or(FORMERR)?;
    if opt.kind != TYPE_OPT || query[opt.ttl_offset + 1] != 0 {
        return Err(NOTIMP);
    }
    if query[offset] != 0 || opt.end != query.len() || query[opt.ttl_offset] != 0 {
        return Err(FORMERR);
    }
    // EDNS(0) options travel intact, including cookies and padding.
    valid_edns_options(query, opt.rdata_offset, opt.end)
        .then_some(true)
        .ok_or(FORMERR)
}

/// True for a client QUERY carrying more than one question. RFC 9619 requires
/// such a message to be answered with FORMERR and never forwarded.
pub fn is_multi_question_query(message: &[u8]) -> bool {
    message.len() >= HEADER_LEN
        && message[2] & 0x80 == 0
        && message[2] & 0x78 == 0
        && read_u16(message, 4).is_some_and(|count| count > 1)
}

/// Keep configuration ordering and lookup in lockstep. Matching is on wire
/// bytes: a non-UTF-8 label need not prevent a match on its parent domain.
pub fn suffix_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    b.len().cmp(&a.len()).then_with(|| a.cmp(b))
}

/// Match a single wire label-sequence suffix against a dotted lowercase rule
/// without copying or allocating. Label length octets prevent literal dots
/// inside a wire label from ever matching a dot separator in `rule`.
#[inline]
fn wire_matches_dotted(mut wire: &[u8], rule: &[u8]) -> bool {
    if wire.len() != rule.len() + 1 {
        return false;
    }
    for rlabel in rule.split(|&b| b == b'.') {
        let Some((&llen, rest)) = wire.split_first() else {
            return false;
        };
        if usize::from(llen) != rlabel.len() {
            return false;
        }
        let (label, tail) = rest.split_at(rlabel.len());
        if !label.eq_ignore_ascii_case(rlabel) {
            return false;
        }
        wire = tail;
    }
    wire.is_empty()
}

/// Match uncompressed wire labels (without trailing root 0) against a small
/// sorted slice of dotted rules without copying or zeroing a stack buffer.
#[inline]
fn match_wire_small(mut wire: &[u8], suffixes: &[impl AsRef<str>]) -> Option<usize> {
    let longest = suffixes.first()?.as_ref().len() + 1;
    let shortest = suffixes.last()?.as_ref().len() + 1;
    while wire.len() >= shortest {
        if wire.len() <= longest {
            for (index, rule) in suffixes.iter().enumerate() {
                if wire_matches_dotted(wire, rule.as_ref().as_bytes()) {
                    // `suffixes` is ordered longest-first; walking from the
                    // longest wire suffix ensures the first hit is the longest.
                    return Some(index);
                }
            }
        }
        let llen = usize::from(*wire.first()?);
        wire = wire.get(1 + llen..)?;
    }
    None
}

/// Match an already-parsed lowercase wire QNAME (with trailing root 0) against
/// a sorted slice of dotted rules without re-parsing the packet.
pub fn match_qname_suffix(qname: &[u8], suffixes: &[impl AsRef<str>]) -> Option<usize> {
    if suffixes.is_empty() {
        return None;
    }
    let labels = qname.strip_suffix(&[0])?;
    if suffixes.len() <= 8 {
        return match_wire_small(labels, suffixes);
    }
    if labels.len() <= 64 {
        let mut buf = [0u8; 64];
        let slice = &mut buf[..labels.len()];
        slice.copy_from_slice(labels);
        match_suffix(dotted(slice)?, suffixes)
    } else {
        let mut buf = [0u8; 255];
        let slice = buf.get_mut(..labels.len())?;
        slice.copy_from_slice(labels);
        match_suffix(dotted(slice)?, suffixes)
    }
}

/// Find the longest match in a table sorted by `suffix_order`. Probe only
/// whole-label suffixes of this query instead of visiting every rule.
pub fn match_domain_suffix(query: &[u8], suffixes: &[impl AsRef<str>]) -> Option<usize> {
    if suffixes.is_empty()
        || query.len() < HEADER_LEN
        || query[2] & 0x78 != 0
        || read_u16(query, 4)? == 0
    {
        return None;
    }
    if let Some(plain) = plain_name(query) {
        let labels = &plain[..plain.len() - 1];
        if suffixes.len() <= 8 {
            return match_wire_small(labels, suffixes);
        }
        if labels.len() <= 64 {
            let mut buf = [0u8; 64];
            let slice = &mut buf[..labels.len()];
            slice.copy_from_slice(labels);
            slice.make_ascii_lowercase();
            return match_suffix(dotted(slice)?, suffixes);
        }
        let mut buf = [0u8; 255];
        let slice = &mut buf[..labels.len()];
        slice.copy_from_slice(labels);
        slice.make_ascii_lowercase();
        return match_suffix(dotted(slice)?, suffixes);
    }
    let mut name = [0u8; 255];
    let mut len = 0;
    walk_name(query, HEADER_LEN, |label| {
        name[len..len + label.len()].copy_from_slice(label);
        len += label.len();
    })?;
    let labels = &mut name[..len - 1];
    if suffixes.len() <= 8 {
        return match_wire_small(labels, suffixes);
    }
    labels.make_ascii_lowercase();
    match_suffix(dotted(labels)?, suffixes)
}

/// Replace length bytes with separators, excluding the root. A literal dot
/// within a label (e.g. DNS-SD) cannot be a configured boundary. Only whole
/// labels to its right can match. Both callers supply validated wire names.
fn dotted(labels: &mut [u8]) -> Option<&[u8]> {
    let mut start = 1;
    let mut offset = 0;
    while offset < labels.len() {
        let end = offset + 1 + usize::from(labels[offset]);
        if labels.get(offset + 1..end)?.contains(&b'.') {
            start = end + 1;
        }
        labels[offset] = b'.';
        offset = end;
    }
    labels.get(start..)
}

/// QueryMeta keys are lowercase and uncompressed. Strip the root and the
/// five trailing question/flag bytes without parsing the stored reply.
#[cfg(test)]
pub fn match_key_suffix(key: &[u8], rules: &[impl AsRef<str>]) -> Option<usize> {
    if rules.is_empty() {
        return None;
    }
    let len = key.len().checked_sub(6)?;
    let labels = &key[..len];
    if rules.len() <= 8 {
        return match_wire_small(labels, rules);
    }
    if len <= 64 {
        let mut buf = [0u8; 64];
        let slice = &mut buf[..len];
        slice.copy_from_slice(labels);
        match_suffix(dotted(slice)?, rules)
    } else {
        let mut buf = [0; 255];
        let slice = buf.get_mut(..len)?;
        slice.copy_from_slice(labels);
        match_suffix(dotted(slice)?, rules)
    }
}

#[derive(Clone, Copy)]
struct SuffixEntry {
    offset: u32,
    len: u8,
    rule_index: u32,
}

#[derive(Clone, Copy)]
struct SuffixBucket {
    tag: u32,
    entry_index: u32,
}

impl SuffixBucket {
    const EMPTY: Self = Self {
        tag: 0,
        entry_index: u32::MAX,
    };
}

/// Pre-encoded wire-format domain suffix index for O(1) longest-match routing
/// and cache eviction. Explicit wire length octets enforce label boundaries by
/// construction so literal dots inside labels can never spoof a rule.
pub struct SuffixTable {
    arena: Vec<u8>,
    entries: Vec<SuffixEntry>,
    buckets: Vec<SuffixBucket>,
    len_mask: [u64; 4],
    min_len: usize,
    max_len: usize,
    hasher: RandomState,
}

impl SuffixTable {
    pub fn new(rules: &[impl AsRef<str>]) -> Self {
        if rules.is_empty() {
            return Self {
                arena: Vec::new(),
                entries: Vec::new(),
                buckets: Vec::new(),
                len_mask: [0; 4],
                min_len: usize::MAX,
                max_len: 0,
                hasher: RandomState::new(),
            };
        }
        let approx_bytes: usize = rules.iter().map(|r| r.as_ref().len() + 1).sum();
        let mut arena = Vec::with_capacity(approx_bytes);
        let mut entries = Vec::with_capacity(rules.len());
        let mut len_mask = [0u64; 4];
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;

        for (rule_index, rule) in rules.iter().enumerate() {
            let text = rule.as_ref();
            let start = arena.len();
            let mut valid = !text.is_empty();
            for label in text.split('.') {
                if label.is_empty() || label.len() > 63 {
                    valid = false;
                    break;
                }
                arena.push(label.len() as u8);
                arena.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
            }
            let wire_len = arena.len() - start;
            if !valid || wire_len == 0 || wire_len > 254 {
                arena.truncate(start);
                continue;
            }
            len_mask[wire_len >> 6] |= 1u64 << (wire_len & 63);
            min_len = min_len.min(wire_len);
            max_len = max_len.max(wire_len);
            entries.push(SuffixEntry {
                offset: start as u32,
                len: wire_len as u8,
                rule_index: rule_index as u32,
            });
        }

        let hasher = RandomState::new();
        let buckets = if entries.len() > 8 {
            let size = (entries.len() * 2).next_power_of_two().max(32);
            let mask = size - 1;
            let mut buckets = vec![SuffixBucket::EMPTY; size];
            for (ei, entry) in entries.iter().enumerate() {
                let start = entry.offset as usize;
                let wire = &arena[start..start + usize::from(entry.len)];
                let mut h = hasher.build_hasher();
                h.write(wire);
                let hash = h.finish();
                let tag = (hash >> 32) as u32;
                let mut pos = (hash as usize) & mask;
                loop {
                    let b = buckets[pos];
                    if b.entry_index == u32::MAX {
                        buckets[pos] = SuffixBucket {
                            tag,
                            entry_index: ei as u32,
                        };
                        break;
                    }
                    if b.tag == tag {
                        let existing = entries[b.entry_index as usize];
                        let es = existing.offset as usize;
                        if &arena[es..es + usize::from(existing.len)] == wire {
                            // Keep the first (lowest rule_index) duplicate.
                            break;
                        }
                    }
                    pos = (pos + 1) & mask;
                }
            }
            buckets
        } else {
            Vec::new()
        };

        Self {
            arena,
            entries,
            buckets,
            len_mask,
            min_len,
            max_len,
            hasher,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn has_len(&self, len: usize) -> bool {
        len < 256 && (self.len_mask[len >> 6] & (1u64 << (len & 63))) != 0
    }

    /// Match canonical lowercase uncompressed wire labels (without trailing
    /// root `0`), walking from longest whole-label suffix to shortest.
    #[inline]
    pub fn match_wire_labels(&self, mut wire: &[u8]) -> Option<usize> {
        if wire.len() < self.min_len {
            return None;
        }
        if self.buckets.is_empty() {
            while wire.len() >= self.min_len {
                if wire.len() <= self.max_len && self.has_len(wire.len()) {
                    for entry in &self.entries {
                        if usize::from(entry.len) == wire.len() {
                            let start = entry.offset as usize;
                            if &self.arena[start..start + wire.len()] == wire {
                                return Some(entry.rule_index as usize);
                            }
                        }
                    }
                }
                let llen = usize::from(*wire.first()?);
                wire = wire.get(1 + llen..)?;
            }
            return None;
        }
        let mask = self.buckets.len() - 1;
        while wire.len() >= self.min_len {
            if wire.len() <= self.max_len && self.has_len(wire.len()) {
                let mut h = self.hasher.build_hasher();
                h.write(wire);
                let hash = h.finish();
                let tag = (hash >> 32) as u32;
                let mut pos = (hash as usize) & mask;
                loop {
                    let b = self.buckets[pos];
                    if b.entry_index == u32::MAX {
                        break;
                    }
                    if b.tag == tag {
                        let entry = self.entries[b.entry_index as usize];
                        if usize::from(entry.len) == wire.len() {
                            let start = entry.offset as usize;
                            if &self.arena[start..start + wire.len()] == wire {
                                return Some(entry.rule_index as usize);
                            }
                        }
                    }
                    pos = (pos + 1) & mask;
                }
            }
            let llen = usize::from(*wire.first()?);
            wire = wire.get(1 + llen..)?;
        }
        None
    }

    /// Match a canonical lowercase wire QNAME (with trailing root `0`).
    #[inline]
    pub fn match_qname(&self, qname: &[u8]) -> Option<usize> {
        let len = qname.len().checked_sub(1)?;
        self.match_wire_labels(&qname[..len])
    }

    /// Match a canonical `QueryMeta` cache key directly without copying.
    #[inline]
    pub fn match_key(&self, key: &[u8]) -> Option<usize> {
        let len = key.len().checked_sub(6)?;
        self.match_wire_labels(&key[..len])
    }

    /// Match any DNS query packet (including compressed or non-RD queries).
    pub fn match_query(&self, query: &[u8]) -> Option<usize> {
        if self.is_empty()
            || query.len() < HEADER_LEN
            || query[2] & 0x78 != 0
            || read_u16(query, 4)? == 0
        {
            return None;
        }
        if let Some(plain) = plain_name(query) {
            let labels = &plain[..plain.len() - 1];
            if labels.len() < self.min_len {
                return None;
            }
            if labels.len() <= 64 {
                let mut buf = [0u8; 64];
                let slice = &mut buf[..labels.len()];
                slice.copy_from_slice(labels);
                slice.make_ascii_lowercase();
                return self.match_wire_labels(slice);
            }
            let mut buf = [0u8; 255];
            let slice = &mut buf[..labels.len()];
            slice.copy_from_slice(labels);
            slice.make_ascii_lowercase();
            return self.match_wire_labels(slice);
        }
        let mut name = [0u8; 255];
        let mut len = 0;
        walk_name(query, HEADER_LEN, |label| {
            name[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        })?;
        let labels = &mut name[..len - 1];
        labels.make_ascii_lowercase();
        self.match_wire_labels(labels)
    }
}

/// Match a normalized lower-case name using the same ordering as wire lookups.
pub fn match_suffix(mut candidate: &[u8], suffixes: &[impl AsRef<str>]) -> Option<usize> {
    // Tiny tables fit a short scan and avoid probing once per QNAME label.
    if suffixes.len() <= 8 {
        return suffixes.iter().position(|rule| {
            candidate
                .strip_suffix(rule.as_ref().as_bytes())
                .is_some_and(|p| p.is_empty() || p.ends_with(b"."))
        });
    }
    let longest = suffixes.first()?.as_ref().len();
    let shortest = suffixes.last()?.as_ref().len();
    while candidate.len() >= shortest {
        if candidate.len() <= longest
            && let Ok(index) =
                suffixes.binary_search_by(|rule| suffix_order(rule.as_ref().as_bytes(), candidate))
        {
            return Some(index);
        }
        let dot = candidate.iter().position(|&b| b == b'.')?;
        candidate = &candidate[dot + 1..];
    }
    None
}

#[derive(Clone, Copy)]
pub(crate) struct ResourceRecord {
    pub(crate) kind: u16,
    pub(crate) class: u16,
    pub(crate) ttl: u32,
    pub(crate) ttl_offset: usize,
    pub(crate) rdata_offset: usize,
    pub(crate) rdlen: usize,
    pub(crate) end: usize,
}

pub(crate) fn parse_rr(message: &[u8], offset: usize) -> Option<ResourceRecord> {
    let offset = skip_name(message, offset)?;
    let kind = read_u16(message, offset)?;
    let class = read_u16(message, offset + 2)?;
    let ttl_offset = offset.checked_add(4)?;
    let ttl = rfc2181_ttl(read_u32(message, ttl_offset)?);
    let rdlen = read_u16(message, offset + 8)? as usize;
    let rdata_offset = offset.checked_add(10)?;
    let end = rdata_offset.checked_add(rdlen)?;
    (end <= message.len()).then_some(ResourceRecord {
        kind,
        class,
        ttl,
        ttl_offset,
        rdata_offset,
        rdlen,
        end,
    })
}

/// RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
pub fn rfc2181_ttl(ttl: u32) -> u32 {
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

fn questions_end(message: &[u8]) -> Option<usize> {
    let mut offset = HEADER_LEN;
    for _ in 0..read_u16(message, 4)? {
        offset = skip_name(message, offset)?.checked_add(4)?;
        if offset > message.len() {
            return None;
        }
    }
    Some(offset)
}

fn total_rr_count(message: &[u8]) -> Option<usize> {
    Some(
        usize::from(read_u16(message, 6)?)
            + usize::from(read_u16(message, 8)?)
            + usize::from(read_u16(message, 10)?),
    )
}

fn soa_minimum(message: &[u8], rr: &ResourceRecord) -> Option<u32> {
    let rdata_end = rr.rdata_offset.checked_add(rr.rdlen)?;
    let mut offset = skip_name(message, rr.rdata_offset)?;
    if offset > rdata_end {
        return None;
    }
    offset = skip_name(message, offset)?;
    // SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
    if offset.checked_add(20)? > rdata_end {
        return None;
    }
    read_u32(message, offset + 16)
}

fn skip_name(message: &[u8], offset: usize) -> Option<usize> {
    walk_name(message, offset, |_| {})
}

/// Decode a possibly-compressed name into canonical lowercase wire form.
pub(crate) fn read_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = [0u8; 255];
    let mut name_len = 0;
    let end = walk_name(message, start, |label| {
        name[name_len..name_len + label.len()].copy_from_slice(label);
        name_len += label.len();
    })?;
    name[..name_len].make_ascii_lowercase();
    Some((name[..name_len].to_vec(), end))
}

/// Validate the full expanded name, visiting each wire label (length included).
fn walk_name(message: &[u8], start: usize, mut visit: impl FnMut(&[u8])) -> Option<usize> {
    let mut cursor = start;
    let mut end = None;
    let mut jumps = 0usize;
    let mut name_len = 0usize;
    #[cfg_attr(kani, kani::loop_invariant(
        name_len < 255 && jumps <= 128 && proofs::valid_position(start, cursor, &end, message.len())
    ))]
    #[cfg_attr(kani, kani::loop_modifies(&cursor, &end, &jumps, &name_len))]
    loop {
        let len = *message.get(cursor)?;
        if len & 0xc0 == 0xc0 {
            let next = *message.get(cursor + 1)?;
            let pointer = (usize::from(len & 0x3f) << 8) | usize::from(next);
            if pointer >= cursor || jumps >= 128 {
                return None;
            }
            end.get_or_insert(cursor + 2);
            cursor = pointer;
            jumps += 1;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        cursor += 1;
        if len == 0 {
            visit(&message[cursor - 1..cursor]);
            return Some(end.unwrap_or(cursor));
        }
        let label_end = cursor.checked_add(usize::from(len))?;
        let label = message.get(cursor - 1..label_end)?;
        name_len += 1 + usize::from(len);
        // The expanded name must leave one byte for its terminating root label.
        if name_len >= 255 {
            return None;
        }
        visit(label);
        cursor = label_end;
    }
}

fn read_u16(message: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*message.get(offset..)?.first_chunk()?))
}

fn read_u32(message: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*message.get(offset..)?.first_chunk()?))
}

#[cfg(kani)]
#[path = "../verification/wire_kani.rs"]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    fn question(id: u16, with_opt: bool) -> Vec<u8> {
        let mut message = Vec::from(id.to_be_bytes());
        message.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, u8::from(with_opt)]);
        message.extend_from_slice(&[7, b'E', b'x', b'A', b'm', b'P', b'l', b'E']);
        message.extend_from_slice(&[3, b'C', b'O', b'M', 0, 0, 1, 0, 1]);
        if with_opt {
            message.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        }
        message
    }

    fn positive_response(id: u16, ttl: u32, with_opt: bool) -> Vec<u8> {
        let mut message = question(id, false);
        message[2] = 0x81;
        message[3] = 0x80;
        message[6..8].copy_from_slice(&1u16.to_be_bytes());
        message[10..12].copy_from_slice(&u16::from(with_opt).to_be_bytes());
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        message.extend_from_slice(&ttl.to_be_bytes());
        message.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        if with_opt {
            message.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        }
        message
    }

    fn negative_response(soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let mut message = question(1, false);
        message[2] = 0x81;
        message[3] = 0x83;
        message[8..10].copy_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&[0xc0, 0x0c, 0, TYPE_SOA as u8, 0, 1]);
        message.extend_from_slice(&soa_ttl.to_be_bytes());
        message.extend_from_slice(&24u16.to_be_bytes());
        message.extend_from_slice(&[0xc0, 0x0c, 0xc0, 0x0c]);
        message.extend_from_slice(&1u32.to_be_bytes());
        message.extend_from_slice(&2u32.to_be_bytes());
        message.extend_from_slice(&3u32.to_be_bytes());
        message.extend_from_slice(&4u32.to_be_bytes());
        message.extend_from_slice(&minimum.to_be_bytes());
        message
    }

    #[test]
    fn split_cap_changes_only_negative_soa_ttl() {
        for rcode in [0, 3] {
            for (minimum, cap, expected) in [(3600, 5, 5u32), (3, 5, 3), (60, 0, 0)] {
                let mut reply = negative_response(3600, minimum);
                reply[3] = 0x80 | rcode;
                let mut wanted = reply.clone();
                let offset = question(1, false).len() + 6;
                wanted[offset..offset + 4].copy_from_slice(&expected.to_be_bytes());
                cap_negative_ttl(&mut reply, cap);
                assert_eq!(reply, wanted);
            }
        }
        let mut signed = negative_response(3600, 3600);
        signed[11] = 1;
        signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        for original in [positive_response(7, 120, true), signed] {
            let mut reply = original.clone();
            cap_negative_ttl(&mut reply, 5);
            assert_eq!(reply, original);
        }
    }

    #[test]
    fn cap_all_ttls_caps_positive_and_negative_while_preserving_soa_minimum_opt_and_signed() {
        // Positive response with long A (300s), short A (3s), glue A (600s), and OPT with DO=1.
        let mut positive = question(1, false);
        positive[2] = 0x81;
        positive[3] = 0x80;
        positive[7] = 2;
        positive[11] = 2;
        let long_a_ttl = positive.len() + 6;
        positive.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
        let short_a_ttl = positive.len() + 6;
        positive.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 192, 0, 2, 2]);
        let glue_a_ttl = positive.len() + 6;
        positive.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 2, 88, 0, 4, 192, 0, 2, 3]);
        let opt_start = positive.len();
        positive.extend_from_slice(&minimal_opt(0x8000));
        let opt_bytes = positive[opt_start..].to_vec();

        let mut capped = positive.clone();
        cap_all_ttls(&mut capped, 5);
        assert_eq!(&capped[long_a_ttl..long_a_ttl + 4], &5u32.to_be_bytes());
        assert_eq!(&capped[short_a_ttl..short_a_ttl + 4], &3u32.to_be_bytes());
        assert_eq!(&capped[glue_a_ttl..glue_a_ttl + 4], &5u32.to_be_bytes());
        assert_eq!(&capped[opt_start..], opt_bytes.as_slice());

        // Sign-bit TTL (RFC 2181 §8) is normalized to 0.
        let mut sign_bit = positive_response(1, 0x8000_0064, false);
        let ttl_off = question(1, false).len() + 6;
        cap_all_ttls(&mut sign_bit, 5);
        assert_eq!(&sign_bit[ttl_off..ttl_off + 4], &0u32.to_be_bytes());

        // Negative NXDOMAIN with CNAME (600s), SOA RR TTL (3600s), SOA.MINIMUM (1800s), and OPT.
        let mut negative = negative_response(3600, 1800);
        negative[3] |= 3;
        negative[7] = 1;
        negative[11] = 1;
        let qend = question(1, false).len();
        let cname = [0xc0, 12, 0, 5, 0, 1, 0, 0, 2, 88, 0, 4, 1, b'x', 0xc0, 12];
        negative.splice(qend..qend, cname);
        let cname_ttl_off = qend + 6;
        let soa_ttl_off = qend + cname.len() + 6;
        let soa_min_off = negative.len() - 4;
        let neg_opt_start = negative.len();
        negative.extend_from_slice(&minimal_opt(0x8000));
        let neg_opt_bytes = negative[neg_opt_start..].to_vec();

        let mut capped_neg = negative.clone();
        cap_all_ttls(&mut capped_neg, 5);
        assert_eq!(
            &capped_neg[cname_ttl_off..cname_ttl_off + 4],
            &5u32.to_be_bytes()
        );
        assert_eq!(
            &capped_neg[soa_ttl_off..soa_ttl_off + 4],
            &5u32.to_be_bytes()
        );
        assert_eq!(
            &capped_neg[soa_min_off..soa_min_off + 4],
            &1800u32.to_be_bytes(),
            "SOA.MINIMUM inside RDATA must remain unchanged"
        );
        assert_eq!(&capped_neg[neg_opt_start..], neg_opt_bytes.as_slice());

        // Responses with additional SIG(0) (24) or TSIG (250) must pass through untouched.
        for base in [
            positive_response(7, 300, false),
            negative_response(3600, 1800),
        ] {
            for kind in [24u8, 250] {
                let mut signed = base.clone();
                signed[11] = 1;
                signed.extend_from_slice(&[0, 0, kind, 0, 255, 0, 0, 0, 0, 0, 0]);
                let original = signed.clone();
                cap_all_ttls(&mut signed, 5);
                assert_eq!(signed, original);
            }
        }
    }

    #[test]
    fn nxdomain_rejects_requested_positive_answers_but_keeps_cname_aliases() {
        fn answer(owner: &[u8], kind: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
            let mut rr = owner.to_vec();
            rr.extend_from_slice(&kind.to_be_bytes());
            rr.extend_from_slice(&[0, 1]);
            rr.extend_from_slice(&ttl.to_be_bytes());
            rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            rr.extend_from_slice(rdata);
            rr
        }

        let qend = question(1, false).len();
        let mut contradictory = negative_response(300, 120);
        contradictory[6..8].copy_from_slice(&1u16.to_be_bytes());
        contradictory.splice(qend..qend, answer(b"\xc0\x0c", 1, 300, &[192, 0, 2, 9]));
        assert_eq!(cache_ttl(&contradictory, 1), None);

        let mut cname = negative_response(300, 120);
        cname[6..8].copy_from_slice(&1u16.to_be_bytes());
        let target = b"\x06target\x04test\0";
        cname.splice(qend..qend, answer(b"\xc0\x0c", 5, 300, target));
        assert_eq!(cache_ttl(&cname, 1), Some(120));
    }

    #[test]
    fn zero_ttl_alias_keeps_negative_answer_uncacheable_but_soa_is_capped() {
        for rcode in [0, 3] {
            let mut reply = negative_response(120, 120);
            reply[3] = 0x80 | rcode;
            reply[7] = 1;
            let cname = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x00\x00\x04\x01x\xc0\x0c";
            let end = question(1, false).len();
            reply.splice(end..end, cname.iter().copied());
            assert_eq!(cache_ttl(&reply, 1), None);
            let mut expected = reply.clone();
            let offset = end + cname.len() + 6;
            expected[offset..offset + 4].copy_from_slice(&5u32.to_be_bytes());
            for kind in [24, 250] {
                let mut signed = reply.clone();
                signed[11] = 1;
                signed.extend_from_slice(&[0, 0, kind, 0, 255, 0, 0, 0, 0, 0, 0]);
                let original = signed.clone();
                cap_negative_ttl(&mut signed, 5);
                assert_eq!(signed, original);
            }
            cap_negative_ttl(&mut reply, 5);
            assert_eq!(reply, expected);
            assert_eq!(cache_ttl(&reply, 1), None);
        }
    }

    #[test]
    fn verify_key_fields() {
        // Exhaust each independent 16-bit field, holding the others fixed.
        let mut q = question(0, true);
        let plain = parse_query_meta(&question(0, false)).unwrap();
        let base = parse_query_meta(&q).unwrap();
        assert_ne!(plain.key(), base.key());
        assert_eq!(base.qname(), b"\x07example\x03com\0");
        let end = HEADER_LEN + base.qname().len();
        for v in 0..=u16::MAX {
            let bytes = v.to_be_bytes();
            for at in [0, end, end + 2, end + 7, end + 11] {
                let old = [q[at], q[at + 1]];
                q[at..at + 2].copy_from_slice(&bytes);
                let parsed = parse_query_meta(&q).unwrap();
                let differs = match at {
                    0 => false,
                    a if a == end || a == end + 2 => v != 1,
                    a if a == end + 7 => {
                        assert_eq!(parsed.udp_size, usize::from(v.clamp(512, 4096)));
                        false
                    }
                    _ => v & 0x8000 == 0,
                };
                assert_eq!(parsed.key() != base.key(), differs, "at {at}, value {v}");
                assert_eq!(&parsed.key()[13..17], &q[end..end + 4]);
                assert_eq!(parsed.qtype(), if at == end { v } else { 1 });
                q[at..at + 2].copy_from_slice(&old);
            }
        }
        let mut keys = std::collections::HashSet::new();
        for flags in [0, 0x10, 0x20, 0x30] {
            for opt in [None, Some(0), Some(0x80)] {
                let mut q = question(0, opt.is_some());
                q[3] = flags;
                if let Some(do_bit) = opt {
                    q[end + 11] = do_bit;
                }
                let meta = parse_query_meta(&q).unwrap();
                assert!(keys.insert(meta.key().to_vec()));
            }
        }
        assert_eq!(keys.len(), 12);
    }

    #[test]
    fn bypasses_non_recursive_and_edns_option_queries() {
        let mut no_rd = question(1, false);
        no_rd[2] = 0;
        assert!(parse_query_meta(&no_rd).is_none());

        let mut option = question(1, true);
        *option.last_mut().unwrap() = 1;
        option.push(0);
        assert!(parse_query_meta(&option).is_none());
        assert_eq!(udp_payload_size(&option), 4096);
    }

    #[test]
    fn malformed_query_flags_bypass_cache_metadata() {
        for (offset, flag) in [(2, 0x04), (2, 0x02), (3, 0x01), (3, 0x40), (3, 0x80)] {
            let mut query = question(1, false);
            query[offset] |= flag;
            assert!(
                parse_query_meta(&query).is_none(),
                "offset={offset} flag={flag:#x}"
            );
        }

        for flags in [0x00, 0x10, 0x20, 0x30] {
            let mut query = question(1, false);
            query[3] = flags;
            assert!(parse_query_meta(&query).is_some(), "flags={flags:#x}");
        }
    }

    #[test]
    fn malformed_query_flags_are_rejected_before_encrypted_forwarding() {
        for (offset, flag) in [(2, 0x04), (2, 0x02), (3, 0x01), (3, 0x80)] {
            let mut query = question(1, false);
            query[offset] |= flag;
            assert_eq!(
                validate_encrypted_query(&query),
                Err(1),
                "offset={offset} flag={flag:#x}"
            );
        }

        for flags in [0x10, 0x20, 0x30, 0x40] {
            let mut query = question(1, false);
            query[3] = flags;
            assert_eq!(validate_encrypted_query(&query), Ok(()), "flags={flags:#x}");
        }

        // A well-formed message of another kind is unsupported, not malformed.
        for (flags, kind) in [([0x24, 0], "NOTIFY with AA"), ([0x85, 0x80], "response")] {
            let mut message = question(1, false);
            message[2..4].copy_from_slice(&flags);
            assert_eq!(validate_encrypted_query(&message), Err(4), "{kind}");
        }
    }

    #[test]
    fn ages_record_ttls_but_not_opt_flags() {
        let mut response = positive_response(1, 120, true);
        assert!(adjust_ttls(&mut response, 20));
        let answer_ttl = questions_end(&response).unwrap() + 6;
        assert_eq!(read_u32(&response, answer_ttl), Some(100));
        let opt = parse_rr(&response, questions_end(&response).unwrap() + 16).unwrap();
        assert_eq!(read_u32(&response, opt.ttl_offset), Some(0x8000));
    }

    #[test]
    fn truncated_opt_preserves_extended_rcode_and_flags_only_for_edns_clients() {
        let mut original = positive_response(1, 120, true);
        let control = original.len() - 6;
        original[control] = 1;
        let end = question(1, false).len();
        for edns in [true, false] {
            let client = question(1, edns);
            let mut answer = original.clone();
            truncate_to(&mut answer, end + 11, &client);
            assert_ne!(answer[2] & 2, 0);
            assert_eq!(answer[11], u8::from(edns));
            assert_eq!(answer.len(), if edns { end + 11 } else { end });
            if edns {
                assert_eq!(message_edns(&answer).unwrap().control, 0x0100_8000);
            }
        }
        let mut clipped = positive_response(1, 120, false);
        truncate_to(&mut clipped, end + 11, &question(1, true));
        assert_eq!(message_edns(&clipped).unwrap().control, 0x8000);
    }

    #[test]
    fn chooses_positive_ttl_and_truncates_at_question() {
        let mut response = positive_response(1, 120, false);
        assert_eq!(cache_ttl(&response, 1), Some(120));
        let question_end = questions_end(&response).unwrap();
        truncate_to(&mut response, question_end, &question(1, false));
        assert_eq!(response.len(), question_end);
        assert_ne!(response[2] & 0x02, 0);
        assert_eq!(&response[6..12], &[0; 6]);
    }

    #[test]
    fn sign_bit_ttls_are_treated_as_zero() {
        assert_eq!(
            cache_ttl(&positive_response(1, 0x8000_0000, false), 1),
            None
        );
        assert_eq!(cache_ttl(&positive_response(1, u32::MAX, false), 1), None);
        assert_eq!(
            cache_ttl(&positive_response(1, i32::MAX as u32, false), 1),
            Some(86_400)
        );
        assert_eq!(cache_ttl(&negative_response(0x8000_0000, 60), 1), None);
    }

    #[test]
    fn respects_negative_ttl_expiry_and_only_caps_the_upper_bound() {
        for (soa_ttl, minimum, expected) in [
            (0, 60, None),
            (60, 0, None),
            (1, 60, Some(1)),
            (30, 15, Some(15)),
            (1200, 900, Some(600)),
        ] {
            for rcode in [0, 3] {
                let mut response = negative_response(soa_ttl, minimum);
                response[3] = 0x80 | rcode;
                assert_eq!(cache_ttl(&response, 1), expected);
            }
        }
    }

    #[test]
    fn accepts_matching_response_case_insensitively() {
        // The test fixtures use mixed-case names; canonicalization must make
        // the comparison case-insensitive.
        let query = question(7, false);
        let mut response = positive_response(7, 60, false);
        response[HEADER_LEN..25].make_ascii_lowercase();
        assert_eq!(validate_response(&query, &response), Ok(()));
    }

    #[test]
    fn rejects_mismatched_responses_with_specific_errors() {
        let query = question(7, false);
        let good = positive_response(7, 60, false);

        let mut not_a_response = good.clone();
        not_a_response[2] &= !0x80;
        assert_eq!(
            validate_response(&query, &not_a_response),
            Err(ValidationError::NotAResponse)
        );

        let mut wrong_opcode = good.clone();
        wrong_opcode[2] |= 0x08;
        assert_eq!(
            validate_response(&query, &wrong_opcode),
            Err(ValidationError::OpcodeMismatch)
        );

        let mut wrong_name = good.clone();
        wrong_name[13] = b'z'; // first label byte of the echoed question
        assert_eq!(
            validate_response(&query, &wrong_name),
            Err(ValidationError::QuestionMismatch)
        );

        let mut wrong_type = good.clone();
        wrong_type[26] = 28; // A -> AAAA in the echoed question
        assert_eq!(
            validate_response(&query, &wrong_type),
            Err(ValidationError::QuestionMismatch)
        );

        let mut wrong_class = good.clone();
        wrong_class[28] = 3; // IN -> CH in the echoed question
        assert_eq!(
            validate_response(&query, &wrong_class),
            Err(ValidationError::QuestionMismatch)
        );

        // Minimal header-only SERVFAIL with QDCOUNT=0: count mismatch.
        let mut minimal = vec![0u8; 12];
        minimal[..2].copy_from_slice(&7u16.to_be_bytes());
        minimal[2] = 0x80;
        minimal[3] = 0x82;
        assert_eq!(
            validate_response(&query, &minimal),
            Err(ValidationError::QdCountMismatch)
        );
    }

    #[test]
    fn question_less_queries_degrade_to_count_equality() {
        let mut probe = vec![0u8; 12];
        probe[..2].copy_from_slice(&9u16.to_be_bytes());
        probe[2] = 0x00;
        let mut reply = probe.clone();
        reply[2] = 0x80;
        assert_eq!(validate_response(&probe, &reply), Ok(()));

        let full = positive_response(9, 60, false);
        assert_eq!(
            validate_response(&probe, &full),
            Err(ValidationError::QdCountMismatch)
        );
    }

    #[test]
    fn detects_multi_question_queries_only() {
        let mut multi = question(1, false);
        multi[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(is_multi_question_query(&multi));
        assert!(!is_multi_question_query(&question(1, false)));

        let mut response = multi.clone();
        response[2] |= 0x80;
        assert!(!is_multi_question_query(&response));

        let mut status = multi;
        status[2] |= 0x10; // non-QUERY opcode
        assert!(!is_multi_question_query(&status));
    }

    fn named_question(name: &[u8]) -> Vec<u8> {
        let mut message = vec![0, 1, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(name);
        message.extend_from_slice(&[0, 1, 0, 1]);
        message
    }

    // A deliberately separate decoder for the reference relation. Compare lists
    // of label contents and a four-byte trailer, with no production wire helpers.
    fn reference_question(packet: &[u8]) -> Option<(Vec<Vec<u8>>, [u8; 4])> {
        let mut labels = Vec::new();
        let mut remaining = 254usize; // The root occupies the last byte.
        let mut pointers = 128usize;
        let mut offset = 12;
        let mut trailer = None;
        loop {
            match *packet.get(offset)? {
                0 => {
                    let start = trailer.unwrap_or(offset + 1);
                    let fields = packet.get(start..start + 4)?.try_into().ok()?;
                    return Some((labels, fields));
                }
                length @ 1..=63 => {
                    let end = offset + 1 + usize::from(length);
                    remaining = remaining.checked_sub(end - offset)?;
                    labels.push(packet.get(offset + 1..end)?.to_ascii_lowercase());
                    offset = end;
                }
                192..=255 => {
                    let pair = packet.get(offset..offset + 2)?.try_into().ok()?;
                    let target = usize::from(u16::from_be_bytes(pair) - 0xc000);
                    if target >= offset {
                        return None;
                    }
                    pointers = pointers.checked_sub(1)?;
                    trailer.get_or_insert(offset + 2);
                    offset = target;
                }
                _ => return None,
            }
        }
    }

    #[test]
    fn verify_question_comparison() {
        let name = b"\x03A.\xff\x01Z\0";
        // The high byte of QDCOUNT at offset 4 is a prior root label.
        let encodings = [
            named_question(name),
            named_question(b"\x03A.\xff\x01Z\xc0\x04"),
        ];
        let mut checked = 0;
        let mut accepted = 0;
        for mut input in encodings.clone() {
            // Every one-byte replacement, including length/pointer and binary
            // type/class octets. Check identical mutations on BOTH sides too.
            for at in HEADER_LEN..input.len() {
                let original = input[at];
                for byte in 0..=u8::MAX {
                    input[at] = byte;
                    let decoded = reference_question(&input);
                    for other in encodings.iter().chain([&input]) {
                        let expected = decoded.is_some() && decoded == reference_question(other);
                        for (a, b) in [(&input, other), (other, &input)] {
                            assert_eq!(
                                questions_match(a, b) == Some(true),
                                expected,
                                "{a:?} {b:?}"
                            );
                            checked += 1;
                            accepted += usize::from(expected);
                        }
                    }
                }
                input[at] = original;
            }
            for n in HEADER_LEN..input.len() {
                let cut = &input[..n];
                assert_ne!(questions_match(cut, cut), Some(true));
            }
        }
        assert_eq!(checked, (11 + 12) * 256 * 6);
        assert!(accepted > 0 && accepted < checked);
    }

    #[test]
    fn validates_questions_case_insensitively() {
        for name in [
            b"\0".as_slice(),
            b"\x07ExAmPlE\x03COM\0",
            b"\x03www\x07ExAmPlE\x03COM\0",
            b"\x03A\xffZ\0", // Only ASCII octets are folded.
        ] {
            let query = named_question(name);
            let mut response = query.clone();
            response[2] |= 0x80;
            let mut offset = HEADER_LEN;
            while response[offset] & 0xc0 == 0 {
                let len = usize::from(response[offset]);
                response[offset + 1..offset + 1 + len].make_ascii_lowercase();
                if len == 0 {
                    break;
                }
                offset += 1 + len;
            }
            assert_eq!(validate_response(&query, &response), Ok(()));
        }
    }

    #[test]
    fn distinguishes_names_lengths_label_boundaries_and_non_ascii_octets() {
        for (sent, echoed) in [
            (b"\x02ab\x01c\0".as_slice(), b"\x01a\x02bc\0".as_slice()),
            (b"\x01a\0", b"\x01a\x01b\0"),
            (b"\0", b"\x01a\0"),
            (b"\x01\xc0\0", b"\x01\xe0\0"),
        ] {
            let query = named_question(sent);
            let mut response = named_question(echoed);
            response[2] |= 0x80;
            assert_eq!(
                validate_response(&query, &response),
                Err(ValidationError::QuestionMismatch)
            );
            let query = named_question(echoed);
            let mut response = named_question(sent);
            response[2] |= 0x80;
            assert_eq!(
                validate_response(&query, &response),
                Err(ValidationError::QuestionMismatch)
            );
        }
    }

    #[test]
    fn rejects_malformed_questions_on_either_side() {
        let query = question(7, false);
        let response = positive_response(7, 60, false);
        for payload in [
            b"".as_slice(),
            b"\x03ab",
            b"\x01a",
            b"\xc0",
            b"\xc0\xff",         // Out of bounds.
            b"\xc0\x0c",         // Self pointer.
            b"\xc0\x0e\xc0\x0c", // Two-pointer cycle.
            b"\x01a\xc0\x0c",    // Cycle containing a label.
            b"\x40\0",
            b"\x80\0",
        ] {
            let mut malformed = query[..HEADER_LEN].to_vec();
            malformed.extend_from_slice(payload);
            assert_eq!(
                validate_response(&malformed, &response),
                Err(ValidationError::QuestionMismatch)
            );
            malformed[2] |= 0x80;
            assert_eq!(
                validate_response(&query, &malformed),
                Err(ValidationError::QuestionMismatch)
            );
        }
        // Every truncation within the name or QTYPE/QCLASS must be rejected.
        for end in HEADER_LEN..query.len() {
            assert_eq!(
                validate_response(&query[..end], &response),
                Err(ValidationError::QuestionMismatch)
            );
            let mut truncated = query[..end].to_vec();
            truncated[2] |= 0x80;
            assert_eq!(
                validate_response(&query, &truncated),
                Err(ValidationError::QuestionMismatch)
            );
        }
    }

    #[test]
    fn validates_expanded_question_length_boundary() {
        for (last_label_len, valid) in [(61, true), (62, false)] {
            let mut name = Vec::new();
            for length in [63, 63, 63, last_label_len] {
                name.push(length);
                name.resize(name.len() + usize::from(length), b'A');
            }
            name.push(0);
            let expected = if valid {
                Ok(())
            } else {
                Err(ValidationError::QuestionMismatch)
            };
            let query = named_question(&name);
            let mut response = query.clone();
            response[2] |= 0x80;
            assert_eq!(validate_response(&query, &response), expected);
        }
    }

    #[test]
    fn rejects_forward_question_compression_pointer() {
        let query = named_question(b"\0");
        let mut forward = query[..HEADER_LEN].to_vec();
        forward.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1, 0]);
        let mut response = query.clone();
        response[2] |= 0x80;
        assert_eq!(
            validate_response(&forward, &response),
            Err(ValidationError::QuestionMismatch)
        );
        forward[2] |= 0x80;
        assert_eq!(
            validate_response(&query, &forward),
            Err(ValidationError::QuestionMismatch)
        );
    }

    #[test]
    fn response_validation_keeps_non_single_question_and_rcode_policy() {
        for count in [0u16, 2] {
            let mut query = vec![0; HEADER_LEN];
            query[4..6].copy_from_slice(&count.to_be_bytes());
            let mut response = query.clone();
            response[2] |= 0x80;
            assert_eq!(validate_response(&query, &response), Ok(()));
        }
        let query = question(7, true);
        for rcode in 0..16 {
            let mut response = positive_response(0, 0, true);
            response[3] = 0x80 | rcode;
            assert_eq!(validate_response(&query, &response), Ok(()));
        }
    }

    #[test]
    fn accepts_question_pointer_to_an_earlier_root_label() {
        let query = named_question(b"\0");
        let mut response = query[..HEADER_LEN].to_vec();
        response[0] = 0; // The first ID octet doubles as the root label target.
        response[2] |= 0x80;
        response.extend_from_slice(&[0xc0, 0, 0, 1, 0, 1]);
        assert_eq!(validate_response(&query, &response), Ok(()));
    }

    /// Run with `cargo test --release benchmark_wire_validation -- --ignored --nocapture`.
    #[test]
    #[ignore = "manual wire validation hot-path benchmark"]
    fn benchmark_wire_validation() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITERATIONS: usize = 1_000_000;
        const SAMPLES: usize = 7;
        let short = b"\x07ExAmPlE\x03COM\0".to_vec();
        let mut long = Vec::new();
        for length in [63, 63, 63, 61] {
            long.push(length);
            long.resize(long.len() + usize::from(length), b'A');
        }
        long.push(0);
        for (name_kind, name) in [("short", short), ("long", long)] {
            let query = named_question(&name);
            let mut response = query.clone();
            response[2] |= 0x80;
            assert_eq!(validate_response(&query, &response), Ok(()));
            for _ in 0..100_000 {
                black_box(validate_response(black_box(&query), black_box(&response))).unwrap();
            }
            let mut samples = [0.0; SAMPLES];
            for sample in &mut samples {
                let start = Instant::now();
                for _ in 0..ITERATIONS {
                    black_box(validate_response(black_box(&query), black_box(&response))).unwrap();
                }
                *sample = start.elapsed().as_nanos() as f64 / ITERATIONS as f64;
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "validate {name_kind}: median={:.1} ns/op min={:.1} max={:.1}",
                samples[SAMPLES / 2],
                samples[0],
                samples[SAMPLES - 1]
            );
            let mut samples = [0.0; SAMPLES];
            for sample in &mut samples {
                let start = Instant::now();
                for _ in 0..ITERATIONS {
                    black_box(parse_query_meta(black_box(&query))).unwrap();
                }
                *sample = start.elapsed().as_nanos() as f64 / ITERATIONS as f64;
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "query meta {name_kind}: median={:.1} ns/op min={:.1} max={:.1}",
                samples[SAMPLES / 2],
                samples[0],
                samples[SAMPLES - 1]
            );
        }
    }

    #[test]
    fn walks_compressed_uncompressed_and_root_names() {
        let message = b"\x07ExAmPlE\x03COM\0\x03WWW\xc0\x00";
        let cases = [
            (0, 13, b"\x07example\x03com\0".as_slice()),
            (13, 19, b"\x03www\x07example\x03com\0".as_slice()),
            (12, 13, b"\0".as_slice()),
        ];
        for (start, end, expected) in cases {
            assert_eq!(skip_name(message, start), Some(end));
            let (name, decoded_end) = read_name(message, start).unwrap();
            assert_eq!(name, expected);
            assert_eq!(decoded_end, end);
        }
    }

    #[test]
    fn rejects_malformed_names_even_when_only_skipping() {
        let malformed = [
            b"".as_slice(),
            b"\x03ab",
            b"\x01a",
            b"\xc0",
            b"\xc0\x02",
            b"\xc0\x02\x03ab",
            b"\xc0\x00",
            b"\xc0\x02\xc0\x00",
            b"\x40\0",
            b"\x80\0",
        ];
        for message in malformed {
            assert!(
                skip_name(message, 0).is_none(),
                "malformed name: {message:?}"
            );
            assert!(
                read_name(message, 0).is_none(),
                "malformed name: {message:?}"
            );
        }
    }

    #[test]
    fn enforces_expanded_name_length_with_and_without_compression() {
        for (last_label_len, valid) in [(61, true), (62, false)] {
            let mut message = Vec::new();
            for length in [63, 63, 63, last_label_len] {
                message.push(length as u8);
                message.resize(message.len() + length, b'a');
            }
            message.push(0);
            let pointer_offset = message.len();
            message.extend_from_slice(&[0xc0, 0]);

            for (start, end) in [(0, pointer_offset), (pointer_offset, message.len())] {
                if valid {
                    assert_eq!(skip_name(&message, start), Some(end));
                    let (name, decoded_end) = read_name(&message, start).unwrap();
                    assert_eq!(name.len(), 255);
                    assert_eq!(decoded_end, end);
                } else {
                    assert_eq!(pointer_offset, 256);
                    assert!(skip_name(&message, start).is_none());
                    assert!(read_name(&message, start).is_none());
                }
            }
        }
    }

    #[test]
    fn permits_128_compression_jumps_but_rejects_129() {
        let mut message = vec![0];
        let mut previous = 0;
        for _ in 0..128 {
            let offset = message.len();
            let pointer = 0xc000 | u16::try_from(previous).unwrap();
            message.extend_from_slice(&pointer.to_be_bytes());
            previous = offset;
        }
        assert_eq!(skip_name(&message, previous), Some(message.len()));
        assert_eq!(
            read_name(&message, previous),
            Some((vec![0], message.len()))
        );

        let over_limit = message.len();
        let pointer = 0xc000 | u16::try_from(previous).unwrap();
        message.extend_from_slice(&pointer.to_be_bytes());
        assert!(skip_name(&message, over_limit).is_none());
        assert!(read_name(&message, over_limit).is_none());
    }
    #[test]
    fn queries_with_answer_or_authority_records_bypass_cache() {
        for authority in [false, true] {
            let mut query = positive_response(1, 60, false);
            query[2] &= 0x7f;
            if authority {
                query[6..10].copy_from_slice(&[0, 0, 0, 1]);
            }
            assert!(parse_query_meta(&query).is_none());
        }
    }

    #[test]
    fn cache_ttl_rejects_empty_referrals_and_badvers() {
        // NOERROR empty-answer referral (ANCOUNT=0, NSCOUNT=1) must not be cached.
        let mut referral = question(1, false);
        referral[2] = 0x81;
        referral[3] = 0x80;
        referral[8..10].copy_from_slice(&1u16.to_be_bytes());
        referral.extend_from_slice(&[0xc0, 0x0c, 0, 2, 0, 1]);
        referral.extend_from_slice(&3600u32.to_be_bytes());
        referral.extend_from_slice(&[0, 2, 0xc0, 0x0c]);
        assert_eq!(cache_ttl(&referral, 1), None);

        // BADVERS=16 (header RCODE=0, OPT EXTENDED-RCODE=1) must not be cached.
        let mut badvers = positive_response(1, 120, true);
        let opt_offset = questions_end(&badvers).unwrap() + 16;
        let opt = parse_rr(&badvers, opt_offset).unwrap();
        badvers[opt.ttl_offset] = 1;
        assert_eq!(cache_ttl(&badvers, 1), None);
    }

    fn record(owner: &[u8], kind: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
        let mut rr = owner.to_vec();
        rr.extend_from_slice(&kind.to_be_bytes());
        rr.extend_from_slice(&class.to_be_bytes());
        rr.extend_from_slice(&300u32.to_be_bytes());
        rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        rr.extend_from_slice(rdata);
        rr
    }

    /// A reply to `name` with the given QTYPE, QCLASS, RCODE and records.
    fn reply(
        name: &[u8],
        (qtype, qclass, rcode): (u16, u16, u8),
        answers: &[Vec<u8>],
        authorities: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut message = vec![0, 0, 0x81, 0x80 | rcode, 0, 1];
        for count in [answers.len(), authorities.len(), 0] {
            message.extend_from_slice(&(count as u16).to_be_bytes());
        }
        message.extend_from_slice(name);
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&qclass.to_be_bytes());
        for rr in answers.iter().chain(authorities) {
            message.extend_from_slice(rr);
        }
        message
    }

    fn soa(owner: &[u8]) -> Vec<u8> {
        let mut rdata = vec![0, 0];
        for field in [1u32, 2, 3, 4, 60] {
            rdata.extend_from_slice(&field.to_be_bytes());
        }
        record(owner, TYPE_SOA, 1, &rdata)
    }

    fn assert_fallback_ttl_is_capped(message: &[u8]) {
        let mut capped = message.to_vec();
        cap_all_ttls(&mut capped, 5);
        assert_ne!(capped, message, "a rejected reply must still be capped");
    }

    /// Check admission, and that a rejected reply still gets its TTL cap.
    fn assert_admission(message: &[u8], qtype: u16, expected: Option<u32>, case: &str) {
        assert_eq!(cache_ttl(message, qtype), expected, "{case}");
        assert_fallback_ttl_is_capped(message);
    }

    #[test]
    fn cache_requires_answers_of_the_requested_type() {
        let name = b"\x05alias\x04test\0";
        let target = b"\x06target\x04test\0";
        let zone = soa(b"\x04test\0");
        let a = |owner: &[u8]| record(owner, 1, 1, &[192, 0, 2, 1]);
        let aaaa = record(name, 28, 1, &[0; 16]);
        let cname = record(name, TYPE_CNAME, 1, target);
        let rrsig = record(name, TYPE_RRSIG, 1, &[0, 1]);
        for (case, qtype, rcode, answers, authorities, expected) in [
            ("other type", 1, 0, vec![aaaa.clone()], vec![], None),
            (
                "other type, SOA",
                1,
                0,
                vec![aaaa.clone()],
                vec![zone.clone()],
                None,
            ),
            (
                "other type, NXDOMAIN",
                1,
                3,
                vec![aaaa.clone()],
                vec![zone.clone()],
                None,
            ),
            ("mixed types", 1, 0, vec![a(name), aaaa], vec![], None),
            ("alias only", 1, 0, vec![cname.clone()], vec![], None),
            (
                "alias, SOA",
                1,
                0,
                vec![cname.clone()],
                vec![zone.clone()],
                Some(60),
            ),
            (
                "alias, address",
                1,
                0,
                vec![cname, a(target)],
                vec![],
                Some(300),
            ),
            ("signed", 1, 0, vec![a(name), rrsig], vec![], Some(300)),
            ("ANY", TYPE_ANY, 0, vec![a(name)], vec![], Some(300)),
            (
                "ANY, SOA",
                TYPE_ANY,
                0,
                vec![a(name)],
                vec![zone],
                Some(300),
            ),
        ] {
            let message = reply(name, (qtype, 1, rcode), &answers, &authorities);
            assert_admission(&message, qtype, expected, case);
        }
    }

    #[test]
    fn cache_requires_records_of_the_question_class() {
        let name = b"\x07version\x04bind\0";
        for (qclass, class, expected) in [
            (1, 1, Some(300)),
            (3, 3, Some(300)),
            (1, 3, None),
            (3, 1, None),
        ] {
            let answers = [record(name, 16, class, b"\x011")];
            let message = reply(name, (16, qclass, 0), &answers, &[]);
            assert_admission(&message, 16, expected, &format!("{qclass} {class}"));
        }
        let mut zone = soa(b"\0");
        for (class, expected) in [(1, Some(60)), (3, None)] {
            zone[4] = class; // CLASS follows the root owner and TYPE.
            let message = reply(name, (16, 1, 0), &[], &[zone.clone()]);
            assert_admission(&message, 16, expected, &format!("SOA class {class}"));
        }
    }

    #[test]
    fn cache_requires_answers_reachable_from_the_question() {
        let a = |owner: &[u8]| record(owner, 1, 1, &[192, 0, 2, 1]);
        let cname = |owner: &[u8], target: &[u8]| record(owner, TYPE_CNAME, 1, target);
        let (foo, bar, baz) = (b"\x03foo\0", b"\x03bar\0", b"\x03baz\0");
        let old = b"\x03old\0";
        let (below_old, below_new) = (b"\x01x\x03old\0", b"\x01x\x03new\0");
        let dname = record(old, TYPE_DNAME, 1, b"\x03new\0");
        let synthesized = vec![
            dname.clone(),
            record(old, TYPE_RRSIG, 1, &[0, TYPE_DNAME as u8]),
            cname(below_old, below_new),
            a(below_new),
        ];
        for (case, name, answers, cached) in [
            ("other case", &foo[..], vec![a(b"\x03FOO\0")], true),
            ("unrelated", foo, vec![a(bar)], false),
            ("extra unrelated", foo, vec![a(foo), a(bar)], false),
            (
                "reversed chain",
                foo,
                vec![a(baz), cname(bar, baz), cname(foo, bar)],
                true,
            ),
            ("broken chain", foo, vec![cname(foo, bar), a(baz)], false),
            (
                "loop",
                foo,
                vec![cname(foo, bar), cname(bar, foo), a(baz)],
                false,
            ),
            ("DNAME", below_old, synthesized, true),
            ("unrelated DNAME", foo, vec![dname, a(foo)], false),
        ] {
            let message = reply(name, (1, 1, 0), &answers, &[]);
            assert_admission(&message, 1, cached.then_some(300), case);
        }
        let malformed = [cname(foo, b"\x03bar\0\0"), a(bar)];
        assert_admission(&reply(foo, (1, 1, 0), &malformed, &[]), 1, None, "RDATA");
    }

    #[test]
    fn cache_requires_a_single_target_per_cname_owner() {
        let name = b"\x05multi\x04test\0";
        let (first, second) = (b"\x03one\x04test\0", b"\x03two\x04test\0");
        let cname = |target: &[u8]| record(name, TYPE_CNAME, 1, target);
        let a = |owner: &[u8]| record(owner, 1, 1, &[192, 0, 2, 1]);
        let rrsig = record(name, TYPE_RRSIG, 1, &[0, TYPE_CNAME as u8]);
        let cert = record(name, 37, 1, &[0; 6]);
        for (case, qtype, answers, cached) in [
            (
                "two targets",
                1,
                vec![cname(first), cname(second), a(first)],
                false,
            ),
            (
                "same target",
                1,
                vec![cname(first), cname(b"\x03ONE\x04test\0"), a(first)],
                true,
            ),
            ("address", 1, vec![cname(first), a(name)], false),
            ("signature", 1, vec![cname(first), rrsig, a(first)], true),
            // CERT is ordinary data, unlike the DNSSEC types.
            ("CERT", 37, vec![cname(first), cert], false),
        ] {
            let message = reply(name, (qtype, 1, 0), &answers, &[]);
            assert_admission(&message, qtype, cached.then_some(300), case);
        }
    }

    #[test]
    fn negative_cache_requires_the_soa_of_a_zone_on_the_alias_chain() {
        let name = b"\x03www\x04shop\0";
        let (middle, last) = (b"\x04edge\x03one\0", b"\x04host\x03cdn\0");
        let cname = |owner: &[u8], target: &[u8]| record(owner, TYPE_CNAME, 1, target);
        let chain = vec![cname(middle, last), cname(name, middle)];
        let cdn = soa(b"\x03cdn\0");
        for rcode in [0, 3] {
            for (case, answers, zone, expected) in [
                ("target zone", chain.clone(), cdn.clone(), Some(60)),
                ("question zone", chain.clone(), soa(b"\x04shop\0"), Some(60)),
                ("root", chain.clone(), soa(b"\0"), Some(60)),
                ("other zone", chain.clone(), soa(b"\x05other\0"), None),
                ("no alias", vec![], cdn.clone(), None),
                ("no alias, own zone", vec![], soa(b"\x04shop\0"), Some(60)),
                ("partial label", vec![], soa(b"\x03hop\0"), None),
            ] {
                let message = reply(name, (28, 1, rcode), &answers, &[zone]);
                assert_admission(&message, 28, expected, case);
            }
        }
        // The SOA beside a positive answer sets no lifetime.
        let mut positive = chain;
        positive.push(record(last, 28, 1, &[0; 16]));
        let message = reply(name, (28, 1, 0), &positive, &[cdn]);
        assert_admission(&message, 28, Some(300), "positive");
    }

    #[test]
    fn long_reversed_alias_chain_is_walked_in_linear_time() {
        // Rescanning the records for each hop would take over 20 seconds and
        // stall the only runtime thread.
        let name = |i: u32| format!("\x04{i:04}\0").into_bytes();
        let answers: Vec<_> = (0..3_000)
            .rev()
            .map(|i| record(&name(i), TYPE_CNAME, 1, &name(i + 1)))
            .collect();
        let message = reply(&name(0), (TYPE_CNAME, 1, 0), &answers, &[]);
        let start = std::time::Instant::now();
        assert_eq!(cache_ttl(&message, TYPE_CNAME), Some(300));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn bootstrap_ips_ignore_answers_owned_by_an_unrelated_name() {
        let response = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, b'd', b'n', b's', 7, b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1, 9, b'u', b'n', b'r', b'e', b'l', b'a', b't',
            b'e', b'd', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1, 0, 0, 1, 0x2c,
            0, 4, 192, 0, 2, 53,
        ];
        let (ips, _) = parse_bootstrap_ips(&response).unwrap();
        assert!(ips.is_empty());
    }

    fn bootstrap_reply(name: &[u8], answers: &[(&[u8], u16, u32, &[u8])]) -> Vec<u8> {
        let mut message = vec![0, 0, 0x81, 0x80, 0, 1];
        message.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        message.extend_from_slice(&[0; 4]);
        message.extend_from_slice(name);
        message.extend_from_slice(&[0, 1, 0, 1]);
        for (owner, kind, ttl, rdata) in answers {
            message.extend_from_slice(owner);
            message.extend_from_slice(&kind.to_be_bytes());
            message.extend_from_slice(&[0, 1]);
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            message.extend_from_slice(rdata);
        }
        message
    }

    #[test]
    fn bootstrap_ips_expire_with_the_aliases_that_lead_to_them() {
        let (a, b, c) = (b"\x01a\0", b"\x01b\0", b"\x01c\0");
        let ip = [192, 0, 2, 53];
        let expected = vec![std::net::IpAddr::from(ip)];
        for (first, second, address, ttl) in [
            (300, 200, 100, 100),
            (300, 20, 100, 20),
            (0, 200, 100, 0),
            (0x8000_0000, 200, 100, 0),
        ] {
            // Records may arrive in any order and any letter case.
            let reply = bootstrap_reply(
                a,
                &[
                    (c, 1, address, &ip),
                    (b"\x01B\0", 5, second, c),
                    (a, 5, first, b),
                    // An unrelated alias and address change nothing.
                    (b"\x01x\0", 5, 1, b"\x01y\0"),
                    (b"\x01y\0", 1, 1, &[192, 0, 2, 99]),
                ],
            );
            assert_eq!(parse_bootstrap_ips(&reply), Ok((expected.clone(), ttl)));
        }
        let looped = bootstrap_reply(a, &[(a, 5, 300, b), (b, 5, 300, a), (c, 1, 300, &ip)]);
        assert!(parse_bootstrap_ips(&looped).unwrap().0.is_empty());
    }

    #[test]
    fn bootstrap_duplicate_aliases_expire_at_their_shortest_ttl_in_any_order() {
        let (name, target) = (b"\x01a\0", b"\x01b\0");
        let limits = [300u32, 1, 0, i32::MAX as u32, 1 << 31, u32::MAX];
        let v4 = [192, 0, 2, 53];
        let v6 = [0x20; 16];
        for (kind, data, expected) in [
            (1, &v4[..], std::net::IpAddr::from(v4)),
            (28, &v6[..], std::net::IpAddr::from(v6)),
        ] {
            for first in limits {
                for second in limits {
                    let shortest = if first.max(second) >= 1 << 31 {
                        0
                    } else {
                        first.min(second).min(600)
                    };
                    for at in 0..=2 {
                        let mut records: Vec<(&[u8], u16, u32, &[u8])> = vec![
                            (name, 5, first, target),
                            (b"\x01A\0", 5, second, b"\x01B\0"),
                        ];
                        records.insert(at, (target, kind, 600, data));
                        let mut packet = bootstrap_reply(name, &records);
                        packet[HEADER_LEN + name.len() + 1] = kind as u8;
                        assert_eq!(
                            parse_bootstrap_ips(&packet),
                            Ok((vec![expected], shortest)),
                            "type={kind} first={first} second={second} address={at}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bootstrap_ignores_the_other_address_family_and_its_ttl() {
        let name = b"\x01a\0";
        let (v4, v6) = ([192, 0, 2, 53], [0x20; 16]);
        let mut reply = bootstrap_reply(name, &[(name, 1, 300, &v4), (name, 28, 1, &v6)]);
        assert_eq!(parse_bootstrap_ips(&reply), Ok((vec![v4.into()], 300)));
        let question_type = HEADER_LEN + name.len() + 1;
        reply[question_type] = 28;
        assert_eq!(parse_bootstrap_ips(&reply), Ok((vec![v6.into()], 1)));

        for (offset, value) in [(question_type, 16), (question_type + 2, 3), (5, 0), (5, 2)] {
            let mut invalid = reply.clone();
            invalid[offset] = value;
            assert!(parse_bootstrap_ips(&invalid).is_err(), "{offset}={value}");
        }
    }

    #[test]
    fn bootstrap_walks_a_long_reversed_alias_chain_in_linear_time() {
        // Rescanning the records for each hop took over 20 seconds for a
        // 64 KiB TCP reply and would stall the only runtime thread.
        let names: Vec<_> = (0..=3_000)
            .map(|i| format!("\x04{i:04}\0").into_bytes())
            .collect();
        let ip = [192, 0, 2, 53];
        let mut answers: Vec<(&[u8], u16, u32, &[u8])> = vec![(&names[3_000], 1, 300, &ip)];
        answers.extend(
            names
                .windows(2)
                .rev()
                .map(|pair| (&pair[0][..], 5, 300, &pair[1][..])),
        );
        let reply = bootstrap_reply(&names[0], &answers);
        let start = std::time::Instant::now();
        assert_eq!(parse_bootstrap_ips(&reply), Ok((vec![ip.into()], 300)));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn whole_response_expires_with_the_shortest_ordinary_record() {
        for (ttl, expected) in [(0u32, None), (1, Some(1)), (0x8000_0001, None)] {
            for mut resp in [positive_response(1, 300, false), negative_response(90, 60)] {
                let mut ns = resp.clone();
                ns[9] += 1;
                ns.extend_from_slice(&[0xc0, 12, 0, 2, 0, 1]);
                ns.extend_from_slice(&ttl.to_be_bytes());
                ns.extend_from_slice(&[0, 2, 0xc0, 12]);
                assert_eq!(cache_ttl(&ns, 1), expected);

                resp[11] = 1;
                resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
                resp.extend_from_slice(&ttl.to_be_bytes());
                resp.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
                assert_eq!(cache_ttl(&resp, 1), expected);
            }
        }
    }

    #[test]
    fn servfail_requires_a_complete_question_and_no_transaction_data() {
        let mut reply = servfail_response(&question(1, false));
        assert_eq!(cache_ttl(&reply, 1), Some(1));
        for end in 0..reply.len() {
            assert_eq!(cache_ttl(&reply[..end], 1), None);
        }
        for (index, value) in [(2, 0x83), (2, 0x01), (5, 0), (7, 1), (9, 1), (11, 1)] {
            let mut invalid = reply.clone();
            invalid[index] = value;
            assert_eq!(cache_ttl(&invalid, 1), None);
        }
        reply[11] = 1;
        let mut opt = minimal_opt(0x8000);
        let end = reply.len();
        reply.extend_from_slice(&opt);
        assert_eq!(cache_ttl(&reply, 1), Some(1));
        for index in [5, 6] {
            reply[end + index] = 1;
            assert_eq!(cache_ttl(&reply, 1), None);
            reply[end + index] = 0;
        }
        opt[10] = 6;
        reply[end..].copy_from_slice(&opt);
        reply.extend_from_slice(&[0, 15, 0, 2, 0, 0]);
        assert_eq!(cache_ttl(&reply, 1), None);
    }

    #[test]
    fn transaction_specific_edns_bypasses_cache_but_keeps_first_negative_cap() {
        let ede = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 7, 0, 15, 0, 3, 0, 0, b'a'];
        let mut resp = negative_response(90, 60);
        let soa = questions_end(&resp).unwrap() + 6;
        resp[11] = 1;
        resp.extend_from_slice(&ede);
        cap_negative_ttl(&mut resp, 5);
        assert_eq!(read_u32(&resp, soa), Some(5));
        assert!(resp.ends_with(&ede));
        assert_eq!(cache_ttl(&resp, 1), None);

        let mut resp = positive_response(1, 300, false);
        resp[11] = 1;
        resp.extend_from_slice(&ede);
        assert_eq!(cache_ttl(&resp, 1), None);
        let mut duplicate = positive_response(1, 300, true);
        duplicate[11] = 2;
        duplicate.extend_from_within(duplicate.len() - 11..);
        assert_eq!(cache_ttl(&duplicate, 1), None);
    }

    #[test]
    fn verify_suffix_boundaries() {
        // Reference compares whole labels, never a dotted candidate. Include
        // the scan/binary search crossover and a label containing a dot.
        let alphabet: [&[u8]; 6] = [b"a", b"A", b"b", b"a.b", b".", b"\xff"];
        let mut cases = 0;
        for size in [1, 8, 9] {
            let mut rules = [
                "b", "a", "a.b", "a.a", "b.b", "b.a", "b.a.b", "a.b.a", "a.b.a.b",
            ][..size]
                .to_vec();
            rules.sort_by(|a, b| suffix_order(a.as_bytes(), b.as_bytes()));
            for depth in 0..=4 {
                for mut index in 0..alphabet.len().pow(depth) {
                    let mut labels = Vec::new();
                    let mut name = Vec::new();
                    for _ in 0..depth {
                        let label = alphabet[index % alphabet.len()];
                        index /= alphabet.len();
                        labels.push(label);
                        name.push(label.len() as u8);
                        name.extend_from_slice(label);
                    }
                    name.push(0);
                    let expected = rules.iter().position(|rule| {
                        let mut actual = labels.iter().rev();
                        rule.rsplit('.').all(|part| {
                            actual
                                .next()
                                .is_some_and(|a| a.eq_ignore_ascii_case(part.as_bytes()))
                        })
                    });
                    let query = named_question(&name);
                    let meta = parse_query_meta(&query).unwrap();
                    assert_eq!(match_key_suffix(meta.key(), &rules), expected, "{labels:?}");
                    assert_eq!(match_domain_suffix(&query, &rules), expected);
                    if labels.iter().all(|l| !l.contains(&b'.') && l.is_ascii()) {
                        let dotted_name: Vec<u8> = labels
                            .iter()
                            .enumerate()
                            .flat_map(|(i, l)| {
                                (i > 0)
                                    .then_some(b'.')
                                    .into_iter()
                                    .chain(l.iter().map(u8::to_ascii_lowercase))
                            })
                            .collect();
                        assert_eq!(match_suffix(&dotted_name, &rules), expected);
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 4665);
    }

    #[test]
    fn verify_suffix_table() {
        // Exhaustively verify SuffixTable against the independent label-by-label
        // oracle across empty, small linear (<=8), hashed (>8), duplicate rules,
        // literal dots inside labels, non-UTF-8 octets, and uncompressed QNAMEs.
        let alphabet: [&[u8]; 6] = [b"a", b"A", b"b", b"a.b", b".", b"\xff"];
        let mut cases = 0usize;
        for size in [0, 1, 8, 9] {
            let mut rules = [
                "b", "a", "a.b", "a.a", "b.b", "b.a", "b.a.b", "a.b.a", "a.b.a.b",
            ][..size]
                .to_vec();
            rules.sort_by(|a, b| suffix_order(a.as_bytes(), b.as_bytes()));
            let table = SuffixTable::new(&rules);
            assert_eq!(table.is_empty(), size == 0);
            for depth in 0..=4 {
                for mut index in 0..alphabet.len().pow(depth) {
                    let mut labels = Vec::new();
                    let mut name = Vec::new();
                    for _ in 0..depth {
                        let label = alphabet[index % alphabet.len()];
                        index /= alphabet.len();
                        labels.push(label);
                        name.push(label.len() as u8);
                        name.extend_from_slice(label);
                    }
                    name.push(0);
                    let expected = rules.iter().position(|rule| {
                        let mut actual = labels.iter().rev();
                        rule.rsplit('.').all(|part| {
                            actual
                                .next()
                                .is_some_and(|a| a.eq_ignore_ascii_case(part.as_bytes()))
                        })
                    });
                    let query = named_question(&name);
                    let meta = parse_query_meta(&query).unwrap();
                    assert_eq!(table.match_key(meta.key()), expected, "{labels:?}");
                    assert_eq!(table.match_qname(meta.qname()), expected, "{labels:?}");
                    assert_eq!(table.match_query(&query), expected, "{labels:?}");
                    cases += 1;
                }
            }
        }
        // Duplicate rules must keep the first (lowest) index in both small and hashed modes.
        let mut dup_rules: Vec<String> = (0..16).map(|i| format!("r{i:02}.test")).collect();
        dup_rules.insert(1, "r00.test".into());
        let dup_table = SuffixTable::new(&dup_rules);
        assert_eq!(
            dup_table.match_query(&named_question(b"\x03www\x03r00\x04test\0")),
            Some(0)
        );
        assert_eq!(cases, 4 * (1 + 6 + 36 + 216 + 1296));
    }

    #[test]
    fn verify_ttl_offset_aging() {
        // Precomputed TTL offsets must age every cacheable response byte-for-byte
        // identically to full wire re-parsing (`adjust_ttls`), covering inline
        // (<=8 RRs) and overflow (>8 RRs), OPT preservation, negative SOA, and SERVFAIL.
        let mut cases = 0usize;
        let elapsed_values = [0u64, 1, 17, 59, 60, 300, u64::from(u32::MAX)];
        for rr_count in [1u16, 2, 8, 9, 20] {
            for with_opt in [false, true] {
                let mut msg = question(1, false);
                msg[2] = 0x81;
                msg[3] = 0x80;
                msg[6..8].copy_from_slice(&rr_count.to_be_bytes());
                for i in 0..rr_count {
                    let ttl = 60u32 + u32::from(i) * 10;
                    msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    msg.extend_from_slice(&ttl.to_be_bytes());
                    msg.extend_from_slice(&[0, 4, 192, 0, 2, (i as u8) + 1]);
                }
                if with_opt {
                    msg[11] = 1;
                    msg.extend_from_slice(&minimal_opt(0x8000));
                }
                let policy = cache_policy(&msg, 1).expect("cacheable positive reply");
                assert_eq!(policy.ttl_offsets.as_slice().len(), usize::from(rr_count));
                for elapsed in elapsed_values {
                    let mut expected = msg.clone();
                    assert!(adjust_ttls(&mut expected, elapsed));
                    let mut slab =
                        Vec::with_capacity(msg.len() + policy.ttl_offsets.as_slice().len() * 2);
                    slab.extend_from_slice(&msg);
                    for &off in policy.ttl_offsets.as_slice() {
                        slab.extend_from_slice(&off.to_ne_bytes());
                    }
                    age_ttl_offsets(&mut slab, msg.len(), elapsed);
                    assert_eq!(&slab[..msg.len()], &expected[..]);
                    cases += 1;
                }
            }
        }
        // Negative SOA + OPT and SERVFAIL + OPT.
        let mut neg = negative_response(120, 60);
        neg[11] = 1;
        neg.extend_from_slice(&minimal_opt(0x8000));
        let mut sf = servfail_response(&question(1, false));
        sf[11] = 1;
        sf.extend_from_slice(&minimal_opt(0));
        for msg in [neg, sf] {
            let policy = cache_policy(&msg, 1).expect("cacheable reply");
            for elapsed in elapsed_values {
                let mut expected = msg.clone();
                assert!(adjust_ttls(&mut expected, elapsed));
                let mut slab =
                    Vec::with_capacity(msg.len() + policy.ttl_offsets.as_slice().len() * 2);
                slab.extend_from_slice(&msg);
                for &off in policy.ttl_offsets.as_slice() {
                    slab.extend_from_slice(&off.to_ne_bytes());
                }
                age_ttl_offsets(&mut slab, msg.len(), elapsed);
                assert_eq!(&slab[..msg.len()], &expected[..]);
                cases += 1;
            }
        }
        assert_eq!(cases, (5 * 2 + 2) * elapsed_values.len());
    }

    #[test]
    #[ignore = "manual TTL aging benchmark: precomputed offsets vs wire re-parse"]
    fn benchmark_ttl_aging() {
        use std::hint::black_box;
        for rr_count in [1u16, 32, 250] {
            let mut msg = question(1, false);
            msg[2] = 0x81;
            msg[3] = 0x80;
            msg[6..8].copy_from_slice(&rr_count.to_be_bytes());
            for _ in 0..rr_count {
                msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                msg.extend_from_slice(&3600u32.to_be_bytes());
                msg.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
            }
            let policy = cache_policy(&msg, 1).unwrap();
            let mut slab = Vec::with_capacity(msg.len() + policy.ttl_offsets.as_slice().len() * 2);
            slab.extend_from_slice(&msg);
            for &off in policy.ttl_offsets.as_slice() {
                slab.extend_from_slice(&off.to_ne_bytes());
            }
            let mut reparse = msg.clone();
            let mut s_reparse = [0.0; 7];
            let mut s_offsets = [0.0; 7];
            for sample in 0..7 {
                let start = std::time::Instant::now();
                for _ in 0..50_000 {
                    assert!(adjust_ttls(black_box(&mut reparse), black_box(1)));
                }
                s_reparse[sample] = start.elapsed().as_nanos() as f64 / 50_000.;
                let start = std::time::Instant::now();
                for _ in 0..50_000 {
                    age_ttl_offsets(black_box(&mut slab), msg.len(), black_box(1));
                }
                s_offsets[sample] = start.elapsed().as_nanos() as f64 / 50_000.;
            }
            s_reparse.sort_by(f64::total_cmp);
            s_offsets.sort_by(f64::total_cmp);
            println!(
                "RRs={rr_count} adjust_ttls={:.1} ns age_ttl_offsets={:.1} ns speedup={:.2}x",
                s_reparse[3],
                s_offsets[3],
                s_reparse[3] / s_offsets[3]
            );
        }
    }

    #[test]
    #[ignore = "manual suffix table benchmark"]
    fn benchmark_suffix_table() {
        use std::hint::black_box;
        let rules = (0..512)
            .map(|i| format!("r{i:03}.test"))
            .collect::<Vec<_>>();
        for size in [1, 512] {
            let table = SuffixTable::new(&rules[..size]);
            let name = b"\x04host\x04r000\x04test\0";
            let q = named_question(b"\x04HOST\x04R000\x04TeSt\0");
            for (kind, mode) in [("qname", 0), ("query", 1)] {
                let mut samples = [0.0; 9];
                for sample in &mut samples {
                    let start = std::time::Instant::now();
                    for _ in 0..200_000 {
                        let got = if mode == 0 {
                            table.match_qname(black_box(name))
                        } else {
                            table.match_query(black_box(&q))
                        };
                        assert_eq!(got, Some(0));
                    }
                    *sample = start.elapsed().as_nanos() as f64 / 200_000.;
                }
                samples.sort_by(f64::total_cmp);
                println!("table rules={size} {kind} median={:.1} ns", samples[4]);
            }
        }
    }

    #[test]
    #[ignore = "manual suffix selection benchmark"]
    fn benchmark_route_lookup() {
        use std::hint::black_box;
        let rules = (0..512)
            .map(|i| format!("r{i:03}.test"))
            .collect::<Vec<_>>();
        for size in [1, 512] {
            let rules = &rules[..size];
            {
                let name = b"\x04HOST\x04R000\x04TeSt\0";
                let q = named_question(name);
                let mut samples = [0.0; 9];
                for sample in &mut samples {
                    let start = std::time::Instant::now();
                    for _ in 0..100_000 {
                        assert_eq!(
                            match_domain_suffix(black_box(&q), black_box(rules)),
                            Some(0)
                        );
                    }
                    *sample = start.elapsed().as_nanos() as f64 / 100_000.;
                }
                samples.sort_by(f64::total_cmp);
                println!("rules={size} median={:.1} ns", samples[4]);
            }
        }
    }

    #[test]
    fn split_lookup_matches_a_linear_scan_across_equal_length_rules_and_parents() {
        let mut rules: Vec<_> = (0..512).map(|i| format!("n{i:03}.example")).collect();
        rules.extend(["example".into(), "x.n007.example".into()]);
        rules.sort_by(|a, b| suffix_order(a.as_bytes(), b.as_bytes()));
        for i in [0, 7, 42, 256, 511, 512] {
            for tail in ["EXAMPLE", "missing"] {
                let name = format!("X.N{i:03}.{tail}");
                let mut wire = Vec::new();
                for label in name.split('.') {
                    wire.push(label.len() as u8);
                    wire.extend_from_slice(label.as_bytes());
                }
                wire.push(0);
                let name = name.to_ascii_lowercase();
                let expected = rules.iter().position(|rule| {
                    name == *rule || name.strip_suffix(rule).is_some_and(|p| p.ends_with('.'))
                });
                assert_eq!(
                    match_domain_suffix(&named_question(&wire), &rules),
                    expected
                );
            }
        }
        let binary = named_question(b"\x01\xff\x07EXAMPLE\0");
        assert_eq!(match_domain_suffix(&binary, &rules), Some(rules.len() - 1));
    }

    #[test]
    fn literal_dots_preserve_real_parents_without_creating_label_boundaries() {
        for size in [2, 16] {
            let mut rules = vec!["corp.test".to_owned(), "test".to_owned()];
            rules.extend((2..size).map(|i| format!("other{i}.test")));
            rules.sort_by(|a, b| suffix_order(a.as_bytes(), b.as_bytes()));
            let matched = |name: &[u8]| {
                match_domain_suffix(&named_question(name), &rules).map(|i| rules[i].as_str())
            };
            assert_eq!(
                matched(b"\x09Floor 3.2\x04_ipp\x04_tcp\x04CoRp\x04TeSt\0"),
                Some("corp.test")
            );
            assert_eq!(
                matched(b"\x03a.b\x03c.d\x04corp\x04test\0"),
                Some("corp.test")
            );
            assert_eq!(matched(b"\x04corp\x06x.corp\x04test\0"), Some("test"));
            assert_eq!(matched(b"\x09corp.test\0"), None);
            assert_eq!(matched(b"\x03a.b\x04corp\x04test\x40"), None);
        }
    }

    #[test]
    fn verify_encrypted_query_validation() {
        // Independent oracle over QR, OPCODE, section counts, OPT/EDNS shapes,
        // non-OPT additional records, truncations, and trailing bytes.
        let base_q = b"\x03www\x04test\0\0\x01\0\x01";
        let a_rr = [1, b'a', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
        let tsig_rr = [0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0];
        let empty_opt = minimal_opt(0);
        let mut padded_opt = minimal_opt(0).to_vec();
        padded_opt[10] = 6;
        padded_opt.extend_from_slice(&[0, 12, 0, 2, 0, 0]);
        let mut bad_tlv_opt = minimal_opt(0).to_vec();
        bad_tlv_opt[10] = 5; // declares 5 bytes, option says len=2 -> 6 bytes needed
        bad_tlv_opt.extend_from_slice(&[0, 12, 0, 2, 0]);
        let mut non_root_opt = vec![1, b'a', 0];
        non_root_opt.extend_from_slice(&empty_opt[1..]);

        #[derive(Clone, Copy)]
        enum ArKind {
            None,
            EmptyOpt,
            PaddedOpt,
            BadTlvOpt,
            NonRootOpt,
            DupOpt,
            NonOptA,
            Tsig,
        }
        let ar_kinds = [
            ArKind::None,
            ArKind::EmptyOpt,
            ArKind::PaddedOpt,
            ArKind::BadTlvOpt,
            ArKind::NonRootOpt,
            ArKind::DupOpt,
            ArKind::NonOptA,
            ArKind::Tsig,
        ];

        let mut checked = 0usize;
        for qr in [0u8, 1] {
            for opcode in [0u8, 1, 5] {
                for qd in [0u16, 1, 2] {
                    for an in [0u16, 1] {
                        for ns in [0u16, 1] {
                            for ar_kind in ar_kinds {
                                let ar_count: u16 = match ar_kind {
                                    ArKind::None => 0,
                                    ArKind::DupOpt => 2,
                                    _ => 1,
                                };
                                let mut msg = vec![0x12, 0x34, (qr << 7) | (opcode << 3) | 1, 0];
                                msg.extend_from_slice(&qd.to_be_bytes());
                                msg.extend_from_slice(&an.to_be_bytes());
                                msg.extend_from_slice(&ns.to_be_bytes());
                                msg.extend_from_slice(&ar_count.to_be_bytes());
                                for _ in 0..qd {
                                    msg.extend_from_slice(base_q);
                                }
                                for _ in 0..an + ns {
                                    msg.extend_from_slice(&a_rr);
                                }
                                match ar_kind {
                                    ArKind::None => {}
                                    ArKind::EmptyOpt => msg.extend_from_slice(&empty_opt),
                                    ArKind::PaddedOpt => msg.extend_from_slice(&padded_opt),
                                    ArKind::BadTlvOpt => msg.extend_from_slice(&bad_tlv_opt),
                                    ArKind::NonRootOpt => msg.extend_from_slice(&non_root_opt),
                                    ArKind::DupOpt => {
                                        msg.extend_from_slice(&empty_opt);
                                        msg.extend_from_slice(&empty_opt);
                                    }
                                    ArKind::NonOptA => msg.extend_from_slice(&a_rr),
                                    ArKind::Tsig => msg.extend_from_slice(&tsig_rr),
                                }

                                let malformed = matches!(
                                    ar_kind,
                                    ArKind::BadTlvOpt | ArKind::NonRootOpt | ArKind::DupOpt
                                );
                                let unsupported = qr != 0
                                    || opcode != 0
                                    || qd != 1
                                    || an != 0
                                    || ns != 0
                                    || matches!(ar_kind, ArKind::NonOptA | ArKind::Tsig);
                                let expected = if malformed {
                                    Err(1)
                                } else if unsupported {
                                    Err(4)
                                } else {
                                    Ok(())
                                };
                                assert_eq!(
                                    validate_encrypted_query(&msg),
                                    expected,
                                    "qr={qr} op={opcode} qd={qd} an={an} ns={ns}"
                                );
                                checked += 1;

                                // Trailing garbage byte must always be FORMERR.
                                let mut trailing = msg.clone();
                                trailing.push(0);
                                assert_eq!(validate_encrypted_query(&trailing), Err(1));
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        // Every proper truncation prefix of a valid EDNS query must be FORMERR.
        let mut valid_edns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        valid_edns.extend_from_slice(base_q);
        valid_edns.extend_from_slice(&padded_opt);
        assert_eq!(validate_encrypted_query(&valid_edns), Ok(()));
        for cut in 0..valid_edns.len() {
            assert_eq!(
                validate_encrypted_query(&valid_edns[..cut]),
                Err(1),
                "cut={cut}"
            );
            checked += 1;
        }
        assert_eq!(checked, 2 * 3 * 3 * 2 * 2 * 8 * 2 + valid_edns.len());
    }

    #[test]
    fn match_domain_suffix_enforces_label_boundary_longest_match_and_case_insensitivity() {
        let suffixes = ["corp.example.com", "example.com", "internal"];

        assert_eq!(
            match_domain_suffix(&named_question(b"\x07ExAmPlE\x03CoM\0"), &suffixes),
            Some(1)
        );
        assert_eq!(
            match_domain_suffix(
                &named_question(b"\x03api\x04CORP\x07example\x03cOm\0"),
                &suffixes
            ),
            Some(0)
        );
        assert_eq!(
            match_domain_suffix(&named_question(b"\x03nas\x08INTERNAL\0"), &suffixes),
            Some(2)
        );
        assert_eq!(
            match_domain_suffix(&named_question(b"\x0anotexample\x03com\0"), &suffixes),
            None
        );
        assert_eq!(
            match_domain_suffix(
                &named_question(b"\x07example\x03com\x04evil\x03org\0"),
                &suffixes
            ),
            None
        );
        assert_eq!(
            match_domain_suffix(&named_question(b"\x0ccorp.example\x03com\0"), &suffixes),
            None
        );
        assert_eq!(match_domain_suffix(&named_question(b"\0"), &suffixes), None);
    }

    #[test]
    fn bootstrap_reads_the_extended_rcode() {
        let owner: &[u8] = &[0xc0, 0x0c];
        let mut reply = bootstrap_reply(b"\x01a\0", &[(owner, 1, 60, &[192, 0, 2, 1])]);
        reply[11] = 1;
        reply.extend_from_slice(&minimal_opt(0));
        assert!(parse_bootstrap_ips(&reply).is_ok());
        let ttl = reply.len() - 6;
        reply[ttl] = 1; // BADVERS: 16 in EDNS, 0 in the header.
        assert!(parse_bootstrap_ips(&reply).is_err());
    }
}
