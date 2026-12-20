//! Small DNS wire helpers used on the cache hot path.
//!
//! Hickory remains the protocol implementation for upstream transports. These
//! helpers deliberately parse only the fields needed for cache safety, TTL
//! aging, and UDP response truncation.

const HEADER_LEN: usize = 12;
const TYPE_SOA: u16 = 6;
const TYPE_OPT: u16 = 41;
// Bound negative caching to ten minutes, even for long-lived zone SOAs.
pub const MAX_NEGATIVE_TTL: u32 = 600;

/// A canonical, length-delimited wire name, QTYPE, QCLASS and flags. Keep
/// lookup storage on the stack. The LRU owns only the used bytes on insert.
#[derive(Debug)]
pub struct QueryMeta {
    bytes: [u8; 255 + 4 + 1],
    name_len: u8,
    pub udp_size: usize,
}

impl QueryMeta {
    pub fn key(&self) -> &[u8] {
        &self.bytes[..self.name_len as usize + 5]
    }

    pub fn qname(&self) -> &[u8] {
        &self.bytes[..self.name_len as usize]
    }

    pub fn qtype(&self) -> u16 {
        let n = self.name_len as usize;
        u16::from_be_bytes([self.bytes[n], self.bytes[n + 1]])
    }

    pub fn edns(&self) -> bool {
        self.bytes[self.name_len as usize + 4] & 0x40 != 0
    }

    pub fn do_bit(&self) -> bool {
        self.bytes[self.name_len as usize + 4] & 0x80 != 0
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
pub fn parse_query_meta(message: &[u8]) -> Option<QueryMeta> {
    if message.get(4..10)? != [0, 1, 0, 0, 0, 0] || message[2] & 0xf9 != 1 {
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
    let mut bytes = [0; 260];
    bytes[..n + 4].copy_from_slice(question);
    bytes[..n].make_ascii_lowercase();
    // Only ASCII letters fold. Label lengths are <= 63. QTYPE/QCLASS must
    // stay binary even when one of their octets looks like an ASCII letter.
    bytes[n + 4] =
        (message[3] & 0x30) | (u8::from(edns.present) << 6) | ((edns.control >> 8) as u8 & 0x80);
    Some(QueryMeta {
        bytes,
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

pub struct CachePolicy {
    pub ttl: u32,
    // Keep offsets for cache normalization and the optional split TTL cap.
    // Normal positive responses need no heap allocation here.
    pub negative_soa_ttls: Vec<usize>,
    /// Only a single empty, root-owned EDNS(0) OPT can be rebuilt in place.
    pub opt_offset: Option<usize>,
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
        negative_soa_ttls: Vec::new(),
        opt_offset: edns.present.then_some(offset),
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
    let records = response_ttls(message, query_type)?;
    let limit = records
        .negative
        .map_or(86_400, |soa| soa.min(MAX_NEGATIVE_TTL));
    let ttl = records.packet_ttl.min(limit);
    (ttl > 0).then_some(CachePolicy {
        ttl,
        negative_soa_ttls: records.soa_offsets,
        opt_offset: records.opt_offset,
    })
}

struct ResponseTtls {
    // Packet expiry is independent of the first split reply's SOA cap.
    packet_ttl: u32,
    negative: Option<u32>,
    soa_offsets: Vec<usize>,
    opt_offset: Option<usize>,
}

/// Validate the complete message before exposing offsets for in-place edits.
fn response_ttls(message: &[u8], query_type: u16) -> Option<ResponseTtls> {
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
    let mut has_requested_answer = false;

    for index in 0..answers + authorities + additionals {
        let rr = parse_rr(message, offset)?;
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
        }
        // Additional SIG(0) or TSIG authenticates the message, including TTLs.
        if index >= answers + authorities && matches!(rr.kind, 24 | 250) {
            return None;
        }
        let in_answer = index < answers;
        let in_authority = index >= answers && index < answers + authorities;

        if in_answer {
            has_requested_answer |= rr.kind == query_type;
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
    if let Some(records) = response_ttls(message, qtype)
        && let Some(soa) = records.negative
    {
        let ttl = soa.min(cap).to_be_bytes();
        for offset in records.soa_offsets {
            message[offset..offset + 4].copy_from_slice(&ttl);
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
    let mut pos = opt.rdata_offset;
    while pos < opt.end {
        let len = read_u16(query, pos + 2).ok_or(FORMERR)?;
        pos += 4 + usize::from(len);
    }
    (pos == opt.end).then_some(true).ok_or(FORMERR)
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
    let mut name = [0u8; 255];
    let len = if let Some(plain) = plain_name(query) {
        name[..plain.len()].copy_from_slice(plain);
        plain.len()
    } else {
        let mut len = 0;
        walk_name(query, HEADER_LEN, |label| {
            name[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        })?;
        len
    };
    let labels = &mut name[..len - 1];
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
pub fn match_key_suffix(key: &[u8], rules: &[impl AsRef<str>]) -> Option<usize> {
    let len = key.len().checked_sub(6)?;
    let mut buf = [0; 255];
    let labels = buf.get_mut(..len)?;
    labels.copy_from_slice(&key[..len]);
    match_suffix(dotted(labels)?, rules)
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
struct ResourceRecord {
    kind: u16,
    class: u16,
    ttl: u32,
    ttl_offset: usize,
    rdata_offset: usize,
    rdlen: usize,
    end: usize,
}

fn parse_rr(message: &[u8], offset: usize) -> Option<ResourceRecord> {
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
fn read_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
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
    loop {
        let len = *message.get(cursor)?;
        if len & 0xc0 == 0xc0 {
            let next = *message.get(cursor + 1)?;
            let pointer = (usize::from(len & 0x3f) << 8) | usize::from(next);
            if pointer >= message.len() || jumps >= 128 {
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

    fn compressed_question(name: &[u8], prefix_len: usize) -> Vec<u8> {
        let mut message = named_question(&name[..prefix_len]);
        message.truncate(HEADER_LEN + prefix_len);
        // Point beyond QTYPE/QCLASS to a suffix stored later in the message.
        // walk_name has always permitted both forward and backward pointers.
        let suffix = message.len() + 6;
        let pointer = 0xc000 | u16::try_from(suffix).unwrap();
        message.extend_from_slice(&pointer.to_be_bytes());
        message.extend_from_slice(&[0, 1, 0, 1]);
        message.extend_from_slice(&name[prefix_len..]);
        message
    }

    #[test]
    fn verify_question_comparison() {
        // The reference expands both names, folds ASCII, then compares binary
        // fields. It never uses plain_name or the verbatim echo shortcut.
        fn canonical(packet: &[u8]) -> Option<Vec<u8>> {
            let (mut name, end) = read_name(packet, HEADER_LEN)?;
            name.extend_from_slice(packet.get(end..end + 4)?);
            Some(name)
        }
        let name = b"\x03A.\xff\x01Z\0";
        let encodings = [
            named_question(name),
            compressed_question(name, 0),
            compressed_question(name, 4),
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
                    let decoded = canonical(&input);
                    for other in encodings.iter().chain([&input]) {
                        let expected = decoded.is_some() && decoded == canonical(other);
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
        assert_eq!(checked, (11 + 13 + 13) * 256 * 8);
        assert!(accepted > 0 && accepted < checked);
    }

    #[test]
    fn validates_questions_across_compression_encodings() {
        for name in [
            b"\0".as_slice(),
            b"\x07ExAmPlE\x03COM\0",
            b"\x03www\x07ExAmPlE\x03COM\0",
            b"\x03A\xffZ\0", // Only ASCII octets are folded.
        ] {
            let encodings = [
                named_question(name),
                compressed_question(name, 0),
                compressed_question(name, usize::from(name[0]) + usize::from(name[0] != 0)),
            ];
            for query in &encodings {
                for encoded in &encodings {
                    let mut response = encoded.clone();
                    response[2] |= 0x80;
                    // Fold only label payloads, not compression pointer bytes.
                    let mut offset = HEADER_LEN;
                    while response[offset] & 0xc0 == 0 {
                        let len = usize::from(response[offset]);
                        response[offset + 1..offset + 1 + len].make_ascii_lowercase();
                        if len == 0 {
                            break;
                        }
                        offset += 1 + len;
                    }
                    assert_eq!(validate_response(query, &response), Ok(()));
                }
            }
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
            for query in [named_question(&name), compressed_question(&name, 0)] {
                for mut response in [named_question(&name), compressed_question(&name, 64)] {
                    response[2] |= 0x80;
                    assert_eq!(validate_response(&query, &response), expected);
                }
            }
        }
    }

    #[test]
    fn validates_question_compression_jump_boundary() {
        let query = named_question(b"\0");
        for (jumps, expected) in [(128, Ok(())), (129, Err(ValidationError::QuestionMismatch))] {
            let mut compressed = compressed_question(b"\0", 0);
            compressed.pop(); // Replace the suffix root with a forward pointer chain.
            for _ in 1..jumps {
                let pointer = 0xc000 | u16::try_from(compressed.len() + 2).unwrap();
                compressed.extend_from_slice(&pointer.to_be_bytes());
            }
            compressed.push(0);
            let mut response = query.clone();
            response[2] |= 0x80;
            assert_eq!(validate_response(&compressed, &response), expected);
            compressed[2] |= 0x80;
            assert_eq!(validate_response(&query, &compressed), expected);
        }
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
            for (encoding, mut response) in [
                ("uncompressed", query.clone()),
                ("compressed", compressed_question(&name, 0)),
                (
                    "compressed-suffix",
                    compressed_question(&name, usize::from(name[0]) + 1),
                ),
            ] {
                response[2] |= 0x80;
                assert_eq!(validate_response(&query, &response), Ok(()));
                for _ in 0..100_000 {
                    black_box(validate_response(black_box(&query), black_box(&response))).unwrap();
                }
                let mut samples = [0.0; SAMPLES];
                for sample in &mut samples {
                    let start = Instant::now();
                    for _ in 0..ITERATIONS {
                        black_box(validate_response(black_box(&query), black_box(&response)))
                            .unwrap();
                    }
                    *sample = start.elapsed().as_nanos() as f64 / ITERATIONS as f64;
                }
                samples.sort_by(f64::total_cmp);
                println!(
                    "validate {name_kind} {encoding}: median={:.1} ns/op min={:.1} max={:.1}",
                    samples[SAMPLES / 2],
                    samples[0],
                    samples[SAMPLES - 1]
                );
            }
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
                    let mut offset = 0;
                    for label in labels {
                        let compressed = compressed_question(&name, offset);
                        assert_eq!(match_domain_suffix(&compressed, &rules), expected);
                        offset += 1 + label.len();
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 4665);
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
            for compressed in [false, true] {
                let name = b"\x04HOST\x04R000\x04TeSt\0";
                let q = if compressed {
                    compressed_question(name, 5)
                } else {
                    named_question(name)
                };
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
                println!(
                    "rules={size} compressed={compressed} median={:.1} ns",
                    samples[4]
                );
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
            let compressed = compressed_question(b"\x03a.b\x04corp\x04test\0", 4);
            let index = match_domain_suffix(&compressed, &rules).unwrap();
            assert_eq!(rules[index], "corp.test");
        }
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
}
