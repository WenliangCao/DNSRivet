//! Shared readiness check for the local listener and direct upstream probes.

use crate::wire;
use std::collections::HashMap;

pub const QUERY: &[u8] =
    b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

/// The caller checks the transaction ID. Require a terminal IN/A for example.com
/// or the end of its alias chain, regardless of answer order.
pub fn check_response(bytes: &[u8]) -> Result<(), &'static str> {
    wire::validate_response(QUERY, bytes).map_err(|_| "mismatched probe response")?;
    if bytes.len() < 12 {
        return Err("malformed response");
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
    let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
    let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);

    let (qname, qend) = wire::read_name(bytes, 12).ok_or("malformed response")?;
    let mut offset = qend.checked_add(4).ok_or("malformed response")?;
    if offset > bytes.len() {
        return Err("malformed response");
    }
    for _ in 1..qdcount {
        let (_, end) = wire::read_name(bytes, offset).ok_or("malformed response")?;
        offset = end.checked_add(4).ok_or("malformed response")?;
        if offset > bytes.len() {
            return Err("malformed response");
        }
    }

    // Multiple addresses and repeated copies of the same alias agree. An
    // alias cannot share its owner with an address or a different target.
    #[derive(Clone, PartialEq, Eq)]
    enum Answer {
        Address,
        Alias(Vec<u8>),
    }

    let mut answers: HashMap<Vec<u8>, Answer> = HashMap::new();
    let mut conflict = false;
    for _ in 0..ancount {
        let (owner, _) = wire::read_name(bytes, offset).ok_or("malformed response")?;
        let rr = wire::parse_rr(bytes, offset).ok_or("malformed response")?;
        offset = rr.end;
        if rr.class != 1 {
            continue;
        }
        let answer = match rr.kind {
            1 => {
                if rr.rdlen != 4 {
                    return Err("malformed response");
                }
                Answer::Address
            }
            5 => {
                let (target, end) =
                    wire::read_name(bytes, rr.rdata_offset).ok_or("malformed response")?;
                if end != rr.end {
                    return Err("malformed response");
                }
                Answer::Alias(target)
            }
            _ => continue,
        };
        if let Some(previous) = answers.insert(owner, answer.clone())
            && previous != answer
        {
            conflict = true;
        }
    }

    let mut rcode = u16::from(bytes[3] & 0x0f);
    for _ in 0..nscount {
        offset = wire::parse_rr(bytes, offset)
            .ok_or("malformed response")?
            .end;
    }
    for _ in 0..arcount {
        let rr = wire::parse_rr(bytes, offset).ok_or("malformed response")?;
        if rr.kind == 41 {
            rcode |= u16::from(bytes[rr.ttl_offset]) << 4;
        }
        offset = rr.end;
    }
    if offset != bytes.len() {
        return Err("trailing data");
    }

    match rcode {
        0 => {}
        2 => return Err("SERVFAIL"),
        3 => return Err("NXDOMAIN"),
        5 => return Err("REFUSED"),
        _ => return Err("DNS error"),
    }
    if qdcount != 1 {
        return Err("missing question");
    }
    if crate::upstream::legacy::is_truncated(bytes) {
        return Err("truncated response");
    }
    if conflict {
        return Err("conflicting A/CNAME answer");
    }

    let mut owner = qname;
    // Removing each hop bounds the walk even for a CNAME cycle.
    while let Some(answer) = answers.remove(&owner) {
        match answer {
            Answer::Address => return Ok(()),
            Answer::Alias(target) => owner = target,
        }
    }
    Err("no terminal A answer")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_rr(packet: &mut Vec<u8>, owner: &[u8], rtype: u16, class: u16, rdata: &[u8]) {
        packet.extend_from_slice(owner);
        packet.extend_from_slice(&rtype.to_be_bytes());
        packet.extend_from_slice(&class.to_be_bytes());
        packet.extend_from_slice(&30u32.to_be_bytes());
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(rdata);
    }

    #[test]
    fn rejects_probe_question_with_forward_compression_pointer() {
        let mut response = QUERY[..12].to_vec();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1]);
        let owner = b"\x07example\x03com\0";
        append_rr(&mut response, owner, 1, 1, &[192, 0, 2, 1]);
        assert_eq!(check_response(&response), Err("mismatched probe response"));
    }

    #[test]
    fn verify_alias_conflicts() {
        let names: [&[u8]; 3] = [
            b"\x07example\x03com\0",
            b"\x03mid\x07example\0",
            b"\x03end\x07example\0",
        ];
        // Each owner can have an address or point to any of the three names.
        // Include a second address at the root and an unrelated class at the end.
        let mut alphabet: Vec<(usize, u8, Vec<u8>)> = Vec::new();
        for (owner, name) in names.iter().enumerate() {
            for target in 0..=3 {
                let mut rr = Vec::new();
                match names.get(target) {
                    Some(alias) => append_rr(&mut rr, name, 5, 1, alias),
                    None => append_rr(&mut rr, name, 1, 1, &[192, 0, 2, 1]),
                }
                alphabet.push((owner, 1u8 << target, rr));
            }
        }
        let mut second = Vec::new();
        append_rr(&mut second, names[0], 1, 1, &[192, 0, 2, 2]);
        alphabet.push((0, 8, second));
        let mut other = Vec::new();
        append_rr(&mut other, names[2], 1, 3, &[192, 0, 2, 1]); // CH class
        alphabet.push((2, 0, other));

        let mut base = QUERY.to_vec();
        base[2] |= 0x80;
        let base_len = base.len();
        let mut checked = 0;
        for count in 0..=4 {
            for sequence in 0..alphabet.len().pow(count) {
                let mut edges = [0u8; 3];
                let mut code = sequence;
                base.truncate(base_len);
                base[6..8].copy_from_slice(&(count as u16).to_be_bytes());
                for _ in 0..count {
                    let (owner, edge, rr) = &alphabet[code % alphabet.len()];
                    code /= alphabet.len();
                    edges[*owner] |= edge;
                    base.extend_from_slice(rr);
                }
                // Independent oracle. Compute reachability from the question by
                // set union. Bit 3 represents any terminal IN address.
                let mut reachable = 1u8;
                for _ in 0..3 {
                    for (i, edge) in edges.iter().enumerate() {
                        if reachable & (1 << i) != 0 {
                            reachable |= edge;
                        }
                    }
                }
                let expected = if edges.iter().any(|v| v.count_ones() > 1) {
                    Err("conflicting A/CNAME answer")
                } else if reachable & 8 != 0 {
                    Ok(())
                } else {
                    Err("no terminal A answer")
                };
                assert_eq!(
                    check_response(&base),
                    expected,
                    "{count} records, sequence {sequence}, edges {edges:?}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 41_371);
    }

    /// The readiness probe, the bootstrap resolver and cache admission read the
    /// same answer section for different purposes. Each may be stricter than
    /// the next, but a reply that one trusts must not mean something else to a
    /// more lenient one.
    #[test]
    fn verify_answer_readers_agree() {
        // [cache admission, readiness probe, bootstrap resolver]
        let accepted = |reply: &[u8]| {
            [
                wire::cache_policy(reply, 1).is_some_and(|p| p.positive),
                check_response(reply).is_ok(),
                wire::parse_bootstrap_ips(reply).is_ok_and(|(ips, _)| !ips.is_empty()),
            ]
        };
        let names: [&[u8]; 3] = [
            b"\x07example\x03com\0",
            b"\x03mid\x07example\0",
            b"\x03end\x07example\0",
        ];
        // Every owner with every type, target and class: (owner, edge, packet).
        // An edge names the alias target, 3 an address and 4 data to ignore.
        let mut alphabet = Vec::new();
        for (owner, name) in names.iter().enumerate() {
            for class in [1u16, 3] {
                for edge in 0..=4 {
                    let mut rr = Vec::new();
                    match edge {
                        3 => append_rr(&mut rr, name, 1, class, &[192, 0, 2, 1]),
                        4 => append_rr(&mut rr, name, 16, class, &[1, b'x']),
                        target => append_rr(&mut rr, name, 5, class, names[target]),
                    }
                    alphabet.push((owner, if class == 1 { edge } else { 4 }, rr));
                }
            }
        }
        let mut counts = [0; 4];
        for count in 0..=3u32 {
            for mut code in 0..alphabet.len().pow(count) {
                let mut reply = QUERY.to_vec();
                reply[2] |= 0x80;
                reply[7] = count as u8;
                let mut edges = [0u8; 3];
                for _ in 0..count {
                    let (owner, edge, rr) = &alphabet[code % alphabet.len()];
                    code /= alphabet.len();
                    reply.extend_from_slice(rr);
                    if *edge < 4 {
                        edges[*owner] |= 1 << edge;
                    }
                }
                let contradictory = edges.iter().any(|edge| edge.count_ones() > 1);
                let readers = accepted(&reply);
                let [cached, probed, resolved] = readers;
                assert!(!cached || probed, "{readers:?} {edges:?}");
                // Bootstrap also takes an address from a contradictory reply:
                // the TLS handshake decides whether that address is the server.
                assert!(
                    probed == resolved || (resolved && contradictory),
                    "{readers:?} {edges:?}"
                );
                counts[readers.iter().filter(|&&reader| reader).count()] += 1;
                // No reader accepts bytes the header does not declare, or
                // fewer than it declares.
                reply.push(0);
                assert_eq!(accepted(&reply), [false; 3], "trailing byte");
                reply.truncate(reply.len() - 2);
                assert_eq!(accepted(&reply), [false; 3], "missing byte");
            }
        }
        assert_eq!(counts, [24_920, 630, 2_350, 31]);
    }
}
