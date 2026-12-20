//! Shared readiness check for the local listener and direct upstream probes.

use hickory_net::proto::op::{Message, ResponseCode};
use hickory_net::proto::rr::{DNSClass, Name, RData};
use std::collections::HashMap;

pub const QUERY: &[u8] =
    b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

/// The caller checks the transaction ID. Require a terminal IN/A for example.com
/// or the end of its alias chain, regardless of answer order.
pub fn check_response(bytes: &[u8]) -> Result<(), &'static str> {
    crate::wire::validate_response(QUERY, bytes).map_err(|_| "mismatched probe response")?;
    let Ok(message) = Message::from_vec(bytes) else {
        return Err("malformed response");
    };
    match message.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::ServFail => return Err("SERVFAIL"),
        ResponseCode::NXDomain => return Err("NXDOMAIN"),
        ResponseCode::Refused => return Err("REFUSED"),
        _ => return Err("DNS error"),
    }
    let [question] = message.queries.as_slice() else {
        return Err("missing question");
    };
    if crate::upstream::legacy::is_truncated(bytes) {
        return Err("truncated response");
    }
    // Multiple addresses and repeated copies of the same alias agree. An
    // alias cannot share its owner with an address or a different target.
    #[derive(Clone, Copy, PartialEq)]
    enum Answer<'a> {
        Address,
        Alias(&'a Name),
    }
    let mut answers = HashMap::new();
    for record in &message.answers {
        if record.dns_class != DNSClass::IN {
            continue;
        }
        let answer = match &record.data {
            RData::A(_) => Answer::Address,
            RData::CNAME(alias) => Answer::Alias(&alias.0),
            _ => continue,
        };
        if let Some(previous) = answers.insert(&record.name, answer)
            && previous != answer
        {
            return Err("conflicting A/CNAME answer");
        }
    }
    let mut owner = question.name();
    // Removing each hop bounds the walk even for a CNAME cycle.
    while let Some(answer) = answers.remove(owner) {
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
    use hickory_net::proto::op::MessageType;
    use hickory_net::proto::rr::{
        Record,
        rdata::{A, CNAME},
    };

    #[test]
    fn verify_alias_conflicts() {
        let mut reply = Message::from_vec(QUERY).unwrap();
        reply.metadata.message_type = MessageType::Response;
        let names = [
            reply.queries[0].name().clone(),
            Name::from_ascii("mid.example.").unwrap(),
            Name::from_ascii("end.example.").unwrap(),
        ];
        // Each owner can have an address or point to any of the three names.
        // Include a second address at the root and an unrelated class at the end.
        let mut alphabet = Vec::new();
        for (owner, name) in names.iter().enumerate() {
            for target in 0..=3 {
                let data = match names.get(target) {
                    Some(alias) => RData::CNAME(CNAME(alias.clone())),
                    None => RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 1))),
                };
                alphabet.push((
                    owner,
                    1u8 << target,
                    Record::from_rdata(name.clone(), 30, data),
                ));
            }
        }
        let second = RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 2)));
        alphabet.push((0, 8, Record::from_rdata(names[0].clone(), 30, second)));
        let mut other = alphabet[11].2.clone();
        other.dns_class = DNSClass::CH;
        alphabet.push((2, 0, other));
        let mut checked = 0;
        for count in 0..=4 {
            for sequence in 0..alphabet.len().pow(count) {
                let mut edges = [0u8; 3];
                let mut code = sequence;
                reply.answers.clear();
                for _ in 0..count {
                    let (owner, edge, record) = &alphabet[code % alphabet.len()];
                    code /= alphabet.len();
                    edges[*owner] |= edge;
                    reply.add_answer(record.clone());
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
                    check_response(&reply.to_vec().unwrap()),
                    expected,
                    "{count} records, sequence {sequence}, edges {edges:?}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 41_371);
    }
}
