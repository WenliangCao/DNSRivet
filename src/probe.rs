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
    fn probe_follows_aliases_and_rejects_nodata_unrelated_addresses_and_loops() {
        let mut reply = Message::from_vec(QUERY).unwrap();
        reply.metadata.message_type = MessageType::Response;
        let name = reply.queries[0].name().clone();
        let mid = Name::from_ascii("alias.example.").unwrap();
        let end = Name::from_ascii("target.example.").unwrap();
        let alias = |from, to| Record::from_rdata(from, 30, RData::CNAME(CNAME(to)));
        let address =
            |owner| Record::from_rdata(owner, 30, RData::A(A("192.0.2.1".parse().unwrap())));
        reply.add_answer(alias(name.clone(), mid.clone()));
        let result = |m: &Message| check_response(&m.to_vec().unwrap());
        assert_eq!(result(&reply), Err("no terminal A answer"));
        reply.add_answer(address(end.clone()));
        assert_eq!(result(&reply), Err("no terminal A answer"));
        let mut cycle = reply.clone();
        cycle.add_answer(alias(mid.clone(), name));
        assert_eq!(result(&cycle), Err("no terminal A answer"));
        reply.add_answer(alias(mid, end));
        assert_eq!(result(&reply), Ok(()));
        reply.answers[1].dns_class = DNSClass::CH;
        assert!(result(&reply).is_err());
    }

    #[test]
    fn probe_rejects_conflicting_answers_in_either_order() {
        let mut reply = Message::from_vec(QUERY).unwrap();
        reply.metadata.message_type = MessageType::Response;
        let owner = reply.queries[0].name().clone();
        let first = Name::from_ascii("first.example.").unwrap();
        let second = Name::from_ascii("second.example.").unwrap();
        let address = |n| RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, n)));
        // Both aliases resolve, so either one alone would pass the probe.
        reply.add_answer(Record::from_rdata(first.clone(), 30, address(1)));
        reply.add_answer(Record::from_rdata(second.clone(), 30, address(2)));
        let alias = RData::CNAME(CNAME(first));
        let other = RData::CNAME(CNAME(second));
        let conflict = Err("conflicting A/CNAME answer");
        for (left, right, expected) in [
            (address(1), address(2), Ok(())),
            (alias.clone(), alias.clone(), Ok(())),
            (address(1), alias.clone(), conflict),
            (alias, other, conflict),
        ] {
            let mut message = reply.clone();
            message.add_answer(Record::from_rdata(owner.clone(), 30, left));
            message.add_answer(Record::from_rdata(owner.clone(), 30, right));
            assert_eq!(check_response(&message.to_vec().unwrap()), expected);
            message.answers.reverse();
            assert_eq!(check_response(&message.to_vec().unwrap()), expected);
        }
    }
}
