//! Shared readiness check for the local listener and direct upstream probes.

use hickory_net::proto::op::{Message, ResponseCode};
use hickory_net::proto::rr::{DNSClass, RData};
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
    let mut answers = HashMap::new();
    for record in &message.answers {
        if record.dns_class == DNSClass::IN && matches!(record.data, RData::A(_) | RData::CNAME(_))
        {
            answers.insert(&record.name, &record.data);
        }
    }
    let mut owner = question.name();
    // Removing each hop bounds the walk even for a CNAME cycle.
    while let Some(data) = answers.remove(owner) {
        match data {
            RData::A(_) => return Ok(()),
            RData::CNAME(alias) => owner = &alias.0,
            _ => break,
        }
    }
    Err("no terminal A answer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_follows_aliases_and_rejects_nodata_unrelated_addresses_and_loops() {
        use hickory_net::proto::op::MessageType;
        use hickory_net::proto::rr::{
            Name, Record,
            rdata::{A, CNAME},
        };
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
}
