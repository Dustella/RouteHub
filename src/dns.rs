//! Minimal DNS wire format (RFC 1035) for A/AAAA queries over DoH.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// A recursive query with ID 0, as RFC 8484 recommends for cacheability.
pub fn encode_query(name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let invalid = || format!("invalid domain name {name:?}");
    if name.is_empty() || name.len() > 253 {
        return Err(invalid());
    }
    let mut message = Vec::with_capacity(12 + name.len() + 6);
    message.extend_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(invalid());
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(message)
}

/// The response code and every answer record of type `qtype`.
pub fn decode_answers(message: &[u8], qtype: u16) -> Result<(u8, Vec<String>), String> {
    let malformed = || "malformed DNS response".to_owned();
    let header = message.get(..12).ok_or_else(malformed)?;
    let rcode = header[3] & 0x0f;
    let questions = u16::from_be_bytes([header[4], header[5]]);
    let answer_count = u16::from_be_bytes([header[6], header[7]]);

    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(message, i).ok_or_else(malformed)? + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..answer_count {
        i = skip_name(message, i).ok_or_else(malformed)?;
        let fixed = message.get(i..i + 10).ok_or_else(malformed)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let len = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        i += 10;
        let data = message.get(i..i + len).ok_or_else(malformed)?;
        i += len;
        if rtype != qtype {
            continue; // e.g. the CNAME chain leading to the address records
        }
        let address = match *data {
            [a, b, c, d] if rtype == TYPE_A => Ipv4Addr::new(a, b, c, d).to_string(),
            _ if rtype == TYPE_AAAA && data.len() == 16 => {
                Ipv6Addr::from(<[u8; 16]>::try_from(data).map_err(|_| malformed())?).to_string()
            }
            _ => return Err(malformed()),
        };
        answers.push(address);
    }
    Ok((rcode, answers))
}

/// Index just past the (possibly compressed) name starting at `i`.
fn skip_name(message: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *message.get(i)?;
        match len & 0xc0 {
            0xc0 => return Some(i + 2).filter(|&end| end <= message.len()),
            0 if len == 0 => return Some(i + 1),
            0 => i += usize::from(len) + 1,
            _ => return None,
        }
    }
}

pub fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".to_owned(),
        1 => "FORMERR".to_owned(),
        2 => "SERVFAIL".to_owned(),
        3 => "NXDOMAIN".to_owned(),
        4 => "NOTIMP".to_owned(),
        5 => "REFUSED".to_owned(),
        other => format!("RCODE{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response to `query` holding one compressed-name answer per `rdata`.
    fn response(query: &[u8], rcode: u8, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2] |= 0x80;
        message[3] = (message[3] & 0xf0) | rcode;
        message[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for (rtype, rdata) in answers {
            message.extend_from_slice(&[0xc0, 12]);
            message.extend_from_slice(&rtype.to_be_bytes());
            message.extend_from_slice(&CLASS_IN.to_be_bytes());
            message.extend_from_slice(&300u32.to_be_bytes());
            message.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            message.extend_from_slice(rdata);
        }
        message
    }

    #[test]
    fn round_trips_addresses_and_skips_other_records() {
        let query = encode_query("sailing.node.", TYPE_A).unwrap();
        assert_eq!(&query[12..26], b"\x07sailing\x04node\x00");
        let cname = b"\x03cdn\xc0\x0c";
        let reply = response(&query, 0, &[(5, cname), (TYPE_A, &[120, 83, 13, 168]), (TYPE_A, &[1, 2, 3, 4])]);
        assert_eq!(
            decode_answers(&reply, TYPE_A).unwrap(),
            (0, vec!["120.83.13.168".to_owned(), "1.2.3.4".to_owned()])
        );

        let query = encode_query("example.com", TYPE_AAAA).unwrap();
        let v6: [u8; 16] = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(decode_answers(&response(&query, 0, &[(TYPE_AAAA, &v6)]), TYPE_AAAA).unwrap().1, ["2001:db8::1"]);
    }

    #[test]
    fn reports_rcode_without_answers() {
        let query = encode_query("sailing.node", TYPE_A).unwrap();
        assert_eq!(decode_answers(&response(&query, 3, &[]), TYPE_A).unwrap(), (3, vec![]));
        assert_eq!(rcode_name(3), "NXDOMAIN");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(encode_query("", TYPE_A).is_err());
        assert!(encode_query("a..b", TYPE_A).is_err());
        assert!(encode_query(&"a".repeat(64), TYPE_A).is_err());
        let query = encode_query("a.b", TYPE_A).unwrap();
        let reply = response(&query, 0, &[(TYPE_A, &[1, 2, 3, 4])]);
        for cut in [5, 14, reply.len() - 2] {
            assert!(decode_answers(&reply[..cut], TYPE_A).is_err(), "truncated at {cut}");
        }
        assert!(decode_answers(&response(&query, 0, &[(TYPE_A, &[1, 2, 3])]), TYPE_A).is_err());
    }
}
