//! Read only the first ClientHello from a bounded copy of the TCP prefix.
//! The visible SNI may be an ECH outer name or an arbitrary client claim.
//! Callers must independently tie the candidate to the original destination.
use rustls::server::{Acceptor, ClientHello};

#[cfg(test)]
mod tests;

pub(crate) const LIMIT: usize = 20 * 1024;
const MAX_RECORDS: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Inspection {
    NeedMore,
    Name(String),
    Unavailable,
}

pub(crate) fn inspect(bytes: &[u8]) -> Inspection {
    inspect_with(bytes, |_| {})
}

// Observe the complete, parsed hello independently of whether it carries a
// usable server name. The observer cannot change the routing candidate.
pub(crate) fn inspect_with(bytes: &[u8], observe: impl FnOnce(&ClientHello<'_>)) -> Inspection {
    // Check framing before allocating a parser. A slow sender may split the
    // handshake header itself, or send one TLS record in many TCP segments.
    let mut prefix = [0; 6]; // handshake type, u24 body length, legacy_version
    let mut plain = 0;
    let mut offset = 0;
    for _ in 0..MAX_RECORDS {
        let record = &bytes[offset..];
        if offset + 5 >= LIMIT
            || record.first().is_some_and(|&b| b != 22)
            || record.get(1).is_some_and(|&b| b != 3)
            || record.get(2).is_some_and(|&b| !(1..=3).contains(&b))
        {
            return Inspection::Unavailable;
        }
        let Some(&[_, _, _, hi, lo]) = record.first_chunk() else {
            return Inspection::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let end = offset + 5 + len;
        if !(1..=16384).contains(&len) || end > LIMIT {
            return Inspection::Unavailable;
        }
        let Some(fragment) = bytes.get(offset + 5..end) else {
            return Inspection::NeedMore;
        };
        if plain < prefix.len() {
            let n = len.min(prefix.len() - plain);
            prefix[plain..plain + n].copy_from_slice(&fragment[..n]);
        }
        offset = end;
        plain += len;
        if prefix[0] != 1 || prefix[1] != 0 {
            return Inspection::Unavailable;
        }
        if plain < prefix.len() {
            continue;
        }
        let total = 4 + usize::from(u16::from_be_bytes([prefix[2], prefix[3]]));
        if prefix[4..] != [3, 3] || total < plain || total - plain > LIMIT - offset {
            return Inspection::Unavailable;
        }
        if total == plain {
            return parse(&bytes[..offset], observe);
        }
    }
    Inspection::Unavailable
}

fn parse(mut input: &[u8], observe: impl FnOnce(&ClientHello<'_>)) -> Inspection {
    // Acceptor checks the entire extension block, including repeated SNI.
    // It never gets a socket, a certificate, or a way to write an alert.
    let mut acceptor = Acceptor::default();
    while !input.is_empty() {
        if !matches!(acceptor.read_tls(&mut input), Ok(1..)) {
            return Inspection::Unavailable;
        }
        match acceptor.accept() {
            Ok(None) => continue,
            Ok(Some(accepted)) => {
                let hello = accepted.client_hello();
                observe(&hello);
                let Some(host) = hello.server_name() else {
                    return Inspection::Unavailable;
                };
                // rustls validates DNS labels, rejects IP literals and numeric
                // final labels, and folds case. Exclude local and service names.
                if !routable_name(host) {
                    return Inspection::Unavailable;
                }
                return Inspection::Name(host.to_owned());
            }
            Err(_) => return Inspection::Unavailable,
        }
    }
    Inspection::Unavailable
}

pub(crate) fn routable_name(host: &str) -> bool {
    host.contains('.')
        && !host.contains('_')
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && host != "home.arpa"
        && !host.ends_with(".home.arpa")
        && !crate::dns::local_zone(host)
}
