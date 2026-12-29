use std::sync::Arc;
use std::sync::OnceLock;

use super::FakeIp;
use crate::socks::Target;

const TTL: u32 = 60;
const FORMERR: u16 = 1;
const SERVFAIL: u16 = 2;
const NOTIMP: u16 = 4;
const REFUSED: u16 = 5;

struct Query<'a> {
    question: &'a [u8],
    name: String,
    kind: u16,
    class: u16,
    edns: Option<(u8, bool)>,
}

fn word(bytes: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(pos..pos + 2)?.try_into().ok()?,
    ))
}

impl<'a> Query<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        if word(packet, 4)? != 1 || word(packet, 6)? != 0 || word(packet, 8)? != 0 {
            return None;
        }
        let extra = word(packet, 10)?;
        let mut pos = 12;
        let mut name = String::new();
        loop {
            let len = usize::from(*packet.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            // A single question starts at offset 12. No earlier name is available
            // to compress against; reject compression, extended labels and non-host names.
            if len > 63 || pos + len - 12 > 254 {
                return None;
            }
            let label = packet.get(pos..pos + len)?;
            if !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.extend(label.iter().map(|c| char::from(c.to_ascii_lowercase())));
            pos += len;
        }
        let kind = word(packet, pos)?;
        let class = word(packet, pos + 2)?;
        pos += 4;
        let question = &packet[12..pos];
        let edns = match extra {
            0 if pos == packet.len() => None,
            1 if packet.get(pos) == Some(&0) && word(packet, pos + 1)? == 41 => {
                let version = *packet.get(pos + 6)?;
                let dnssec = word(packet, pos + 7)? & 0x8000 != 0;
                let size = usize::from(word(packet, pos + 9)?);
                pos += 11;
                if pos + size != packet.len() {
                    return None;
                }
                while pos < packet.len() {
                    let len = usize::from(word(packet, pos + 2)?);
                    pos += 4 + len;
                    if pos > packet.len() {
                        return None;
                    }
                }
                Some((version, dnssec))
            }
            _ => return None,
        };
        Some(Self {
            question,
            name,
            kind,
            class,
            edns,
        })
    }
}

fn header(packet: &[u8], flags: u16, rcode: u16) -> Vec<u8> {
    let mut answer = vec![0; 12];
    answer[..2].copy_from_slice(&packet[..2]);
    // Final, unauthenticated local answer. Preserve the opcode, RD and CD.
    let flags = 0x8080 | flags & 0x7910 | rcode;
    answer[2..4].copy_from_slice(&flags.to_be_bytes());
    answer
}

fn local_zones(setting: &str) -> Vec<String> {
    setting
        .split_whitespace()
        .filter_map(|entry| entry.strip_prefix('/')?.strip_suffix('/'))
        .filter(|entry| {
            !entry.is_empty()
                && entry.split('/').all(|zone| {
                    zone.len() <= 253
                        && zone.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && label
                                    .bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                        })
                })
        })
        .flat_map(|entry| entry.split('/').map(str::to_ascii_lowercase))
        .collect()
}

fn in_zone(name: &str, zones: &[String]) -> bool {
    zones.iter().any(|zone| {
        name == zone
            || name
                .strip_suffix(zone)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

pub(crate) fn local_zone(name: &str) -> bool {
    static ZONES: OnceLock<Vec<String>> = OnceLock::new();
    let zones = ZONES.get_or_init(|| {
        local_zones(&std::env::var("ELYSIUM_WORLD_LOCAL_DNS_ZONES").unwrap_or_default())
    });
    in_zone(name, zones)
}

async fn local_reply(packet: &[u8], tcp: bool) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    static PORT: OnceLock<Option<u16>> = OnceLock::new();
    let port = PORT
        .get_or_init(|| match std::env::var("ELYSIUM_WORLD_LOCAL_DNS_PORT") {
            Ok(port) => port.parse::<u16>().ok().filter(|port| *port != 0),
            Err(_) => Some(53),
        })
        .ok_or(std::io::ErrorKind::NotConnected)?;
    let server = (std::net::Ipv4Addr::LOCALHOST, port);
    let mut reply = vec![0; super::MAX_QUERY + 1];
    let length = if tcp {
        let mut socket = tokio::net::TcpStream::connect(server).await?;
        socket.write_u16(packet.len() as u16).await?;
        socket.write_all(packet).await?;
        let len = usize::from(socket.read_u16().await?);
        if len > super::MAX_QUERY {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        socket.read_exact(&mut reply[..len]).await?;
        len
    } else {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(server).await?;
        socket.send(packet).await?;
        socket.recv(&mut reply).await?
    };
    if length > super::MAX_QUERY {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    reply.truncate(length);
    Ok(reply)
}

#[cfg(test)]
pub(super) async fn answer(map: &Arc<FakeIp>, packet: &[u8]) -> Option<Vec<u8>> {
    managed_answer(map, packet, false, None, None).await
}

pub(super) async fn managed_answer(
    map: &Arc<FakeIp>,
    packet: &[u8],
    tcp: bool,
    policy: Option<&super::Policy>,
    client: Option<std::net::IpAddr>,
) -> Option<Vec<u8>> {
    answer_with_map(Some(map),packet,tcp,policy,client).await
}

pub(super) async fn answer_with_map(
    map: Option<&Arc<FakeIp>>,
    packet: &[u8],
    tcp: bool,
    policy: Option<&super::Policy>,
    client: Option<std::net::IpAddr>,
) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let flags = word(packet, 2)?;
    if flags & 0x8000 != 0 {
        return None;
    }
    if flags & 0x7800 != 0 {
        return Some(header(packet, flags, NOTIMP));
    }
    let Some(query) = Query::parse(packet) else {
        return Some(header(packet, flags, FORMERR));
    };
    let bad_version = matches!(query.edns,Some((v,_)) if v!=0);
    let no_ipv6 = query.kind == 28 && policy.is_some_and(|p| !p.ipv6);
    // dnsmasq owns the explicitly local zones, including DHCP and hosts records.
    // Router-originated requests never re-enter the LAN interception hook.
    if !no_ipv6 && !bad_version && local_zone(&query.name) {
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(1), local_reply(packet, tcp)).await;
        if let Ok(Ok(reply)) = result
            && reply.len() >= 12
            && reply[..2] == packet[..2]
            && reply[2] & 0xf8 == 0x80
            && reply.get(12..12 + query.question.len()) == Some(query.question)
        {
            return Some(reply);
        }
        return Some(header(packet, flags, SERVFAIL));
    }
    if let Some(policy) = policy
        && query.class == 1
        && !query.name.is_empty()
        && !bad_version
        && !no_ipv6
        && matches!(query.kind,1..=40|42..=63|66..=250|256..=65279)
        && (map.is_none() || policy.real_answer(&query.name) || !matches!(query.kind, 1 | 28))
    {
        use hickory_proto::{op::Message, rr::RecordType};
        let output = async {
            let mut reply = policy
                .lookup(
                    super::Purpose::Client,
                    &query.name,
                    RecordType::from(query.kind),
                )
                .await?;
            if let Some(client) = client {
                policy.remember(client, &query.name, &mut reply)?;
            }
            let request = Message::from_vec(packet).map_err(std::io::Error::other)?;
            reply.set_id(request.id()).set_authentic_data(false);
            *reply.queries_mut() = request.queries().to_vec();
            let wire = reply.to_vec().map_err(std::io::Error::other)?;
            let max_udp = request.max_payload().clamp(512, 1232) as usize;
            if !tcp && wire.len() > max_udp {
                let mut short = header(packet, flags, 0);
                short[2] |= 2;
                short[5] = 1;
                short.extend_from_slice(query.question);
                return Ok(short);
            }
            Ok::<_, std::io::Error>(wire)
        }
        .await;
        return Some(output.unwrap_or_else(|_| header(packet, flags, SERVFAIL)));
    }
    let mut data = Vec::new();
    let rcode = if bad_version {
        0
    } else if query.class != 1 {
        REFUSED
    } else if matches!(query.kind, 64 | 65) || no_ipv6 {
        // SVCB/HTTPS NODATA. Never advertise real address hints.
        0
    } else if !matches!(query.kind, 1 | 28)
        || query.name.is_empty()
        || query.name == "localhost"
        || query.name.ends_with(".localhost")
        || query.name == "local"
        || query.name.ends_with(".local")
        || query.name == "home.arpa"
        || query.name.ends_with(".home.arpa")
        || Target::new(&query.name, 1)
            .ok()
            .and_then(|t| t.ip())
            .is_some()
    {
        REFUSED
    } else {
        match map?.address(query.name, query.kind == 28).await {
            Ok(std::net::IpAddr::V4(ip)) => {
                data.extend_from_slice(&ip.octets());
                0
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                data.extend_from_slice(&ip.octets());
                0
            }
            Err(_) => SERVFAIL,
        }
    };
    let mut out = header(packet, flags, rcode);
    out[5] = 1;
    out.extend_from_slice(query.question); // preserve DNS 0x20 case randomization in the question
    if !data.is_empty() {
        out[7] = 1;
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&query.kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&TTL.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    if let Some((_, dnssec)) = query.edns {
        out[11] = 1;
        out.push(0);
        out.extend_from_slice(&41u16.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&[
            u8::from(bad_version),
            0,
            if dnssec { 0x80 } else { 0 },
            0,
            0,
            0,
        ]);
    }
    Some(out)
}

#[cfg(test)]
mod local_tests {
    use super::*;
    #[test]
    fn only_complete_dns_labels_in_authoritative_local_zones_match() {
        let zones = local_zones("/LAN/home.arpa/ /work/ / /#/ /private/1.2.3.4 bare");
        assert_eq!(zones, ["lan", "home.arpa", "work"]);
        for name in ["lan", "nas.lan", "a.b.home.arpa", "device.work"] {
            assert!(in_zone(name, &zones));
        }
        for name in ["", "lan.world", "fakelan", "public.example"] {
            assert!(!in_zone(name, &zones));
        }
    }
}
