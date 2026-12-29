//! AmneziaWG 1.5 special handshake packets. Newer versions have a
//! different timestamp width and delegate I packets to the tunnel codec.
use super::bad;
use awgtun::amnezia::Amnezia3Config;
use rand::RngCore;
use serde_json::{Map, Value};
use std::{
    io,
    ops::RangeInclusive,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep};

enum Tag {
    Bytes(Vec<u8>),
    Random(usize, &'static [u8]),
    Counter,
    Timestamp,
    Wait(Duration),
}
type Group = Vec<Vec<Tag>>;

fn group(fields: &Map<String, Value>, names: &[&str], mtu: u16) -> io::Result<Group> {
    let mut packets = Vec::new();
    let mut delay = 0u32;
    for (i, name) in names.iter().enumerate() {
        let Some(value) = fields.get(*name) else {
            continue;
        };
        let mut text = value.as_str().ok_or_else(bad)?;
        if i != packets.len() || text.len() > 4096 || text.chars().any(char::is_control) {
            return Err(bad());
        }
        let (mut count, mut timestamp) = (false, false);
        let mut tags = Vec::new();
        let mut size = 0;
        while !text.trim().is_empty() {
            let (raw, rest) = text
                .trim_start()
                .strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .ok_or_else(bad)?;
            text = rest;
            let mut parts = raw.split_ascii_whitespace();
            let tag =
                match (parts.next(), parts.next(), parts.next()) {
                    (Some("b"), Some(hex), None) => {
                        let hex = hex
                            .strip_prefix("0x")
                            .or_else(|| hex.strip_prefix("0X"))
                            .ok_or_else(bad)?;
                        if hex.is_empty() || !hex.bytes().all(|v| v.is_ascii_hexdigit()) {
                            return Err(bad());
                        }
                        let padded = if hex.len() % 2 == 1 {
                            format!("0{hex}")
                        } else {
                            hex.to_string()
                        };
                        let mut bytes = Vec::new();
                        for i in (0..padded.len()).step_by(2) {
                            bytes.push(
                                u8::from_str_radix(&padded[i..i + 2], 16).map_err(|_| bad())?,
                            );
                        }
                        size += bytes.len();
                        Tag::Bytes(bytes)
                    }
                    (Some(kind @ ("r" | "rc" | "rd")), Some(len), None) => {
                        let n = len.parse::<usize>().map_err(|_| bad())?;
                        if n > 1000 {
                            return Err(bad());
                        }
                        size += n;
                        Tag::Random(n,match kind {
                        "rd"=>b"0123456789",
                        "rc"=>b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                        _=>b"",
                    })
                    }
                    (Some("t"), None, None) if !timestamp => {
                        timestamp = true;
                        size += 8;
                        Tag::Timestamp
                    }
                    (Some("c"), None, None) if !count => {
                        count = true;
                        size += 8;
                        Tag::Counter
                    }
                    (Some("wt"), Some(ms), None) => {
                        let ms = ms.parse::<u16>().map_err(|_| bad())?;
                        delay += u32::from(ms);
                        if delay > 5000 {
                            return Err(bad());
                        }
                        Tag::Wait(Duration::from_millis(ms.into()))
                    }
                    _ => return Err(bad()),
                };
            tags.push(tag);
        }
        if size == 0 || size > usize::from(mtu) {
            return Err(bad());
        }
        packets.push(tags);
    }
    Ok(packets)
}

pub(super) struct Plan {
    initial: Group,
    retry: Group,
    interval: Duration,
    padding: usize,
    init: RangeInclusive<u32>,
    junk: u64,
}
impl Plan {
    pub(super) fn parse(
        fields: &Map<String, Value>,
        codec: &Amnezia3Config,
        mtu: u16,
    ) -> io::Result<Self> {
        let seconds = match fields.get("itime") {
            Some(Value::String(s)) => s.parse::<u32>().map_err(|_| bad())?,
            Some(v) => v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(bad)?,
            None => 0,
        };
        let header = &codec.headers.init;
        Ok(Self {
            initial: group(fields, &["i1", "i2", "i3", "i4", "i5"], mtu)?,
            retry: group(fields, &["j1", "j2", "j3"], mtu)?,
            interval: Duration::from_secs(seconds.into()),
            padding: usize::from(codec.paddings.s1),
            init: header.start..=header.end,
            junk: u64::from(codec.junk.count),
        })
    }
}

#[derive(Default)]
pub(super) struct State {
    last: Option<Instant>,
    sent: u64,
}
impl State {
    pub(super) fn sent(&mut self) {
        self.sent = self.sent.wrapping_add(1);
    }

    pub(super) async fn before(&mut self, plan: &Plan, packet: &[u8]) -> Vec<Vec<u8>> {
        let offset = plan.padding;
        if packet.len() != offset + 148
            || !plan.init.contains(&u32::from_le_bytes(
                packet[offset..offset + 4].try_into().unwrap(),
            ))
        {
            return vec![];
        }
        let initial =
            !plan.initial.is_empty() && self.last.is_none_or(|last| last.elapsed() > plan.interval);
        let packets = if initial { &plan.initial } else { &plan.retry };
        if packets.is_empty() {
            return vec![];
        }
        let mut output = Vec::with_capacity(packets.len());
        for tags in packets {
            let mut bytes = Vec::new();
            for tag in tags {
                match tag {
                    Tag::Bytes(data) => bytes.extend_from_slice(data),
                    Tag::Counter => bytes.extend(self.sent.to_be_bytes()),
                    Tag::Timestamp => bytes.extend(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                            .to_be_bytes(),
                    ),
                    Tag::Wait(d) => sleep(*d).await,
                    Tag::Random(n, alphabet) => {
                        let pos = bytes.len();
                        bytes.resize(pos + n, 0);
                        rand::rng().fill_bytes(&mut bytes[pos..]);
                        if !alphabet.is_empty() {
                            for b in &mut bytes[pos..] {
                                *b = alphabet[usize::from(*b) % alphabet.len()];
                            }
                        }
                    }
                }
            }
            output.push(bytes);
            // device_v1 decrements during generation, adds Jc, then
            // accounts for the whole batch in SendBuffers.
            self.sent = self.sent.wrapping_sub(1);
        }
        self.sent = self.sent.wrapping_add(plan.junk);
        if initial {
            self.last = Some(Instant::now());
        }
        output
    }
}

#[tokio::test]
async fn special_handshake_interval_and_tag_layout() {
    let fields =
        serde_json::json!({"i1":"<b 0xabc><c><t>", "i2":"<rc 12>", "j1":"<rd 6>","itime":30});
    let cfg = Amnezia3Config::wireguard_compatible();
    let plan = Plan::parse(fields.as_object().unwrap(), &cfg, 1408).unwrap();
    let mut state = State::default();
    let mut packet = [0u8; 148];
    assert!(state.before(&plan, &packet).await.is_empty());
    packet[0] = 1;
    let first = state.before(&plan, &packet).await;
    assert_eq!(&first[0][..10], &[10, 188, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(first[0].len(), 18);
    assert!(first[1].iter().all(u8::is_ascii_alphanumeric));
    let retry = state.before(&plan, &packet).await;
    assert_eq!(retry.len(), 1);
    assert!(retry[0].iter().all(u8::is_ascii_digit));
    state.last = Some(Instant::now() - Duration::from_secs(31));
    assert_eq!(state.before(&plan, &packet).await.len(), 2);
}
