//! SSR auth_chain_a/b stream state. Only the sender and receiver in one
//! TCP connection share session material. UDP packets are self-contained.
use super::{
    auth::{Auth, check, tag},
    bad,
    cipher::derive,
    now, random,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rc4::{KeyInit, Rc4, StreamCipher};
use std::io;
use zeroize::Zeroizing;

// Deterministic padding positions specified by the wire protocol.
// The actual padding and connection identifiers come from the OS-backed RNG.
struct Padding(u64, u64);
impl Padding {
    fn from(bytes: &[u8]) -> Self {
        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("eight bytes"));
        Self(word(&bytes[..8]), word(&bytes[8..16]))
    }
    fn take(&mut self, limit: u64) -> usize {
        let left = self.0 ^ (self.0 << 23);
        self.0 = self.1;
        self.1 = left ^ (left >> 17) ^ self.1 ^ (self.1 >> 26);
        (self.0.wrapping_add(self.1) % limit) as usize
    }
    fn sizes(&mut self, count: usize) -> Vec<usize> {
        let mut sizes: Vec<_> = (0..count).map(|_| self.take(2340) % 2040 % 1440).collect();
        sizes.sort_unstable();
        sizes
    }
}

pub struct Config {
    b: bool,
    overhead: usize,
    tables: [Vec<usize>; 2],
}
impl Config {
    pub fn new(b: bool, key: &[u8], ticket: bool) -> Self {
        let tables = if b {
            let mut prng = Padding::from(key);
            let n = prng.take(8) + 4;
            let a = prng.sizes(n);
            let m = prng.take(16) + 8;
            [a, prng.sizes(m)]
        } else {
            Default::default()
        };
        Self {
            b,
            overhead: if ticket { 9 } else { 4 },
            tables,
        }
    }
    fn layout(&self, digest: &[u8], size: usize) -> (usize, usize) {
        if size > 1440 || (self.b && size == 1440) {
            return (0, 0);
        }
        let mut prng = Padding::from(digest);
        prng.0 = (prng.0 & !0xffff) | (size as u64);
        for _ in 0..4 {
            prng.take(1);
        }
        let mut table_pad = None;
        if self.b {
            let need = size + self.overhead;
            for (i, table) in self.tables.iter().enumerate() {
                let offset = prng.take(table.len() as u64);
                let index = table.partition_point(|n| *n < need) + offset;
                if let Some(&wanted) = table.get(index) {
                    table_pad = Some(wanted - need);
                    break;
                }
                if i == 1 && offset + 1 < table.len() {
                    return (0, 0);
                }
            }
        }
        let pad = table_pad.unwrap_or_else(|| {
            prng.take(match size {
                0..=400 => 1021,
                401..=900 => 521,
                901..=1300 => 127,
                _ => 31,
            })
        });
        let split = if size == 0 || pad == 0 {
            0
        } else {
            prng.take(8589934609) % pad
        };
        (split, pad - split)
    }
}
fn stream(key: &[u8], hash: &[u8]) -> io::Result<Rc4> {
    let mut pass = Zeroizing::new(STANDARD.encode(key));
    STANDARD.encode_string(hash, &mut *pass);
    Rc4::new_from_slice(&derive(pass.as_bytes(), 16)).map_err(|_| bad())
}
pub struct Direction {
    previous: Vec<u8>,
    state: Rc4,
}
impl Direction {
    fn mask(&self) -> u16 {
        u16::from_le_bytes([self.previous[14], self.previous[15]])
    }
    fn sign(&self, auth: &Auth, seq: u32, data: &[u8]) -> Vec<u8> {
        let key = Zeroizing::new([auth.secret.as_slice(), &seq.to_le_bytes()].concat());
        tag(true, &key, data)
    }
    pub fn encode(&mut self, auth: &Auth, seq: u32, data: &[u8]) -> io::Result<Vec<u8>> {
        let (pre, post) = auth
            .chain
            .as_ref()
            .ok_or_else(bad)?
            .layout(&self.previous, data.len());
        let mut buf = ((data.len() as u16) ^ self.mask()).to_le_bytes().to_vec();
        buf.extend(random(pre));
        buf.extend(data);
        self.state.apply_keystream(&mut buf[2 + pre..]);
        buf.extend(random(post));
        self.previous = self.sign(auth, seq, &buf);
        buf.extend(&self.previous[..2]);
        Ok(buf)
    }
    pub fn decode<'a>(
        &mut self,
        auth: &Auth,
        seq: u32,
        data: &'a mut [u8],
    ) -> io::Result<Option<(&'a [u8], usize)>> {
        if data.len() < 4 {
            return Ok(None);
        }
        let size = (u16::from_le_bytes([data[0], data[1]]) ^ self.mask()) as usize;
        let (pre, post) = auth
            .chain
            .as_ref()
            .ok_or_else(bad)?
            .layout(&self.previous, size);
        let n = 2 + pre + size + post;
        if n >= 4098 {
            return Err(bad());
        }
        if data.len() < n + 2 {
            return Ok(None);
        }
        let digest = self.sign(auth, seq, &data[..n]);
        check(&digest[..2], &data[n..n + 2])?;
        self.previous = digest;
        let msg = &mut data[2 + pre..2 + pre + size];
        self.state.apply_keystream(msg);
        // The server prepends its two-byte TCP MSS to the first response.
        let start = if seq == 1 { 2 } else { 0 };
        Ok(Some((msg.get(start..).ok_or_else(bad)?, n + 2)))
    }
}
pub fn start(
    auth: &Auth,
    iv: &[u8],
    key: &[u8],
    addr: &[u8],
) -> io::Result<(Vec<u8>, Direction, Direction)> {
    let config = auth.chain.as_ref().ok_or_else(bad)?;
    let mut packet = random(4);
    let session = Zeroizing::new([iv, key].concat());
    let hash = tag(true, &session, &packet);
    packet.extend(&hash[..8]);
    packet.extend(auth.uid.iter().zip(&hash[8..12]).map(|(a, b)| a ^ b));
    let mut header = now()?.to_le_bytes().to_vec();
    header.extend(random(4));
    header.extend((rand::random::<u32>() & 0xffffff).to_le_bytes());
    header.extend((config.overhead as u32).to_le_bytes());
    auth.encrypt_header(
        &mut header,
        if config.b {
            "auth_chain_b"
        } else {
            "auth_chain_a"
        },
    )?;
    packet.extend(header);
    let previous = tag(true, &auth.secret, &packet[12..]);
    packet.extend(&previous[..4]);
    let rx = Direction {
        previous,
        state: stream(&auth.secret, &hash)?,
    };
    let mut tx = Direction {
        state: stream(&auth.secret, &hash)?,
        previous: hash,
    };
    packet.extend(tx.encode(auth, 1, addr)?);
    Ok((packet, tx, rx))
}
pub fn udp_send(auth: &Auth, key: &[u8], packet: &mut Vec<u8>) -> io::Result<()> {
    let prefix = random(3);
    let digest = tag(true, key, &prefix);
    stream(&auth.secret, &digest)?.apply_keystream(packet);
    packet.extend(random(Padding::from(&digest).take(127)));
    packet.extend(prefix);
    packet.extend(auth.uid.iter().zip(&digest).map(|(a, b)| a ^ b));
    packet.push(tag(true, &auth.secret, packet)[0]);
    Ok(())
}
pub fn udp_recv(auth: &Auth, key: &[u8], packet: &mut Vec<u8>) -> io::Result<()> {
    let end = packet.len().checked_sub(8).ok_or_else(bad)?;
    let (body, mac) = packet.split_at(end + 7);
    check(&tag(true, &auth.secret, body)[..1], mac)?;
    let digest = tag(true, key, &body[end..]);
    packet.truncate(
        end.checked_sub(Padding::from(&digest).take(127))
            .ok_or_else(bad)?,
    );
    stream(&auth.secret, &digest)?.apply_keystream(packet);
    Ok(())
}
