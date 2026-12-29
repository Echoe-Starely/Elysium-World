//! SSR framing. Bound each advertised length before allocating a frame.
//! Never retry a failed authenticated record as an unauthenticated one.
use super::{bad, chain, cipher, now, random};
use aes::cipher::BlockCipherEncrypt;
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use md5_modern::{Digest, Md5};
use sha1::Sha1;
use std::io;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Origin,
    ShaV4,
    Md5,
    Sha1,
    Chain,
}
pub struct Auth {
    protocol: Protocol,
    pub(super) uid: [u8; 4],
    pub(super) secret: Zeroizing<Vec<u8>>,
    pub(super) chain: Option<chain::Config>,
}
pub fn tag(md5: bool, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! sign {
        ($t:ty) => {{
            let mut mac = Hmac::<$t>::new_from_slice(key).expect("unrestricted HMAC key");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    if md5 { sign!(Md5) } else { sign!(Sha1) }
}
pub fn check(expected: &[u8], actual: &[u8]) -> io::Result<()> {
    if bool::from(expected.ct_eq(actual)) {
        Ok(())
    } else {
        Err(bad())
    }
}
impl Auth {
    pub fn new(name: &str, param: &str, key: &[u8], ticket: bool) -> io::Result<Self> {
        let protocol = match name {
            "auth_chain_a" | "auth_chain_b" => Protocol::Chain,
            "origin" => Protocol::Origin,
            "auth_sha1_v4" => Protocol::ShaV4,
            "auth_aes128_md5" => Protocol::Md5,
            "auth_aes128_sha1" => Protocol::Sha1,
            _ => return Err(bad()),
        };
        let (uid, secret) = if param.is_empty() {
            (rand::random(), key.to_vec())
        } else {
            let (id, pass) = param.split_once(':').ok_or_else(bad)?;
            if pass.is_empty() {
                return Err(bad());
            }
            let secret = match protocol {
                Protocol::Chain => pass.as_bytes().to_vec(),
                Protocol::Md5 => Md5::digest(pass).to_vec(),
                Protocol::Sha1 => Sha1::digest(pass).to_vec(),
                _ => return Err(bad()),
            };
            (id.parse::<u32>().map_err(|_| bad())?.to_le_bytes(), secret)
        };
        let chain = (protocol == Protocol::Chain)
            .then(|| chain::Config::new(name == "auth_chain_b", key, ticket));
        Ok(Self {
            protocol,
            uid,
            secret: Zeroizing::new(secret),
            chain,
        })
    }
    pub(super) fn encrypt_header(&self, id: &mut [u8], salt: &str) -> io::Result<()> {
        let mut pw = Zeroizing::new(STANDARD.encode(&self.secret[..]));
        pw.push_str(salt);
        let cipher =
            aes::Aes128::new_from_slice(&cipher::derive(pw.as_bytes(), 16)).map_err(|_| bad())?;
        cipher.encrypt_block(id.try_into().map_err(|_| bad())?);
        Ok(())
    }
    pub fn plain(&self) -> bool {
        self.protocol == Protocol::Origin
    }
    fn md5(&self) -> bool {
        self.protocol == Protocol::Md5
    }
    fn v4(&self) -> bool {
        self.protocol == Protocol::ShaV4
    }
    pub fn start(&self, addr: &[u8], iv: &[u8], key: &[u8]) -> io::Result<Vec<u8>> {
        if self.plain() {
            return Ok(addr.to_vec());
        }
        let mut id = Vec::from(now()?.to_le_bytes());
        id.extend(rand::random::<[u8; 4]>());
        id.extend((rand::random::<u32>() & 0xffffff).to_le_bytes());
        let pad = random(rand::random_range(0..=96));
        let session = Zeroizing::new([iv, key].concat());
        if self.v4() {
            let mut out = ((29 + pad.len() + addr.len()) as u16)
                .to_be_bytes()
                .to_vec();
            let crc = crc32fast::hash(&[out.as_slice(), b"auth_sha1_v4", key].concat());
            out.extend(crc.to_le_bytes());
            out.push((pad.len() + 1) as u8);
            out.extend(pad);
            out.extend(id);
            out.extend(addr);
            out.extend(&tag(false, &session, &out)[..10]);
            return Ok(out);
        }
        id.extend(((35 + pad.len() + addr.len()) as u16).to_le_bytes());
        id.extend((pad.len() as u16).to_le_bytes());
        self.encrypt_header(
            &mut id,
            if self.md5() {
                "auth_aes128_md5"
            } else {
                "auth_aes128_sha1"
            },
        )?;
        let mut out = random(1);
        out.extend(&tag(self.md5(), &session, &out)[..6]);
        out.extend(self.uid);
        out.extend(id);
        out.extend(&tag(self.md5(), &session, &out[7..])[..4]);
        out.extend(pad);
        out.extend(addr);
        out.extend(&tag(self.md5(), &self.secret, &out)[..4]);
        Ok(out)
    }
    fn sum(&self, seq: u32, msg: &[u8]) -> [u8; 4] {
        if self.v4() {
            let value = if msg.len() == 2 {
                crc32fast::hash(msg)
            } else {
                adler2::adler32_slice(msg)
            };
            value.to_le_bytes()
        } else {
            let key = Zeroizing::new([self.secret.as_slice(), &seq.to_le_bytes()].concat());
            let mac = tag(self.md5(), &key, msg);
            [mac[0], mac[1], mac[2], mac[3]]
        }
    }
    pub fn encode(&self, seq: u32, data: &[u8]) -> Vec<u8> {
        if self.plain() {
            return data.to_vec();
        }
        let pad = random(rand::random_range(0..=31));
        let size = (data.len() + pad.len() + 9) as u16;
        let mut buf = if self.v4() {
            size.to_be_bytes()
        } else {
            size.to_le_bytes()
        }
        .to_vec();
        buf.extend(&self.sum(seq, &buf)[..2]);
        buf.push((pad.len() + 1) as u8);
        buf.extend(pad);
        buf.extend(data);
        buf.extend(self.sum(seq, &buf));
        buf
    }
    fn size(&self, b: &[u8]) -> usize {
        let n = [b[0], b[1]];
        if self.v4() {
            u16::from_be_bytes(n) as usize
        } else {
            u16::from_le_bytes(n) as usize
        }
    }
    pub fn decode<'a>(&self, seq: u32, buf: &'a [u8]) -> io::Result<Option<(&'a [u8], usize)>> {
        if self.plain() {
            return Ok(Some((buf, buf.len())));
        }
        if buf.len() < 4 {
            return Ok(None);
        }
        check(&self.sum(seq, &buf[..2])[..2], &buf[2..4])?;
        let n = self.size(buf);
        if !(9..8192).contains(&n) {
            return Err(bad());
        }
        if buf.len() < n {
            return Ok(None);
        }
        check(&self.sum(seq, &buf[..n - 4]), &buf[n - 4..n])?;
        let skip = match buf[4] {
            0 => return Err(bad()),
            255 => {
                let ext = self.size(&buf[5..]);
                if ext < 3 {
                    return Err(bad());
                }
                ext
            }
            v => v as usize,
        };
        Ok(Some((buf.get(4 + skip..n - 4).ok_or_else(bad)?, n)))
    }
    pub fn udp_send(&self, data: &mut Vec<u8>) {
        if !self.plain() && !self.v4() {
            data.extend(self.uid);
            data.extend(&tag(self.md5(), &self.secret, data)[..4])
        }
    }
    pub fn udp_recv(&self, data: &mut Vec<u8>, key: &[u8]) -> io::Result<()> {
        if !self.plain() && !self.v4() {
            let n = data.len().checked_sub(4).ok_or_else(bad)?;
            check(&tag(self.md5(), key, &data[..n])[..4], &data[n..])?;
            data.truncate(n)
        }
        Ok(())
    }
}
