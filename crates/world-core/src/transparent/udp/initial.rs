//! Inspect only the public QUIC Initial handshake. Use rustls for the
//! standard v1/v2 Initial packet format and the existing TLS ClientHello
//! parser for SNI and offered ALPN. No handshake/application keys or network I/O here.
use super::{initial_header, quic_initial, quic_varint};
use crate::hello::{self, Inspection};
use rustls::{Side, crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256, quic::Version};
use std::sync::OnceLock;

const MAX_CRYPTO: usize = 16 * 1024;
const MAX_FRAMES: usize = 64;
const MAX_PACKET: usize = 8192;

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (part, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(part)
}

fn cid<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::from(take(rest, 1)?[0]);
    if n > 20 {
        return None;
    }
    take(rest, n)
}

pub(super) struct Identity {
    version: [u8; 4],
    original: Vec<u8>,
    client: Vec<u8>,
    retry: OnceLock<Vec<u8>>,
    server: OnceLock<Vec<u8>>,
}

fn ids(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut rest = data.get(5..)?;
    Some((cid(&mut rest)?, cid(&mut rest)?))
}

impl Identity {
    pub(super) fn parse(data: &[u8]) -> Option<Self> {
        if !quic_initial(443, data) || data.len() > MAX_PACKET {
            return None;
        }
        let (dst, src) = ids(data)?;
        if dst.len() < 8 {
            return None;
        }
        Some(Self {
            version: data[1..5].try_into().ok()?,
            original: dst.to_vec(),
            client: src.to_vec(),
            retry: OnceLock::new(),
            server: OnceLock::new(),
        })
    }

    // Retransmissions of the original Initial belong to the same attempt,
    // including those sent after the server supplied a new destination CID.
    pub(super) fn attempt(&self) -> &[u8] {
        &self.original
    }

    // This is evidence of a response on the return path, not handshake success.
    pub(super) fn answered(&self) -> bool {
        self.server.get().is_some() || self.retry.get().is_some()
    }

    pub(super) fn matches(&self, data: &[u8]) -> bool {
        let Some((dst, src)) = ids(data) else {
            return false;
        };
        data[1..5] == self.version
            && src == self.client
            && (dst == self.original
                || self.retry.get().is_some_and(|id| id == dst)
                || self.server.get().is_some_and(|id| id == dst))
    }

    // The client adopts the server source CID before sending its next
    // Initial. Only learn it from the return path, before relaying the reply.
    pub(super) fn observe_reply(&self, data: &[u8]) {
        // RFC 9287 permits a peer to vary the fixed bit after negotiation.
        // Long-header form, version and the echoed client CID still have to match.
        if data.first().is_none_or(|b| b & 0x80 == 0) {
            return;
        }
        let Some((dst, src)) = ids(data) else {
            return;
        };
        if data[1..5] != self.version || dst != self.client {
            return;
        }
        let entry = match (self.version[3], (data[0] >> 4) & 3) {
            (1, 0) | (0xcf, 1) => &self.server,
            (1, 3) | (0xcf, 0) => &self.retry,
            _ => return,
        };
        entry.get_or_init(|| src.to_vec());
    }
}

// The first client flight may span several UDP datagrams. Never allocate
// from a peer-supplied offset; duplicates must agree byte for byte.
#[derive(Default)]
pub(super) struct Initial {
    crypto: Vec<u8>,
    present: Vec<bool>,
    contiguous: usize,
    http3: bool,
}

impl Initial {
    pub(super) fn inspect(&mut self, data: &[u8]) -> Inspection {
        self.http3 = false;
        self.read(data).unwrap_or(Inspection::Unavailable)
    }

    pub(super) fn http3(&self) -> bool {
        self.http3
    }

    fn read(&mut self, data: &[u8]) -> Option<Inspection> {
        if !quic_initial(443, data) || data.len() > MAX_PACKET {
            return None;
        }
        let mut rest = data;
        let first_ids = ids(data)?;
        for _ in 0..super::MAX_INITIALS {
            if !initial_header(rest) || rest[1..5] != data[1..5] || ids(rest)? != first_ids {
                return None;
            }
            let (inspection, used) = self.packet(rest)?;
            rest = rest.get(used..)?;
            if inspection != Inspection::NeedMore || rest.is_empty() {
                return Some(inspection);
            }
        }
        None
    }

    fn packet(&mut self, data: &[u8]) -> Option<(Inspection, usize)> {
        let version = if data[4] == 1 {
            Version::V1
        } else {
            Version::V2
        };
        let mut rest = &data[5..];
        let dst = cid(&mut rest)?;
        if dst.len() < 8 {
            return None;
        }
        cid(&mut rest)?;
        let token = quic_varint(&mut rest)?;
        take(&mut rest, token)?;
        let len = quic_varint(&mut rest)?;
        // Never inspect a different packet type such as coalesced 0-RTT.
        let offset = data.len() - rest.len();
        let mut packet = data.get(..offset.checked_add(len)?)?.to_vec();
        let keys = TLS13_AES_128_GCM_SHA256
            .tls13()?
            .quic_suite()?
            .keys(dst, Side::Server, version)
            .remote;
        let (head, body) = packet.split_at_mut(offset);
        let (number, tail) = body.split_at_mut_checked(4)?;
        let sample = tail.get(..keys.header.sample_len())?;
        keys.header
            .decrypt_in_place(sample, &mut head[0], number)
            .ok()?;
        if head[0] & 0x0c != 0 {
            return None;
        }
        let n = usize::from(head[0] & 3) + 1;
        let pn = number[..n].iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let (header, payload) = packet.split_at_mut(offset + n);
        let frames = keys.packet.decrypt_in_place(pn, header, payload).ok()?;
        Some((self.frames(frames)?, offset + len))
    }

    fn frames(&mut self, mut rest: &[u8]) -> Option<Inspection> {
        let mut has_crypto = false;
        for _ in 0..MAX_FRAMES {
            // Skip a run of PADDING in one pass.
            while let Some(tail) = rest.strip_prefix(&[0]) {
                rest = tail;
            }
            if rest.is_empty() {
                break;
            }
            match quic_varint(&mut rest)? {
                1 => continue, // PING
                6 => {}        // CRYPTO
                _ => return None,
            }
            let offset = quic_varint(&mut rest)?;
            let len = quic_varint(&mut rest)?;
            let end = offset.checked_add(len)?;
            if end > MAX_CRYPTO || len == 0 {
                return None;
            }
            let bytes = take(&mut rest, len)?;
            if end > self.crypto.len() {
                self.crypto.resize(end, 0);
                self.present.resize(end, false);
            }
            for (i, &byte) in (offset..end).zip(bytes) {
                if self.present[i] && self.crypto[i] != byte {
                    return None;
                }
                self.crypto[i] = byte;
                self.present[i] = true;
            }
            has_crypto = true;
        }
        if !has_crypto || !rest.is_empty() {
            return None;
        }
        while self.present.get(self.contiguous) == Some(&true) {
            self.contiguous += 1;
        }
        if self.contiguous < 4 {
            return Some(Inspection::NeedMore);
        }
        let bytes = &self.crypto;
        if bytes[0..2] != [1, 0] {
            return None;
        }
        let total = 4 + usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if total > MAX_CRYPTO || bytes.len() > total {
            return None;
        }
        if self.contiguous < total {
            return Some(Inspection::NeedMore);
        }
        // Acceptor expects the TLS record envelope, absent on QUIC.
        let mut record = Vec::with_capacity(total + 5);
        record.extend_from_slice(&[22, 3, 3]);
        record.extend_from_slice(&(total as u16).to_be_bytes());
        record.extend_from_slice(bytes);
        Some(hello::inspect_with(&record, |hello| {
            // Only the exact, exclusive HTTP/3 offer qualifies. A QUIC header,
            // SNI or the proxy transport's own ALPN cannot make this decision.
            self.http3 = hello.alpn().is_some_and(|mut protocols| {
                protocols.next() == Some(b"h3".as_slice()) && protocols.next().is_none()
            });
        }))
    }
}

#[cfg(test)]
mod tests;
