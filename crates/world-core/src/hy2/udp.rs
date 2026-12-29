use super::Session;
use crate::socks::Target;
use bytes::{Buf, Bytes};
use hy_quinn as quinn;
use quinn::Connection;
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
};

// The reference peer serializes a complete UDP message into a 4096-byte
// buffer before deciding how to fragment it into QUIC DATAGRAM frames.
const MAX_MESSAGE: usize = 4096;
type Registry = Arc<Mutex<Option<HashMap<u32, mpsc::Sender<Bytes>>>>>;
// Each QUIC connection has precisely one datagram reader. TCP streams on the
// same connection continue to be driven independently.
pub(super) struct Hub {
    clients: Registry,
    next_id: AtomicU32,
    reader: JoinHandle<()>,
}
impl Hub {
    pub(super) fn new(connection: Connection) -> Self {
        let clients: Registry = Arc::new(Mutex::new(Some(HashMap::new())));
        let registry = clients.clone();
        let reader = tokio::spawn(async move {
            while let Ok(mut packet) = connection.read_datagram().await {
                if packet.len() < 9 {
                    continue;
                }
                let sender = registry
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|map| map.get(&packet.get_u32()).cloned());
                if let Some(sender) = sender {
                    let _ = sender.try_send(packet);
                }
            }
            *registry.lock().unwrap() = None;
        });
        Self {
            clients,
            next_id: AtomicU32::new(1),
            reader,
        }
    }
}
impl Drop for Hub {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Partial {
    since: Instant,
    pieces: Vec<Option<Bytes>>,
    total: usize,
    received: usize,
    source: Target,
}
struct Receiver {
    input: mpsc::Receiver<Bytes>,
    packets: HashMap<u16, Partial>,
}
impl Receiver {
    fn accept(&mut self, mut packet: Bytes, target: &Target) -> Option<Vec<u8>> {
        if packet.len() < 5 {
            return None;
        }
        let id = packet.get_u16();
        let index = usize::from(packet.get_u8());
        let count = usize::from(packet.get_u8());
        let first = packet.get_u8();
        let extra = (1usize << (first >> 6)) - 1;
        if packet.len() < extra {
            return None;
        }
        let mut len = u64::from(first & 63);
        for _ in 0..extra {
            len = len << 8 | u64::from(packet.get_u8());
        }
        if len == 0 || len > 300 || len > packet.len() as u64 || index >= count {
            return None;
        }
        let name = packet.split_to(len as usize);
        let source = std::str::from_utf8(&name).ok()?.parse().ok()?;
        if !target.matches_reply(&source) || packet.len() > MAX_MESSAGE {
            return None;
        }
        if count == 1 {
            return Some(packet.to_vec());
        }
        self.packets
            .retain(|_, p| p.since.elapsed() < Duration::from_secs(2));
        // Bound memory per client even when datagrams arrive out of order or fragments are lost.
        if self.packets.len() >= 4 && !self.packets.contains_key(&id) {
            let oldest = *self.packets.iter().min_by_key(|(_, p)| p.since)?.0;
            self.packets.remove(&oldest);
        }
        let partial = self.packets.entry(id).or_insert_with(|| Partial {
            since: Instant::now(),
            pieces: vec![None; count],
            total: 0,
            received: 0,
            source: source.clone(),
        });
        if partial.pieces.len() != count
            || partial.source != source
            || partial.total + packet.len() > MAX_MESSAGE
        {
            self.packets.remove(&id);
            return None;
        }
        if partial.pieces[index].is_none() {
            partial.total += packet.len();
            partial.received += 1;
            partial.pieces[index] = Some(packet);
        }
        if partial.received != count {
            return None;
        }
        let complete = self.packets.remove(&id)?;
        let mut data = Vec::with_capacity(complete.total);
        for piece in complete.pieces {
            data.extend_from_slice(&piece?);
        }
        Some(data)
    }
}

pub(crate) struct Datagrams {
    session: Arc<Session>,
    target: Target,
    header: Vec<u8>,
    session_id: u32,
    packet_id: AtomicU16,
    receiver: AsyncMutex<Receiver>,
}
impl Datagrams {
    pub(super) fn new(session: Arc<Session>, target: Target) -> io::Result<Self> {
        let hub = session.datagrams.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "Hysteria2 front disabled UDP")
        })?;
        let session_id = hub
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("Hysteria2 session IDs exhausted"))?;
        let (tx, input) = mpsc::channel(32);
        if session.connection.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QUIC datagrams unavailable",
            ));
        }
        hub.clients
            .lock()
            .unwrap()
            .as_mut()
            .ok_or_else(closed)?
            .insert(session_id, tx);
        let name = target.to_string();
        let mut header = session_id.to_be_bytes().to_vec();
        header.extend_from_slice(&[0; 4]);
        super::wire::append_field(&mut header, name.as_bytes());
        Ok(Self {
            session,
            header,
            target,
            session_id,
            packet_id: AtomicU16::new(1),
            receiver: AsyncMutex::new(Receiver {
                input,
                packets: HashMap::new(),
            }),
        })
    }
    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<()> {
        let conn = &self.session.connection;
        let max = conn
            .max_datagram_size()
            .and_then(|n| n.checked_sub(self.header.len()))
            .filter(|n| *n > 0)
            .ok_or_else(closed)?;
        let count = payload.len().div_ceil(max).max(1);
        if count > 255 || self.header.len() + payload.len() > MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversize UDP datagram",
            ));
        }
        let id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        for index in 0..count {
            let mut message = self.header.clone();
            message[4..6].copy_from_slice(&id.to_be_bytes());
            message[6] = index as u8;
            message[7] = count as u8;
            message
                .extend_from_slice(&payload[index * max..((index + 1) * max).min(payload.len())]);
            conn.send_datagram_wait(message.into())
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
    pub(crate) async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut receiver = self.receiver.lock().await;
        while let Some(packet) = receiver.input.recv().await {
            if let Some(data) = receiver.accept(packet, &self.target) {
                return Ok(data);
            }
        }
        Err(closed())
    }
}
fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "Hysteria2 UDP association closed",
    )
}
impl Drop for Datagrams {
    fn drop(&mut self) {
        if let Some(hub) = &self.session.datagrams
            && let Some(map) = hub.clients.lock().unwrap().as_mut()
        {
            map.remove(&self.session_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(id: u16, index: u8, count: u8, source: &str, body: &[u8]) -> Bytes {
        let mut v = id.to_be_bytes().to_vec();
        v.extend_from_slice(&[index, count]);
        super::super::wire::append_field(&mut v, source.as_bytes());
        v.extend_from_slice(body);
        v.into()
    }
    #[test]
    fn fragments_can_interleave_and_reorder_but_not_mix_sources_or_exceed_budget() {
        let (_tx, input) = mpsc::channel(1);
        let mut r = Receiver {
            input,
            packets: HashMap::new(),
        };
        let dest: Target = "host.invalid:443".parse().unwrap();
        let ip = "192.0.2.1:443";
        assert!(r.accept(packet(1, 1, 2, ip, b"B"), &dest).is_none());
        assert!(r.accept(packet(2, 0, 2, ip, b"C"), &dest).is_none());
        assert!(r.accept(packet(1, 1, 2, ip, b"B"), &dest).is_none());
        assert_eq!(r.accept(packet(1, 0, 2, ip, b"A"), &dest).unwrap(), b"AB");
        assert!(
            r.accept(packet(2, 1, 2, "192.0.2.2:443", b"D"), &dest)
                .is_none()
        );
        assert!(r.accept(packet(2, 1, 2, ip, b"D"), &dest).is_none());
        assert!(r.accept(packet(3, 2, 2, ip, b"x"), &dest).is_none());
        assert!(
            r.accept(packet(3, 0, 1, "192.0.2.1:444", b"x"), &dest)
                .is_none()
        );
        assert!(
            r.accept(Bytes::from_static(b"\x00\x00\x00\x01\xff"), &dest)
                .is_none()
        );
        for id in 5..100 {
            assert!(r.accept(packet(id, 0, 255, ip, b"x"), &dest).is_none());
        }
        assert_eq!(r.packets.len(), 4);
    }
}
