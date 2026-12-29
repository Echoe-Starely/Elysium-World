use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use super::Options;
use blake2::{Blake2b, Digest, digest::consts::U32};
use hy_quinn as quinn;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{io::ReadBuf, net::UdpSocket, time::Instant};

struct Path {
    next_hop: Instant,
    current: u16,
    previous: u16,
}

const SALT_LEN: usize = 8;
type KeySeed = Blake2b<U32>;

enum Carrier {
    Direct(UdpSocket),
    #[cfg(world_clients)]
    Via(super::routed::Queue),
}
impl Carrier {
    async fn writable(&self) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.writable().await,
            #[cfg(world_clients)]
            Self::Via(socket) => socket.writable().await,
        }
    }
    fn try_send_to(&self, data: &[u8], destination: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.try_send_to(data, destination),
            #[cfg(world_clients)]
            Self::Via(socket) => socket.try_send_to(data, destination),
        }
    }
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        match self {
            Self::Direct(socket) => socket.poll_recv_from(cx, buf),
            #[cfg(world_clients)]
            Self::Via(socket) => socket.poll_recv_from(cx, buf),
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            #[cfg(world_clients)]
            Self::Via(socket) => Ok(socket.bind),
        }
    }
}

pub(crate) struct Socket {
    socket: Arc<Carrier>,
    peer: SocketAddr,
    key_seed: Option<KeySeed>,
    options: Options,
    path: Mutex<Path>,
    outgoing: Mutex<Vec<u8>>,
    incoming: Mutex<Box<[u8]>>,
}

impl Socket {
    pub(crate) async fn bind(
        bind: SocketAddr,
        peer: SocketAddr,
        password: Option<&str>,
        options: Options,
        _endpoint: &crate::dns::provider_hosts::Endpoint,
    ) -> io::Result<Self> {
        #[cfg(world_clients)]
        let socket = if let Some(via) = &_endpoint.via {
            Carrier::Via(super::routed::Queue::new(bind, via))
        } else {
            Carrier::Direct(UdpSocket::bind(bind).await?)
        };
        #[cfg(not(world_clients))]
        let socket = Carrier::Direct(UdpSocket::bind(bind).await?);
        let current = options.port(0);
        let current = if current == 0 { peer.port() } else { current };
        // Keep Quinn's logical peer unchanged across destination NAT hops.
        let now = Instant::now();
        let path = Mutex::new(Path {
            next_hop: now + options.interval(),
            current,
            previous: current,
        });
        Ok(Self {
            socket: Arc::new(socket),
            peer,
            key_seed: password.map(|p| KeySeed::new().chain_update(p.as_bytes())),
            options,
            path,
            outgoing: Mutex::new(Vec::with_capacity(1500)),
            incoming: Mutex::new(vec![0; 65536].into_boxed_slice()),
        })
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SalamanderSocket")
    }
}

fn mask(seed: &KeySeed, salt: &[u8], payload: &mut [u8]) {
    let key = seed.clone().chain_update(salt).finalize();
    for (byte, key_byte) in payload.iter_mut().zip(key.iter().cycle()) {
        *byte ^= key_byte;
    }
}

// Each Quinn driver can independently register a write waker on Tokio's socket.
struct WritePoller {
    socket: Arc<Carrier>,
    waiter: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for WritePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SalamanderWritePoller")
    }
}

impl UdpPoller for WritePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let wait = this.waiter.get_or_insert_with(|| {
            let socket = Arc::clone(&this.socket);
            Box::pin(async move { socket.writable().await })
        });
        let result = wait.as_mut().poll(cx);
        if result.is_ready() {
            this.waiter = None;
        }
        result
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller {
            socket: Arc::clone(&self.socket),
            waiter: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer
            || transmit
                .segment_size
                .is_some_and(|size| size < transmit.contents.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected Salamander destination or UDP segmentation",
            ));
        }
        let mut state = self.path.lock().unwrap();
        let now = Instant::now();
        if now >= state.next_hop && !self.options.ports.is_empty() {
            state.previous = state.current;
            state.current = self.options.port(state.current);
            state.next_hop = now + self.options.interval();
        }
        let mut wire = self.outgoing.lock().unwrap();
        let payload = if let Some(seed) = &self.key_seed {
            wire.clear();
            wire.extend(rand::random::<[u8; SALT_LEN]>());
            wire.extend(transmit.contents);
            let (salt, payload) = wire.split_at_mut(SALT_LEN);
            mask(seed, salt, payload);
            &wire[..]
        } else {
            transmit.contents
        };
        let written = self
            .socket
            .try_send_to(payload, SocketAddr::new(self.peer.ip(), state.current))?;
        if written != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete UDP datagram",
            ));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut storage = self.incoming.lock().unwrap();
        for _ in 0..32 {
            let mut buf = ReadBuf::new(&mut storage);
            let from = ready!(self.socket.poll_recv_from(cx, &mut buf))?;
            {
                let path = self.path.lock().unwrap();
                if from.ip() != self.peer.ip()
                    || (from.port() != path.current && from.port() != path.previous)
                {
                    continue;
                }
            }
            let wire = buf.filled_mut();
            let payload = if let Some(seed) = &self.key_seed {
                if wire.len() <= SALT_LEN {
                    continue;
                }
                let (salt, payload) = wire.split_at_mut(SALT_LEN);
                mask(seed, salt, payload);
                payload
            } else {
                wire
            };
            if payload.is_empty() || payload.len() > bufs[0].len() {
                continue;
            }
            bufs[0][..payload.len()].copy_from_slice(payload);
            meta[0] = RecvMeta {
                addr: self.peer,
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

// Both Quinn libraries use the same quinn-udp packet metadata, but each
// defines its own runtime traits. Keep a single send/receive implementation.
#[cfg(world_clients)]
impl ::quinn::UdpPoller for WritePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        UdpPoller::poll_writable(self, cx)
    }
}
#[cfg(world_clients)]
impl ::quinn::AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn ::quinn::UdpPoller>> {
        Box::pin(WritePoller {
            socket: self.socket.clone(),
            waiter: None,
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        AsyncUdpSocket::try_send(self, transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        AsyncUdpSocket::poll_recv(self, cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        AsyncUdpSocket::local_addr(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_matches_independent_blake2b_256_vector() {
        let seed = KeySeed::new().chain_update(b"world-test");
        let mut payload = [0u8; 64];
        mask(&seed, &[0, 1, 2, 3, 4, 5, 6, 7], &mut payload);
        let expected = [
            0x62, 0x5f, 0xa8, 0x94, 0x2c, 0x26, 0xaa, 0x5d, 0x69, 0x47, 0xd8, 0x8a, 0xd3, 0x5b,
            0x59, 0x52, 0xd0, 0x07, 0xf3, 0x88, 0xa7, 0x41, 0x84, 0xef, 0xa5, 0x3f, 0xbf, 0x77,
            0xff, 0xda, 0x10, 0x39,
        ];
        assert_eq!(&payload[..32], &expected);
        assert_eq!(&payload[32..], &expected);
    }
}
