use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{io::ReadBuf, net::UdpSocket};

const SALT_LEN: usize = 8;
type KeySeed = Blake2b<U32>;

pub(super) struct Socket {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    key_seed: KeySeed,
    outgoing: Mutex<Vec<u8>>,
    incoming: Mutex<Box<[u8]>>,
}

impl Socket {
    pub(super) async fn bind(
        bind: SocketAddr,
        peer: SocketAddr,
        password: &[u8],
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(peer).await?;
        Ok(Self {
            socket: Arc::new(socket),
            peer,
            key_seed: KeySeed::new().chain_update(password),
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
    socket: Arc<UdpSocket>,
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
        let mut wire = self.outgoing.lock().unwrap();
        wire.clear();
        let salt = rand::random::<[u8; SALT_LEN]>();
        wire.extend(salt);
        wire.extend(transmit.contents);
        mask(&self.key_seed, &salt, &mut wire[SALT_LEN..]);
        let written = self.socket.try_send(&wire)?;
        if written != wire.len() {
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
            ready!(self.socket.poll_recv(cx, &mut buf))?;
            let wire = buf.filled_mut();
            if wire.len() <= SALT_LEN || wire.len() - SALT_LEN > bufs[0].len() {
                continue;
            }
            let (salt, payload) = wire.split_at_mut(SALT_LEN);
            mask(&self.key_seed, salt, payload);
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
