//! Send complete responses straight to a writable TCP client. One reader
//! owns the wire order. After any handoff to the queue it stays there.
use super::{Frame, Stream, wire};
use crate::{BoxStream, relay};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, join},
    net::{TcpStream, tcp::OwnedWriteHalf},
    sync::mpsc,
    time::Instant,
};

// The far end can forward a DATA frame only once its full payload has
// arrived. Let the first bulk frame fit in a typical initial TCP window.
// Bound the following reads for short bursts, then allow larger frames
// on a sustained upload. Never collect bytes across reads or wait to fill.
const START: usize = 12_000;
const BURST: usize = 32 * 1024;
const CONTINUOUS: usize = 128 * 1024;
const SUSTAINED: usize = super::DATA_LIMIT;

struct Uplink<R> {
    source: R,
    startup: u8,
    continuous: usize,
}

impl<R> Uplink<R> {
    fn new(source: R) -> Self {
        Self {
            source,
            startup: 2,
            continuous: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Uplink<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = match this.startup {
            2 => START,
            1 => BURST - START,
            _ if this.continuous < CONTINUOUS => BURST,
            _ => SUSTAINED,
        };
        let room = dst.remaining().min(limit);
        if room == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut slice = ReadBuf::new(dst.initialize_unfilled_to(room));
        if Pin::new(&mut this.source)
            .poll_read(cx, &mut slice)?
            .is_pending()
        {
            this.continuous = 0;
            return Poll::Pending;
        }
        let n = slice.filled().len();
        dst.advance(n);
        this.continuous = this.continuous.saturating_add(n);
        // Small requests do not consume either of the two startup reads.
        if n >= 1024 {
            this.startup = this.startup.saturating_sub(1);
        }
        Poll::Ready(Ok(()))
    }
}

struct Output {
    socket: OwnedWriteHalf,
    last: Option<Instant>,
}

struct Downlink(Arc<Mutex<Output>>);

// A route must never keep a cancelled relay or its socket alive.
pub(super) struct Sink {
    id: u32,
    writer: Weak<Mutex<Output>>,
}

type Event = io::Result<Frame>;

// Serialize the choice of destination with attach and detach, including
// the nonblocking enqueue. Never wait for socket space or queue space here.
pub(super) fn offer(
    sink: &mut Option<Sink>,
    sender: &mpsc::Sender<Event>,
    mut frame: Frame,
) -> Result<(), mpsc::error::TrySendError<Event>> {
    if let Some(client) = sink {
        if client.id == frame.id && client.deliver(&mut frame) {
            wire::recycle(frame.data);
            return Ok(());
        }
        // All later frames must follow any queued bytes or control event.
        *sink = None;
    }
    sender.try_send(Ok(frame))
}

// Only for an explicit, unbounded response wait. A TCP write-half
// close cannot distinguish a reader awaiting a response from a client
// that has already exited. Never interpret an elapsed interval as EOF.
#[cfg(target_os = "linux")]
async fn client_disconnected(writer: Weak<Mutex<Output>>) {
    use tokio::time::sleep;

    // This future is first polled after the upstream write has finished
    // and the normal queue has no more immediate data to deliver.
    sleep(Duration::from_secs(30)).await;
    let mut first = true;
    loop {
        {
            // Do not keep an abandoned socket or hold its lock across a wait.
            let Some(output) = writer.upgrade() else {
                return;
            };
            let out = output.lock().expect("AnyTLS client writer");
            let tcp = out.socket.as_ref();
            if tcp
                .peer_addr()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotConnected)
            {
                return;
            }
            if first {
                // The OS probes only this local, client-facing TCP socket.
                // A silent network gets at least the relay's ordinary idle
                // horizon. Lack of kernel support must not end a live wait.
                let options = socket2::TcpKeepalive::new()
                    .with_time(Duration::from_secs(35))
                    .with_interval(Duration::from_secs(30))
                    .with_retries(60);
                let _ = socket2::SockRef::from(tcp).set_tcp_keepalive(&options);
            }
        }
        sleep(Duration::from_secs(if first { 40 } else { 10 })).await;
        first = false;
    }
}

impl Sink {
    // Never poll or register a second write waker here. The normal relay
    // owns all waits and reports socket errors on this stream only.
    fn deliver(&self, frame: &mut Frame) -> bool {
        if frame.kind != wire::DATA || frame.data.is_empty() {
            return false;
        }
        let Some(output) = self.writer.upgrade() else {
            return false;
        };
        let mut output = output.lock().expect("AnyTLS client writer");
        let Ok(n) = output.socket.try_write(&frame.data) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        output.last = Some(Instant::now());
        if n == frame.data.len() {
            return true;
        }
        // The prefix is already in TCP. Only queue the unwritten tail.
        frame.data.drain(..n);
        false
    }
}

impl AsyncWrite for Downlink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut out = self.0.lock().expect("AnyTLS client writer");
        Pin::new(&mut out.socket).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut out = self.0.lock().expect("AnyTLS client writer");
        Pin::new(&mut out.socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut out = self.0.lock().expect("AnyTLS client writer");
        Pin::new(&mut out.socket).poll_shutdown(cx)
    }
}

pub(super) fn output(
    id: u32,
    socket: OwnedWriteHalf,
) -> (Sink, impl AsyncWrite + Unpin, impl Fn() -> Option<Instant>) {
    let state = Arc::new(Mutex::new(Output { socket, last: None }));
    (
        Sink {
            id,
            writer: Arc::downgrade(&state),
        },
        Downlink(state.clone()),
        move || state.lock().expect("AnyTLS client writer").last,
    )
}

#[cfg(test)]
pub(super) async fn sockets() -> (tokio::net::tcp::OwnedWriteHalf, tokio::net::TcpStream) {
    use tokio::net::TcpSocket;
    let listen = TcpSocket::new_v4().unwrap();
    listen.set_send_buffer_size(4096).unwrap();
    listen.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = listen.listen(1).unwrap();
    let peer = TcpSocket::new_v4().unwrap();
    peer.set_recv_buffer_size(4096).unwrap();
    let peer = peer.connect(listener.local_addr().unwrap()).await.unwrap();
    let (client, _) = listener.accept().await.unwrap();
    client.writable().await.unwrap();
    (client.into_split().1, peer)
}

pub(crate) async fn run(
    mut client: TcpStream,
    upstream: &mut BoxStream,
    idle: Duration,
) -> Result<(), relay::Failure> {
    // Only the native, outermost stream is eligible. A TLS wrapper or a
    // chain must still process every byte through its AsyncRead interface.
    let stream = (&mut **upstream as &mut dyn std::any::Any).downcast_mut::<Stream>();
    let Some(stream) = stream
        .filter(|s| !s.write_closed && !s.peer_fin && s.partial.is_none() && s.session.is_some())
    else {
        return relay::run(&mut client, upstream, idle, super::READ_SIZES).await;
    };
    let (read, write) = client.into_split();
    let (sink, writer, activity) = output(stream.id, write);
    #[cfg(target_os = "linux")]
    if stream.half_idle.is_zero() {
        stream.client_gone = Some(Box::pin(client_disconnected(sink.writer.clone())));
    }
    stream.session.as_ref().expect("active relay").attach(sink);
    let mut client = join(Uplink::new(read), writer);
    relay::run_with_activity(&mut client, upstream, idle, super::READ_SIZES, activity).await
}

#[cfg(all(test, target_os = "linux"))]
mod liveness_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn a_live_reader_can_receive_after_multiple_client_checks() {
        let (socket, mut peer) = sockets().await;
        let (sink, mut writer, _last) = output(1, socket);
        peer.shutdown().await.unwrap();
        let enabled = || {
            let state = sink.writer.upgrade().unwrap();
            let out = state.lock().unwrap();
            socket2::SockRef::from(out.socket.as_ref())
                .keepalive()
                .unwrap()
        };
        let check = client_disconnected(sink.writer.clone());
        tokio::pin!(check);
        assert!(futures_util::poll!(&mut check).is_pending());
        assert!(!enabled());
        advance(Duration::from_secs(30)).await;
        assert!(futures_util::poll!(&mut check).is_pending());
        assert!(enabled());
        for n in [41, 11, 41] {
            advance(Duration::from_secs(n)).await;
            assert!(futures_util::poll!(&mut check).is_pending());
            writer.write_all(b"t").await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b't');
        }
    }

    #[tokio::test(start_paused = true)]
    async fn monitoring_does_not_retain_a_cancelled_relay() {
        let (socket, mut peer) = sockets().await;
        let (sink, writer, last) = output(1, socket);
        let check = client_disconnected(sink.writer);
        tokio::pin!(check);
        assert!(futures_util::poll!(&mut check).is_pending());
        advance(Duration::from_secs(31)).await;
        assert!(futures_util::poll!(&mut check).is_pending());
        drop(writer);
        drop(last);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        advance(Duration::from_secs(41)).await;
        assert!(futures_util::poll!(&mut check).is_ready());
    }

    #[tokio::test(start_paused = true)]
    async fn a_kernel_confirmed_reset_releases_the_wait() {
        let (socket, peer) = sockets().await;
        let (sink, _writer, _last) = output(1, socket);
        let check = client_disconnected(sink.writer.clone());
        tokio::pin!(check);
        assert!(futures_util::poll!(&mut check).is_pending());
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        for _ in 0..64 {
            advance(Duration::from_secs(41)).await;
            if futures_util::poll!(&mut check).is_ready() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("missed a reset on the client socket");
    }
}

#[cfg(test)]
mod uplink_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn a_continuous_upload_expands_and_a_pause_restores_the_burst_limit() {
        let (mut producer, socket) = duplex(CONTINUOUS + SUSTAINED);
        let mut reader = Uplink::new(socket);
        let mut dst = [0; super::super::DATA_LIMIT];
        producer
            .write_all(&vec![5; CONTINUOUS + SUSTAINED])
            .await
            .unwrap();
        for expected in [START, BURST - START]
            .into_iter()
            .chain(std::iter::repeat_n(BURST, CONTINUOUS / BURST - 1))
            .chain([SUSTAINED])
        {
            assert_eq!(reader.read(&mut dst).await.unwrap(), expected);
            assert!(dst[..expected].iter().all(|&b| b == 5));
        }
        assert!(futures_util::poll!(std::pin::pin!(reader.read(&mut dst))).is_pending());
        producer.write_all(&vec![6; BURST + 3]).await.unwrap();
        producer.shutdown().await.unwrap();
        assert_eq!(reader.read(&mut dst).await.unwrap(), BURST);
        assert!(dst[..BURST].iter().all(|&b| b == 6));
        assert_eq!(reader.read(&mut dst).await.unwrap(), 3);
        assert_eq!(&dst[..3], &[6; 3]);
        assert_eq!(reader.read(&mut dst).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn small_reads_are_immediate_and_preserve_the_first_bulk_limit() {
        let (mut producer, socket) = duplex(BURST + 7);
        let mut reader = Uplink::new(socket);
        let mut dst = [0; BURST + 1];
        producer.write_all(b"hi").await.unwrap();
        assert_eq!(
            futures_util::poll!(std::pin::pin!(reader.read(&mut dst))).map(Result::unwrap),
            Poll::Ready(2)
        );
        assert_eq!(&dst[..2], b"hi");
        let payload: Vec<_> = (0..BURST + 7).map(|i| i as u8).collect();
        producer.write_all(&payload).await.unwrap();
        producer.shutdown().await.unwrap();
        assert_eq!(reader.read(&mut []).await.unwrap(), 0);
        let mut out = ReadBuf::new(&mut dst);
        out.put_slice(b"x");
        std::future::poll_fn(|cx| Pin::new(&mut reader).poll_read(cx, &mut out))
            .await
            .unwrap();
        assert_eq!(out.filled()[0], b'x');
        assert_eq!(&out.filled()[1..], &payload[..START]);
        let mut remaining = Vec::new();
        reader.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(&remaining, &payload[START..]);
    }
}
