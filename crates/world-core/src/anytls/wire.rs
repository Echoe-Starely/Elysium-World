use super::padding::Scheme;
use std::{
    io,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, WriteHalf},
    sync::{Mutex, mpsc},
    time::{Instant, timeout_at},
};

pub(super) const WASTE: u8 = 0;
pub(super) const SYN: u8 = 1;
pub(super) const DATA: u8 = 2;
pub(super) const FIN: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const PADDING: u8 = 6;
pub(super) const ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;

pub(super) type SharedScheme = Arc<RwLock<Arc<Scheme>>>;

// Returning a large DATA buffer on the task that consumed it keeps the
// hot path bounded even when the reader moves to another worker.
thread_local! {
    static PAYLOADS: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) fn recycle(data: Vec<u8>) {
    if data.len() >= 4096 && data.capacity() <= 65536 {
        PAYLOADS.with_borrow_mut(|buffers| {
            if buffers.len() < 4 {
                buffers.push(data);
            }
        });
    }
}

// Both append and read_buf initialize every byte they add. Keep capacity
// without zeroing a large frame just before filling it.
fn frame_buffer(length: usize) -> Vec<u8> {
    let mut data = if length >= 4096 {
        PAYLOADS.with_borrow_mut(Vec::pop).unwrap_or_default()
    } else {
        Vec::new()
    };
    data.clear();
    data.reserve_exact(length);
    data
}

pub(super) fn encode_data(id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = frame_buffer(bytes.len() + 7);
    append(&mut data, DATA, id, bytes);
    data
}

// A session has one reader and at most one frame in progress. Partial
// payloads may span several TLS records and several timer ticks.
#[derive(Default)]
pub(super) struct ReadState {
    queue: std::sync::Mutex<QueueDelay>,
    partial: std::sync::Mutex<Option<(u32, tokio::time::Instant)>>,
    // Dedicated sessions can be reused with a new ID only after detaching.
    // Multiplexed sessions keep one sink per ID in their routing table.
    pub direct: std::sync::Mutex<Option<super::delivery::Sink>>,
}

// The same TLS connection carries both directions. If our receive queue
// cannot drain, the peer may be unable to read the rest of a DATA frame.
// Count only the time the single wire reader actually waits for a slot.
#[derive(Default)]
struct QueueDelay {
    since: Option<Instant>,
    total: Duration,
}

pub(super) struct Waiting<'a>(&'a ReadState);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut delay = self.0.queue.lock().expect("AnyTLS queue wait");
        let start = delay.since.take().expect("active queue wait");
        delay.total += start.elapsed();
    }
}

impl ReadState {
    pub(super) fn waiting(&self) -> Waiting<'_> {
        let mut delay = self.queue.lock().expect("AnyTLS queue wait");
        debug_assert!(delay.since.is_none());
        delay.since = Some(Instant::now());
        Waiting(self)
    }

    pub(super) fn blocked(&self) -> Duration {
        let delay = self.queue.lock().expect("AnyTLS queue wait");
        delay.total + delay.since.map(|t| t.elapsed()).unwrap_or_default()
    }

    // Re-poll the same write after a queue wait. Restarting a partially
    // accepted frame could duplicate its prefix. A non-reading peer with
    // an unblocked downstream still has just 30 seconds to take a frame.
    async fn writing(&self, write: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        const WRITE_LIMIT: Duration = Duration::from_secs(30);
        const MAX_WAIT: Duration = Duration::from_secs(30 * 60);
        let started = Instant::now();
        let before = self.blocked();
        let mut deadline = started + WRITE_LIMIT;
        tokio::pin!(write);
        loop {
            match timeout_at(deadline, write.as_mut()).await {
                Ok(result) => return result,
                Err(elapsed) => {
                    let paused = self.blocked().saturating_sub(before);
                    deadline = started + (WRITE_LIMIT + paused).min(MAX_WAIT);
                    if deadline <= Instant::now() {
                        return Err(elapsed.into());
                    }
                }
            }
        }
    }
    pub fn latest(&self, id: u32) -> Option<tokio::time::Instant> {
        self.partial
            .lock()
            .expect("AnyTLS read progress lock")
            .filter(|(sid, _)| *sid == id)
            .map(|(_, at)| at)
    }

    async fn read_data<R: AsyncRead + Unpin>(
        &self,
        input: &mut R,
        id: u32,
        length: usize,
    ) -> io::Result<Vec<u8>> {
        let mut data = frame_buffer(length);
        // A cached vector can be larger than this frame. Never read any
        // part of the next header, or publish an incomplete payload.
        let mut limited = input.take(length as u64);
        let mut reported = 0;
        while data.len() < length {
            let received = data.len();
            let read = limited.read_buf(&mut data);
            tokio::pin!(read);
            let count = std::future::poll_fn(|cx| {
                let result = read.as_mut().poll(cx);
                // Only take the lock on a real pause after new body bytes.
                // A header, an empty frame or a spurious wake never renews idle.
                if result.is_pending() && received != reported {
                    *self.partial.lock().expect("AnyTLS read progress lock") =
                        Some((id, tokio::time::Instant::now()));
                    reported = received;
                }
                result
            })
            .await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(data)
    }
}

pub(super) struct Frame {
    pub kind: u8,
    pub id: u32,
    pub data: Vec<u8>,
}

fn header_bytes(cmd: u8, sid: u32, len: u16) -> [u8; 7] {
    let [a, b, c, d] = sid.to_be_bytes();
    let [hi, lo] = len.to_be_bytes();
    [cmd, a, b, c, d, hi, lo]
}

pub(super) fn header(buf: &mut Vec<u8>, cmd: u8, sid: u32, len: u16) {
    buf.extend_from_slice(&header_bytes(cmd, sid, len));
}

pub(super) fn append(buf: &mut Vec<u8>, kind: u8, id: u32, data: &[u8]) {
    header(
        buf,
        kind,
        id,
        u16::try_from(data.len()).expect("bounded AnyTLS frame payload"),
    );
    buf.extend_from_slice(data);
}

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "AnyTLS session closed")
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS frame")
}

// Data and control frames share TLS record order. Write in the producing
// task so a data frame needs neither a separate task nor an ack allocation.
#[derive(Clone)]
pub(super) struct Writer {
    output: Arc<Mutex<Output>>,
    // Non-owning. The write half in output keeps this exact socket alive.
    #[cfg(target_os = "linux")]
    tcp: Option<std::os::fd::RawFd>,
}

pub(super) struct Output {
    inbound: Arc<ReadState>,
    stream: WriteHalf<crate::BoxStream>,
    scheme: Arc<Scheme>,
    index: usize,
}

// Compare a single, isolated exchange. Concurrent stream opens and
// uploads can raise the RTT even on a stable path.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(super) struct TcpSample {
    min_us: u32,
    rtt_us: u32,
    sent: u32,
    received: u32,
    since_receive_ms: u32,
}

#[cfg(target_os = "linux")]
impl TcpSample {
    pub fn quiet(&self) -> bool {
        self.since_receive_ms >= 3
    }

    pub fn slower_than(&self, before: Self) -> bool {
        self.sent.wrapping_sub(before.sent) == 1
            && self.received.wrapping_sub(before.received) == 1
            && self.min_us != 0
            && self.rtt_us > self.min_us.saturating_mul(3)
            && self.rtt_us.saturating_sub(self.min_us) >= 500
            && self.rtt_us.saturating_sub(before.rtt_us) >= 400
    }
}

impl Writer {
    pub fn new(
        stream: WriteHalf<crate::BoxStream>,
        scheme: Arc<Scheme>,
        inbound: Arc<ReadState>,
    ) -> Self {
        Self {
            output: Arc::new(Mutex::new(Output {
                stream,
                scheme,
                index: 1,
                inbound,
            })),
            #[cfg(target_os = "linux")]
            tcp: None,
        }
    }

    pub fn split_tcp(
        tls: tokio_rustls::client::TlsStream<super::intake::Intake>,
        scheme: Arc<Scheme>,
        inbound: Arc<ReadState>,
    ) -> (tokio::io::ReadHalf<crate::BoxStream>, Self) {
        #[cfg(target_os = "linux")]
        let fd = std::os::fd::AsRawFd::as_raw_fd(&tls.get_ref().0.tcp);
        let (reader, writer) = tokio::io::split(Box::new(tls) as crate::BoxStream);
        let writer = Self::new(writer, scheme, inbound);
        #[cfg(target_os = "linux")]
        let writer = Self {
            tcp: Some(fd),
            ..writer
        };
        (reader, writer)
    }

    #[cfg(target_os = "linux")]
    pub fn sample(&self) -> Option<TcpSample> {
        let fd = self.tcp?;
        // SAFETY: TCP_INFO writes at most len bytes to this integer-only
        // structure. The owned WriteHalf keeps the TLS socket open. The
        // untouched fields stay zero on kernels with shorter TCP_INFO.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                std::ptr::addr_of_mut!(info).cast(),
                &mut len,
            )
        };
        if status != 0 || info.tcpi_unacked != 0 || info.tcpi_last_data_sent < 3 {
            return None;
        }
        Some(TcpSample {
            min_us: info.tcpi_min_rtt,
            rtt_us: info.tcpi_rtt,
            sent: info.tcpi_data_segs_out,
            received: info.tcpi_data_segs_in,
            since_receive_ms: info.tcpi_last_data_recv,
        })
    }

    pub fn reusable(&self) -> bool {
        self.output.try_lock().is_ok_and(|out| out.index != 0)
    }

    // Once padding has ended a complete frame can often be written in
    // this poll, with no boxed future or timer. Keep the exclusive guard
    // until the last byte is flushed, including across partial writes.
    pub fn write_data(
        &self,
        cx: &mut std::task::Context<'_>,
        id: u32,
        bytes: &[u8],
    ) -> io::Result<Option<super::PendingWrite>> {
        use std::io::IoSlice;
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::{AsyncWrite, AsyncWriteExt};

        if let Ok(mut out) = self.output.clone().try_lock_owned()
            && !out.scheme.pads(out.index)
            && out.stream.is_write_vectored()
        {
            let index = std::mem::take(&mut out.index);
            if index == 0 {
                return Err(closed());
            }
            // Rustls can frame the header and the borrowed payload together.
            // Only bytes still unsent on Pending need storage past this poll.
            let header = header_bytes(DATA, id, u16::try_from(bytes.len()).expect("bounded DATA"));
            let mut parts = [IoSlice::new(&header), IoSlice::new(bytes)];
            let mut remaining = &mut parts[..];
            while !remaining.is_empty() {
                match Pin::new(&mut out.stream).poll_write_vectored(cx, remaining)? {
                    Poll::Ready(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Poll::Ready(n) => IoSlice::advance_slices(&mut remaining, n),
                    Poll::Pending => break,
                }
            }
            if remaining.is_empty() && Pin::new(&mut out.stream).poll_flush(cx)?.is_ready() {
                out.index = index.saturating_add(1);
                return Ok(None);
            }
            let mut data = frame_buffer(remaining.iter().map(|part| part.len()).sum());
            for part in remaining {
                data.extend_from_slice(part);
            }
            return Ok(Some(tokio::spawn(async move {
                let Output {
                    inbound, stream, ..
                } = &mut *out;
                inbound
                    .writing(async {
                        stream.write_all(&data).await?;
                        stream.flush().await
                    })
                    .await?;
                out.index = index.saturating_add(1);
                recycle(data);
                Ok(())
            })));
        }

        let data = encode_data(id, bytes);
        let writer = self.clone();
        let mut write = Box::pin(async move {
            let result = writer.send(&data).await;
            recycle(data);
            result
        });
        match std::future::Future::poll(write.as_mut(), cx) {
            Poll::Ready(result) => result.map(|()| None),
            Poll::Pending => Ok(Some(tokio::spawn(write))),
        }
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.output.lock().await.send(data).await
    }

    pub async fn reserve(&self) -> tokio::sync::OwnedMutexGuard<Output> {
        self.output.clone().lock_owned().await
    }
}

impl Output {
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let Output {
            inbound,
            stream,
            scheme,
            index,
        } = self;
        // A cancelled or failed write may have emitted a partial frame.
        // Leave that session retired until it is dropped. A concurrent
        // heartbeat must not append a new header to the partial frame.
        let current = std::mem::take(index);
        if current == 0 {
            return Err(closed());
        }
        inbound.writing(scheme.write(stream, current, data)).await?;
        *index = current.saturating_add(1);
        Ok(())
    }
}

pub(super) async fn read_loop<R: AsyncRead + Unpin>(
    mut input: R,
    events: &mpsc::Sender<io::Result<Frame>>,
    writer: Writer,
    schemes: SharedScheme,
    routes: Option<&super::mux::Routes>,
    inbound: &ReadState,
) -> io::Result<()> {
    let mut v2 = false;
    loop {
        let mut header = [0; 7];
        input.read_exact(&mut header).await?;
        let [cmd, a, b, c, d, hi, lo] = header;
        let id = u32::from_be_bytes([a, b, c, d]);
        let length = usize::from(u16::from_be_bytes([hi, lo]));
        match cmd {
            WASTE => (),
            PADDING if id == 0 && length <= 8192 => (),
            SERVER_SETTINGS | ALERT if id == 0 && length <= 4096 => (),
            HEART_REQUEST | HEART_RESPONSE if v2 && length == 0 => (),
            ACK if v2 && id != 0 && length <= 4096 => (),
            FIN if id != 0 && length == 0 => (),
            DATA if id != 0 => (),
            _ => return Err(invalid()),
        }
        let data = if cmd == DATA {
            inbound.read_data(&mut input, id, length).await?
        } else {
            let mut data = vec![0; length];
            input.read_exact(&mut data).await?;
            data
        };
        match cmd {
            WASTE | HEART_RESPONSE => (),
            PADDING => {
                let next = Scheme::parse(&data)?;
                *schemes.write().expect("padding lock poisoned") = Arc::new(next);
            }
            SERVER_SETTINGS => {
                let settings = std::str::from_utf8(&data).map_err(|_| invalid())?;
                if !settings.lines().any(|line| {
                    line.strip_prefix("v=")
                        .and_then(|v| v.parse::<u32>().ok())
                        .is_some_and(|v| v >= 2)
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "AnyTLS v2 server required",
                    ));
                }
                v2 = true;
            }
            HEART_REQUEST => {
                let mut bytes = Vec::new();
                append(&mut bytes, HEART_RESPONSE, id, &[]);
                writer.send(&bytes).await?;
            }
            ALERT => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "AnyTLS front rejected session",
                ));
            }
            DATA | ACK | FIN => {
                let frame = Frame {
                    kind: cmd,
                    id,
                    data,
                };
                if let Some(routes) = routes {
                    routes.dispatch(frame).await?;
                    continue;
                }
                let sent = {
                    let mut sink = inbound.direct.lock().expect("AnyTLS direct writer");
                    super::delivery::offer(&mut sink, events, frame)
                };
                match sent {
                    Ok(()) => (),
                    Err(mpsc::error::TrySendError::Full(event)) => {
                        // The receiver may drain a late frame and its ACK,
                        // then attach a client while we wait for room. Order
                        // this queued frame before all future direct writes.
                        let permit = {
                            let _waiting = inbound.waiting();
                            events.reserve().await.map_err(|_| closed())?
                        };
                        let mut sink = inbound.direct.lock().expect("AnyTLS direct writer");
                        *sink = None;
                        permit.send(event);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return Err(closed()),
                }
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[cfg(target_os = "linux")]
    #[test]
    fn rtt_check_requires_an_isolated_exchange_and_a_new_increase() {
        let before = TcpSample {
            min_us: 25,
            rtt_us: 70,
            sent: u32::MAX,
            received: 3,
            since_receive_ms: 4,
        };
        let after = TcpSample {
            rtt_us: 840,
            sent: 0,
            received: 4,
            since_receive_ms: 0,
            ..before
        };
        assert!(before.quiet() && !after.quiet());
        assert!(after.slower_than(before));
        for sample in [
            TcpSample { min_us: 0, ..after },
            TcpSample {
                min_us: u32::MAX,
                ..after
            },
            TcpSample {
                min_us: 300,
                ..after
            },
            TcpSample {
                rtt_us: 450,
                ..after
            },
            TcpSample { sent: 1, ..after },
            TcpSample {
                received: 6,
                ..after
            },
        ] {
            assert!(!sample.slower_than(before));
        }
        assert!(!after.slower_than(TcpSample {
            rtt_us: 680,
            ..before
        }));
    }

    #[test]
    fn encoded_data_contains_only_the_current_frame() {
        recycle(vec![0xff; 65536]);
        for len in [1, 4088, 4089, 16377, 32761, super::super::DATA_LIMIT] {
            let bytes: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let frame = encode_data(42, &bytes);
            assert_eq!(&frame[..5], &[DATA, 0, 0, 0, 42]);
            assert_eq!(&frame[5..7], &(len as u16).to_be_bytes());
            assert_eq!(&frame[7..], bytes);
            recycle(frame);
        }
    }

    #[tokio::test]
    async fn partial_vectored_writes_keep_the_unsent_suffix_ahead_of_fin() {
        use tokio::io::{AsyncReadExt, AsyncWrite, duplex, split};
        let scheme = Arc::new(Scheme::parse(b"stop=1\n0=4-4").unwrap());
        let body: Vec<u8> = (0..8193).map(|i| (i % 251) as u8).collect();
        let mut expected = encode_data(0x11223344, &body);
        let mut fin = Vec::new();
        append(&mut fin, FIN, 0x11223344, &[]);
        expected.extend_from_slice(&fin);
        for capacity in [1, 6, 7, 8, 4096, 8199, 8200] {
            let (socket, mut peer) = duplex(capacity);
            let (_, out) = split(Box::new(socket) as crate::BoxStream);
            assert!(out.is_write_vectored());
            let writer = Writer::new(out, scheme.clone(), Arc::default());
            let mut input = body.clone();
            let pending = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(writer.write_data(cx, 0x11223344, &input))
            })
            .await
            .unwrap();
            assert_eq!(pending.is_some(), capacity < body.len() + 7);
            input.fill(0xff);
            let mut actual = vec![0; expected.len()];
            let (sent, read) = timeout(Duration::from_secs(5), async {
                tokio::join!(writer.send(&fin), peer.read_exact(&mut actual))
            })
            .await
            .unwrap();
            sent.unwrap();
            read.unwrap();
            if let Some(task) = pending {
                task.await.unwrap().unwrap();
            }
            assert_eq!(actual, expected);
            drop(writer);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn partial_payload_counts_new_bytes_only_and_never_steals_the_next_header() {
        use tokio::io::{AsyncWriteExt, duplex};
        use tokio::time::{Instant, advance};
        let progress = ReadState::default();
        let (mut input, mut source) = duplex(8192);
        recycle(vec![0xff; 65536]);
        let start = Instant::now();
        {
            let read = progress.read_data(&mut input, 7, 4096);
            tokio::pin!(read);
            assert!(futures_util::poll!(&mut read).is_pending());
            assert_eq!(progress.latest(7), None);
            source.write_all(&[1]).await.unwrap();
            assert!(futures_util::poll!(&mut read).is_pending());
            assert_eq!(progress.latest(7), Some(start));
            assert_eq!(progress.latest(8), None);
            advance(Duration::from_secs(1)).await;
            assert!(futures_util::poll!(&mut read).is_pending());
            assert_eq!(progress.latest(7), Some(start));
            source.write_all(&[2]).await.unwrap();
            assert!(futures_util::poll!(&mut read).is_pending());
            assert_eq!(progress.latest(7), Some(Instant::now()));
            let mut last = vec![3; 4094];
            append(&mut last, FIN, 7, &[]);
            source.write_all(&last).await.unwrap();
            let data = read.await.unwrap();
            assert_eq!(&data[..2], &[1, 2]);
            assert_eq!(&data[2..], &[3; 4094]);
        }
        let mut next = [0; 7];
        input.read_exact(&mut next).await.unwrap();
        assert_eq!(next, [FIN, 0, 0, 0, 7, 0, 0]);
    }

    #[tokio::test]
    async fn reused_storage_is_bounded_and_a_short_frame_cannot_expose_previous_bytes() {
        use tokio::io::{AsyncWriteExt, duplex, split};
        for _ in 0..10 {
            recycle(vec![42; 16384]);
        }
        assert_eq!(PAYLOADS.with_borrow(|p| p.len()), 4);
        let (mut input, mut source) = duplex(12000);
        let (sink, _other) = duplex(32);
        let (_, out) = split(Box::new(sink) as crate::BoxStream);
        let scheme = Arc::new(Scheme::default());
        let writer = Writer::new(out, scheme.clone(), Arc::default());
        let (tx, mut rx) = mpsc::channel(2);
        let mut frames = Vec::new();
        append(&mut frames, DATA, 1, &vec![17; 4096]);
        header(&mut frames, DATA, 1, 8192);
        frames.extend_from_slice(&[22; 300]);
        source.write_all(&frames).await.unwrap();
        source.shutdown().await.unwrap();
        let result = read_loop(
            &mut input,
            &tx,
            writer,
            Arc::new(RwLock::new(scheme)),
            None,
            &ReadState::default(),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(rx.try_recv().unwrap().unwrap().data, vec![17; 4096]);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unrelated_or_earlier_wait_cannot_extend_a_stuck_write() {
        let state = ReadState::default();
        let other = ReadState::default();
        let _unrelated = other.waiting();
        let wait = state.waiting();
        tokio::time::advance(Duration::from_secs(15)).await;
        drop(wait);
        let start = Instant::now();
        let err = state.writing(std::future::pending()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_queue_waits_pause_only_the_blocked_part_of_a_write() {
        let state = ReadState::default();
        let start = Instant::now();
        let wait_twice = async {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _wait = state.waiting();
                tokio::time::sleep(Duration::from_secs(18)).await;
            }
        };
        let ((), result) = tokio::join!(wait_twice, state.writing(std::future::pending()));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(66));
        assert_eq!(state.blocked(), Duration::from_secs(36));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_pause_resumes_the_same_partial_write() {
        use tokio::io::AsyncWriteExt;
        let state = ReadState::default();
        let (mut writer, mut reader) = tokio::io::duplex(3);
        let data = b"0123456789";
        let writing = async {
            state.writing(writer.write_all(data)).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let reading = async {
            let wait = state.waiting();
            tokio::time::sleep(Duration::from_secs(45)).await;
            drop(wait);
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, data);
        };
        tokio::join!(writing, reading);
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocked_reader_cannot_hold_the_writer_beyond_the_idle_limit() {
        let state = ReadState::default();
        let wait = state.waiting();
        let start = Instant::now();
        let err = state.writing(std::future::pending()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(1800));
        drop(wait);
        let before = state.blocked();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(state.blocked(), before);
    }
}
