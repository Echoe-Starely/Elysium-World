use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, sleep_until};

const CHUNK: usize = 16 * 1024;
const PAIR: usize = 2 * CHUNK;
const BULK: usize = 4 * CHUNK;
const DEFAULT_BATCH: usize = 32;
type Buffer = Box<[u8]>;

thread_local! {
    // Bound retained memory per worker, not per connection. A short queue
    // absorbs bursts of tasks waking together after their writer unblocks.
    static SPARES: RefCell<Vec<Buffer>> = const { RefCell::new(Vec::new()) };
    // Preserve the 128 KiB total cache budget for larger blocks.
    static PAIRS: RefCell<Vec<Buffer>> = const { RefCell::new(Vec::new()) };
    static LARGE: RefCell<Vec<Buffer>> = const { RefCell::new(Vec::new()) };
}

fn give_back(buf: Buffer) {
    let (cache, count) = if buf.len() > PAIR {
        (&LARGE, 1)
    } else if buf.len() > CHUNK {
        (&PAIRS, 2)
    } else {
        (&SPARES, 8)
    };
    cache.with_borrow_mut(|pool| {
        if pool.len() < count {
            pool.push(buf);
        }
    });
}

#[derive(Clone, Copy)]
pub(crate) struct ReadSizes {
    pub upload: usize,
    pub download: usize,
    pub upload_batch: usize,
}

impl ReadSizes {
    pub fn fixed_upload(size: usize) -> Self {
        Self {
            upload: size,
            download: CHUNK,
            upload_batch: DEFAULT_BATCH,
        }
    }
}

impl Default for ReadSizes {
    fn default() -> Self {
        Self::fixed_upload(CHUNK)
    }
}

// Label the stream operation that returned the error, not the sender of
// a packet. A transport may itself be a TLS wrapper or a multiplexed stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Side {
    Client,
    Upstream,
    Internal,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Operation {
    Read,
    Write,
    Flush,
    Shutdown,
    Connect,
    Unknown,
}

#[derive(Debug)]
pub(crate) struct Failure {
    pub error: io::Error,
    pub side: Side,
    pub operation: Operation,
    pub elapsed_ms: u64,
}

impl Failure {
    fn at(
        (operation, error): (Operation, io::Error),
        reader: Side,
        writer: Side,
        start: Instant,
    ) -> Self {
        Self {
            error,
            side: match operation {
                Operation::Read => reader,
                Operation::Write | Operation::Flush | Operation::Shutdown => writer,
                Operation::Connect | Operation::Unknown => Side::Unknown,
            },
            operation,
            elapsed_ms: start.elapsed().as_millis() as u64,
        }
    }
}

#[derive(Default)]
struct Direction {
    pending: Option<Buffer>,
    start: usize,
    end: usize,
    dirty: bool,
    eof: bool,
    closed: bool,
}

impl Direction {
    fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        last: &mut Instant,
        limit: usize,
        batch: usize,
    ) -> Poll<Result<(), (Operation, io::Error)>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        // Limit work per direction even for transports which are always ready.
        for _ in 0..batch {
            if self.eof {
                if self.dirty {
                    ready!(writer.as_mut().poll_flush(cx)).map_err(|e| (Operation::Flush, e))?;
                    self.dirty = false;
                }
                ready!(writer.as_mut().poll_shutdown(cx)).map_err(|e| (Operation::Shutdown, e))?;
                self.closed = true;
                return Poll::Ready(Ok(()));
            }
            let mut buf = self.pending.take().unwrap_or_else(|| {
                let (cache, size) = if limit > PAIR {
                    (&LARGE, BULK)
                } else if limit > CHUNK {
                    (&PAIRS, PAIR)
                } else {
                    (&SPARES, CHUNK)
                };
                cache
                    .with_borrow_mut(Vec::pop)
                    .unwrap_or_else(|| vec![0; size].into_boxed_slice())
            });
            if self.start == self.end {
                let mut input = ReadBuf::new(&mut buf[..limit]);
                match reader
                    .as_mut()
                    .poll_read(cx, &mut input)
                    .map_err(|e| (Operation::Read, e))?
                {
                    Poll::Pending => {
                        give_back(buf);
                        if self.dirty {
                            ready!(writer.as_mut().poll_flush(cx))
                                .map_err(|e| (Operation::Flush, e))?;
                            self.dirty = false;
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(()) => {
                        self.start = 0;
                        self.end = input.filled().len();
                        if self.end == 0 {
                            give_back(buf);
                            self.eof = true;
                            continue;
                        }
                        *last = Instant::now();
                    }
                }
            }
            while self.start < self.end {
                match writer
                    .as_mut()
                    .poll_write(cx, &buf[self.start..self.end])
                    .map_err(|e| (Operation::Write, e))?
                {
                    Poll::Pending => {
                        self.pending = Some(buf);
                        return Poll::Pending;
                    }
                    Poll::Ready(0) => {
                        return Poll::Ready(Err((Operation::Write, ErrorKind::WriteZero.into())));
                    }
                    Poll::Ready(n) => {
                        self.start += n;
                        self.dirty = true;
                        *last = Instant::now();
                    }
                }
            }
            give_back(buf);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

pub(crate) async fn run<A, B>(
    client: &mut A,
    upstream: &mut B,
    idle: Duration,
    sizes: ReadSizes,
) -> Result<(), Failure>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    run_with_activity(client, upstream, idle, sizes, || None).await
}

pub(crate) async fn run_with_activity<A, B>(
    client: &mut A,
    upstream: &mut B,
    idle: Duration,
    sizes: ReadSizes,
    activity: impl Fn() -> Option<Instant>,
) -> Result<(), Failure>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let upload = sizes.upload.clamp(1, BULK);
    let download = sizes.download.clamp(1, BULK);
    let start = Instant::now();
    let mut last = start;
    let timer = sleep_until(last + idle);
    tokio::pin!(timer);
    let (mut up, mut down) = (Direction::default(), Direction::default());
    poll_fn(|cx| {
        let sent = up
            .poll(
                cx,
                Pin::new(&mut *client),
                Pin::new(&mut *upstream),
                &mut last,
                upload,
                sizes.upload_batch,
            )
            .map_err(|e| Failure::at(e, Side::Client, Side::Upstream, start))?;
        let received = down
            .poll(
                cx,
                Pin::new(&mut *upstream),
                Pin::new(&mut *client),
                &mut last,
                download,
                DEFAULT_BATCH,
            )
            .map_err(|e| Failure::at(e, Side::Upstream, Side::Client, start))?;
        if sent.is_ready() && received.is_ready() {
            return Poll::Ready(Ok(()));
        }
        while timer.as_mut().poll(cx).is_ready() {
            // Some downstream writes can finish in the transport reader
            // without waking this task. Consult it only at the idle deadline.
            if let Some(at) = activity() {
                last = last.max(at);
            }
            if Instant::now() >= last + idle {
                return Poll::Ready(Err(Failure {
                    error: io::Error::new(ErrorKind::TimedOut, "stream idle"),
                    side: Side::Internal,
                    operation: Operation::Unknown,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                }));
            }
            timer.as_mut().reset(last + idle);
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod reset_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::advance;

    #[tokio::test]
    async fn short_read_is_forwarded_before_the_next_burst() {
        // Each read gets a fresh view of the buffer. The third read
        // simulates an empty socket, followed by a new burst.
        struct Reads(Vec<usize>);
        impl AsyncRead for Reads {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.0.push(buf.remaining());
                match self.0.len() {
                    3 => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    5 => (),
                    n => buf.put_slice(&[n as u8]),
                }
                Poll::Ready(Ok(()))
            }
        }

        let mut reader = Reads(Vec::new());
        let mut output = Vec::new();
        let mut direction = Direction::default();
        let mut last = Instant::now();
        let sizes = crate::anytls::READ_SIZES;
        poll_fn(|cx| {
            direction.poll(
                cx,
                Pin::new(&mut reader),
                Pin::new(&mut output),
                &mut last,
                sizes.upload,
                sizes.upload_batch,
            )
        })
        .await
        .unwrap();
        assert_eq!(reader.0, [60 * 1024 - 7; 5]);
        assert_eq!(output, [1, 2, 4]);
    }

    #[tokio::test]
    async fn large_anytls_upload_yields_without_losing_a_frame() {
        let sizes = crate::anytls::READ_SIZES;
        let bytes = vec![9; 5 * sizes.upload + 1];
        let mut input = &bytes[..];
        let mut output = Vec::new();
        let mut direction = Direction::default();
        let mut last = Instant::now();
        let mut polls = 0;
        poll_fn(|cx| {
            polls += 1;
            let step = direction.poll(
                cx,
                Pin::new(&mut input),
                Pin::new(&mut output),
                &mut last,
                sizes.upload,
                sizes.upload_batch,
            );
            if polls == 1 {
                assert!(step.is_pending());
                assert_eq!(output.len(), 4 * sizes.upload);
            }
            step
        })
        .await
        .unwrap();
        assert_eq!(polls, 2);
        assert_eq!(bytes, output);
        assert_eq!(ReadSizes::default().upload_batch, 32);
    }

    #[test]
    fn larger_caches_share_the_same_worker_budget() {
        for _ in 0..8 {
            give_back(vec![0; PAIR].into_boxed_slice());
            give_back(vec![0; BULK].into_boxed_slice());
        }
        let bytes =
            |pool: &RefCell<Vec<Buffer>>| pool.borrow().iter().map(|b| b.len()).sum::<usize>();
        assert_eq!(PAIRS.with(bytes) + LARGE.with(bytes), 128 * 1024);
    }

    #[tokio::test]
    async fn backpressured_writes_retain_only_the_suffix_until_flush_and_eof() {
        use tokio::io::BufWriter;
        let (a, mut left) = duplex(503);
        let (right, b) = duplex(79);
        let mut right = BufWriter::with_capacity(89, right);
        let relay = tokio::spawn(async move {
            run(
                &mut left,
                &mut right,
                Duration::from_secs(3),
                ReadSizes::fixed_upload(317),
            )
            .await
        });
        let bytes: Vec<_> = (0..(CHUNK * 5 + 81)).map(|n| (n % 251) as u8).collect();
        let (mut receive, mut send) = tokio::io::split(a);
        let (mut source, mut sink) = tokio::io::split(b);
        let mut reply = vec![];
        let mut request = vec![];
        tokio::join!(
            async {
                send.write_all(&bytes).await.unwrap();
                send.shutdown().await.unwrap()
            },
            async { source.read_to_end(&mut request).await.unwrap() },
            async {
                sink.write_all(&bytes).await.unwrap();
                sink.shutdown().await.unwrap()
            },
            async { receive.read_to_end(&mut reply).await.unwrap() }
        );
        relay.await.unwrap().unwrap();
        assert_eq!(request, bytes);
        assert_eq!(reply, bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_rearms_after_progress_and_releases_empty_buffers() {
        let (mut a, mut left) = duplex(32);
        let (mut right, mut b) = duplex(32);
        let idle = Duration::from_secs(10);
        let relay =
            tokio::spawn(
                async move { run(&mut left, &mut right, idle, ReadSizes::default()).await },
            );
        tokio::task::yield_now().await;
        advance(Duration::from_secs(6)).await;
        a.write_all(b"x").await.unwrap();
        assert_eq!(b.read_u8().await.unwrap(), b'x');
        assert!(SPARES.with_borrow_mut(Vec::pop).is_some());
        advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        assert_eq!(
            relay.await.unwrap().unwrap_err().error.kind(),
            ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reverse_progress_after_half_close_keeps_stream_alive() {
        let (mut client, mut inbound) = duplex(128);
        let (mut outbound, mut site) = duplex(128);
        let idle = Duration::from_secs(15);
        let task = tokio::spawn(async move {
            run(&mut inbound, &mut outbound, idle, ReadSizes::default()).await
        });
        client.shutdown().await.unwrap();
        assert_eq!(site.read(&mut [0]).await.unwrap(), 0);
        for _ in 0..3 {
            advance(Duration::from_secs(9)).await;
            site.write_all(b"x").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'x');
        }
        site.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn activity_outside_the_copy_loop_extends_idle_only_until_it_stops() {
        let (_client, mut inbound) = duplex(64);
        let (mut outbound, _site) = duplex(64);
        let idle = Duration::from_secs(10);
        let observed = std::cell::Cell::new(None);
        let start = Instant::now();
        let relay = run_with_activity(
            &mut inbound,
            &mut outbound,
            idle,
            ReadSizes::default(),
            || observed.get(),
        );
        tokio::pin!(relay);
        assert!(futures_util::poll!(&mut relay).is_pending());
        advance(Duration::from_secs(6)).await;
        observed.set(Some(Instant::now()));
        advance(Duration::from_secs(5)).await;
        assert!(futures_util::poll!(&mut relay).is_pending());
        assert_eq!(relay.await.unwrap_err().error.kind(), ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(16));
    }

    #[tokio::test(start_paused = true)]
    async fn fully_idle_pair_expires() {
        let (_client, mut inbound) = duplex(64);
        let (mut outbound, _site) = duplex(64);
        let result = run(
            &mut inbound,
            &mut outbound,
            Duration::from_secs(15),
            ReadSizes::default(),
        )
        .await;
        let failure = result.unwrap_err();
        assert_eq!(failure.error.kind(), ErrorKind::TimedOut);
        assert_eq!(failure.side, Side::Internal);
        assert_eq!(failure.operation, Operation::Unknown);
    }
}
