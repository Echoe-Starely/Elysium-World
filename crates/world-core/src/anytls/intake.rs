//! Read ahead on a sustained download without delaying short replies.
//! The extra buffer holds only TCP bytes. TLS always processes them in wire order.
use std::{
    io::{self, IoSlice, IoSliceMut},
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

const WINDOW: usize = 64 * 1024;
const SMALL_WINDOW: usize = 32 * 1024;
const FULL_READS: u8 = 4;
const DOWNLOAD: usize = 256 * 1024;
type Block = Box<[u8]>;

thread_local! {
    // One spare per worker. Idle sessions do not retain a receive window.
    static SPARE: std::cell::RefCell<Option<Block>> = const { std::cell::RefCell::new(None) };
}

fn recycle(block: Block) {
    SPARE.with_borrow_mut(|slot| *slot = Some(block));
}

pub(super) struct Intake {
    pub(super) tcp: TcpStream,
    pending: Option<(Block, Range<usize>)>,
    received: usize,
    full_reads: u8,
}

impl From<TcpStream> for Intake {
    fn from(tcp: TcpStream) -> Self {
        Self {
            tcp,
            pending: None,
            received: 0,
            full_reads: 0,
        }
    }
}

impl Intake {
    // Only a sustained backlog justifies copying a larger suffix. Reused
    // sessions and intermittent downloads can have very different bursts.
    fn window(&self) -> usize {
        if self.full_reads >= FULL_READS {
            WINDOW
        } else {
            SMALL_WINDOW
        }
    }

    fn note_write(&mut self, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        // Small control writes alone need not interrupt a large download.
        // A change of direction never discards an already buffered suffix.
        if matches!(result, Poll::Ready(Ok(n)) if n >= 1024) {
            self.received = 0;
            self.full_reads = 0;
        }
        result
    }
}

impl AsyncRead for Intake {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let room = dst.remaining();
        if room == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some((block, mut range)) = this.pending.take() {
            let count = range.len().min(room);
            dst.put_slice(&block[range.start..range.start + count]);
            range.start += count;
            if range.is_empty() {
                recycle(block);
            } else {
                this.pending = Some((block, range));
            }
            return Poll::Ready(Ok(()));
        }
        if this.received < DOWNLOAD || room >= WINDOW {
            let before = dst.filled().len();
            ready!(Pin::new(&mut this.tcp).poll_read(cx, dst))?;
            this.received = this
                .received
                .saturating_add(dst.filled().len() - before)
                .min(DOWNLOAD);
            return Poll::Ready(Ok(()));
        }
        loop {
            let readiness = this.tcp.poll_read_ready(cx);
            if readiness.is_pending() {
                this.full_reads = 0;
            }
            ready!(readiness)?;
            let window = this.window();
            let mut block = SPARE
                .with_borrow_mut(Option::take)
                .unwrap_or_else(|| vec![0; WINDOW].into_boxed_slice());
            // Fill TLS's own input directly. Only an excess needs another copy.
            let mut parts = [
                IoSliceMut::new(dst.initialize_unfilled()),
                IoSliceMut::new(&mut block[..window]),
            ];
            match this.tcp.try_read_vectored(&mut parts) {
                Ok(n) => {
                    this.full_reads = if n == room + window {
                        this.full_reads.saturating_add(1)
                    } else {
                        0
                    };
                    dst.advance(n.min(room));
                    if n > room {
                        this.pending = Some((block, 0..n - room));
                    } else {
                        recycle(block);
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(e) => {
                    recycle(block);
                    this.full_reads = 0;
                    if e.kind() != io::ErrorKind::WouldBlock {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for Intake {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.tcp).poll_write(cx, b);
        self.note_write(result)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.tcp).poll_write_vectored(cx, b);
        self.note_write(result)
    }
    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn pair() -> (Intake, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (c.into(), s)
    }

    #[tokio::test]
    async fn no_read_ahead_during_startup_or_upload() {
        let (mut c, mut s) = pair().await;
        s.write_all(b"hello").await.unwrap();
        assert_eq!(c.read_u8().await.unwrap(), b'h');
        assert!(c.pending.is_none());
        assert_eq!(c.received, 1);
        c.received = DOWNLOAD;
        c.write_all(b"ok").await.unwrap();
        assert_eq!(c.received, DOWNLOAD);
        c.write_all(&[0; 4096]).await.unwrap();
        assert_eq!(c.received, 0);
        assert_eq!(c.read_u8().await.unwrap(), b'e');
        assert!(c.pending.is_none());
    }

    #[tokio::test]
    async fn buffered_ciphertext_precedes_late_bytes_and_eof_after_direction_changes() {
        let (mut c, mut s) = pair().await;
        c.received = DOWNLOAD;
        s.write_all(b"abcdef").await.unwrap();
        let mut buf = [0; 6];
        // Ensure the entire short prefix has arrived before the narrow read.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while c.tcp.peek(&mut buf).await.unwrap() < 6 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(c.read_u8().await.unwrap(), b'a');
        assert!(c.pending.is_some());
        let n = c
            .write_vectored(&[IoSlice::new(&[1; 1729]), IoSlice::new(&[2; 4])])
            .await
            .unwrap();
        assert!(n >= 1024);
        assert_eq!(c.received, 0);
        s.write_all(b"gh").await.unwrap();
        s.shutdown().await.unwrap();
        let mut empty = [];
        assert_eq!(c.read(&mut empty).await.unwrap(), 0);
        assert_eq!(c.read_u8().await.unwrap(), b'b');
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"cdefgh");
        assert!(c.pending.is_none());
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn polled_read_can_be_cancelled_and_final_single_byte_needs_no_followup() {
        let (mut c, mut s) = pair().await;
        c.received = DOWNLOAD;
        let mut buf = [0; 16384];
        assert!(futures_util::poll!(&mut Box::pin(c.read(&mut buf))).is_pending());
        assert!(c.pending.is_none());
        s.write_all(b"!").await.unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), c.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"!");
        assert!(c.pending.is_none());
        s.shutdown().await.unwrap();
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn repeated_full_reads_can_expand_the_window_but_a_pause_resets_it() {
        let (mut c, mut s) = pair().await;
        c.received = DOWNLOAD;
        let mut buf = vec![0; SMALL_WINDOW + 1];
        for i in 0..FULL_READS {
            assert_eq!(c.window(), SMALL_WINDOW);
            let body = vec![i; SMALL_WINDOW + 1];
            s.write_all(&body).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while c.tcp.peek(&mut buf).await.unwrap() < body.len() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            buf.fill(255);
            c.read_exact(&mut buf[..1]).await.unwrap();
            assert_eq!(c.full_reads, i + 1);
            c.read_exact(&mut buf[1..]).await.unwrap();
            assert_eq!(buf, body);
        }
        assert_eq!(c.window(), WINDOW);
        assert!(futures_util::poll!(&mut Box::pin(c.read(&mut buf))).is_pending());
        assert_eq!(c.window(), SMALL_WINDOW);
        s.write_all(b"!").await.unwrap();
        assert_eq!(c.read_u8().await.unwrap(), b'!');
    }

    #[tokio::test]
    async fn short_reads_and_direction_changes_reset_only_future_read_ahead() {
        let (mut c, mut s) = pair().await;
        c.received = DOWNLOAD;
        c.full_reads = FULL_READS;
        s.write_all(b"tail").await.unwrap();
        let mut buf = [0; 4];
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while c.tcp.peek(&mut buf).await.unwrap() < buf.len() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(c.read_u8().await.unwrap(), b't');
        assert_eq!(c.full_reads, 0);
        assert!(c.pending.is_some());
        c.full_reads = FULL_READS;
        c.write_all(&[0; 4096]).await.unwrap();
        assert_eq!(c.full_reads, 0);
        assert_eq!(c.received, 0);
        s.shutdown().await.unwrap();
        c.read_exact(&mut buf[..3]).await.unwrap();
        assert_eq!(&buf[..3], b"ail");
        assert_eq!(c.read(&mut buf).await.unwrap(), 0);
    }
}
