use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::time::{Instant, sleep_until};

// Observe both directions on the same side of the relay. One EOF must not start a
// fixed countdown while the other half is still delivering a response.
struct Observed<'a, T> {
    io: &'a mut T,
    started: Instant,
    last_ms: &'a AtomicU64,
}

impl<T> Observed<'_, T> {
    fn mark(&self) {
        self.last_ms
            .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Observed<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.io).poll_read(cx, buf);
        if result.is_ready() && buf.filled().len() > before {
            self.mark();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Observed<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.io).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.mark();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

pub(crate) async fn run<A, B>(client: &mut A, upstream: &mut B, idle: Duration) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let last_ms = AtomicU64::new(0);
    let mut observed = Observed {
        io: client,
        started,
        last_ms: &last_ms,
    };
    let copying = copy_bidirectional(&mut observed, upstream);
    tokio::pin!(copying);
    let mut deadline = started + idle;
    loop {
        tokio::select! {
            result = &mut copying => return result.map(|_| ()),
            _ = sleep_until(deadline) => {
                deadline = started + Duration::from_millis(last_ms.load(Ordering::Relaxed)) + idle;
                if Instant::now() >= deadline {
                    return Err(io::Error::new(ErrorKind::TimedOut, "stream idle"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn reverse_progress_after_half_close_keeps_stream_alive() {
        let (mut client, mut inbound) = duplex(128);
        let (mut outbound, mut site) = duplex(128);
        let idle = Duration::from_secs(15);
        let task = tokio::spawn(async move { run(&mut inbound, &mut outbound, idle).await });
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
    async fn fully_idle_pair_expires() {
        let (_client, mut inbound) = duplex(64);
        let (mut outbound, _site) = duplex(64);
        let result = run(&mut inbound, &mut outbound, Duration::from_secs(15)).await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
    }
}
