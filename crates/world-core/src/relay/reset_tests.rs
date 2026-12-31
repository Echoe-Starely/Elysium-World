use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::advance;

struct ResetOn {
    operation: Operation,
    written: usize,
}

fn reset<T>() -> Poll<io::Result<T>> {
    Poll::Ready(Err(io::Error::new(
        ErrorKind::ConnectionReset,
        "private fault",
    )))
}

impl AsyncRead for ResetOn {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.operation == Operation::Read {
            reset()
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for ResetOn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Let a short write complete first. The failure belongs to the
        // writer even when it arrives after a partial successful transfer.
        if self.operation == Operation::Write && self.written != 0 {
            return reset();
        }
        let n = bytes.len().min(1);
        self.written += n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.operation == Operation::Flush {
            reset()
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.operation == Operation::Shutdown {
            reset()
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reset_identifies_the_actual_stream_and_operation_in_both_directions() {
    let idle = Duration::from_secs(5);
    for side in [Side::Client, Side::Upstream] {
        for (operation, eof) in [
            (Operation::Read, false),
            (Operation::Write, false),
            (Operation::Flush, false),
            (Operation::Flush, true),
            (Operation::Shutdown, true),
        ] {
            let mut failed = ResetOn {
                operation,
                written: 0,
            };
            let (mut source, mut other) = duplex(64);
            if operation != Operation::Read {
                source.write_all(b"data").await.unwrap();
            }
            if eof {
                source.shutdown().await.unwrap();
            }
            let sizes = ReadSizes::default();
            let result = if side == Side::Client {
                run(&mut failed, &mut other, idle, sizes).await
            } else {
                run(&mut other, &mut failed, idle, sizes).await
            };
            let failure = result.unwrap_err();
            assert_eq!((failure.side, failure.operation), (side, operation));
            assert_eq!(failure.error.kind(), ErrorKind::ConnectionReset);
            assert_eq!(failure.error.to_string(), "private fault");
            if operation == Operation::Write {
                assert_eq!(failed.written, 1);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn relay_duration_starts_before_the_first_transfer_and_survives_backpressure() {
    let (mut source, mut input) = duplex(8);
    let mut output = ResetOn {
        operation: Operation::Write,
        written: 0,
    };
    let transfer = run(
        &mut input,
        &mut output,
        Duration::from_secs(30),
        ReadSizes::default(),
    );
    tokio::pin!(transfer);
    assert!(futures_util::poll!(&mut transfer).is_pending());
    advance(Duration::from_secs(2)).await;
    source.write_all(b"a").await.unwrap();
    assert!(futures_util::poll!(&mut transfer).is_pending());
    advance(Duration::from_millis(750)).await;
    source.write_all(b"b").await.unwrap();
    let failure = transfer.await.unwrap_err();
    assert_eq!(failure.side, Side::Upstream);
    assert_eq!(failure.operation, Operation::Write);
    assert_eq!(failure.elapsed_ms, 2750);
}

#[tokio::test(start_paused = true)]
async fn upstream_half_close_allows_a_final_client_write_and_clean_completion() {
    let (mut client, mut input) = duplex(8);
    let (mut output, mut server) = duplex(8);
    let task = tokio::spawn(async move {
        run(
            &mut input,
            &mut output,
            Duration::from_secs(15),
            ReadSizes::default(),
        )
        .await
    });
    server.shutdown().await.unwrap();
    assert_eq!(client.read(&mut [0u8]).await.unwrap(), 0);
    client.write_all(b"final").await.unwrap();
    client.shutdown().await.unwrap();
    let mut body = Vec::new();
    server.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"final");
    task.await.unwrap().unwrap();
}
