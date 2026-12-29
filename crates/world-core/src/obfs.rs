//! Bounded in-process transports shared by Shadowsocks and Snell.
use crate::BoxStream;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    task::JoinHandle,
};

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

// An orderly read half-close must leave writes usable. If the codec dies
// before that point, surface its error after draining the buffered data.
pub struct Pipe {
    io: DuplexStream,
    closed: Arc<AtomicBool>,
}
impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed.store(true, Ordering::Release);
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
struct Bridge {
    local: DuplexStream,
    task: JoinHandle<io::Result<()>>,
    closed: Arc<AtomicBool>,
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl AsyncRead for Bridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = buf.remaining();
        std::task::ready!(Pin::new(&mut self.local).poll_read(cx, buf))?;
        if remaining == 0 || buf.remaining() != remaining || self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let result = std::task::ready!(Pin::new(&mut self.task).poll(cx));
        self.closed.store(true, Ordering::Release);
        Poll::Ready(result.map_err(io::Error::other)?)
    }
}
impl AsyncWrite for Bridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.local).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_shutdown(cx)
    }
}
pub fn bridge<F: Future<Output = io::Result<()>> + Send + 'static>(
    run: impl FnOnce(Pipe) -> F,
) -> BoxStream {
    let (local, remote) = tokio::io::duplex(65536);
    let closed = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(run(Pipe {
        io: remote,
        closed: closed.clone(),
    }));
    Box::new(Bridge {
        local,
        task,
        closed,
    })
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid simple-obfs options or response",
    )
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: String,
    host: Option<String>,
}
#[derive(Clone)]
pub enum Simple {
    Http(String),
    Tls(String),
}
impl Simple {
    pub fn parse(v: &serde_json::Value, port: u16) -> io::Result<Self> {
        let cfg: Config = serde_json::from_value(v.clone()).map_err(|_| invalid())?;
        let host = cfg.host.unwrap_or_else(|| "www.bing.com".into());
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            return Err(invalid());
        }
        match cfg.mode.as_str() {
            "http" => Ok(Self::Http(if port == 80 {
                host
            } else {
                format!("{host}:{port}")
            })),
            "tls" => Ok(Self::Tls(host)),
            _ => Err(invalid()),
        }
    }
    pub fn wrap(&self, stream: BoxStream) -> BoxStream {
        let mode = self.clone();
        bridge(move |local| async move {
            let (mut rx, mut tx) = tokio::io::split(stream);
            let (mut uplink, mut downlink) = tokio::io::split(local);
            let send = async {
                let mut first = true;
                let mut buf = vec![0; 16384];
                loop {
                    let n = uplink.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    match &mode {
                        Self::Http(host) if first => {
                            let key = STANDARD.encode(rand::random::<[u8; 16]>());
                            let head = format!(
                                "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nContent-Length: {n}\r\n\r\n"
                            );
                            tx.write_all(head.as_bytes()).await?;
                            tx.write_all(&buf[..n]).await?;
                        }
                        Self::Http(_) => tx.write_all(&buf[..n]).await?,
                        Self::Tls(host) if first => tx.write_all(&hello(host, &buf[..n])).await?,
                        Self::Tls(_) => {
                            tx.write_all(&[23, 3, 3, (n >> 8) as u8, n as u8]).await?;
                            tx.write_all(&buf[..n]).await?;
                        }
                    }
                    first = false;
                    tx.flush().await?;
                }
                tx.shutdown().await
            };
            let receive = async {
                match &mode {
                    Self::Http(_) => {
                        let mut buf = Vec::new();
                        while !buf.ends_with(b"\r\n\r\n") {
                            if buf.len() >= 16384 {
                                return Err(invalid());
                            }
                            buf.push(rx.read_u8().await?);
                        }
                        if !buf.starts_with(b"HTTP/1.1 101 ") {
                            return Err(invalid());
                        }
                        tokio::io::copy(&mut rx, &mut downlink).await?;
                    }
                    Self::Tls(_) => {
                        let mut buf = vec![0u8; 65535];
                        let mut phase = 0;
                        loop {
                            let mut prefix = [0; 5];
                            if rx.read(&mut prefix[..1]).await? == 0 {
                                break;
                            }
                            rx.read_exact(&mut prefix[1..]).await?;
                            let n = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
                            if prefix[1] != 3 || n == 0 || n > 18432 {
                                return Err(invalid());
                            }
                            rx.read_exact(&mut buf[..n]).await?;
                            match prefix[0] {
                                22 if phase == 0 => {
                                    phase = 1;
                                    continue;
                                }
                                20 if phase == 1 => {
                                    phase = 2;
                                    continue;
                                }
                                22 if phase == 2 => {
                                    phase = 3;
                                    downlink.write_all(&buf[..n]).await?
                                }
                                23 if phase >= 2 => {
                                    phase = 3;
                                    downlink.write_all(&buf[..n]).await?
                                }
                                _ => return Err(invalid()),
                            }
                        }
                    }
                }
                downlink.shutdown().await
            };
            tokio::try_join!(send, receive)?;
            Ok(())
        })
    }
}

// The simple-obfs protocol places the first encrypted record in the ticket
// extension of a fixed-layout ClientHello. This is framing, not TLS security.
fn hello(host: &str, body: &[u8]) -> Vec<u8> {
    let mut buf = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
    let mut nonce = rand::random::<[u8; 32]>();
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    nonce[..4].copy_from_slice(&time.to_be_bytes());
    buf.extend(nonce);
    buf.push(32);
    buf.extend(rand::random::<[u8; 32]>());
    let suites: [u16; 28] = [
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028,
        0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
        0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
    ];
    buf.extend([0, 56]);
    for code in suites {
        buf.extend(code.to_be_bytes())
    }
    buf.extend([1, 0, 0, 0, 0, 35]);
    buf.extend((body.len() as u16).to_be_bytes());
    buf.extend(body);
    let n = host.len() as u16;
    buf.extend([0, 0]);
    buf.extend((n + 5).to_be_bytes());
    buf.extend((n + 3).to_be_bytes());
    buf.push(0);
    buf.extend(n.to_be_bytes());
    buf.extend(host.as_bytes());
    buf.extend([
        0, 11, 0, 4, 3, 0, 1, 2, 0, 10, 0, 10, 0, 8, 0, 29, 0, 23, 0, 24, 0, 25, 0, 13, 0, 32, 0,
        30,
    ]);
    for alg in [
        0x0403u16, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601, 0x0303,
    ] {
        buf.extend(alg.to_be_bytes())
    }
    buf.extend([0, 22, 0, 0, 0, 23, 0, 0]);
    let size = buf.len() as u16;
    for (at, delta) in [(3, 5), (7, 9), (136, 138)] {
        buf[at..at + 2].copy_from_slice(&(size - delta).to_be_bytes())
    }
    buf
}

#[tokio::test]
async fn bridge_drains_data_then_reports_errors_and_supports_half_close() {
    let mut stream = bridge(|mut remote| async move {
        remote.write_all(b"ok").await?;
        Err(invalid())
    });
    let mut buf = Vec::new();
    assert_eq!(
        stream.read_to_end(&mut buf).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(&buf, b"ok");
    let (send, recv) = tokio::sync::oneshot::channel();
    let mut stream = bridge(|mut remote| async move {
        remote.shutdown().await?;
        send.send(remote.read_u8().await?).unwrap();
        Ok(())
    });
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    stream.write_all(&[9]).await.unwrap();
    assert_eq!(recv.await.unwrap(), 9);
}
