//! Single-hunk gRPC transport over a World-owned HTTP/2 connection.
use crate::BoxStream;
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream, client::ResponseFuture};
use prost::Message;
use serde::Deserialize;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    grpc_service_name: Option<String>,
    grpc_user_agent: Option<String>,
    grpc_authority: Option<String>,
}
#[derive(Clone)]
pub struct Settings {
    uri: http::Uri,
    agent: http::HeaderValue,
}
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC stream")
}
impl Settings {
    pub fn parse(
        opts: Option<&serde_json::Value>,
        authority: String,
        tls: bool,
    ) -> io::Result<Self> {
        let opts: Options = opts
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?
            .unwrap_or_default();
        let service = opts.grpc_service_name.as_deref().unwrap_or("GunService");
        if !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
            || service.len() > 1024
            || service.contains("..")
        {
            return Err(bad());
        }
        let path = if service.starts_with('/') {
            service.into()
        } else {
            format!("/{service}/Tun")
        };
        let uri = http::Uri::builder()
            .scheme(if tls { "https" } else { "http" })
            .authority(opts.grpc_authority.unwrap_or(authority))
            .path_and_query(path)
            .build()
            .map_err(|_| bad())?;
        let agent = opts
            .grpc_user_agent
            .as_deref()
            .unwrap_or("grpc-rust/1.0")
            .parse()
            .map_err(|_| bad())?;
        Ok(Self { uri, agent })
    }
    pub async fn open(&self, stream: BoxStream) -> io::Result<BoxStream> {
        let (client, connection) = h2::client::handshake(stream)
            .await
            .map_err(io::Error::other)?;
        let driver = Driver(tokio::spawn(connection));
        let mut client = client.ready().await.map_err(io::Error::other)?;
        let req = http::Request::post(self.uri.clone())
            .version(http::Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", self.agent.clone())
            .body(())
            .map_err(io::Error::other)?;
        let (headers, tx) = client.send_request(req, false).map_err(io::Error::other)?;
        Ok(Box::new(Tunnel {
            _driver: driver,
            headers,
            tx,
            rx: None,
            raw: BytesMut::new(),
            data: Bytes::new(),
            pending: Bytes::new(),
            ended: false,
            eof: false,
        }))
    }
}
// Dropping a JoinHandle detaches it. Abort even if ready() or the request
// fails before ownership of the HTTP/2 connection moves into the tunnel.
struct Driver(tokio::task::JoinHandle<Result<(), h2::Error>>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Tunnel {
    _driver: Driver,
    headers: ResponseFuture,
    tx: SendStream<Bytes>,
    rx: Option<RecvStream>,
    raw: BytesMut,
    data: Bytes,
    pending: Bytes,
    ended: bool,
    eof: bool,
}
impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A request may be followed immediately by a read. If the transport
        // was flow-controlled, keep driving queued bytes while receiving.
        if !s.pending.is_empty()
            && let Poll::Ready(result) = Pin::new(&mut *s).poll_flush(cx)
        {
            result?
        }
        if s.rx.is_none() {
            let response = ready!(Pin::new(&mut s.headers).poll(cx)).map_err(io::Error::other)?;
            if response.status() != 200
                || response
                    .headers()
                    .get("grpc-status")
                    .is_some_and(|s| s != "0")
                || !response
                    .headers()
                    .get("content-type")
                    .is_some_and(|s| s.as_bytes().starts_with(b"application/grpc"))
            {
                return Poll::Ready(Err(bad()));
            }
            s.rx = Some(response.into_body());
        }
        let rx = s.rx.as_mut().unwrap();
        loop {
            if !s.data.is_empty() {
                buf.put_slice(&s.data.split_to(buf.remaining().min(s.data.len())));
                return Poll::Ready(Ok(()));
            }
            if s.raw.len() >= 5 {
                let n = u32::from_be_bytes(s.raw[1..5].try_into().unwrap()) as usize;
                if s.raw[0] != 0 || n > 2 * 1024 * 1024 {
                    return Poll::Ready(Err(bad()));
                }
                if s.raw.len() >= n + 5 {
                    s.raw.advance(5);
                    s.data = Hunk::decode(s.raw.split_to(n).freeze())
                        .map_err(|_| bad())?
                        .data;
                    continue;
                }
            }
            let Some(chunk) = ready!(rx.poll_data(cx)) else {
                let trailers = ready!(rx.poll_trailers(cx)).map_err(io::Error::other)?;
                if !s.raw.is_empty()
                    || trailers.is_some_and(|h| h.get("grpc-status").is_some_and(|s| s != "0"))
                {
                    return Poll::Ready(Err(bad()));
                }
                s.eof = true;
                return Poll::Ready(Ok(()));
            };
            let chunk = chunk.map_err(io::Error::other)?;
            rx.flow_control()
                .release_capacity(chunk.len())
                .map_err(io::Error::other)?;
            s.raw.extend_from_slice(&chunk);
        }
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let n = buf.len().min(16384);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let h = Hunk {
            data: Bytes::copy_from_slice(&buf[..n]),
        };
        let mut out = Vec::with_capacity(h.encoded_len() + 5);
        out.push(0);
        out.extend((h.encoded_len() as u32).to_be_bytes());
        h.encode(&mut out).map_err(|_| bad())?;
        self.pending = out.into();
        // Queue a complete frame even if the caller is waiting for a reply.
        if let Poll::Ready(result) = self.as_mut().poll_flush(cx) {
            result?
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        while !s.pending.is_empty() {
            s.tx.reserve_capacity(s.pending.len());
            while s.tx.capacity() == 0 {
                ready!(s.tx.poll_capacity(cx))
                    .ok_or_else(bad)?
                    .map_err(io::Error::other)?;
            }
            let part = s.pending.split_to(s.tx.capacity().min(s.pending.len()));
            s.tx.send_data(part, false).map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if !self.ended {
            self.tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}
