use super::invalid;
use crate::{BoxStream, socks::Target};
use bytes::{Buf, Bytes};
use futures_util::{Sink, Stream};
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct Options {
    path: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Clone)]
pub(super) struct Settings {
    uri: Uri,
    headers: HeaderMap,
}
impl Settings {
    pub(super) fn new(opts: Options, peer: &Target, tls: bool) -> io::Result<Self> {
        let path = opts.path.as_deref().unwrap_or("/");
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('#')
            || path
                .split_once('?')
                .is_some_and(|(_, q)| q.split('&').any(|kv| kv.starts_with("ed=")))
        {
            return Err(invalid("unsupported VLESS WebSocket path or early data"));
        }
        let scheme = if tls { "wss" } else { "ws" };
        let uri = format!("{scheme}://{peer}{path}")
            .parse::<Uri>()
            .map_err(|_| invalid("invalid WebSocket URI"))?;
        let mut headers = HeaderMap::new();
        for (name, value) in opts.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid("invalid WebSocket header"))?;
            if !matches!(name.as_str(), "host" | "origin" | "user-agent")
                || headers.contains_key(&name)
            {
                return Err(invalid("unsupported WebSocket header"));
            }
            let value = HeaderValue::from_str(&value)
                .map_err(|_| invalid("invalid WebSocket header value"))?;
            headers.insert(name, value);
        }
        Ok(Self { uri, headers })
    }
    pub(super) async fn open(&self, stream: BoxStream) -> io::Result<BoxStream> {
        let mut req = self
            .uri
            .clone()
            .into_client_request()
            .map_err(io::Error::other)?;
        req.headers_mut().extend(self.headers.clone());
        let cfg = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(0)
            .max_message_size(Some(2 * 1024 * 1024))
            .max_frame_size(Some(2 * 1024 * 1024));
        let (stream, _) = tokio_tungstenite::client_async_with_config(req, stream, Some(cfg))
            .await
            .map_err(|_| io::Error::other("WebSocket upgrade failed"))?;
        Ok(Box::new(BinaryStream {
            stream,
            buffered: Bytes::new(),
        }))
    }
}

struct BinaryStream {
    stream: WebSocketStream<BoxStream>,
    buffered: Bytes,
}
impl AsyncRead for BinaryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while dst.remaining() != 0 {
            if !self.buffered.is_empty() {
                let count = dst.remaining().min(self.buffered.len());
                dst.put_slice(&self.buffered[..count]);
                self.buffered.advance(count);
                break;
            }
            match ready!(Pin::new(&mut self.stream).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.buffered = data,
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(_)) => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for BinaryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut socket = Pin::new(&mut self.stream);
        ready!(socket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let count = buf.len().min(32 * 1024);
        socket
            .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..count])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
