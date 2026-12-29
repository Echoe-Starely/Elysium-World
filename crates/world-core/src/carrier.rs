//! The socket is always dialled by World. Transports operate only on that stream.
use crate::{BoxStream, grpc, socks::Target, vless::ws};
use serde_json::Value;
use std::io;

#[derive(Clone, Default)]
pub enum Carrier {
    #[default]
    Tcp,
    WebSocket(ws::Settings),
    Grpc(grpc::Settings),
}
impl Carrier {
    pub fn parse(node: &Value, peer: &Target, tls: bool) -> io::Result<Self> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "unsupported stream transport");
        let name = node
            .get("network")
            .map(|v| v.as_str().ok_or_else(bad))
            .transpose()?
            .unwrap_or("tcp");
        let ws = node.get("ws-opts");
        let grpc = node.get("grpc-opts");
        match (name, ws, grpc) {
            ("tcp", None, None) => Ok(Self::Tcp),
            ("ws", opts, None) => {
                let settings = opts
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()?
                    .unwrap_or_default();
                Ok(Self::WebSocket(ws::Settings::new(settings, peer, tls)?))
            }
            ("grpc", None, opts) => {
                let authority = node
                    .get("servername")
                    .or(node.get("sni"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| peer.to_string());
                Ok(Self::Grpc(grpc::Settings::parse(opts, authority, tls)?))
            }
            _ => Err(bad()),
        }
    }
    pub fn alpn(&self, explicit: Option<Vec<String>>, tls: bool) -> io::Result<Vec<Vec<u8>>> {
        let required = match self {
            Self::Tcp => None,
            Self::WebSocket(_) => Some("http/1.1"),
            Self::Grpc(_) => Some("h2"),
        };
        let mut values = explicit.unwrap_or_default();
        if let Some(value) = required
            && tls
            && values.is_empty()
        {
            values.push(value.to_owned())
        }
        if (!tls && !values.is_empty())
            || values
                .iter()
                .any(|s| s.is_empty() || s.len() > 255 || required.is_some_and(|r| r != s))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid transport ALPN",
            ));
        }
        Ok(values.into_iter().map(String::into_bytes).collect())
    }
    pub async fn open(&self, stream: BoxStream) -> io::Result<BoxStream> {
        match self {
            Self::Tcp => Ok(stream),
            Self::WebSocket(ws) => {
                crate::timing::stage("front-websocket");
                ws.open(stream).await
            }
            Self::Grpc(g) => g.open(stream).await,
        }
    }
}
