mod reality;
mod ws;
pub(crate) use reality::wire_target;

use crate::{BoxStream, socks::Target};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    #[serde(rename = "type")]
    _protocol: String,
    #[serde(rename = "name")]
    _name: String,
    server: String,
    port: u16,
    uuid: String,
    network: Option<String>,
    ws_opts: Option<ws::Options>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    ca_str: Option<String>,
    alpn: Option<Vec<String>>,
    flow: Option<String>,
    encryption: Option<String>,
    packet_encoding: Option<String>,
    client_fingerprint: Option<String>,
    reality_opts: Option<reality::Options>,
    udp: Option<bool>,
    skip_cert_verify: Option<bool>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
    ip_version: Option<String>,
}

pub(crate) struct Settings {
    peer: Target,
    id: [u8; 16],
    tls_name: Option<ServerName<'static>>,
    ca: Option<String>,
    alpn: Vec<Vec<u8>>,
    ws: Option<ws::Settings>,
    reality: Option<xray_transport::RealityClientConfig>,
    pub udp: bool,
}
impl Settings {
    pub(crate) fn parse(value: &serde_json::Value) -> io::Result<Self> {
        let raw: Options = serde_json::from_value(value.clone())
            .map_err(|_| invalid("invalid or unsupported VLESS options"))?;
        let reality = raw
            .reality_opts
            .as_ref()
            .map(|opts| {
                if raw.tls != Some(true)
                    || raw.network.as_deref().unwrap_or("tcp") != "tcp"
                    || raw.flow.as_deref() != Some("xtls-rprx-vision")
                    || raw.ws_opts.is_some()
                    || raw.ca_str.is_some()
                    || raw.alpn.is_some()
                    || raw.packet_encoding.as_deref().is_some_and(|v| v != "xudp")
                {
                    return Err(invalid("unsupported VLESS REALITY options"));
                }
                opts.config(
                    raw.servername.as_deref().or(raw.sni.as_deref()),
                    raw.client_fingerprint.as_deref(),
                )
            })
            .transpose()?;
        if (reality.is_none()
            && (raw.flow.as_deref().is_some_and(|s| !s.is_empty())
                || raw
                    .client_fingerprint
                    .as_deref()
                    .is_some_and(|v| !matches!(v, "" | "none"))))
            || raw
                .encryption
                .as_deref()
                .is_some_and(|s| !matches!(s, "" | "none"))
            || raw.skip_cert_verify == Some(true)
            || raw.tfo == Some(true)
            || raw.mptcp == Some(true)
            || raw.ip_version.as_deref().is_some_and(|s| s != "dual")
            || matches!((&raw.servername,&raw.sni), (Some(a),Some(b)) if a != b)
        {
            return Err(invalid("unsupported VLESS transport security or options"));
        }
        let peer = Target::new(&raw.server, raw.port)?;
        let id = *Uuid::parse_str(&raw.uuid)
            .map_err(|_| invalid("invalid VLESS UUID"))?
            .as_bytes();
        let tls = raw.tls == Some(true);
        if !tls
            && (raw.ca_str.is_some()
                || raw.alpn.is_some()
                || raw.servername.is_some()
                || raw.sni.is_some())
        {
            return Err(invalid("VLESS TLS options require TLS"));
        }
        let tls_name = if tls && reality.is_none() {
            Some(
                ServerName::try_from(
                    raw.servername
                        .or(raw.sni)
                        .unwrap_or_else(|| raw.server.trim_matches(['[', ']']).into()),
                )
                .map_err(|_| invalid("invalid VLESS TLS name"))?,
            )
        } else {
            None
        };
        let ws = match (raw.network.as_deref().unwrap_or("tcp"), raw.ws_opts) {
            ("tcp", None) => None,
            ("ws", opts) => Some(ws::Settings::new(opts.unwrap_or_default(), &peer, tls)?),
            _ => return Err(invalid("unsupported VLESS transport")),
        };
        let alpn = raw.alpn.unwrap_or_else(|| {
            if tls && ws.is_some() {
                vec!["http/1.1".into()]
            } else {
                vec![]
            }
        });
        if alpn
            .iter()
            .any(|s| s.is_empty() || s.len() > 255 || (ws.is_some() && s != "http/1.1"))
        {
            return Err(invalid("unsupported VLESS ALPN"));
        }
        // Native UDP command carries a fixed destination followed by length-prefixed
        // datagrams. XUDP / packetaddr need different framing. TCP remains usable.
        let udp = raw.udp == Some(true)
            && (reality.is_some()
                || raw
                    .packet_encoding
                    .as_deref()
                    .is_none_or(|e| matches!(e, "" | "none")));
        Ok(Self {
            peer,
            id,
            tls_name,
            ca: raw.ca_str,
            alpn: alpn.into_iter().map(String::into_bytes).collect(),
            ws,
            reality,
            udp,
        })
    }

    pub(crate) fn build(&self) -> io::Result<VlessFront> {
        let tls = if let Some(name) = &self.tls_name {
            let mut config = crate::tls::client_config(self.ca.as_deref())?;
            config.alpn_protocols = self.alpn.clone();
            Some((TlsConnector::from(Arc::new(config)), name.clone()))
        } else {
            None
        };
        Ok(VlessFront {
            peer: self.peer.to_string().into(),
            id: self.id,
            tls,
            ws: self.ws.clone(),
            reality: self.reality.clone(),
            udp: self.udp,
        })
    }
}

pub(crate) struct VlessFront {
    pub(crate) peer: crate::dns::provider_hosts::Endpoint,
    id: [u8; 16],
    tls: Option<(TlsConnector, ServerName<'static>)>,
    ws: Option<ws::Settings>,
    reality: Option<xray_transport::RealityClientConfig>,
    udp: bool,
}
impl VlessFront {
    pub(crate) fn xudp(&self) -> bool {
        self.reality.is_some()
    }

    pub(crate) async fn open(&self, target: &Target, udp: bool) -> io::Result<BoxStream> {
        if udp && (!self.udp || (self.xudp() && target.port() == 443)) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        crate::timing::front_reuse(false);
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        if let Some(config) = &self.reality {
            return reality::open(crate::front_dial::tcp(peers).await?, config, self.id, target, udp).await;
        }
        let mut stream: BoxStream = if let Some((tls, name)) = &self.tls {
            Box::new(crate::front_dial::tls(peers, tls, name).await?)
        } else {
            Box::new(crate::front_dial::tcp(peers).await?)
        };
        if let Some(ws) = &self.ws {
            crate::timing::stage("front-websocket");
            stream = ws.open(stream).await?;
        }
        crate::timing::stage("vless-command");
        let mut header = Vec::with_capacity(48);
        header.push(0);
        header.extend(self.id);
        header.extend([0, if udp { 2 } else { 1 }]);
        header.extend(target.port().to_be_bytes());
        match target.ip() {
            Some(IpAddr::V4(ip)) => {
                header.push(1);
                header.extend(ip.octets())
            }
            Some(IpAddr::V6(ip)) => {
                header.push(3);
                header.extend(ip.octets())
            }
            None => {
                let name = target.domain().unwrap();
                header.extend([2, name.len() as u8]);
                header.extend(name.as_bytes())
            }
        }
        stream.write_all(&header).await?;
        stream.flush().await?;
        // Servers may wait for the first application payload before sending their
        // response header. Read it lazily so SOCKS5 negotiation and TLS can begin.
        Ok(Box::new(Response {
            stream,
            stage: ReadStage::Version,
        }))
    }
}

enum ReadStage {
    Version,
    Length,
    Addons(usize),
    Payload,
}
struct Response {
    stream: BoxStream,
    stage: ReadStage,
}
impl AsyncRead for Response {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let n = match self.stage {
                ReadStage::Version | ReadStage::Length => 1,
                ReadStage::Addons(n) => n,
                ReadStage::Payload => return Pin::new(&mut self.stream).poll_read(cx, dst),
            };
            let mut bytes = [0; 255];
            let mut buf = ReadBuf::new(&mut bytes[..n]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buf))?;
            let read = buf.filled();
            if read.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.stage = match self.stage {
                ReadStage::Version if read[0] == 0 => ReadStage::Length,
                ReadStage::Version => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                ReadStage::Length if read[0] > 0 => ReadStage::Addons(usize::from(read[0])),
                ReadStage::Addons(left) if left > read.len() => {
                    ReadStage::Addons(left - read.len())
                }
                _ => ReadStage::Payload,
            };
        }
    }
}
impl AsyncWrite for Response {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    fn node() -> serde_json::Value {
        json!({"name":"test","type":"vless","server":"localhost","port":443,"tls":true,"uuid":"743597fe-9506-45a4-9811-87cacb912a91","udp":true})
    }

    #[test]
    fn separate_tls_ws_and_extended_transports_without_downgrading() {
        let base = node();
        assert!(Settings::parse(&base).unwrap().udp);
        let mut ws = base.clone();
        ws["network"] = json!("ws");
        ws["ws-opts"] = json!({"path":"/route","headers":{"Host":"example.test"}});
        assert!(Settings::parse(&ws).unwrap().ws.is_some());
        for (key, value) in [
            ("reality-opts", json!({"public-key":"example"})),
            ("flow", json!("xtls-rprx-vision")),
            ("skip-cert-verify", json!(true)),
            ("network", json!("grpc")),
            ("encryption", json!("unimplemented")),
        ] {
            let mut node = base.clone();
            node[key] = value;
            assert!(Settings::parse(&node).is_err(), "{key}");
        }
        let mut xudp = base;
        xudp["packet-encoding"] = json!("xudp");
        assert!(!Settings::parse(&xudp).unwrap().udp);
    }

    #[tokio::test]
    async fn streaming_response_skips_split_header_after_application_can_write() {
        let (client, mut peer) = tokio::io::duplex(1);
        let mut conn = Response {
            stream: Box::new(client),
            stage: ReadStage::Version,
        };
        let task = tokio::spawn(async move {
            assert_eq!(peer.read_u8().await.unwrap(), 42);
            peer.write_all(&[0, 3, 3, 4, 5, 120]).await.unwrap();
        });
        conn.write_u8(42).await.unwrap();
        assert_eq!(conn.read_u8().await.unwrap(), 120);
        task.await.unwrap();
    }
}
