//! Native AEAD protocols over World-resolved endpoints.
use crate::{
    BoxStream, carrier::Carrier, dns::provider_hosts::Endpoint, socks::Target,
    trojan::CertificatePolicy, vless::wire_target,
};
mod plugin;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::Value;
use std::{
    io,
    sync::{Arc, Mutex},
};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;
use xray_proxy::{shadowsocks as ss, vmess};
use xray_routing::Network;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy options")
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    server: String,
    port: u16,
    cipher: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
    #[serde(rename = "alterId", alias = "alter-id")]
    alter_id: Option<u16>,
    authenticated_length: Option<bool>,
    global_padding: Option<bool>,
    packet_encoding: Option<String>,
    udp: Option<bool>,
    udp_over_tcp: Option<bool>,
    tls: Option<bool>,
    ca_str: Option<String>,
    sni: Option<String>,
    servername: Option<String>,
    alpn: Option<Vec<String>>,
    skip_cert_verify: Option<bool>,
    fingerprint: Option<String>,
    client_fingerprint: Option<String>,
    #[serde(rename = "network")]
    _network: Option<String>,
    #[serde(rename = "grpc-opts")]
    _grpc: Option<Value>,
    #[serde(rename = "ws-opts")]
    _ws: Option<Value>,
    ip_version: Option<String>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
}
enum Method {
    Ss(ss::Method),
    Vmess(Arc<vmess::Account>),
}
struct Tls {
    server: ServerName<'static>,
    policy: CertificatePolicy,
    ca: Option<String>,
    alpn: Vec<Vec<u8>>,
}
pub struct Settings {
    peer: Target,
    method: Method,
    plugin: plugin::Plugin,
    transport: Carrier,
    tls: Option<Tls>,
    pub udp: bool,
    xudp: bool,
}
impl Settings {
    #[cfg(world_clients)]
    pub fn udp_in_stream(&self) -> bool {
        matches!(self.method, Method::Vmess(_))
    }

    pub fn parse(node: &Value) -> io::Result<Self> {
        let mut canonical = node.clone();
        let plugin = plugin::Plugin::normalize(&mut canonical)?;
        let node = &canonical;
        let p: Options = serde_json::from_value(canonical.clone()).map_err(|_| invalid())?;
        if p.name.is_empty()
            || p.udp_over_tcp == Some(true)
            || p.tfo == Some(true)
            || p.mptcp == Some(true)
            || p.ip_version.is_some_and(|v| v != "dual")
            || p.client_fingerprint
                .as_deref()
                .is_some_and(|v| !matches!(v, "" | "none"))
        {
            return Err(invalid());
        }
        let peer = Target::new(&p.server, p.port)?;
        let tls = p.tls == Some(true);
        let transport = Carrier::parse(node, &peer, tls)?;
        let method = if p.kind == "ss" {
            if p.uuid.is_some()
                || p.alter_id.is_some()
                || p.authenticated_length.is_some()
                || p.global_padding.is_some()
                || p.packet_encoding.is_some()
            {
                return Err(invalid());
            }
            let key = p.password.filter(|s| !s.is_empty()).ok_or_else(invalid)?;
            Method::Ss(ss::Method::new(
                p.cipher.as_deref().ok_or_else(invalid)?,
                &key,
            )?)
        } else {
            if p.password.is_some() || p.alter_id.unwrap_or_default() != 0 {
                return Err(invalid());
            }
            let id = uuid::Uuid::parse_str(p.uuid.as_deref().ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
            let cipher = vmess::Cipher::parse(p.cipher.as_deref().unwrap_or("auto"))?;
            // The native VMess AEAD codec always emits masked, padded records.
            let options = vmess::Options {
                authenticated_length: p.authenticated_length.unwrap_or(false),
                ..Default::default()
            };
            Method::Vmess(Arc::new(vmess::Account::new(
                id.as_bytes(),
                cipher,
                options,
            )))
        };
        let xudp = p.packet_encoding.as_deref() == Some("xudp");
        let udp = p.udp == Some(true)
            && (xudp
                || p.packet_encoding
                    .as_deref()
                    .is_none_or(|e| matches!(e, "" | "none")))
            && !(matches!(plugin, plugin::Plugin::None)
                && matches!(method, Method::Ss(_))
                && (tls || !matches!(transport, Carrier::Tcp)));
        let alpn = transport.alpn(p.alpn, tls)?;
        let tls = if tls {
            if matches!((&p.servername,&p.sni),(Some(a),Some(b)) if a!=b) {
                return Err(invalid());
            }
            let policy = CertificatePolicy::from_options(
                p.skip_cert_verify.unwrap_or(false),
                p.ca_str.as_deref(),
                p.fingerprint.as_deref(),
            )
            .ok_or_else(invalid)?;
            let server = ServerName::try_from(
                p.servername
                    .or(p.sni)
                    .unwrap_or_else(|| p.server.trim_matches(['[', ']']).to_owned()),
            )
            .map_err(|_| invalid())?;
            Some(Tls {
                server,
                policy,
                ca: p.ca_str,
                alpn,
            })
        } else {
            if p.ca_str.is_some()
                || p.sni.is_some()
                || p.servername.is_some()
                || p.fingerprint.is_some()
                || p.skip_cert_verify == Some(true)
            {
                return Err(invalid());
            }
            None
        };
        Ok(Self {
            plugin,
            peer,
            method,
            transport,
            tls,
            udp,
            xudp,
        })
    }
    pub fn build(&self) -> io::Result<Front> {
        let tls = if let Some(tls) = &self.tls {
            let mut config = tls.policy.client_config(tls.ca.as_deref())?;
            config.alpn_protocols = tls.alpn.clone();
            Some((TlsConnector::from(Arc::new(config)), tls.server.clone()))
        } else {
            None
        };
        let method = match &self.method {
            Method::Ss(m) => Method::Ss(m.clone()),
            Method::Vmess(m) => Method::Vmess(m.clone()),
        };
        Ok(Front {
            peer: self.peer.to_string().into(),
            method,
            transport: self.transport.clone(),
            plugin: self.plugin.clone(),
            tls,
            udp: self.udp,
            xudp: self.xudp,
        })
    }
}
pub struct Front {
    plugin: plugin::Plugin,
    pub peer: Endpoint,
    method: Method,
    transport: Carrier,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    udp: bool,
    pub xudp: bool,
}
impl Front {
    // The 2017 codec includes an encrypted length and two tags per record.
    // Avoid producing a tiny third record for every full 16 KiB relay read.
    pub(crate) fn upload_limit(&self) -> Option<usize> {
        matches!(self.method, Method::Ss(ss::Method::Aead2017(_)))
            .then_some(2 * ss::aead2017::MAX_WRITE_PAYLOAD)
    }

    pub fn label(&self) -> &'static str {
        match self.method {
            Method::Ss(_) => "ss",
            Method::Vmess(_) => "vmess",
        }
    }
    pub async fn open(&self, target: &Target, udp: bool) -> io::Result<BoxStream> {
        if udp && (!self.udp || matches!(self.method, Method::Ss(_))) {
            return Err(invalid());
        }
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        let socket = self
            .peer
            .stream(peers, self.tls.as_ref().map(|(tls, name)| (tls, name)))
            .await?;
        let stream = if let plugin::Plugin::Tls(layer) = &self.plugin {
            layer.open(socket).await?
        } else {
            self.plugin.wrap(self.transport.open(socket).await?).await?
        };
        let target = wire_target(target, if udp { Network::Udp } else { Network::Tcp });
        let mut stream: BoxStream = match &self.method {
            // A short AEAD reply is normally delivered in one socket read.
            // Keep the salt, length and payload together across codec reads.
            // Large reads bypass this small buffer when it is empty.
            Method::Ss(m @ ss::Method::Aead2017(_)) => {
                let buffered = tokio::io::BufReader::with_capacity(512, stream);
                Box::new(ss::ClientStream::new(buffered, m, &target)?)
            }
            Method::Ss(m) => Box::new(ss::ClientStream::new(stream, m, &target)?),
            Method::Vmess(m) if udp && self.xudp => {
                Box::new(vmess::ClientStream::new_mux(stream, m)?)
            }
            Method::Vmess(m) => Box::new(vmess::ClientStream::new(stream, m, &target)?),
        };
        stream.flush().await?;
        Ok(stream)
    }
    pub async fn ss_udp(&self, target: &Target) -> io::Result<Option<Datagrams>> {
        if !self.udp {
            return Err(invalid());
        }
        let Method::Ss(method) = &self.method else {
            return Ok(None);
        };
        let peer = self
            .peer
            .resolve()
            .await?
            .into_iter()
            .next()
            .ok_or_else(invalid)?;
        let socket = self.peer.datagrams(peer).await?;
        Ok(Some(Datagrams {
            socket,
            session: Mutex::new(ss::UdpSession::new(method)?),
            target: target.clone(),
        }))
    }
}

pub struct Datagrams {
    socket: crate::front_dial::DatagramSocket,
    session: Mutex<ss::UdpSession>,
    target: Target,
}
impl Datagrams {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let packet = self
            .session
            .lock()
            .unwrap()
            .encode(&wire_target(&self.target, Network::Udp), data)?;
        self.socket.send(&packet).await
    }
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut buf = vec![0; 65535];
        loop {
            let n = self.socket.recv(&mut buf).await?;
            let data = &buf[..n];
            let Ok((src, body)) = self.session.lock().unwrap().decode(data) else {
                continue;
            };
            let host = match src.addr {
                xray_routing::TargetAddr::Ip(ip) => ip.to_string(),
                xray_routing::TargetAddr::Domain(domain) => domain,
            };
            if self.target.matches_reply(&Target::new(&host, src.port)?) {
                return Ok(body);
            }
        }
    }
}
