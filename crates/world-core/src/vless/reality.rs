use super::invalid;
use crate::{BoxStream, socks::Target};
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use xray_proxy::vless::{
    DEFAULT_VISION_SEED, VisionStream, VisionStreamIo, VlessCommand, VlessRequest,
    VlessResponseStream, encode_request_header,
};
use xray_routing::{Network, Target as WireTarget, TargetAddr};
use xray_transport::{
    BoxedTransportStream, RealityClientConfig, RealityRuntimeEngine, RealityTlsEngine,
    RustlsRealityTlsSessionProvider,
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) struct Options {
    public_key: String,
    #[serde(default)]
    short_id: String,
}

impl Options {
    pub(super) fn config(
        &self,
        name: Option<&str>,
        fingerprint: Option<&str>,
    ) -> io::Result<RealityClientConfig> {
        let server_name = name.ok_or_else(|| invalid("missing REALITY server name"))?;
        rustls::pki_types::DnsName::try_from(server_name)
            .map_err(|_| invalid("invalid REALITY server name"))?;
        let fingerprint = fingerprint.unwrap_or("chrome");
        // Only advertise the subscription fingerprint covered by our peer tests.
        if fingerprint != "chrome" {
            return Err(invalid("unsupported REALITY client fingerprint"));
        }
        let public_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .or_else(|_| URL_SAFE.decode(&self.public_key))
            .map_err(|_| invalid("invalid REALITY public key"))?
            .try_into()
            .map_err(|_| invalid("invalid REALITY public key length"))?;
        if public_key == [0; 32] {
            return Err(invalid("invalid REALITY public key"));
        }
        if self.short_id.len() > 16
            || !self.short_id.len().is_multiple_of(2)
            || !self.short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("invalid REALITY short ID"));
        }
        let short_id = (0..self.short_id.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&self.short_id[i..i + 2], 16)
                    .map_err(|_| invalid("invalid REALITY short ID"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(RealityClientConfig {
            server_name: server_name.into(),
            public_key,
            short_id,
            fingerprint: fingerprint.into(),
            spider_x: String::new(),
            mldsa65_verify: None,
        })
    }
}

pub(crate) fn wire_target(target: &Target, network: Network) -> WireTarget {
    let host = match target.ip() {
        Some(ip) => TargetAddr::Ip(ip),
        None => TargetAddr::Domain(target.domain().expect("domain target").into()),
    };
    WireTarget::new(host, target.port(), network)
}

pub(super) async fn open(
    socket: TcpStream,
    config: &RealityClientConfig,
    id: [u8; 16],
    target: &Target,
    udp: bool,
) -> io::Result<BoxStream> {
    let peer = socket.peer_addr()?;
    let peer = WireTarget::new(TargetAddr::Ip(peer.ip()), peer.port(), Network::Tcp);
    crate::timing::stage("front-reality");
    let engine = RealityRuntimeEngine::new(Arc::new(RustlsRealityTlsSessionProvider::new()));
    let handshake = engine
        .prepare_preconnected(config, &peer)
        .map_err(|_| invalid("invalid REALITY client settings"))?
        .ok_or_else(|| io::Error::other("REALITY connection adapter unavailable"))?;
    // The protocol adapter receives only World’s already connected front socket.
    // Target data, including a chained SOCKS login, is written after peer authentication.
    let mut transport = handshake.complete(socket).await.map_err(|_| {
        io::Error::new(io::ErrorKind::ConnectionAborted, "REALITY handshake failed")
    })?;
    crate::timing::stage("vless-command");
    let request = VlessRequest {
        user_id: uuid::Uuid::from_bytes(id),
        command: if udp {
            VlessCommand::Mux
        } else {
            VlessCommand::Tcp
        },
        target: wire_target(target, if udp { Network::Udp } else { Network::Tcp }),
        flow: Some("xtls-rprx-vision".into()),
    };
    let header =
        encode_request_header(&request).map_err(|_| invalid("invalid VLESS destination"))?;
    transport.write_all(&header).await?;
    transport.flush().await?;
    let response = VlessResponseStream::new(Carrier(transport));
    Ok(Box::new(VisionStream::new(
        response,
        id,
        DEFAULT_VISION_SEED,
    )))
}

// Direct reads/writes in Vision use the same authenticated front's TCP socket,
// after the inner TLS handshake. They never dial an address or change a route.
struct Carrier(BoxedTransportStream);
impl AsyncRead for Carrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, dst)
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, src)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}
impl VisionStreamIo for Carrier {
    fn release_record_alignment(&mut self) {
        self.0.release_record_alignment();
    }
    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read_direct(cx, dst)
    }
    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write_direct(cx, src)
    }
    fn poll_flush_direct(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush_direct(cx)
    }
    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown_direct(cx)
    }
}
