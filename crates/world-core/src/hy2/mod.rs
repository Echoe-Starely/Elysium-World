mod brutal;
mod options;
#[cfg(world_clients)]
mod routed;
pub(crate) mod salamander;
pub(crate) use options::Options;
mod udp;
mod wire;
pub(crate) use udp::Datagrams;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use http::{HeaderValue, Request};
use hy_quinn as quinn;
use hy_rustls as rustls;
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, TokioRuntime, TransportConfig};
use rustls::pki_types::ServerName;
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Instant, timeout},
};

use crate::{BoxStream, quic_session};

const FRONT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BACKOFF: Duration = Duration::from_secs(2);

struct Session {
    connection: Connection,
    datagrams: Option<udp::Hub>,
    can_spread: bool,
    _endpoint: Endpoint,
    http_driver: JoinHandle<()>,
    suspect: AtomicBool,
    progress: crate::quic_session::Progress,
}

impl Session {
    fn stale(&self) -> bool {
        let stats = self.connection.stats();
        self.progress.stale(
            stats.frame_tx.stream + stats.frame_tx.datagram,
            stats.frame_rx.acks + stats.frame_rx.stream + stats.frame_rx.datagram,
            stats.path.rtt,
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        self.http_driver.abort();
    }
}

// A vanished UDP peer can look connected until QUIC's idle timer expires.
// Only a cancelled open with actual outbound stream traffic (or stalled stream open)
// and no evidence of a live QUIC peer retires the session for future dials. Existing
// streams retain their session; a slow target on an acknowledging front is harmless.
struct OpenLiveness<'a> {
    session: &'a Session,
    started: Instant,
    sent: u64,
    acks: u64,
    received: u64,
    opened_bi: bool,
    complete: bool,
}

impl<'a> OpenLiveness<'a> {
    fn observe(session: &'a Session) -> Self {
        let stats = session.connection.stats();
        Self {
            session,
            started: Instant::now(),
            sent: stats.frame_tx.stream,
            acks: stats.frame_rx.acks,
            received: stats.frame_rx.stream,
            opened_bi: false,
            complete: false,
        }
    }
}

impl Drop for OpenLiveness<'_> {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        let conn = &self.session.connection;
        if self.started.elapsed() < (conn.rtt() * 3).max(Duration::from_millis(200)) {
            return;
        }
        let stats = conn.stats();
        if (stats.frame_tx.stream > self.sent || !self.opened_bi)
            && stats.frame_rx.acks == self.acks
            && stats.frame_rx.stream == self.received
        {
            self.session.suspect.store(true, Ordering::Release);
        }
    }
}

#[derive(Default)]
struct State {
    session: Option<Arc<Session>>,
    retry_at: Option<Instant>,
    failures: u32,
}

// A cancelled request drops this guard just as an unsuccessful handshake does.
// The mutex is still held, so the next waiter observes the backoff immediately.
struct Handshake<'a>(&'a mut State);

impl Handshake<'_> {
    fn accept(self, session: Session) -> Arc<Session> {
        let session = Arc::new(session);
        self.0.session = Some(Arc::clone(&session));
        self.0.retry_at = None;
        self.0.failures = 0;
        session
    }
}

impl Drop for Handshake<'_> {
    fn drop(&mut self) {
        if self.0.session.is_none() {
            let delay = Duration::from_millis(250) * (1 << self.0.failures.min(5));
            self.0.retry_at = Some(Instant::now() + delay.min(MAX_BACKOFF));
            self.0.failures = self.0.failures.saturating_add(1);
        }
    }
}

pub struct Hy2Front {
    pub(crate) server: crate::dns::provider_hosts::Endpoint,
    server_name: String,
    password: HeaderValue,
    salamander: Option<String>,
    options: Options,
    tls: ClientConfig,
    pool: quic_session::Pool<State>,
}

impl Hy2Front {
    pub fn new(
        server: String,
        server_name: String,
        password: String,
        salamander: Option<String>,
        ca_pem: Option<String>,
    ) -> io::Result<Self> {
        Self::configured(
            server,
            server_name,
            password,
            salamander,
            ca_pem,
            crate::trojan::CertificatePolicy::Strict,
            Options::default(),
        )
    }

    pub(crate) fn configured(
        server: String,
        server_name: String,
        password: String,
        salamander: Option<String>,
        ca_pem: Option<String>,
        policy: crate::trojan::CertificatePolicy,
        options: Options,
    ) -> io::Result<Self> {
        let _: crate::socks::Target = server.parse()?;
        let server_name = if server_name.is_empty() {
            let host = server.rsplit_once(':').expect("validated host and port").0;
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned()
        } else {
            server_name
        };
        ServerName::try_from(server_name.as_str())
            .map_err(|_| invalid("invalid Hysteria2 TLS server name"))?;
        if password.is_empty() {
            return Err(invalid("empty Hysteria2 password"));
        }
        let mut password = HeaderValue::from_str(&password)
            .map_err(|_| invalid("invalid Hysteria2 auth header"))?;
        password.set_sensitive(true);
        if salamander.as_ref().is_some_and(|key| key.len() < 4) {
            return Err(invalid("Salamander requires a key of at least four bytes"));
        }
        let mut tls = policy.quic_config(ca_pem.as_deref())?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let tls = ClientConfig::new(Arc::new(quic_tls));
        Ok(Self {
            server: server.into(),
            server_name,
            password,
            salamander,
            options,
            tls,
            pool: Default::default(),
        })
    }

    async fn connect_peer(
        &self,
        peer: SocketAddr,
        demand: &Notify,
        grace: Option<Duration>,
    ) -> io::Result<Session> {
        crate::timing::stage("hy2-quic");
        let bind_ip = if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let bind = SocketAddr::new(bind_ip, 0);
        let runtime = Arc::new(TokioRuntime);
        let rate = Arc::new(brutal::Rate::new(self.options.disable_loss_compensation));
        let mut tls = self.tls.clone();
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if self.options.up != 0 {
            transport.enable_segmentation_offload(false);
            transport.congestion_controller_factory(rate.clone());
        } else {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        tls.transport_config(Arc::new(transport));
        let endpoint =
            if self.salamander.is_some() || !self.options.ports.is_empty() || self.server.chained()
            {
                let socket = salamander::Socket::bind(
                    bind,
                    peer,
                    self.salamander.as_deref(),
                    self.options.clone(),
                    &self.server,
                )
                .await?;
                Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    None,
                    Arc::new(socket),
                    runtime,
                )?
            } else {
                Endpoint::new(
                    EndpointConfig::default(),
                    None,
                    std::net::UdpSocket::bind(bind)?,
                    runtime,
                )?
            };
        let start = || async {
            endpoint
                .connect_with(tls.clone(), peer, &self.server_name)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::from)
        };
        let connection = quic_session::reconnect(demand, grace, start).await?;
        crate::timing::stage("hy2-auth");
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(io::Error::other)?;
        let req = Request::post("https://hysteria/auth")
            .header("hysteria-auth", self.password.clone())
            .header("hysteria-cc-rx", self.options.down)
            .header("hysteria-padding", wire::padding(256, 2048))
            .body(())
            .map_err(io::Error::other)?;
        let mut exchange = sender.send_request(req).await.map_err(io::Error::other)?;
        exchange.finish().await.map_err(io::Error::other)?;
        let response = exchange.recv_response().await.map_err(io::Error::other)?;
        if response.status().as_u16() != 233 {
            connection.close(0u32.into(), b"");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 front rejected authentication",
            ));
        }
        let server_rate = response.headers().get("hysteria-cc-rx");
        rate.negotiated(self.options.up, server_rate);
        // Preserve one congestion budget for any negotiated or configured rate.
        let can_spread = self.options.up == 0
            && self.options.down == 0
            && server_rate.is_none_or(|v| matches!(v.as_bytes(), b"0" | b"auto"))
            && self.options.ports.is_empty()
            && !self.server.chained();
        let datagrams = response
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"))
            .then(|| udp::Hub::new(connection.clone()));
        // Keep HTTP/3 control streams alive while raw QUIC carries the TCP proxy streams.
        // Dropping the last HTTP/3 request sender can signal a connection-level close.
        let http_driver = tokio::spawn(async move {
            let _sender = sender;
            let _ = driver.wait_idle().await;
        });
        Ok(Session {
            connection,
            datagrams,
            can_spread,
            _endpoint: endpoint,
            http_driver,
            suspect: AtomicBool::new(false),
            progress: Default::default(),
        })
    }

    async fn connect(&self, demand: &Notify, grace: Option<Duration>) -> io::Result<Session> {
        crate::timing::stage("front-dns");
        let peers = self.server.resolve().await?;
        // Multi-address fronts already race alternative endpoints.
        let grace = grace.filter(|_| peers.len() == 1);
        let racing = AtomicBool::new(false);
        crate::address_race::connect(peers, crate::address_race::Path::Front(&racing), |peer| {
            self.connect_peer(peer, demand, grace)
        })
        .await
    }

    async fn session(&self, lane: &quic_session::Lane<State>) -> io::Result<Arc<Session>> {
        crate::timing::stage("hy2-session");
        // notify_waiters leaves no stored permit for a future handshake.
        lane.demand.notify_waiters();
        let mut state = lane.state.lock().await;
        if let Some(session) = &state.session
            && session.connection.close_reason().is_none()
            && !session.suspect.load(Ordering::Acquire)
            && !session.stale()
        {
            crate::timing::front_reuse(true);
            return Ok(Arc::clone(session));
        }
        crate::timing::front_reuse(false);
        let grace = state
            .session
            .take()
            .map(|s| quic_session::grace(s.connection.rtt()));
        if state.retry_at.is_some_and(|t| Instant::now() < t) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "Hysteria2 front is in reconnect backoff",
            ));
        }
        // Only establishment holds this lock. Target opens on a live session run independently.
        let handshake = Handshake(&mut state);
        let session = timeout(FRONT_TIMEOUT, self.connect(&lane.demand, grace))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Hysteria2 front handshake timed out",
                )
            })??;
        Ok(handshake.accept(session))
    }

    pub async fn open(&self, target: &str) -> io::Result<BoxStream> {
        self.open_stream(target, None).await
    }

    /// For a live TCP request only. The extra bytes advertise a SOCKS method;
    /// the caller cannot authenticate or submit CONNECT before the HY2 reply.
    pub(crate) async fn open_socks(
        &self,
        landing: &crate::socks::Target,
        password_method: bool,
    ) -> io::Result<BoxStream> {
        self.open_stream(&landing.to_string(), Some(password_method))
            .await
    }

    async fn open_stream(
        &self,
        target: &str,
        password_method: Option<bool>,
    ) -> io::Result<BoxStream> {
        let request = wire::request(target, password_method)?;
        let primary = self.session(&self.pool.primary).await?;
        let (session, lane) = self
            .pool
            .tcp(primary.can_spread, primary, |lane| async move {
                self.session(&lane).await
            })
            .await;
        crate::timing::stage(if password_method.is_some() {
            "hy2-overlap"
        } else {
            "front-stream"
        });
        let mut liveness = OpenLiveness::observe(&session);
        let (mut send, mut recv) = match session.connection.open_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                session.suspect.store(true, Ordering::Release);
                return Err(io::Error::other(err));
            }
        };
        liveness.opened_bi = true;
        send.write_all(&request).await.map_err(io::Error::other)?;
        let response = wire::response(&mut recv).await;
        liveness.complete = true;
        drop(liveness);
        response?;
        Ok(Box::new(crate::quic_session::Stream {
            _session: session,
            _lane: lane,
            send,
            recv,
        }))
    }

    pub(crate) async fn open_datagrams(
        &self,
        target: &crate::socks::Target,
    ) -> io::Result<Datagrams> {
        let session = self.session(&self.pool.primary).await?;
        Datagrams::new(session, target.clone())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_started_handshake_applies_front_backoff() {
        let silent_front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front = Arc::new(
            Hy2Front::new(
                silent_front.local_addr().unwrap().to_string(),
                "localhost".to_owned(),
                "local-test".to_owned(),
                None,
                None,
            )
            .unwrap(),
        );
        let worker = {
            let front = Arc::clone(&front);
            tokio::spawn(async move { front.session(&front.pool.primary).await.is_ok() })
        };
        // Cancel only after the front has actually sent its first QUIC packet.
        let mut packet = [0; 2048];
        timeout(Duration::from_secs(3), silent_front.recv(&mut packet))
            .await
            .unwrap()
            .unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        let state = front.pool.primary.state.lock().await;
        assert_eq!(state.failures, 1);
        assert!(state.retry_at.is_some());
        assert!(state.session.is_none());
        drop(state);
        assert!(
            matches!(front.session(&front.pool.primary).await, Err(err) if err.kind() == io::ErrorKind::NotConnected)
        );
    }

    #[tokio::test]
    async fn open_liveness_retires_session_when_open_bi_stalls_without_peer_acks() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(0u32.into());
        server_cfg.transport_config(Arc::new(transport));

        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let _conn = incoming.await.unwrap();
            std::future::pending::<()>().await;
        });
        let relay_task = tokio::spawn(async move {
            let mut client_addr = None;
            let mut buf = [0u8; 2048];
            loop {
                let (n, src) = relay.recv_from(&mut buf).await.unwrap();
                if src == server_addr {
                    if let Some(dst) = client_addr {
                        let _ = relay.send_to(&buf[..n], dst).await;
                    }
                } else {
                    client_addr = Some(src);
                    let _ = relay.send_to(&buf[..n], server_addr).await;
                }
            }
        });

        let roots = {
            let encoded =
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, cert.cert.der());
            crate::tls::roots(Some(&format!(
                "-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"
            )))
            .unwrap()
        };
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::from_iter(roots.roots))
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = client_ep
            .connect_with(
                ClientConfig::new(Arc::new(quic_client)),
                relay_addr,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        relay_task.abort();
        let _ = relay_task.await;
        let session = Session {
            connection: conn.clone(),
            datagrams: None,
            can_spread: false,
            _endpoint: client_ep,
            http_driver: tokio::spawn(std::future::pending::<()>()),
            suspect: AtomicBool::new(false),
            progress: Default::default(),
        };
        let liveness = OpenLiveness::observe(&session);
        let timed_out = timeout(Duration::from_millis(250), conn.open_bi()).await;
        assert!(timed_out.is_err());
        drop(liveness);
        assert!(session.suspect.load(Ordering::Acquire));
        accept_task.abort();
    }
}
