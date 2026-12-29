//! TUIC v4 (token) and v5 (UUID/password). Authenticate once per QUIC connection, multiplex TCP streams and
//! give each UDP flow a distinct, non-recycled association on that connection.
use crate::{BoxStream, dns::provider_hosts::Endpoint, socks::Target, trojan::CertificatePolicy};
use bytes::Bytes;
use quinn::{ClientConfig, Connection, TransportConfig};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, mpsc},
    task::JoinHandle,
    time::Instant,
};
mod packet;

fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid TUIC v5 options or frame",
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Options {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "type")]
    _kind: String,
    server: String,
    port: u16,
    uuid: Option<String>,
    password: Option<String>,
    token: Option<String>,
    version: Option<u8>,
    udp: Option<bool>,
    sni: Option<String>,
    servername: Option<String>,
    skip_cert_verify: Option<bool>,
    ca_str: Option<String>,
    fingerprint: Option<String>,
    alpn: Option<Vec<String>>,
    congestion_controller: Option<String>,
    heartbeat_interval: Option<u64>,
    udp_relay_mode: Option<String>,
    max_udp_relay_packet_size: Option<usize>,
    disable_sni: Option<bool>,
    reduce_rtt: Option<bool>,
    tls: Option<bool>,
    ip_version: Option<String>,
    request_timeout: Option<u64>,
}

pub struct Settings {
    peer: Target,
    name: String,
    auth: Auth,
    policy: CertificatePolicy,
    options: Options,
    pub udp: bool,
}
#[derive(Clone)]
enum Auth {
    Token([u8; 32]),
    Password([u8; 16], String),
}
impl Auth {
    fn version(&self) -> u8 {
        if matches!(self, Self::Token(_)) { 4 } else { 5 }
    }
    fn message(&self, conn: &Connection) -> io::Result<Vec<u8>> {
        let mut out = vec![self.version(), 0];
        match self {
            Self::Token(hash) => out.extend(hash),
            Self::Password(uuid, password) => {
                out.extend(uuid);
                out.resize(50, 0);
                conn.export_keying_material(&mut out[18..], uuid, password.as_bytes())
                    .map_err(|_| bad())?;
            }
        }
        Ok(out)
    }
}
impl Settings {
    pub fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let p: Options = serde_json::from_value(v.clone()).map_err(|_| bad())?;
        if p.tls == Some(false)
            || p.reduce_rtt == Some(true)
            || matches!((&p.sni,&p.servername),(Some(x),Some(y)) if x!=y)
            || p.ip_version.as_deref().is_some_and(|v| v != "dual")
            || p.alpn
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.iter().any(|v| v.is_empty() || v.len() > 255))
            || !matches!(p.udp_relay_mode.as_deref(), None | Some("native" | "quic"))
            || !matches!(
                p.congestion_controller.as_deref(),
                None | Some("bbr" | "cubic" | "new_reno" | "new-reno")
            )
            || p.max_udp_relay_packet_size
                .is_some_and(|n| !(512..=65535).contains(&n))
            || p.heartbeat_interval
                .is_some_and(|v| !(500..=120000).contains(&v))
            || p.request_timeout
                .is_some_and(|v| !(100..=120000).contains(&v))
        {
            return Err(bad());
        }
        let peer = Target::new(&p.server, p.port)?;
        let name = p
            .sni
            .as_ref()
            .or(p.servername.as_ref())
            .unwrap_or(&p.server)
            .trim_matches(['[', ']'])
            .to_owned();
        rustls::pki_types::ServerName::try_from(name.as_str()).map_err(|_| bad())?;
        let auth = match (&p.token, &p.uuid, &p.password, p.version) {
            (Some(token), None, None, None | Some(4)) if !token.is_empty() => {
                Auth::Token(*blake3::hash(token.as_bytes()).as_bytes())
            }
            (None, Some(id), Some(pass), None | Some(5)) if !pass.is_empty() => Auth::Password(
                *uuid::Uuid::parse_str(id).map_err(|_| bad())?.as_bytes(),
                pass.clone(),
            ),
            _ => return Err(bad()),
        };
        let policy = CertificatePolicy::from_options(
            p.skip_cert_verify.unwrap_or(false),
            p.ca_str.as_deref(),
            p.fingerprint.as_deref(),
        )
        .ok_or_else(bad)?;
        Ok(Self {
            peer,
            name,
            auth,
            policy,
            udp: p.udp.unwrap_or(true),
            options: p,
        })
    }
    pub fn build(&self, chained: bool) -> io::Result<Front> {
        use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
        let p = &self.options;
        let mut tls = self.policy.client_config(p.ca_str.as_deref())?;
        tls.enable_sni = !p.disable_sni.unwrap_or(false);
        tls.alpn_protocols = p
            .alpn
            .clone()
            .unwrap_or_else(|| vec!["h3".into()])
            .into_iter()
            .map(String::into_bytes)
            .collect();
        let mut config = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io::Error::other)?,
        ));
        let mut transport = TransportConfig::default();
        if chained && self.auth.version() == 4 && p.udp_relay_mode.as_deref() != Some("quic") {
            // The queued datagram transport cannot perform OS path MTU
            // discovery. TUIC v4 has no fragmentation header. Leave room
            // for a 1250-byte UDP payload plus its v4 and QUIC headers.
            transport.initial_mtu(1320);
        }
        match p.congestion_controller.as_deref().unwrap_or("cubic") {
            "bbr" => transport.congestion_controller_factory(Arc::new(BbrConfig::default())),
            "cubic" => transport.congestion_controller_factory(Arc::new(CubicConfig::default())),
            _ => transport.congestion_controller_factory(Arc::new(NewRenoConfig::default())),
        };
        config.transport_config(Arc::new(transport));
        Ok(Front {
            peer: self.peer.to_string().into(),
            name: self.name.clone(),
            auth: self.auth.clone(),
            config,
            heartbeat: Duration::from_millis(p.heartbeat_interval.unwrap_or(10000)),
            deadline: Duration::from_millis(p.request_timeout.unwrap_or(8000)),
            reliable: p.udp_relay_mode.as_deref() == Some("quic"),
            limit: p.max_udp_relay_packet_size.unwrap_or(1500),
            pool: Default::default(),
        })
    }
}

pub struct Front {
    pub peer: Endpoint,
    name: String,
    auth: Auth,
    config: ClientConfig,
    heartbeat: Duration,
    deadline: Duration,
    reliable: bool,
    limit: usize,
    pool: crate::quic_session::Pool<Option<Arc<Session>>>,
}
type Channels = Arc<Mutex<HashMap<u16, mpsc::Sender<Bytes>>>>;
struct Session {
    version: u8,
    _endpoint: quinn::Endpoint,
    connection: Connection,
    next: AtomicU32,
    channels: Channels,
    worker: JoinHandle<()>,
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
        self.worker.abort();
    }
}

impl Front {
    async fn connect(
        &self,
        addr: SocketAddr,
        demand: &Notify,
        grace: Option<Duration>,
    ) -> io::Result<Session> {
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let bind = bind.parse().unwrap();
        #[cfg(world_clients)]
        let endpoint = if self.peer.chained() {
            let socket = crate::hy2::salamander::Socket::bind(
                bind,
                addr,
                None,
                Default::default(),
                &self.peer,
            )
            .await?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                Arc::new(socket),
                Arc::new(quinn::TokioRuntime),
            )?
        } else {
            quinn::Endpoint::client(bind)?
        };
        #[cfg(not(world_clients))]
        let endpoint = quinn::Endpoint::client(bind)?;
        let conn = crate::quic_session::reconnect(demand, grace, || async {
            endpoint
                .connect_with(self.config.clone(), addr, &self.name)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)
        })
        .await?;
        let auth = self.auth.message(&conn)?;
        let mut uni = conn.open_uni().await.map_err(io::Error::other)?;
        uni.write_all(&auth).await.map_err(io::Error::other)?;
        uni.finish().map_err(io::Error::other)?;
        let channels = Channels::default();
        let worker = tokio::spawn(packet::dispatch(
            conn.clone(),
            channels.clone(),
            self.heartbeat,
            self.auth.version(),
        ));
        Ok(Session {
            version: self.auth.version(),
            _endpoint: endpoint,
            connection: conn,
            next: AtomicU32::new(0),
            channels,
            worker,
            progress: Default::default(),
        })
    }
    async fn session(
        &self,
        lane: &crate::quic_session::Lane<Option<Arc<Session>>>,
    ) -> io::Result<Arc<Session>> {
        lane.demand.notify_waiters();
        let mut guard = lane.state.lock().await;
        if let Some(s) = guard.as_ref()
            && s.connection.close_reason().is_none()
            && !s.worker.is_finished()
            && s.next.load(Ordering::Relaxed) < 65536
            && !s.stale()
        {
            crate::timing::front_reuse(true);
            return Ok(s.clone());
        }
        crate::timing::front_reuse(false);
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        let grace = guard
            .take()
            .filter(|_| peers.len() == 1)
            .map(|s| crate::quic_session::grace(s.connection.rtt()));
        let race = AtomicBool::new(false);
        let session = tokio::time::timeout(
            self.deadline,
            crate::address_race::connect(peers, crate::address_race::Path::Front(&race), |addr| {
                self.connect(addr, &lane.demand, grace)
            }),
        )
        .await??;
        let session = Arc::new(session);
        *guard = Some(session.clone());
        Ok(session)
    }
    pub async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        let spread = self.auth.version() == 5 && !self.peer.chained();
        let primary = self.session(&self.pool.primary).await?;
        let (s, lane) = self
            .pool
            .tcp(
                spread,
                primary,
                |lane| async move { self.session(&lane).await },
            )
            .await;
        let (mut tx, mut rx) = s.connection.open_bi().await.map_err(io::Error::other)?;
        let mut cmd = vec![s.version, 1];
        address(target, &mut cmd);
        tx.write_all(&cmd).await.map_err(io::Error::other)?;
        if s.version == 4 {
            let mut reply = [0; 3];
            tokio::time::timeout(self.deadline, rx.read_exact(&mut reply))
                .await?
                .map_err(io::Error::other)?;
            if reply != [4, 255, 0] {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "TUIC v4 refused the destination",
                ));
            }
        }
        Ok(Box::new(crate::quic_session::Stream {
            _session: s,
            _lane: lane,
            recv: rx,
            send: tx,
        }))
    }
    pub async fn datagrams(&self, target: &Target) -> io::Result<Datagrams> {
        let s = self.session(&self.pool.primary).await?;
        let id = u16::try_from(s.next.fetch_add(1, Ordering::Relaxed)).map_err(|_| bad())?;
        let (tx, rx) = mpsc::channel(32);
        s.channels.lock().unwrap().insert(id, tx);
        Ok(Datagrams {
            session: s,
            id,
            number: AtomicU16::new(0),
            target: target.clone(),
            queue: AsyncMutex::new((rx, Default::default())),
            reliable: self.reliable,
            limit: self.limit,
        })
    }
}
fn address(target: &Target, out: &mut Vec<u8>) {
    match target.ip() {
        Some(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend(ip.octets())
        }
        Some(IpAddr::V6(ip)) => {
            out.push(2);
            out.extend(ip.octets())
        }
        None => {
            let host = target.domain().unwrap();
            out.extend([0, host.len() as u8]);
            out.extend(host.as_bytes())
        }
    }
    out.extend(target.port().to_be_bytes());
}

pub struct Datagrams {
    session: Arc<Session>,
    id: u16,
    number: AtomicU16,
    target: Target,
    queue: AsyncMutex<(mpsc::Receiver<Bytes>, packet::Fragments)>,
    reliable: bool,
    limit: usize,
}
impl Drop for Datagrams {
    fn drop(&mut self) {
        self.session.channels.lock().unwrap().remove(&self.id);
        let conn = self.session.connection.clone();
        let mut close = vec![self.session.version, 3];
        if self.session.version == 4 {
            close.extend([0, 0])
        }
        close.extend(self.id.to_be_bytes());
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    if let Ok(mut tx) = conn.open_uni().await {
                        let _ = tx.write_all(&close).await;
                        let _ = tx.finish();
                    }
                })
                .await;
            });
        }
    }
}
