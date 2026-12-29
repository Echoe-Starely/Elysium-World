//! Race only addresses returned for one configured front. Authentication bytes
//! and the destination are sent by the caller after a single transport wins.
use rustls::pki_types::ServerName;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

const STALLED_FRONT: Duration = Duration::from_secs(2);
static RECOVERY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// A connected datagram transport for one already-validated peer.
pub(crate) enum DatagramSocket {
    Socket(tokio::net::UdpSocket),
    #[cfg(world_clients)]
    Chained(Box<crate::udp_route::Framed>),
}
impl DatagramSocket {
    pub(crate) async fn send(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Socket(s) => {
                if s.send(packet).await? != packet.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(())
            }
            #[cfg(world_clients)]
            Self::Chained(flow) => flow.send(packet).await,
        }
    }
    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(s) => s.recv(buf).await,
            #[cfg(world_clients)]
            Self::Chained(flow) => {
                let packet = flow.recv().await?;
                let n = buf.len().min(packet.len());
                buf[..n].copy_from_slice(&packet[..n]);
                Ok(n)
            }
        }
    }
}

impl crate::dns::provider_hosts::Endpoint {
    pub(crate) fn chained(&self) -> bool {
        #[cfg(world_clients)]
        {
            self.via.is_some()
        }
        #[cfg(not(world_clients))]
        {
            false
        }
    }
    pub(crate) async fn datagrams(&self, peer: SocketAddr) -> io::Result<DatagramSocket> {
        #[cfg(world_clients)]
        if let Some(via) = &self.via {
            let flow = crate::udp_route::Framed::chained(via, &peer.to_string().parse()?);
            return Ok(DatagramSocket::Chained(Box::new(flow)));
        }
        let socket = tokio::net::UdpSocket::bind(if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(peer).await?;
        Ok(DatagramSocket::Socket(socket))
    }

    /// Apply the configured TLS identity to the selected transport. For a
    /// direct front, retain the existing TCP/TLS address race and retry policy.
    pub(crate) async fn stream(
        &self,
        peers: Vec<SocketAddr>,
        security: Option<(&TlsConnector, &ServerName<'static>)>,
    ) -> io::Result<crate::BoxStream> {
        #[cfg(world_clients)]
        if let Some(via) = &self.via {
            let stream = Self::through(via, peers).await?;
            return match security {
                Some((connector, name)) => {
                    Ok(Box::new(connector.connect(name.clone(), stream).await?))
                }
                None => Ok(stream),
            };
        }
        match security {
            Some((connector, name)) => Ok(Box::new(tls(peers, connector, name).await?)),
            None => Ok(Box::new(tcp(peers).await?)),
        }
    }

    #[cfg(world_clients)]
    async fn through(via: &crate::Route, peers: Vec<SocketAddr>) -> io::Result<crate::BoxStream> {
        use tokio::io::AsyncReadExt;
        let racing = AtomicBool::new(false);
        crate::address_race::connect(
            peers,
            crate::address_race::Path::Front(&racing),
            |peer| async move {
                let target = peer.to_string().parse()?;
                let mut stream = crate::clients::chain::tunnel(via, target, false);
                if stream.read_u8().await? != 1 {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Ok(stream)
            },
        )
        .await
    }
}

pub(super) fn certificate_rejected(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(_))
    )
}

async fn recover_one<T, F: Future<Output = io::Result<T>>>(
    addr: SocketAddr,
    racing: &AtomicBool,
    slots: &tokio::sync::Semaphore,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    crate::timing::front_attempt(1, None);
    let primary = connect(addr);
    tokio::pin!(primary);
    tokio::select! {
        biased;
        result = &mut primary => return result,
        _ = tokio::time::sleep(STALLED_FRONT) => {}
    }
    // A busy outage must not queue recovery work or consume unbounded sockets.
    let Ok(_permit) = slots.try_acquire() else {
        return primary.await;
    };
    racing.store(true, Ordering::Relaxed);
    crate::timing::stage("front-recovery");
    crate::timing::front_attempt(1, Some("same-address"));
    let backup = connect(addr);
    tokio::pin!(backup);
    tokio::select! {
        biased;
        result = &mut primary => match result {
            Ok(stream) => Ok(stream),
            Err(error) if certificate_rejected(&error) => Err(error),
            Err(_) => backup.await.inspect(|_| crate::timing::backup_won()),
        },
        result = &mut backup => match result {
            Ok(stream) => { crate::timing::backup_won(); Ok(stream) },
            Err(error) if certificate_rejected(&error) => Err(error),
            Err(_) => primary.await,
        }
    }
}

async fn race<T, F: Future<Output = io::Result<T>>>(
    peers: Vec<SocketAddr>,
    racing: &AtomicBool,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    crate::address_race::connect(peers, crate::address_race::Path::Front(racing), connect).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_race::{FALLBACK_DELAY, QUEUED_PEER_LIMIT};
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Instant, timeout};

    #[tokio::test(start_paused = true)]
    async fn fast_or_duplicate_peer_never_hedges_and_failures_immediately_advance() {
        let peers = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        for (list, winner, expected) in [
            (peers.to_vec(), peers[0], 1),
            (vec![peers[0], peers[0]], peers[0], 1),
            (peers.to_vec(), peers[2], 3),
        ] {
            let started = Instant::now();
            let calls = AtomicUsize::new(0);
            let racing = AtomicBool::new(false);
            let result = race(list, &racing, |addr| {
                calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    if addr == winner {
                        Ok(addr)
                    } else {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(result, winner);
            assert_eq!(calls.load(Ordering::Relaxed), expected);
            assert!(!racing.load(Ordering::Relaxed));
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn two_stalled_fronts_leave_room_for_a_third_and_cancel_losers() {
        let live = AtomicUsize::new(0);
        struct Count<'a>(&'a AtomicUsize);
        impl Drop for Count<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let peers = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let started = Instant::now();
        let racing = AtomicBool::new(false);
        let live = &live;
        let result = race(peers.to_vec(), &racing, |addr| async move {
            assert!(live.fetch_add(1, Ordering::Relaxed) < 2);
            let _owned = Count(live);
            if addr != peers[2] {
                std::future::pending::<()>().await;
            }
            Ok(addr)
        })
        .await
        .unwrap();
        assert_eq!(result, peers[2]);
        assert_eq!(live.load(Ordering::Relaxed), 0);
        assert_eq!(started.elapsed(), FALLBACK_DELAY + QUEUED_PEER_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_remaining_slow_candidate_keeps_the_full_caller_budget() {
        let peers = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let racing = AtomicBool::new(false);
        let winner = race(peers.to_vec(), &racing, |addr| async move {
            if addr == peers[1] {
                tokio::time::sleep(Duration::from_secs(4)).await;
                Ok(addr)
            } else {
                Err(io::ErrorKind::ConnectionRefused.into())
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, peers[1]);
    }

    #[tokio::test]
    async fn stalled_tls_after_tcp_accept_yields_to_verified_tls_and_closes_loser() {
        for same_address in [false, true] {
            check_stalled_tls(same_address).await;
        }
    }

    async fn check_stalled_tls(same_address: bool) {
        let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peers = vec![slow.local_addr().unwrap()];
        if !same_address {
            peers.push(healthy.local_addr().unwrap());
        }
        let route = crate::profile::Route::Proxy {
            front: Arc::new(
                crate::config::build_front(
                    "trojan",
                    peers[0].to_string(),
                    "front.fixture".into(),
                    "fixture".into(),
                    None,
                    None,
                )
                .unwrap(),
            ),
            landing: None,
            udp: false,
        };
        let id = u64::MAX - 4 - u64::from(same_address);
        let identity = rcgen::generate_simple_self_signed(vec!["front.fixture".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let servers = async {
            let (mut tcp, _) = slow.accept().await.unwrap();
            let slow_side = async {
                let mut hello = Vec::new();
                tcp.read_to_end(&mut hello).await.unwrap();
                assert!(!hello.is_empty());
                let mut records = hello.as_slice();
                while !records.is_empty() {
                    assert!(
                        matches!(records[0], 22 | 20),
                        "losing front received application data"
                    );
                    records =
                        &records[5 + usize::from(u16::from_be_bytes([records[3], records[4]]))..];
                }
            };
            let good_side = async {
                let listener = if same_address { &slow } else { &healthy };
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(server))
                    .accept(tcp)
                    .await
                    .unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), 42);
            };
            tokio::join!(slow_side, good_side);
        };
        let caller = crate::timing::measure_connection(id, &route, async {
            let mut stream = tls(
                peers,
                &TlsConnector::from(Arc::new(client)),
                &"front.fixture".try_into().unwrap(),
            )
            .await
            .unwrap();
            stream.write_u8(42).await.unwrap();
            stream.flush().await.unwrap();
            crate::timing::finish("ok");
        });
        timeout(Duration::from_secs(6), async {
            tokio::join!(caller, servers);
        })
        .await
        .unwrap();
        let history = crate::timing::recent_dials();
        let row = history
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["connectionId"] == id.to_string())
            .unwrap();
        assert_eq!(row["backupWon"], true);
        assert_eq!(row["attempts"], 2);
        assert_eq!(row["candidateCount"], if same_address { 1 } else { 2 });
        assert_eq!(
            row["recovery"],
            if same_address {
                "same-address"
            } else {
                "alternate-address"
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn single_peer_recovery_respects_deadline_capacity_and_certificate_rejection() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let racing = AtomicBool::new(false);
        let slots = tokio::sync::Semaphore::new(1);
        for allowed in [false, true] {
            let busy = (!allowed).then(|| slots.try_acquire().unwrap());
            let starts = AtomicUsize::new(0);
            let before = Instant::now();
            let run = recover_one(addr, &racing, &slots, |peer| {
                assert_eq!(peer, addr);
                starts.fetch_add(1, Ordering::Relaxed);
                std::future::pending::<io::Result<()>>()
            });
            assert!(timeout(Duration::from_secs(3), run).await.is_err());
            drop(busy);
            assert_eq!(before.elapsed(), Duration::from_secs(3));
            assert_eq!(slots.available_permits(), 1);
            assert_eq!(starts.load(Ordering::Relaxed), if allowed { 2 } else { 1 });
        }
        let starts = AtomicUsize::new(0);
        let failure = recover_one(addr, &racing, &slots, |_| {
            starts.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Err::<(), _>(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            )))
        })
        .await
        .unwrap_err();
        assert!(certificate_rejected(&failure));
        assert_eq!(starts.load(Ordering::Relaxed), 1);
        assert_eq!(slots.available_permits(), 1);
    }
}

async fn socket(addr: SocketAddr, racing: &AtomicBool) -> io::Result<TcpStream> {
    if !racing.load(Ordering::Relaxed) {
        crate::timing::stage("front-tcp");
    }
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub(crate) async fn tcp(peers: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let racing = AtomicBool::new(false);
    race(peers, &racing, |addr| socket(addr, &racing)).await
}

pub(crate) async fn tls(
    peers: Vec<SocketAddr>,
    connector: &TlsConnector,
    name: &ServerName<'static>,
) -> io::Result<TlsStream<TcpStream>> {
    tls_on(peers, connector, name).await
}

// Keep the same address race, timeout and certificate handling for transports
// that adapt TCP reads below TLS.
pub(crate) async fn tls_on<S>(
    peers: Vec<SocketAddr>,
    connector: &TlsConnector,
    name: &ServerName<'static>,
) -> io::Result<TlsStream<S>>
where
    S: From<TcpStream> + tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let racing = AtomicBool::new(false);
    let attempt = |addr| {
        let racing = &racing;
        async move {
            let stream = socket(addr, racing).await?;
            if !racing.load(Ordering::Relaxed) {
                crate::timing::stage("front-tls");
            }
            connector.connect(name.clone(), S::from(stream)).await
        }
    };
    let stream = match peers.first().copied() {
        Some(addr) if crate::timing::client_request() && peers.iter().all(|p| *p == addr) => {
            recover_one(addr, &racing, &RECOVERY_SLOTS, attempt).await
        }
        _ => race(peers, &racing, attempt).await,
    };
    stream.inspect_err(|error| {
        if certificate_rejected(error) {
            crate::timing::stage("front-certificate");
        }
    })
}
