//! One association per client and logical destination. Only explicit DIRECT may
//! open a local socket to the target. Landing control and relay packets use the
//! same selected front, including when the landing advertises a different relay.
use crate::{
    BoxStream,
    config::{Front, Landing, LandingProtocol},
    hy2::Datagrams,
    profile::Route,
    socks::{self, Target},
};
use futures_util::{StreamExt, future::Either, stream::FuturesUnordered};
use std::{
    collections::VecDeque,
    future::{pending, ready},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, WriteHalf, split},
    net::UdpSocket,
    sync::{Mutex, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};

const MAX_UDP: usize = 65_507;
const REJECT_TTL: Duration = Duration::from_secs(30);
const MAX_REJECTIONS: usize = 64;

// Each published profile owns one cache shared by its IPv4 and IPv6 listeners.
// Arc identity includes the configuration and credentials, without storing them in keys.
struct Rejection {
    front: Arc<Front>,
    landing: Arc<Landing>,
    until: Instant,
}
impl Rejection {
    fn matches(&self, front: &Arc<Front>, landing: &Arc<Landing>) -> bool {
        Arc::ptr_eq(&self.front, front) && Arc::ptr_eq(&self.landing, landing)
    }
}

#[derive(Default)]
pub(crate) struct RejectCache(StdMutex<VecDeque<Rejection>>);
impl RejectCache {
    fn contains(&self, front: &Arc<Front>, landing: &Arc<Landing>) -> bool {
        let now = Instant::now();
        let mut entries = self.0.lock().expect("UDP rejection cache lock");
        entries.retain(|r| r.until > now);
        entries.iter().any(|r| r.matches(front, landing))
    }

    fn record(&self, front: &Arc<Front>, landing: &Arc<Landing>, rejected: bool) {
        let now = Instant::now();
        let mut entries = self.0.lock().expect("UDP rejection cache lock");
        entries.retain(|r| r.until > now && !r.matches(front, landing));
        if rejected {
            if entries.len() == MAX_REJECTIONS {
                entries.pop_front();
            }
            entries.push_back(Rejection {
                front: front.clone(),
                landing: landing.clone(),
                until: now + REJECT_TTL,
            });
        }
    }
}
fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "UDP association closed")
}

#[derive(Clone, Copy)]
enum Framing {
    Vmess,
    Trojan,
    LengthPrefixed,
    Xudp,
}

struct PacketWriter {
    stream: WriteHalf<BoxStream>,
    sent_first: bool,
}

pub(crate) struct Framed {
    framing: Framing,
    target: Target,
    writer: Mutex<PacketWriter>,
    packets: Mutex<mpsc::Receiver<Vec<u8>>>,
    // An independent reader finishes a whole length-prefixed packet even if a
    // caller cancels recv() to send another client datagram.
    reader: JoinHandle<()>,
}
impl Drop for Framed {
    fn drop(&mut self) {
        self.reader.abort();
    }
}
impl Framed {
    #[cfg(world_clients)]
    pub(crate) fn chained(via: &Route, target: &Target) -> Self {
        let stream = crate::clients::chain::tunnel(via, target.clone(), true);
        Self::new(stream, target, Framing::LengthPrefixed)
    }
    fn new(stream: BoxStream, target: &Target, framing: Framing) -> Self {
        let (mut reader, writer) = split(stream);
        let (tx, rx) = mpsc::channel(8);
        let expected = target.clone();
        let task = tokio::spawn(async move {
            while let Ok((source, packet)) = read_packet(&mut reader, framing).await {
                if source
                    .as_ref()
                    .is_none_or(|source| expected.matches_reply(source))
                    && tx.send(packet).await.is_err()
                {
                    break;
                }
            }
        });
        Self {
            framing,
            target: target.clone(),
            writer: Mutex::new(PacketWriter {
                stream: writer,
                sent_first: false,
            }),
            packets: Mutex::new(rx),
            reader: task,
        }
    }
    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<()> {
        if self.reader.is_finished() {
            return Err(closed());
        }
        let mut writer = self.writer.lock().await;
        if matches!(self.framing, Framing::Xudp) {
            use xray_proxy::vless::{encode_xudp_keep_packet, encode_xudp_new_packet};
            let remote = crate::vless::wire_target(&self.target, xray_routing::Network::Udp);
            let frame = if writer.sent_first {
                encode_xudp_keep_packet(Some(&remote), payload)
            } else {
                encode_xudp_new_packet(&remote, payload, rand::random())
            }
            .map_err(|_| invalid("invalid XUDP packet"))?;
            writer.stream.write_all(&frame).await?;
            writer.sent_first = true;
            return writer.stream.flush().await;
        }
        if matches!(self.framing, Framing::Vmess) {
            if writer.stream.write(payload).await? != payload.len() {
                return Err(invalid("partial VMess packet"));
            }
            return writer.stream.flush().await;
        }
        let mut buf = Vec::with_capacity(payload.len() + 32);
        if let Framing::Trojan = self.framing {
            self.target.append_address(&mut buf);
        }
        let length = u16::try_from(payload.len()).map_err(|_| invalid("oversize UDP frame"))?;
        buf.extend_from_slice(&length.to_be_bytes());
        if let Framing::Trojan = self.framing {
            buf.extend_from_slice(b"\r\n");
        }
        buf.extend_from_slice(payload);
        writer.stream.write_all(&buf).await?;
        writer.stream.flush().await
    }
    pub(crate) async fn recv(&self) -> io::Result<Vec<u8>> {
        self.packets.lock().await.recv().await.ok_or_else(closed)
    }
}
async fn read_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    framing: Framing,
) -> io::Result<(Option<Target>, Vec<u8>)> {
    let source = match framing {
        Framing::Vmess => {
            let mut body = vec![0; 65535];
            let n = reader.read(&mut body).await?;
            if n == 0 {
                return Err(closed());
            }
            body.truncate(n);
            return Ok((None, body));
        }
        Framing::LengthPrefixed => None,
        Framing::Trojan => Some(socks::read_target(reader).await?),
        Framing::Xudp => {
            let packet = xray_proxy::vless::read_xudp_packet(reader).await?;
            let source = packet
                .source
                .map(|target| {
                    let host = match target.addr {
                        xray_routing::TargetAddr::Ip(ip) => ip.to_string(),
                        xray_routing::TargetAddr::Domain(domain) => domain,
                    };
                    Target::new(&host, target.port)
                })
                .transpose()?;
            return Ok((source, packet.payload.to_vec()));
        }
    };
    let length = usize::from(reader.read_u16().await?);
    if matches!(framing, Framing::Trojan) && reader.read_u16().await? != 0x0d0a {
        return Err(invalid("invalid Trojan UDP delimiter"));
    }
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await?;
    Ok((source, data))
}

struct Direct {
    socket: UdpSocket,
    index: usize,
}

impl Direct {
    async fn recv(&self) -> io::Result<Vec<u8>> {
        // A direct flow can sit idle for two minutes. Allocate only after
        // readiness, including when this branch loses a select to client data.
        loop {
            self.socket.readable().await?;
            let mut buf = Vec::with_capacity(65535);
            match self.socket.try_recv_buf(&mut buf) {
                Ok(_) => return Ok(buf),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

struct DirectCandidate {
    index: usize,
    total: usize,
    peer: SocketAddr,
}

impl DirectCandidate {
    async fn send(self, first: &[u8], trigger: &'static str) -> io::Result<Direct> {
        crate::timing::direct_attempt(self.index, self.total, self.peer, trigger);
        let bind = if self.peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(bind, 0)).await?;
        socket.connect(self.peer).await?;
        socket.send(first).await?;
        Ok(Direct {
            socket,
            index: self.index,
        })
    }
}

pub(crate) struct DirectCandidates {
    peers: std::iter::Enumerate<std::vec::IntoIter<SocketAddr>>,
    total: usize,
}

impl DirectCandidates {
    fn next(&mut self) -> Option<DirectCandidate> {
        let (index, peer) = self.peers.next()?;
        Some(DirectCandidate {
            index: index + 1,
            total: self.total,
            peer,
        })
    }

    async fn send_next(&mut self, first: &[u8], mut trigger: &'static str) -> io::Result<Direct> {
        let mut error = io::ErrorKind::NotFound.into();
        while let Some(peer) = self.next() {
            let index = peer.index;
            match peer.send(first, trigger).await {
                Ok(direct) => return Ok(direct),
                Err(failure) => {
                    crate::timing::direct_result(index, Err(failure.kind()));
                    error = failure;
                    trigger = "after-error";
                }
            }
        }
        Err(error)
    }
}

fn next_direct_attempt(deadline: Instant) -> Instant {
    let now = Instant::now();
    let wait = (deadline.saturating_duration_since(now) / 2).clamp(
        Duration::from_millis(25),
        crate::address_race::FALLBACK_DELAY,
    );
    now + wait
}

enum Channel {
    Socks {
        socket: UdpSocket,
        control: Control,
        target: Target,
    },
    WireGuard(Box<crate::wireguard::Datagrams>),
    Snell(Box<crate::snell::Datagrams>),
    Ssr(Box<crate::ssr::Datagrams>),
    Tuic(Box<crate::tuic::Datagrams>),
    Ss(Box<crate::proxy::Datagrams>),
    Direct(Direct),
    Quic(Datagrams),
    Stream(Framed),
}
impl Channel {
    async fn through(front: &Front, target: &Target) -> io::Result<Self> {
        match front {
            #[cfg(world_clients)]
            Front::Client(p) => Ok(Self::Stream(Framed::new(
                p.open(target, true).await?,
                target,
                Framing::LengthPrefixed,
            ))),
            Front::Proxy(p) => match p.ss_udp(target).await? {
                Some(s) => Ok(Self::Ss(Box::new(s))),
                None => Ok(Self::Stream(Framed::new(
                    p.open(target, true).await?,
                    target,
                    if p.xudp {
                        Framing::Xudp
                    } else {
                        Framing::Vmess
                    },
                ))),
            },
            Front::WireGuard(p) => Ok(Self::WireGuard(Box::new(p.datagrams(target).await?))),
            Front::Snell(p) => Ok(Self::Snell(Box::new(p.datagrams(target).await?))),
            Front::Ssr(p) => Ok(Self::Ssr(Box::new(p.datagrams(target).await?))),
            Front::Tuic(p) => Ok(Self::Tuic(Box::new(p.datagrams(target).await?))),
            Front::Forward(peer, server) => {
                if !matches!(server.protocol, LandingProtocol::Socks5) {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                let mut stream = crate::front_dial::tcp(peer.resolve().await?).await?;
                let addr = stream.peer_addr()?;
                let auth = server
                    .credentials
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                let relay = socks::associate(&mut stream, &server.address, auth).await?;
                // Only send to the verified control peer. A subscription cannot
                // direct a local UDP socket to another machine via BND.ADDR.
                if relay.ip() != Some(addr.ip())
                    && !(relay.domain().is_some() && relay.domain() == server.address.domain())
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let socket = UdpSocket::bind(if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })
                .await?;
                socket
                    .connect(SocketAddr::new(addr.ip(), relay.port()))
                    .await?;
                Ok(Self::Socks {
                    socket,
                    control: Control::monitor(Box::new(stream)),
                    target: target.clone(),
                })
            }
            Front::Vless(front) => Ok(Self::Stream(Framed::new(
                front.open(target, true).await?,
                target,
                if front.xudp() {
                    Framing::Xudp
                } else {
                    Framing::LengthPrefixed
                },
            ))),
            Front::Hysteria2(front) => Ok(Self::Quic(front.open_datagrams(target).await?)),
            Front::Trojan(front) => Ok(Self::Stream(Framed::new(
                front.open_datagrams(target).await?,
                target,
                Framing::Trojan,
            ))),
            Front::Anytls(front) => Ok(Self::Stream(Framed::new(
                front.open_datagrams(target).await?,
                target,
                Framing::LengthPrefixed,
            ))),
        }
    }
    async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(direct) => {
                direct.socket.send(data).await?;
                Ok(())
            }
            Self::Stream(s) => s.send(data).await,
            Self::Ss(s) => s.send(data).await,
            Self::WireGuard(s) => s.send(data).await,
            Self::Snell(s) => s.send(data).await,
            Self::Ssr(s) => s.send(data).await,
            Self::Tuic(s) => s.send(data).await,
            Self::Socks {
                socket,
                control,
                target,
            } => {
                if *control.ended.borrow() {
                    return Err(closed());
                }
                let mut packet = vec![0, 0, 0];
                target.append_address(&mut packet);
                packet.extend(data);
                socket.send(&packet).await?;
                Ok(())
            }
            Self::Quic(s) => s.send(data).await,
        }
    }
    async fn recv(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::Direct(direct) => direct.recv().await,
            Self::Stream(s) => s.recv().await,
            Self::Ss(s) => s.recv().await,
            Self::WireGuard(s) => s.recv().await,
            Self::Snell(s) => s.recv().await,
            Self::Ssr(s) => s.recv().await,
            Self::Tuic(s) => s.recv().await,
            Self::Socks {
                socket,
                control,
                target,
            } => {
                let mut buf = vec![0; 65535];
                let mut ended = control.ended.clone();
                loop {
                    let n = tokio::select! {
                        _=ended.wait_for(|v|*v)=>return Err(closed()),
                        n=socket.recv(&mut buf)=>n?
                    };
                    if !buf[..n].starts_with(&[0, 0, 0]) {
                        continue;
                    }
                    let mut data = &buf[3..n];
                    if let Ok(peer) = socks::read_target(&mut data).await
                        && target.matches_reply(&peer)
                    {
                        return Ok(data.to_vec());
                    }
                }
            }
            Self::Quic(s) => s.recv().await,
        }
    }
}
struct Control {
    ended: watch::Receiver<bool>,
    reader: JoinHandle<()>,
}
impl Drop for Control {
    fn drop(&mut self) {
        self.reader.abort();
    }
}
impl Control {
    fn monitor(mut stream: BoxStream) -> Self {
        let (tx, ended) = watch::channel(false);
        let reader = tokio::spawn(async move {
            // The server sends no further commands on this connection (RFC 1928 §7).
            let _ = stream.read_u8().await;
            tx.send_replace(true);
        });
        Self { ended, reader }
    }
}
pub(crate) struct Flow {
    channel: Channel,
    landing: Option<Control>,
    target: Target,
}
impl Flow {
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn direct_result(&self, result: Result<(), io::ErrorKind>) {
        if let Channel::Direct(direct) = &self.channel {
            crate::timing::direct_result(direct.index, result);
        }
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) async fn first_direct_reply(
        self,
        mut candidates: DirectCandidates,
        first: &[u8],
        deadline: Instant,
    ) -> io::Result<(Flow, Vec<u8>)> {
        let Self {
            channel: Channel::Direct(primary),
            target,
            ..
        } = self
        else {
            unreachable!("direct candidates require a direct UDP flow");
        };
        let attempt = |index, socket, rotate_at| async move {
            let work = async {
                let direct: Direct = socket.await?;
                let reply = direct.recv().await?;
                Ok::<_, io::Error>((direct, reply))
            };
            let reply = match rotate_at {
                Some(at) => timeout_at(at, work).await.unwrap_or_else(|e| Err(e.into())),
                None => work.await,
            };
            (index, reply)
        };
        // Keep the original endpoint for the full window. One overlapping
        // alternate can rotate through the remaining addresses until either replies.
        let mut pending = FuturesUnordered::new();
        pending.push(attempt(
            primary.index,
            Either::Left(ready(Ok(primary))),
            None,
        ));
        let mut next = next_direct_attempt(deadline);
        let mut trigger = "staggered";
        loop {
            tokio::select! {
                biased;
                Some((index, result)) = pending.next() => {
                    match result {
                        Ok((direct, reply)) => return Ok((
                            Self { channel: Channel::Direct(direct), landing: None, target }, reply,
                        )),
                        Err(error) => {
                            crate::timing::direct_result(index, Err(error.kind()));
                            if pending.is_empty() && candidates.peers.len() == 0 {
                                return Err(error);
                            }
                            next = Instant::now();
                            trigger = if error.kind() == io::ErrorKind::TimedOut {
                                "staggered"
                            } else {
                                "after-error"
                            };
                        }
                    }
                }
                _ = sleep_until(deadline) => return Err(io::ErrorKind::TimedOut.into()),
                _ = sleep_until(next), if candidates.peers.len() > 0 && pending.len() < 2 => {
                    let candidate = candidates.next().expect("pending UDP candidate");
                    crate::timing::stage(if trigger == "staggered" {
                        "udp-direct-fallback"
                    } else {
                        "udp-direct-after-error"
                    });
                    next = next_direct_attempt(deadline);
                    let rotate_at = (candidates.peers.len() > 0).then_some(next);
                    pending.push(attempt(candidate.index, Either::Right(candidate.send(first, trigger)), rotate_at));
                    trigger = "staggered";
                }
            }
        }
    }

    async fn control_end(&self) {
        if let Some(control) = &self.landing {
            let mut ended = control.ended.clone();
            let _ = ended.wait_for(|v| *v).await;
        } else {
            pending::<()>().await;
        }
    }
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP {
            return Err(invalid("oversize UDP datagram"));
        }
        let mut framed;
        let data = if self.landing.is_some() {
            framed = vec![0, 0, 0]; // RSV, FRAG=0; SOCKS fragmentation is optional.
            self.target.append_address(&mut framed);
            if framed.len() + payload.len() > MAX_UDP {
                return Err(invalid("datagram exceeds SOCKS relay limit"));
            }
            framed.extend_from_slice(payload);
            &framed
        } else {
            payload
        };
        tokio::select! {biased; _=self.control_end()=>Err(closed()),result=self.channel.send(data)=>result}
    }
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) async fn recv(&self) -> io::Result<Vec<u8>> {
        loop {
            let packet = tokio::select! {biased; _=self.control_end()=>return Err(closed()), result=self.channel.recv()=>result?};
            if self.landing.is_none() {
                return Ok(packet);
            }
            if !packet.starts_with(&[0, 0, 0]) {
                continue;
            }
            let mut payload = &packet[3..];
            if let Ok(source) = socks::read_target(&mut payload).await
                && self.target.matches_reply(&source)
            {
                return Ok(payload.to_vec());
            }
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) async fn open(
    route: &Route,
    target: &Target,
    cache: Option<&RejectCache>,
    approved: Option<&[IpAddr]>,
    first: &[u8],
) -> io::Result<(Flow, Option<DirectCandidates>)> {
    if first.len() > MAX_UDP {
        return Err(invalid("oversize UDP datagram"));
    }
    crate::timing::stage("udp-route");
    let (channel, control) = match route {
        Route::Dns => (
            Channel::Stream(Framed::new(
                crate::dns::outbound(true)?,
                target,
                Framing::LengthPrefixed,
            )),
            None,
        ),
        Route::Reject | Route::Rematch { .. } => {
            crate::timing::stage("policy");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "UDP rejected by policy",
            ));
        }
        Route::Direct | Route::DesktopFront => {
            let direct = matches!(route, Route::Direct);
            let peers = if let Some(addresses) = approved.filter(|_| direct) {
                addresses
                    .iter()
                    .map(|&ip| SocketAddr::new(ip, target.port()))
                    .collect::<Vec<_>>()
            } else {
                crate::timing::stage("direct-dns");
                let purpose = if direct {
                    crate::dns::Purpose::Direct
                } else {
                    crate::dns::Purpose::Front
                };
                crate::dns::resolve(purpose, target).await?
            };
            let peers = if direct {
                crate::address_race::ordered(peers)
            } else {
                peers
            };
            let mut candidates = DirectCandidates {
                total: peers.len(),
                peers: peers.into_iter().enumerate(),
            };
            crate::timing::stage("udp-first-send");
            let socket = candidates.send_next(first, "primary").await?;
            let flow = Flow {
                channel: Channel::Direct(socket),
                landing: None,
                target: target.clone(),
            };
            return Ok((
                flow,
                (direct && candidates.peers.len() > 0).then_some(candidates),
            ));
        }
        Route::Proxy { udp: false, .. } => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "selected chain disabled UDP",
            ));
        }
        Route::Proxy { front, landing, .. } => match landing {
            None => {
                crate::timing::stage("front-open");
                (Channel::through(front, target).await?, None)
            }
            Some(landing) => {
                if !matches!(landing.protocol, LandingProtocol::Socks5) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "landing cannot relay UDP",
                    ));
                }
                if cache.is_some_and(|cache| cache.contains(front, landing)) {
                    crate::timing::stage("udp-cache-hit");
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "landing previously rejected UDP ASSOCIATE",
                    ));
                }
                crate::timing::stage("front-open");
                let mut stream = front.open(&landing.address).await?;
                let credentials = landing
                    .credentials
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                let relay = match socks::associate(&mut stream, &landing.address, credentials).await
                {
                    Ok(relay) => {
                        if let Some(cache) = cache {
                            cache.record(front, landing, false);
                        }
                        relay
                    }
                    Err(error) => {
                        if socks::command_unsupported(&error)
                            && let Some(cache) = cache
                        {
                            cache.record(front, landing, true);
                            crate::timing::stage("udp-cache-record");
                        }
                        return Err(error);
                    }
                };
                let control = Control::monitor(stream);
                crate::timing::stage("udp-relay");
                let channel = Channel::through(front, &relay).await?;
                (channel, Some(control))
            }
        },
    };
    let flow = Flow {
        channel,
        landing: control,
        target: target.clone(),
    };
    crate::timing::stage("udp-first-send");
    flow.send(first).await?;
    Ok((flow, None))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn direct_receive_after_cancellation_preserves_empty_and_large_datagrams() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        peer.connect(socket.local_addr().unwrap()).await.unwrap();
        let direct = Direct { socket, index: 1 };
        assert!(timeout(Duration::from_millis(5), direct.recv()).await.is_err());
        for len in [0, 1200, 65507, 16] {
            let body = vec![0x42; len];
            peer.send(&body).await.unwrap();
            let got = timeout(Duration::from_secs(2), direct.recv()).await.unwrap().unwrap();
            assert_eq!(got, body);
        }
    }

    #[tokio::test]
    #[ignore = "requires tests/world_protocol_interop.py in an isolated namespace"]
    async fn native_protocol_matrix() {
        use crate::profile::Profile;
        let file = std::env::var("WORLD_FIXTURE_CONFIG").unwrap();
        let base = std::path::Path::new(".");
        let inputs = Profile::read_inputs(&file, base, true, &Default::default())
            .await
            .unwrap();
        let (_, profile) = Profile::compile(inputs, &Default::default(), &file, base, None)
            .await
            .unwrap();
        let target: Target = std::env::var("WORLD_FIXTURE_TARGET")
            .unwrap()
            .parse()
            .unwrap();
        let route = profile.route(&target);
        assert!(matches!(route, Route::Proxy { udp: true, .. }));
        timeout(Duration::from_secs(8), async {
            let (flow, _) = open(route, &target, None, None, b"first").await.unwrap();
            assert_eq!(flow.recv().await.unwrap(), b"first");
            let large = std::env::var_os("WORLD_FIXTURE_LARGE").is_some();
            for size in [1250, if large { 3600 } else { 1024 }, 32] {
                let body = (0..size).map(|i| (i % 241) as u8).collect::<Vec<_>>();
                flow.send(&body).await.unwrap();
                assert_eq!(flow.recv().await.unwrap(), body);
            }
        })
        .await
        .unwrap();
    }

    // Invoked with ephemeral loopback peers by world_core_reality.py.
    #[tokio::test]
    #[ignore = "requires an independent local REALITY/Vision peer"]
    async fn reality_xudp_wire() {
        let node = std::fs::read(std::env::var("WORLD_TEST_VLESS_NODE").unwrap()).unwrap();
        let settings =
            crate::vless::Settings::parse(&serde_json::from_slice(&node).unwrap()).unwrap();
        assert!(settings.udp);
        let front = Front::Vless(settings.build().unwrap());
        let remote: Target = std::env::var("WORLD_TEST_UDP_TARGET")
            .unwrap()
            .parse()
            .unwrap();
        let channel = Channel::through(&front, &remote).await.unwrap();
        for body in [b"first".as_slice(), &[42; 8192], b"last"] {
            channel.send(body).await.unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), channel.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                body
            );
        }
        let quic: Target = "127.0.0.1:443".parse().unwrap();
        assert!(
            matches!(Channel::through(&front, &quic).await, Err(e) if e.kind() == io::ErrorKind::Unsupported)
        );
    }
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test(start_paused = true)]
    async fn refusal_cache_is_scoped_bounded_and_reprobes_after_expiry() {
        let front = || {
            Arc::new(Front::Trojan(
                crate::trojan::TrojanFront::new(
                    "127.0.0.1:443".into(),
                    "localhost".into(),
                    "fixture".into(),
                    None,
                    crate::trojan::CertificatePolicy::Strict,
                )
                .unwrap(),
            ))
        };
        let landing = || {
            Arc::new(Landing {
                address: "127.0.0.1:1080".parse().unwrap(),
                protocol: LandingProtocol::Socks5,
                credentials: None,
            })
        };
        let (front_a, front_b, selected) = (front(), front(), landing());
        let cache = RejectCache::default();
        cache.record(&front_a, &selected, true);
        assert!(cache.contains(&front_a, &selected));
        assert!(!cache.contains(&front_b, &selected));
        assert!(!cache.contains(&front_a, &landing()));
        assert!(!RejectCache::default().contains(&front_a, &selected));
        cache.record(&front_a, &selected, false);
        assert!(!cache.contains(&front_a, &selected));
        cache.record(&front_a, &selected, true);
        tokio::time::advance(REJECT_TTL).await;
        assert!(!cache.contains(&front_a, &selected));
        cache.record(&front_a, &selected, true);
        for _ in 0..MAX_REJECTIONS {
            cache.record(&front_a, &landing(), true);
        }
        assert!(!cache.contains(&front_a, &selected));
        assert_eq!(cache.0.lock().unwrap().len(), MAX_REJECTIONS);
    }

    #[tokio::test]
    async fn stream_receive_can_be_cancelled_between_length_and_payload() {
        let (client, mut peer) = tokio::io::duplex(512);
        let target = "198.51.100.1:443".parse().unwrap();
        let channel = Framed::new(Box::new(client), &target, Framing::Trojan);
        let mut frame = Vec::new();
        target.append_address(&mut frame);
        frame.extend_from_slice(b"\x00\x04\r\nx");
        peer.write_all(&frame).await.unwrap();
        assert!(
            timeout(Duration::from_millis(4), channel.recv())
                .await
                .is_err()
        );
        peer.write_all(b"abc").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), b"xabc");
    }

    #[tokio::test]
    async fn closed_landing_control_stops_both_directions_of_an_open_flow() {
        let (control, peer) = tokio::io::duplex(64);
        let (stream, mut relay) = tokio::io::duplex(64);
        let target = "192.0.2.1:443".parse().unwrap();
        let flow = Flow {
            channel: Channel::Stream(Framed::new(
                Box::new(stream),
                &target,
                Framing::LengthPrefixed,
            )),
            landing: Some(Control::monitor(Box::new(control))),
            target,
        };
        drop(peer);
        assert_eq!(
            flow.recv().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            flow.send(b"must not be sent").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        drop(flow);
        let mut sent = Vec::new();
        relay.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty());
    }

    // Invoked by tests/world_core_udp_wire.py with independent protocol servers
    // and an authenticated SOCKS5 relay. No fixture-specific production CLI.
    #[tokio::test]
    #[ignore = "requires isolated UDP interoperability fixtures"]
    async fn interop_with_reference_fronts() {
        use std::{env, path::PathBuf, sync::Arc};
        let path = PathBuf::from(env::var_os("WORLD_FIXTURE_CONFIG").unwrap());
        let crate::config::Boot::Static(config) = crate::config::load(&path).unwrap() else {
            panic!("fixture requires a fixed route")
        };
        let route = Route::Proxy {
            front: Arc::new(config.front),
            landing: config.landing.map(Arc::new),
            udp: true,
        };
        let target: Target = env::var("WORLD_FIXTURE_TARGET").unwrap().parse().unwrap();
        let result = timeout(Duration::from_secs(10), async {
            let payload = |len| (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let first = payload(32);
            let (flow, _) = open(&route, &target, None, None, &first).await?;
            if flow.recv().await? != first {
                return Err(invalid("UDP payload mismatch"));
            }
            for len in [1250, 3600] {
                let body = payload(len);
                flow.send(&body).await?;
                if flow.recv().await? != body {
                    return Err(invalid("UDP payload mismatch"));
                }
            }
            Ok::<_, io::Error>(())
        })
        .await;
        if env::var_os("WORLD_FIXTURE_REFUSAL").is_some() {
            assert!(
                matches!(result, Ok(Err(_))),
                "expected protocol refusal before deadline: {result:?}"
            );
        } else {
            result.unwrap().unwrap();
        }
    }
}
