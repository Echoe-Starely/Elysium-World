//! Local synthetic A/AAAA answers for the managed transparent ingress.
mod cache;
#[cfg(target_os = "linux")]
mod ipv6_udp;
mod map;
pub(crate) mod policy;
pub(crate) mod provider_hosts;
pub(crate) mod recheck;
#[cfg(test)]
mod tests;
mod upstream;
pub(crate) mod verification;
mod wire;

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

pub(crate) use map::{FakeIp, is_fake, restore};
pub(crate) use policy::{Policy, Purpose, RealLookup};
pub(crate) use wire::local_zone;
tokio::task_local! {static ACTIVE: Option<Arc<Policy>>;}
pub(crate) fn active() -> Option<Arc<Policy>> {
    ACTIVE.try_with(Clone::clone).ok().flatten()
}

/// A named DNS outbound terminates DNS locally using the active profile.
/// TCP DNS and the internal UDP channel share the same u16 length framing.
pub(crate) fn outbound(udp: bool) -> io::Result<crate::BoxStream> {
    let policy = active().ok_or_else(|| io::Error::other("DNS outbound needs a DNS policy"))?;
    let (stream, mut service) = tokio::io::duplex(65537);
    tokio::spawn(async move {
        while let Ok(len) = service.read_u16().await {
            let mut packet = vec![0; usize::from(len)];
            if service.read_exact(&mut packet).await.is_err() { break; }
            let Some(reply) = wire::answer_with_map(None, &packet, !udp, Some(&policy), None).await
                else { break };
            let Ok(size) = u16::try_from(reply.len()) else { break };
            if service.write_u16(size).await.is_err() || service.write_all(&reply).await.is_err() {
                break;
            }
        }
    });
    Ok(Box::new(stream))
}

/// Opens a plain TCP stream to a destination through the selected front and
/// landing. Used to carry DNS queries through the proxy chain when the
/// configured upstreams are not reachable directly.
pub(crate) trait ChainDial: Send + Sync {
    fn open(
        &self,
        target: &crate::socks::Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<crate::BoxStream>> + Send>>;
}

tokio::task_local! {static CHAIN: Option<Arc<dyn ChainDial>>;}
pub(crate) fn chain() -> Option<Arc<dyn ChainDial>> {
    CHAIN.try_with(Clone::clone).ok().flatten()
}
pub(crate) fn scope_chain<F: Future>(
    chain: Option<Arc<dyn ChainDial>>,
    work: F,
) -> impl Future<Output = F::Output> {
    CHAIN.scope(chain, work)
}
pub(crate) fn real_target(
    policy: Option<&Policy>,
    client: std::net::IpAddr,
    target: crate::socks::Target,
) -> io::Result<crate::socks::Target> {
    match policy {
        Some(policy) => policy.real_target(client, target),
        None => Ok(target),
    }
}
pub(crate) fn real_candidates(
    policy: Option<&Policy>,
    client: std::net::IpAddr,
    target: crate::socks::Target,
) -> io::Result<RealLookup> {
    match policy {
        Some(policy) => policy.real_candidates(client, target),
        None => Ok(RealLookup::Target(target)),
    }
}
pub(crate) fn scope<F: Future>(
    policy: Option<Arc<Policy>>,
    work: F,
) -> impl Future<Output = F::Output> {
    ACTIVE.scope(policy, work)
}
pub(crate) async fn resolve(
    purpose: Purpose,
    target: &crate::socks::Target,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(policy) = active() {
        return policy.resolve(purpose, target).await;
    }
    // Managed routes use Policy::resolve above. Unmanaged production lookups
    // still use the system resolver, then pass through the same destination
    // safety checks; the test build keeps localhost fixtures available.
    return resolve_unmanaged(target).await;
}

async fn resolve_unmanaged(target: &crate::socks::Target) -> io::Result<Vec<SocketAddr>> {
    let addresses: Vec<_> = tokio::net::lookup_host(target.to_string())
        .await?
        .filter(|addr| !is_fake(addr.ip()))
        .map(|addr| addr.ip())
        .collect();
    #[cfg(test)]
    let addresses = {
        // Unit fixtures use loopback listeners, but every other answer still
        // follows the production safety policy so reserved destinations cannot
        // hide behind the unmanaged resolver path.
        let mut checked = Vec::with_capacity(addresses.len());
        for ip in addresses {
            if ip.is_loopback() {
                checked.push(ip);
            } else {
                checked.extend(policy::validate_policy_addresses(vec![ip])?);
            }
        }
        checked
    };
    #[cfg(not(test))]
    let addresses = policy::validate_policy_addresses(addresses)?;
    if addresses.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip, target.port()))
        .collect())
}

const MAX_QUERY: usize = 4096;
const IDLE: Duration = Duration::from_secs(15);

pub(crate) struct Listener {
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    #[cfg(target_os = "linux")]
    interface_scoped: bool,
}

struct DatagramPeer {
    addr: SocketAddr,
    #[cfg(target_os = "linux")]
    packet_info: Option<libc::in6_pktinfo>,
}

impl DatagramPeer {
    async fn reply(self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if let (Some(info), SocketAddr::V6(addr)) = (self.packet_info, self.addr) {
            return ipv6_udp::reply(socket, addr, &info, bytes).await;
        }
        socket.send_to(bytes, self.addr).await
    }
}

impl Listener {
    #[cfg(test)]
    pub async fn bind(address: SocketAddr) -> io::Result<Self> {
        Self::bind_local(address, false, None).await
    }

    pub async fn bind_protected(address: SocketAddr, lan: Option<&str>) -> io::Result<Self> {
        Self::bind_local(address, true, lan).await
    }

    async fn bind_local(
        address: SocketAddr,
        protected: bool,
        lan: Option<&str>,
    ) -> io::Result<Self> {
        if address.ip().is_multicast()
            || (address.ip().is_unspecified()
                && (!protected || !address.is_ipv6() || lan.is_none_or(str::is_empty)))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "DNS listener requires a local address or a protected LAN interface",
            ));
        }
        #[cfg(target_os = "linux")]
        let (tcp, udp) = {
            use socket2::{Domain, Protocol, Socket, Type};
            let bind = |addr: SocketAddr, ty, proto| -> io::Result<Socket> {
                let socket = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
                if ty == Type::STREAM {
                    socket.set_reuse_address(true)?;
                }
                if addr.is_ipv6() {
                    socket.set_only_v6(true)?;
                }
                if let Some(interface) = lan {
                    socket.bind_device(Some(interface.as_bytes()))?;
                    if ty == Type::DGRAM {
                        nix::sys::socket::setsockopt(
                            &socket,
                            nix::sys::socket::sockopt::Ipv6RecvPacketInfo,
                            &true,
                        )?;
                    }
                }
                if protected {
                    // Must match the DNS socket ownership test in transparent.sh.
                    // Setting this before listen also marks incoming TCP children.
                    socket.set_mark(0x0200_0000)?;
                }
                socket.set_nonblocking(true)?;
                socket.bind(&addr.into())?;
                Ok(socket)
            };
            let tcp = bind(address, Type::STREAM, Protocol::TCP)?;
            tcp.listen(128)?;
            let tcp = TcpListener::from_std(tcp.into())?;
            let udp = bind(tcp.local_addr()?, Type::DGRAM, Protocol::UDP)?;
            (tcp, UdpSocket::from_std(udp.into())?)
        };
        #[cfg(not(target_os = "linux"))]
        let (tcp, udp) = {
            if protected {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "protected DNS requires Linux",
                ));
            }
            let tcp = TcpListener::bind(address).await?;
            let udp = UdpSocket::bind(tcp.local_addr()?).await?;
            (tcp, udp)
        };
        Ok(Self {
            tcp,
            udp: Arc::new(udp),
            #[cfg(target_os = "linux")]
            interface_scoped: lan.is_some(),
        })
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, DatagramPeer)> {
        #[cfg(target_os = "linux")]
        if self.interface_scoped {
            return ipv6_udp::receive(&self.udp, buf).await;
        }
        let (len, addr) = self.udp.recv_from(buf).await?;
        Ok((
            len,
            DatagramPeer {
                addr,
                #[cfg(target_os = "linux")]
                packet_info: None,
            },
        ))
    }

    #[cfg(test)]
    pub async fn serve(self, map: Arc<FakeIp>) -> io::Result<()> {
        self.serve_managed(map, None).await
    }
    pub async fn serve_managed(
        self,
        map: Arc<FakeIp>,
        runtime: Option<Arc<crate::runtime::Runtime>>,
    ) -> io::Result<()> {
        let tcp_slots = Arc::new(Semaphore::new(64));
        let udp_slots = Arc::new(Semaphore::new(128));
        let mut buf = [0u8; MAX_QUERY + 1];
        loop {
            tokio::select! {
                accept=self.tcp.accept()=>{
                    let (client,_)=match accept {
                        Ok(client)=>client,
                        Err(e)=>{eprintln!("DNS TCP listener: {:?}",e.kind());tokio::time::sleep(Duration::from_millis(150)).await;continue;}
                    };
                    if let Ok(slot)=tcp_slots.clone().try_acquire_owned(){
                        let map=map.clone();
                        let runtime=runtime.clone();
                        tokio::spawn(async move{
                            let _slot=slot;
                            let _=serve_tcp(client,map,runtime).await;
                        });
                    }
                }
                datagram=self.receive(&mut buf)=>{
                    let (len,peer)=match datagram {
                        Ok(datagram)=>datagram,
                        Err(e)=>{eprintln!("DNS UDP listener: {:?}",e.kind());tokio::time::sleep(Duration::from_millis(150)).await;continue;}
                    };
                    if len>MAX_QUERY {continue;}
                    if let Ok(slot)=udp_slots.clone().try_acquire_owned(){
                        let message=buf[..len].to_owned();
                        let (udp, map)=(self.udp.clone(),map.clone());
                        let policy=runtime.as_ref().and_then(|r|r.snapshot().dns());
                        let chain=runtime.as_ref().and_then(|r|r.snapshot().proxy_chain());
                        tokio::spawn(async move{
                            let _slot=slot;
                            let answer=wire::managed_answer(&map,&message,false,policy.as_deref(),Some(peer.addr.ip()));
                            if let Some(reply)=scope_chain(chain,answer).await {
                                let _=peer.reply(&udp,&reply).await;
                            }
                        });
                    }
                }
            }
        }
    }
}

async fn serve_tcp(
    mut client: TcpStream,
    map: Arc<FakeIp>,
    runtime: Option<Arc<crate::runtime::Runtime>>,
) -> io::Result<()> {
    client.set_nodelay(true)?;
    let peer = client.peer_addr()?.ip();
    let mut buf = [0u8; MAX_QUERY];
    loop {
        let len = timeout(IDLE, async {
            let len = usize::from(client.read_u16().await?);
            if !(12..=MAX_QUERY).contains(&len) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid DNS frame size",
                ));
            }
            client.read_exact(&mut buf[..len]).await?;
            Ok(len)
        })
        .await??;
        let policy = runtime.as_ref().and_then(|r| r.snapshot().dns());
        let chain = runtime.as_ref().and_then(|r| r.snapshot().proxy_chain());
        let Some(reply) = scope_chain(
            chain,
            wire::managed_answer(&map, &buf[..len], true, policy.as_deref(), Some(peer)),
        )
        .await
        else {
            return Ok(());
        };
        timeout(IDLE, async {
            client.write_u16(reply.len() as u16).await?;
            client.write_all(&reply).await
        })
        .await??;
    }
}
