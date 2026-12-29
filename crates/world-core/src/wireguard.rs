//! A WireGuard interface lives entirely inside this selected World front.
//! No device, host route or system resolver is installed by a subscription.
use crate::{
    BoxStream,
    dns::{self, provider_hosts::Endpoint},
    socks::Target,
};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tokio::sync::Mutex;
use xray_proxy::wireguard::{AllowedIp, KeyMaterial};
use xray_wireguard::{Config, PeerConfig, UdpSession};
mod extended;
mod legacy;
use extended::Engine as Client;

fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid WireGuard configuration",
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
    ip: Option<String>,
    ipv6: Option<String>,
    private_key: String,
    public_key: Option<String>,
    #[serde(alias = "preshared-key")]
    pre_shared_key: Option<String>,
    allowed_ips: Option<Vec<IpNet>>,
    persistent_keepalive: Option<u16>,
    reserved: Option<[u8; 3]>,
    mtu: Option<u16>,
    udp: Option<bool>,
    remote_dns_resolve: Option<bool>,
    dns: Option<Vec<IpAddr>>,
    ip_version: Option<String>,
    peers: Option<Vec<Peer>>,
    amnezia_wg_option: Option<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Peer {
    server: String,
    port: u16,
    public_key: String,
    #[serde(alias = "preshared-key")]
    pre_shared_key: Option<String>,
    allowed_ips: Option<Vec<IpNet>>,
    reserved: Option<[u8; 3]>,
}
pub struct Settings {
    endpoint: Target,
    pub(crate) additional: Vec<(Target, Option<crate::dns::provider_hosts::Binding>)>,
    config: Config,
    extension: Option<std::sync::Arc<extended::Options>>,
    pub udp: bool,
    dns: Vec<IpAddr>,
}
impl Settings {
    pub fn parse(v: &serde_json::Value) -> io::Result<Self> {
        let p: Options = serde_json::from_value(v.clone()).map_err(|_| bad())?;
        if p.ip_version.is_some_and(|v| v != "dual") {
            return Err(bad());
        }
        let mut addresses = Vec::new();
        for (expected_v4, field) in [(true, p.ip), (false, p.ipv6)] {
            let Some(text) = field else { continue };
            let ip: IpAddr = if text.contains('/') {
                text.parse::<IpNet>().map_err(|_| bad())?.addr()
            } else {
                text.parse().map_err(|_| bad())?
            };
            if ip.is_ipv4() != expected_v4 || ip.is_loopback() {
                return Err(bad());
            }
            addresses.push(ip);
        }
        let endpoint = Target::new(&p.server, p.port)?;
        let entries = match p.peers {
            None => vec![Peer {
                server: p.server,
                port: p.port,
                public_key: p.public_key.ok_or_else(bad)?,
                pre_shared_key: p.pre_shared_key,
                allowed_ips: p.allowed_ips,
                reserved: p.reserved,
            }],
            Some(list)
                if (1..=8).contains(&list.len())
                    && p.public_key.is_none()
                    && p.pre_shared_key.is_none()
                    && p.allowed_ips.is_none()
                    && p.reserved.is_none() =>
            {
                list
            }
            _ => return Err(bad()),
        };
        let key = |text: &str| KeyMaterial::parse(text).map_err(|_| bad());
        let mut peers = Vec::new();
        let mut additional = Vec::new();
        let multiple = entries.len() > 1;
        let mut networks = std::collections::BTreeSet::new();
        let mut reserved = Vec::new();
        for entry in entries {
            reserved.push(entry.reserved.unwrap_or_default());
            let target = Target::new(&entry.server, entry.port)?;
            let prefixes = match entry.allowed_ips {
                Some(prefixes) => prefixes
                    .into_iter()
                    .map(|n| {
                        if !networks.insert(n.trunc()) {
                            return Err(bad());
                        }
                        AllowedIp::new(n.network(), n.prefix_len()).map_err(|_| bad())
                    })
                    .collect::<io::Result<Vec<_>>>()?,
                None if !multiple => addresses
                    .iter()
                    .map(|&ip| AllowedIp::new(ip, 0).map_err(|_| bad()))
                    .collect::<io::Result<Vec<_>>>()?,
                None => return Err(bad()),
            };
            peers.push(PeerConfig {
                public_key: key(&entry.public_key)?,
                preshared_key: entry.pre_shared_key.as_deref().map(key).transpose()?,
                // Replaced by the World-resolved endpoint before Client::start.
                endpoint: SocketAddr::new(
                    target.ip().unwrap_or(IpAddr::from([192, 0, 2, 1])),
                    entry.port,
                ),
                allowed_ips: prefixes,
                keepalive: p.persistent_keepalive.unwrap_or(0),
            });
            if peers.len() == 1 {
                if target != endpoint {
                    return Err(bad());
                }
            } else {
                additional.push((target, None))
            }
        }
        let config = Config {
            secret_key: key(&p.private_key)?,
            addresses,
            mtu: p.mtu.unwrap_or(1408),
            peers,
        };
        config.validate().map_err(|_| bad())?;
        let extension = extended::parse(p.amnezia_wg_option, reserved, config.mtu)?;
        let dns = if p.remote_dns_resolve.unwrap_or(false) {
            let ns = p.dns.ok_or_else(bad)?;
            if ns.is_empty() || ns.len() > 4 || ns.iter().any(|&ip| !allowed(&config, ip)) {
                return Err(bad());
            }
            ns
        } else {
            vec![]
        };
        Ok(Self {
            endpoint,
            additional,
            extension,
            config,
            udp: p.udp.unwrap_or(true),
            dns,
        })
    }
    pub fn build(&self, local: bool) -> io::Result<Front> {
        let additional = self
            .additional
            .iter()
            .map(|(t, binding)| {
                let mut endpoint = Endpoint::from(t.to_string());
                endpoint.binding = binding.clone();
                if local {
                    endpoint.authorize_configured_literal()
                }
                endpoint
            })
            .collect();
        Ok(Front {
            peer: self.endpoint.to_string().into(),
            additional,
            config: self.config.clone(),
            extension: self.extension.clone(),
            dns: self.dns.clone(),
            current: Mutex::new(None),
        })
    }
}

fn allowed(config: &Config, ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && config.addresses.iter().any(|v| v.is_ipv4() == ip.is_ipv4())
        && config
            .peers
            .iter()
            .any(|p| p.allowed_ips.iter().any(|net| net.contains(ip)))
}
pub struct Front {
    pub peer: Endpoint,
    additional: Vec<Endpoint>,
    config: Config,
    extension: Option<std::sync::Arc<extended::Options>>,
    dns: Vec<IpAddr>,
    current: Mutex<Option<(Vec<SocketAddr>, Client)>>,
}
impl Front {
    async fn client(&self) -> io::Result<Client> {
        let mut resolved = Vec::new();
        for endpoint in std::iter::once(&self.peer).chain(&self.additional) {
            resolved.push(endpoint.resolve().await?);
        }
        let mut slot = self.current.lock().await;
        if let Some((addrs, c)) = slot.as_ref()
            && c.is_live()
            && addrs.iter().zip(&resolved).all(|(a, set)| set.contains(a))
        {
            return Ok(c.clone());
        }
        let mut config = self.config.clone();
        let mut endpoints = Vec::new();
        for (peer, choices) in config.peers.iter_mut().zip(resolved) {
            peer.endpoint = *choices.first().ok_or_else(bad)?;
            endpoints.push(peer.endpoint);
        }
        let client = Client::start(config, self.extension.as_deref(), &self.peer).await?;
        *slot = Some((endpoints, client.clone()));
        Ok(client)
    }
    async fn target(&self, client: &Client, t: &Target) -> io::Result<SocketAddr> {
        if let Some(ip) = t.ip() {
            return allowed(&self.config, ip)
                .then_some(SocketAddr::new(ip, t.port()))
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into());
        }
        if self.dns.is_empty() {
            return dns::resolve(dns::Purpose::Client, t)
                .await?
                .into_iter()
                .find(|addr| allowed(&self.config, addr.ip()))
                .ok_or_else(|| io::ErrorKind::NotFound.into());
        }
        // Explicit tunnel DNS never falls back to a host lookup.
        for &ns in &self.dns {
            for local in &self.config.addresses {
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    self.query(client, ns, t.domain().ok_or_else(bad)?, local.is_ipv4()),
                )
                .await;
                if let Ok(Ok(ip)) = result {
                    return Ok(SocketAddr::new(ip, t.port()));
                }
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }
    async fn query(
        &self,
        client: &Client,
        ns: IpAddr,
        domain: &str,
        v4: bool,
    ) -> io::Result<IpAddr> {
        use hickory_proto::{
            op::{Message, MessageType, Query},
            rr::{Name, RData, RecordType},
        };
        let mut request = Message::new();
        // Queries decoded from the wire are absolute, even when the SOCKS target had no trailing dot.
        let mut name = Name::from_ascii(domain).map_err(|_| bad())?;
        name.set_fqdn(true);
        let q = Query::query(name, if v4 { RecordType::A } else { RecordType::AAAA });
        request
            .set_id(rand::random())
            .set_recursion_desired(true)
            .add_query(q);
        let flow = client
            .open_udp(SocketAddr::new(ns, 53))
            .await
            .map_err(io::Error::other)?;
        flow.send(&request.to_vec().map_err(|_| bad())?)
            .await
            .map_err(io::Error::other)?;
        let raw = flow.recv().await.map_err(io::Error::other)?;
        let response = Message::from_vec(&raw).map_err(|_| bad())?;
        if response.id() != request.id()
            || response.message_type() != MessageType::Response
            || response.truncated()
            || response.queries() != request.queries()
            || response.response_code() != hickory_proto::op::ResponseCode::NoError
        {
            return Err(bad());
        }
        let mut name = request.queries()[0].name();
        for _ in 0..8 {
            let mut next = None;
            for rr in response.answers().iter().filter(|r| r.name() == name) {
                let ip = match rr.data() {
                    RData::A(a) if v4 => IpAddr::V4(a.0),
                    RData::AAAA(a) if !v4 => IpAddr::V6(a.0),
                    RData::CNAME(c) => {
                        next = Some(&c.0);
                        continue;
                    }
                    _ => continue,
                };
                if allowed(&self.config, ip) {
                    return Ok(ip);
                }
            }
            name = next.ok_or_else(bad)?;
        }
        Err(bad())
    }
    pub async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        let client = self.client().await?;
        let addr = self.target(&client, target).await?;
        Ok(Box::new(
            client.connect(addr).await.map_err(io::Error::other)?,
        ))
    }
    pub async fn datagrams(&self, target: &Target) -> io::Result<Datagrams> {
        let client = self.client().await?;
        let addr = self.target(&client, target).await?;
        Ok(Datagrams(
            client.open_udp(addr).await.map_err(io::Error::other)?,
        ))
    }
}
pub struct Datagrams(UdpSession);
impl Datagrams {
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet).await.map_err(io::Error::other)
    }
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        self.0
            .recv()
            .await
            .map(|b| b.to_vec())
            .map_err(io::Error::other)
    }
}
