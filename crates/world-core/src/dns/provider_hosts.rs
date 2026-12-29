//! An HTTP provider may supply exact host overrides for its own proxy servers.
//! Keep these on each front's dial endpoint, outside the client and direct DNS tables.
use super::{Policy, Purpose, policy::safe_policy_destination};
use crate::socks::Target;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid proxy provider server host",
    )
}

fn normalize(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn public_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    safe_policy_destination(ip)
        && match ip {
            IpAddr::V4(v4) => {
                !v4.is_documentation() && !matches!(v4.octets(), [192, 0, 0, _] | [192, 88, 99, _])
            }
            IpAddr::V6(v6) => !matches!(
                v6.segments(),
                [0x2001, 0xdb8, ..]
                    | [0x2001, 2, ..]
                    | [0x2002, ..]
                    | [0x3fff, 0x0000..=0x0fff, ..]
            ),
        }
}

pub(crate) fn check_public_peers(ips: &[IpAddr]) -> io::Result<()> {
    if ips.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    if !ips.iter().all(|&ip| public_address(ip)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    if super::policy::overlaps_local_link(ips)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub(crate) enum Binding {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

pub(crate) struct Hosts<'a>(BTreeMap<String, Option<&'a Value>>);

impl<'a> Hosts<'a> {
    pub fn new(raw: &'a Value) -> io::Result<Self> {
        let raw = raw.as_object().ok_or_else(invalid)?;
        let mut entries = BTreeMap::new();
        for (key, value) in raw {
            // Unrelated entries and wildcard rules never become part of a route.
            if Target::new(key, 1)
                .ok()
                .is_some_and(|t| t.domain().is_some())
            {
                entries
                    .entry(normalize(key))
                    .and_modify(|v| *v = None)
                    .or_insert(Some(value));
            }
        }
        Ok(Self(entries))
    }

    pub fn binding(
        &self,
        server: &str,
        local: Option<&Policy>,
        system: &BTreeMap<String, Vec<IpAddr>>,
    ) -> io::Result<Option<Binding>> {
        if server.parse::<IpAddr>().is_ok() || local.is_some_and(|p| !p.use_hosts) {
            return Ok(None);
        }
        let mut name = normalize(server);
        for depth in 0..=16 {
            if local.is_some_and(|p| p.has_exact_host(&name)) || system.contains_key(&name) {
                return Ok((depth != 0).then_some(Binding::Alias(name)));
            }
            let Some(entry) = self.0.get(&name) else {
                if depth != 0
                    && (!name.contains('.')
                        || name.ends_with(".localhost")
                        || name.ends_with(".local")
                        || name == "home.arpa"
                        || name.ends_with(".home.arpa"))
                {
                    return Err(invalid());
                }
                return Ok((depth != 0).then_some(Binding::Alias(name)));
            };
            let value = entry.ok_or_else(invalid)?;
            let mut ips = if let Some(s) = value.as_str() {
                let target = Target::new(s, 1).map_err(|_| invalid())?;
                if let Some(ip) = target.ip() {
                    vec![ip.to_canonical()]
                } else {
                    name = normalize(target.domain().ok_or_else(invalid)?);
                    continue;
                }
            } else {
                let items = value
                    .as_array()
                    .filter(|a| !a.is_empty() && a.len() <= 32)
                    .ok_or_else(invalid)?;
                let mut ips = Vec::new();
                for item in items {
                    let ip = item
                        .as_str()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .ok_or_else(invalid)?
                        .to_canonical();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
                ips
            };
            if ips.iter().any(|&ip| !public_address(ip)) {
                return Err(invalid());
            }
            if local.is_some_and(|p| !p.front_ipv6) {
                ips.retain(IpAddr::is_ipv4);
            }
            return Ok(Some(Binding::Addresses(ips)));
        }
        Err(invalid())
    }
}

pub(crate) fn validate_provider(doc: &Value) -> io::Result<()> {
    if doc["dns"]["use-hosts"] == false {
        return Ok(());
    }
    if let Some(raw) = doc.get("hosts") {
        let hosts = Hosts::new(raw)?;
        for node in doc["proxies"].as_array().into_iter().flatten() {
            if matches!(
                node["type"]
                    .as_str()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .as_deref(),
                Some(
                    "trojan"
                        | "hysteria2"
                        | "hy2"
                        | "hysteria-2"
                        | "vless"
                        | "anytls"
                        | "wireguard"
                        | "wg"
                        | "ssr"
                        | "shadowsocksr"
                        | "shadowsocks-r"
                        | "snell"
                        | "tuic"
                        | "ss"
                        | "shadowsocks"
                        | "vmess"
                        | "http"
                        | "https"
                        | "socks5"
                )
            ) {
                if let Some(name) = node["server"].as_str() {
                    hosts.binding(name, None, &BTreeMap::new())?;
                }
                for peer in node["peers"].as_array().into_iter().flatten() {
                    if let Some(name) = peer["server"].as_str() {
                        hosts.binding(name, None, &BTreeMap::new())?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) struct Endpoint {
    authority: String,
    pub binding: Option<Binding>,
    configured_private_peer: Option<SocketAddr>,
    #[cfg(world_clients)]
    pub(crate) via: Option<crate::Route>,
}

impl From<String> for Endpoint {
    fn from(authority: String) -> Self {
        Self {
            authority,
            binding: None,
            configured_private_peer: None,
            #[cfg(world_clients)]
            via: None,
        }
    }
}

impl Endpoint {
    // Called only for an administrator-configured front, never a provider entry.
    pub(crate) fn authorize_configured_literal(&mut self) {
        self.configured_private_peer = self.authority.parse::<Target>().ok().and_then(|target| {
            let ip = target
                .ip()
                .filter(|&ip| crate::private_peer::is_private_unicast(ip))?;
            Some(SocketAddr::new(ip, target.port()))
        });
    }

    pub async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        let Some(binding) = &self.binding else {
            if let Some(peer) = self.configured_private_peer {
                if peer.is_ipv6() && super::active().is_some_and(|policy| !policy.front_ipv6) {
                    return Err(io::ErrorKind::NotFound.into());
                }
                crate::private_peer::check(peer.ip())?;
                return Ok(vec![peer]);
            }
            return crate::config::front_addresses(&self.authority).await;
        };
        let port = self.authority.parse::<Target>()?.port();
        let peers = match binding {
            Binding::Addresses(ips) => ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
            Binding::Alias(alias) => {
                super::resolve(Purpose::Front, &Target::new(alias, port)?).await?
            }
        };
        let ips: Vec<_> = peers.iter().map(|p| p.ip().to_canonical()).collect();
        check_public_peers(&ips)?;
        Ok(peers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_private_peer_is_exact_and_dns_binding_does_not_inherit_it() {
        let mut endpoint = Endpoint::from("10.73.2.10:9401".to_owned());
        assert_eq!(
            endpoint.resolve().await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        endpoint.authorize_configured_literal();
        assert_eq!(
            endpoint.resolve().await.unwrap(),
            ["10.73.2.10:9401".parse().unwrap()]
        );
        endpoint.binding = Some(Binding::Addresses(vec!["10.73.2.11".parse().unwrap()]));
        assert_eq!(
            endpoint.resolve().await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        for host in [
            "127.0.0.1:9401",
            "[::1]:9401",
            "[fdfe:dcba:9876::2]:9401",
            "private.example:9401",
        ] {
            let mut endpoint = Endpoint::from(host.to_owned());
            endpoint.authorize_configured_literal();
            assert!(endpoint.configured_private_peer.is_none());
        }
    }
}
