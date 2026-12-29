use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio_rustls::TlsConnector;

use crate::hy2::Hy2Front;
use crate::socks::Target;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

pub(crate) async fn front_addresses(server: &str) -> io::Result<Vec<SocketAddr>> {
    crate::dns::resolve(crate::dns::Purpose::Front, &server.parse()?).await
}

fn read_limited(path: &Path, limit: u64) -> io::Result<String> {
    let mut contents = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(invalid("input file too large"));
    }
    Ok(contents)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    Front,
    FixedExit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireConfig {
    listen: SocketAddr,
    #[serde(default)]
    flow_capacity: crate::capacity::CapacityConfig,
    mode: Mode,
    front: FrontConfig,
    landing: Option<LandingConfig>,
    connect_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrontConfig {
    #[serde(default)]
    protocol: FrontProtocol,
    server: String,
    server_name: String,
    password: String,
    ca_file: Option<PathBuf>,
    salamander: Option<String>,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum FrontProtocol {
    #[default]
    Hysteria2,
    Trojan,
    Anytls,
}

#[cfg(test)]
pub(crate) fn build_front(
    protocol: &str,
    server: String,
    sni: String,
    password: String,
    salamander: Option<String>,
    pem: Option<String>,
) -> io::Result<Front> {
    let protocol = match protocol {
        "hysteria2" => FrontProtocol::Hysteria2,
        "trojan" => FrontProtocol::Trojan,
        "anytls" => FrontProtocol::Anytls,
        _ => return Err(invalid("unsupported front protocol")),
    };
    make_front(protocol, server, sni, password, salamander, pem)
}

fn make_front(
    protocol: FrontProtocol,
    server: String,
    name: String,
    password: String,
    salamander: Option<String>,
    pem: Option<String>,
) -> io::Result<Front> {
    let _: Target = server.parse()?;
    if password.is_empty() || salamander.as_deref() == Some("") {
        return Err(invalid("empty front credential"));
    }
    if !matches!(protocol, FrontProtocol::Hysteria2) && salamander.is_some() {
        return Err(invalid("salamander requires hysteria2"));
    }
    match protocol {
        FrontProtocol::Hysteria2 => Ok(Front::Hysteria2(Hy2Front::new(
            server, name, password, salamander, pem,
        )?)),
        FrontProtocol::Trojan => Ok(Front::Trojan(crate::trojan::TrojanFront::new(
            server,
            name,
            password,
            pem,
            crate::trojan::CertificatePolicy::Strict,
        )?)),
        FrontProtocol::Anytls => Ok(Front::Anytls(crate::anytls::AnyTlsFront::new(
            server, name, password, pem, Default::default(),
        )?)),
    }
}

pub(crate) enum Front {
    #[cfg(world_clients)]
    Client(crate::clients::Front),
    Forward(crate::dns::provider_hosts::Endpoint, Arc<Landing>),
    WireGuard(crate::wireguard::Front),
    Snell(crate::snell::Front),
    Ssr(crate::ssr::Front),
    Tuic(crate::tuic::Front),
    Proxy(crate::proxy::Front),
    Vless(crate::vless::VlessFront),
    Hysteria2(Hy2Front),
    Trojan(crate::trojan::TrojanFront),
    Anytls(crate::anytls::AnyTlsFront),
}

impl Front {
    pub(crate) fn endpoint_mut(&mut self) -> &mut crate::dns::provider_hosts::Endpoint {
        match self {
            Self::Proxy(f) => &mut f.peer,
            #[cfg(world_clients)]
            Self::Client(f) => &mut f.peer,
            Self::WireGuard(f) => &mut f.peer,
            Self::Snell(f) => &mut f.peer,
            Self::Ssr(f) => &mut f.peer,
            Self::Tuic(f) => &mut f.peer,
            Self::Forward(peer, _) => peer,
            Self::Vless(f) => &mut f.peer,
            Self::Hysteria2(f) => &mut f.server,
            Self::Trojan(f) => &mut f.peer,
            Self::Anytls(f) => &mut f.peer,
        }
    }
    pub async fn open(&self, target: &Target) -> io::Result<crate::BoxStream> {
        match self {
            Self::Proxy(f) => f.open(target, false).await,
            #[cfg(world_clients)]
            Self::Client(f) => f.open(target, false).await,
            Self::WireGuard(f) => f.open(target).await,
            Self::Snell(f) => f.open(target).await,
            Self::Ssr(f) => f.open(target).await,
            Self::Tuic(f) => f.open(target).await,
            Self::Forward(endpoint, server) => {
                let mut stream = crate::front_dial::tcp(endpoint.resolve().await?).await?;
                let auth = server
                    .credentials
                    .as_ref()
                    .map(|(u, p)| (u.as_str(), p.as_str()));
                match &server.protocol {
                    LandingProtocol::Socks5 => {
                        crate::socks::connect_with_greeting(
                            &mut stream,
                            target,
                            auth,
                            crate::socks::MethodGreeting::Fresh,
                        )
                        .await?;
                        Ok(Box::new(stream))
                    }
                    protocol => {
                        let tls = if let LandingProtocol::Https(t, n) = protocol {
                            Some((t, n.clone()))
                        } else {
                            None
                        };
                        crate::http_landing::connect(Box::new(stream), target, auth, tls).await
                    }
                }
            }
            Self::Vless(front) => front.open(target, false).await,
            Self::Hysteria2(front) => front.open(&target.to_string()).await,
            Self::Trojan(front) => front.open(target).await,
            Self::Anytls(front) => front.open(target).await,
        }
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    #[default]
    Socks5,
    Http,
    Https,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LandingConfig {
    #[serde(default)]
    protocol: Protocol,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    server_name: Option<String>,
    ca_file: Option<PathBuf>,
}

pub(crate) enum LandingProtocol {
    Socks5,
    Http,
    Https(TlsConnector, ServerName<'static>),
}

pub(crate) struct Landing {
    pub address: Target,
    pub protocol: LandingProtocol,
    pub credentials: Option<(String, String)>,
}

pub(crate) struct Config {
    pub listen: SocketAddr,
    pub flow_capacity: crate::capacity::CapacityConfig,
    pub timeout: Duration,
    pub front: Front,
    pub landing: Option<Landing>,
}

pub(crate) fn build_landing(
    host: String,
    port: u16,
    protocol: &str,
    credentials: Option<(String, String)>,
    sni: Option<String>,
    pem: Option<String>,
) -> io::Result<Landing> {
    let protocol = match protocol {
        "socks5" => Protocol::Socks5,
        "http" => Protocol::Http,
        "https" => Protocol::Https,
        _ => return Err(invalid("unsupported landing protocol")),
    };
    let (username, password) = credentials.unzip();
    LandingConfig {
        protocol,
        host,
        port,
        username,
        password,
        server_name: sni,
        ca_file: None,
    }
    .build(pem)
}

impl LandingConfig {
    fn validate(mut self, directory: &Path) -> io::Result<Landing> {
        let pem = self
            .ca_file
            .take()
            .map(|path| read_limited(&directory.join(path), 1024 * 1024))
            .transpose()?;
        self.build(pem)
    }

    fn build(self, pem: Option<String>) -> io::Result<Landing> {
        let address = Target::new(&self.host, self.port)?;
        let credentials = match (self.username, self.password) {
            (None, None) => None,
            (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
                if self.protocol == Protocol::Socks5 && (user.len() > 255 || pass.len() > 255) {
                    return Err(invalid("SOCKS5 credential exceeds protocol limit"));
                }
                if self.protocol != Protocol::Socks5 {
                    crate::http_landing::validate_credentials(&user, &pass)?;
                }
                Some((user, pass))
            }
            _ => return Err(invalid("landing requires both username and password")),
        };
        if self.protocol != Protocol::Https && (self.server_name.is_some() || pem.is_some()) {
            return Err(invalid("landing TLS settings require https"));
        }
        let protocol = match self.protocol {
            Protocol::Socks5 => LandingProtocol::Socks5,
            Protocol::Http => LandingProtocol::Http,
            Protocol::Https => {
                let name = self
                    .server_name
                    .unwrap_or(self.host.trim_matches(['[', ']']).to_owned());
                let name = ServerName::try_from(name)
                    .map_err(|_| invalid("invalid landing server_name"))?;
                let config = crate::tls::client_config(pem.as_deref())?;
                LandingProtocol::Https(TlsConnector::from(Arc::new(config)), name)
            }
        };
        Ok(Landing {
            address,
            protocol,
            credentials,
        })
    }
}

impl WireConfig {
    fn build(self, directory: &Path) -> io::Result<Config> {
        if !self.listen.ip().is_loopback() {
            return Err(invalid("explicit proxy must listen on loopback"));
        }
        let landing = match (self.mode, self.landing) {
            (Mode::FixedExit, Some(landing)) => Some(landing.validate(directory)?),
            (Mode::Front, None) => None,
            _ => return Err(invalid("mode and landing disagree")),
        };
        let timeout_ms = self.connect_timeout_ms.unwrap_or(12_000);
        if !(100..=60_000).contains(&timeout_ms) {
            return Err(invalid("invalid connect_timeout_ms"));
        }
        let front = self.front;
        let pem = front
            .ca_file
            .map(|path| read_limited(&directory.join(path), 1024 * 1024))
            .transpose()?;
        let mut front = make_front(
            front.protocol,
            front.server,
            front.server_name,
            front.password,
            front.salamander,
            pem,
        )?;
        front.endpoint_mut().authorize_configured_literal();
        Ok(Config {
            listen: self.listen,
            flow_capacity: self.flow_capacity,
            timeout: Duration::from_millis(timeout_ms),
            front,
            landing,
        })
    }
}

pub(crate) enum Boot {
    Static(Box<Config>),
    Managed(Box<crate::runtime::Settings>),
}

pub(crate) fn load(path: &Path) -> io::Result<Boot> {
    let raw = read_limited(path, 64 * 1024)?;
    // serde's default type errors can quote the offending value, including a credential.
    let redact = |e: serde_json::Error| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid configuration at line {}, column {}",
                e.line(),
                e.column()
            ),
        )
    };
    let shape: serde_json::Value = serde_json::from_str(&raw).map_err(redact)?;
    if shape.get("profiles").is_some() {
        let cfg: crate::runtime::Settings = serde_json::from_str(&raw).map_err(redact)?;
        cfg.validate()?;
        return Ok(Boot::Managed(Box::new(cfg)));
    }
    let cfg: WireConfig = serde_json::from_str(&raw).map_err(redact)?;
    cfg.build(path.parent().unwrap_or_else(|| Path::new(".")))
        .map(Box::new)
        .map(Boot::Static)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn route(mode: &str) -> Value {
        json!({"mode":mode, "listen":"127.0.0.1:0",
               "front":{"server":"127.0.0.1:4443","server_name":"localhost","password":"fixture"}})
    }

    fn refused(value: Value) -> bool {
        serde_json::from_value::<WireConfig>(value)
            .map_or(true, |cfg| cfg.build(Path::new(".")).is_err())
    }

    #[test]
    fn fixed_exit_cannot_become_single_front_by_omission() {
        assert!(refused(route("fixed-exit")));
        let mut swapped = route("front");
        swapped["landing"] = json!({"host":"example.test","port":1080});
        assert!(refused(swapped));
    }

    #[tokio::test]
    async fn front_bootstrap_rejects_reserved_addresses_before_connecting() {
        for reserved in [
            "198.18.0.1:443",
            "[fdfe:dcba:9876::1]:443",
            "[::ffff:198.19.255.1]:443",
        ] {
            assert_eq!(
                front_addresses(reserved).await.unwrap_err().kind(),
                ErrorKind::NotFound
            );
        }
        for valid in ["192.0.2.1:443", "[2001:db8::1]:443"] {
            assert_eq!(
                front_addresses(valid).await.unwrap(),
                [valid.parse::<SocketAddr>().unwrap()]
            );
        }
    }

    #[test]
    fn rejects_partial_credentials_tls_downgrade_and_public_ingress() {
        let mut cfg = route("fixed-exit");
        cfg["landing"] = json!({"host":"example.test","port":1080,"username":"fixture"});
        assert!(refused(cfg.clone()));
        cfg["landing"] = json!({"protocol":"http","host":"example.test","port":8080,"server_name":"protected.test"});
        assert!(refused(cfg));
        let mut public = route("front");
        public["listen"] = json!("0.0.0.0:1080");
        assert!(refused(public));
    }
}
