use std::{
    io,
    sync::{Arc, OnceLock},
};

use serde_json::Value;

use super::invalid;
use crate::config::{Front, Landing, build_landing};
use crate::socks::Target;
use crate::trojan::CertificatePolicy;

pub(super) enum Node {
    Local(super::Route),
    Front(FrontNode),
    Landing {
        via: String,
        landing: Arc<Landing>,
        #[cfg(world_clients)]
        nested: Option<Box<FrontNode>>,
        udp: bool,
    },
    Unsupported(&'static str),
}

// Large subscriptions can list thousands of unused nodes. Allocate their TLS
// verifier/session state only when a selection actually resolves to that node.
pub(super) struct FrontNode {
    pub(super) udp: bool,
    pub(super) via: Option<String>,
    #[cfg(world_clients)]
    routed: std::sync::Mutex<std::sync::Weak<Front>>,
    pub(super) binding: Option<crate::dns::provider_hosts::Binding>,
    pub(super) local_config: bool,
    options: FrontOptions,
    transport: OnceLock<Arc<Front>>,
}

enum FrontOptions {
    #[cfg(world_clients)]
    Client(crate::clients::Settings),
    Forward(Arc<Landing>),
    WireGuard(crate::wireguard::Settings),
    Snell(crate::snell::Settings),
    Ssr(crate::ssr::Settings),
    Tuic(crate::tuic::Settings),
    Proxy(crate::proxy::Settings),
    Vless(crate::vless::Settings),
    Hysteria2 {
        peer: TlsPeer,
        certificate: CertificatePolicy,
        obfs: Option<String>,
        options: crate::hy2::Options,
    },
    Trojan {
        peer: TlsPeer,
        certificate: CertificatePolicy,
        carrier: crate::carrier::Carrier,
        alpn: Vec<Vec<u8>>,
    },
    AnyTls(TlsPeer, crate::anytls::Options),
}

struct TlsPeer {
    authority: String,
    server_name: String,
    password: String,
    ca: Option<String>,
}

impl FrontNode {
    pub(super) fn extra_endpoints(
        &mut self,
    ) -> &mut [(Target, Option<crate::dns::provider_hosts::Binding>)] {
        match &mut self.options {
            FrontOptions::WireGuard(p) => &mut p.additional,
            _ => &mut [],
        }
    }
    #[cfg(world_clients)]
    pub(super) fn through(&self, route: super::Route) -> io::Result<super::Route> {
        let super::Route::Proxy { udp: prior_udp, .. } = &route else {
            return Err(invalid("dialer-proxy requires a selected proxy"));
        };
        if !*prior_udp
            && (matches!(
                self.options,
                FrontOptions::Tuic(_) | FrontOptions::Hysteria2 { .. } | FrontOptions::WireGuard(_)
            ) || matches!(&self.options,FrontOptions::Client(s) if s.needs_datagrams))
        {
            return Err(invalid(
                "selected predecessor cannot carry this node's UDP transport",
            ));
        }
        let stream_udp = match &self.options {
            FrontOptions::Client(spec) => spec.udp_in_stream,
            FrontOptions::Snell(_)
            | FrontOptions::Vless(_)
            | FrontOptions::AnyTls(..)
            | FrontOptions::Trojan { .. } => true,
            FrontOptions::Proxy(p) => p.udp_in_stream(),
            FrontOptions::Ssr(_)
            | FrontOptions::WireGuard(_)
            | FrontOptions::Tuic(_)
            | FrontOptions::Hysteria2 { .. } => false,
            _ => return Err(invalid("missing chained transport")),
        };
        let udp = self.udp && (*prior_udp || stream_udp);
        let mut cached = self
            .routed
            .lock()
            .map_err(|_| invalid("client cache unavailable"))?;
        if let Some(front) = cached.upgrade() {
            let prior = match front.as_ref() {
                Front::Client(f) => f.peer.via.as_ref(),
                Front::Snell(f) => f.peer.via.as_ref(),
                Front::Vless(f) => f.peer.via.as_ref(),
                Front::Trojan(f) => f.peer.via.as_ref(),
                Front::Anytls(f) => f.peer.via.as_ref(),
                Front::Proxy(f) => f.peer.via.as_ref(),
                Front::Ssr(f) => f.peer.via.as_ref(),
                Front::WireGuard(f) => f.peer.via.as_ref(),
                Front::Tuic(f) => f.peer.via.as_ref(),
                Front::Hysteria2(f) => f.server.via.as_ref(),
                _ => None,
            };
            if prior.is_some_and(|prev| prev.same(&route)) {
                return Ok(super::Route::Proxy {
                    front,
                    landing: None,
                    udp,
                });
            }
        }
        let mut transport = self.build_transport()?;
        transport.endpoint_mut().via = Some(route);
        let front = Arc::new(transport);
        *cached = Arc::downgrade(&front);
        Ok(super::Route::Proxy {
            front,
            landing: None,
            udp,
        })
    }
    pub fn transport(&self) -> io::Result<Arc<Front>> {
        if self.via.is_some() {
            return Err(invalid("unresolved dialer-proxy"));
        }
        if let Some(front) = self.transport.get() {
            return Ok(front.clone());
        }
        let built = self.build_transport()?;
        Ok(self.transport.get_or_init(|| Arc::new(built)).clone())
    }
    fn build_transport(&self) -> io::Result<Front> {
        let mut front = match &self.options {
            #[cfg(world_clients)]
            FrontOptions::Client(spec) => Front::Client(spec.build()),
            FrontOptions::Forward(v) => Front::Forward(v.address.to_string().into(), v.clone()),
            FrontOptions::WireGuard(p) => Front::WireGuard(p.build(self.local_config)?),
            FrontOptions::Snell(p) => Front::Snell(p.build()?),
            FrontOptions::Ssr(p) => Front::Ssr(p.build()?),
            FrontOptions::Tuic(p) => Front::Tuic(p.build(self.via.is_some())?),
            FrontOptions::Proxy(p) => Front::Proxy(p.build()?),
            FrontOptions::Hysteria2 {
                peer,
                certificate,
                obfs,
                options,
            } => Front::Hysteria2(crate::hy2::Hy2Front::configured(
                peer.authority.clone(),
                peer.server_name.clone(),
                peer.password.clone(),
                obfs.clone(),
                peer.ca.clone(),
                *certificate,
                options.clone(),
            )?),
            FrontOptions::Trojan {
                peer,
                certificate,
                carrier,
                alpn,
            } => Front::Trojan(crate::trojan::TrojanFront::configured(
                peer.authority.clone(),
                peer.server_name.clone(),
                peer.password.clone(),
                peer.ca.clone(),
                *certificate,
                carrier.clone(),
                alpn.clone(),
            )?),
            FrontOptions::AnyTls(peer, options) => Front::Anytls(crate::anytls::AnyTlsFront::new(
                peer.authority.clone(),
                peer.server_name.clone(),
                peer.password.clone(),
                peer.ca.clone(),
                options.clone(),
            )?),
            FrontOptions::Vless(spec) => Front::Vless(spec.build()?),
        };
        let endpoint = front.endpoint_mut();
        endpoint.binding = self.binding.clone();
        if self.local_config {
            endpoint.authorize_configured_literal();
        }
        Ok(front)
    }
}

fn optional_text(entry: &Value, field: &str) -> io::Result<Option<String>> {
    entry
        .get(field)
        .map(|v| {
            v.as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| invalid("invalid node option"))
        })
        .transpose()
}
fn flag(entry: &Value, field: &str) -> io::Result<Option<bool>> {
    entry
        .get(field)
        .map(|v| v.as_bool().ok_or_else(|| invalid("invalid flag on node")))
        .transpose()
}

impl Node {
    pub(super) fn via(&self) -> Option<&str> {
        match self {
            Self::Landing { via, .. } => Some(via),
            Self::Front(n) => n.via.as_deref(),
            _ => None,
        }
    }

    fn front(options: FrontOptions, udp: bool) -> Self {
        Self::Front(FrontNode {
            udp,
            binding: None,
            local_config: false,
            via: None,
            #[cfg(world_clients)]
            routed: Default::default(),
            options,
            transport: OnceLock::new(),
        })
    }

    pub(super) fn configured(entry: &Value, _local: bool) -> io::Result<Self> {
        // TUIC can separate TLS identity from its dial address. Rewrite the
        // destination before either transport sees it so endpoint policy is
        // applied to the actual peer. Never let a client override it later.
        let mut pinned;
        let entry = if entry["type"] == "tuic" && entry.get("ip").is_some() {
            let ip = optional_text(entry, "ip")?
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .ok_or_else(|| invalid("invalid TUIC peer IP"))?;
            let host = entry["server"]
                .as_str()
                .ok_or_else(|| invalid("missing TUIC server"))?;
            Target::new(host, 1)?;
            pinned = entry.clone();
            pinned.as_object_mut().unwrap().remove("ip");
            pinned["server"] = Value::String(ip.to_canonical().to_string());
            if entry.get("sni").is_none() && entry.get("servername").is_none() {
                pinned["sni"] = Value::String(host.trim_matches(['[', ']']).to_owned());
            }
            &pinned
        } else {
            entry
        };
        #[cfg(world_clients)]
        if let Some(via) = optional_text(entry, "dialer-proxy")? {
            let mut plain = entry.clone();
            plain.as_object_mut().unwrap().remove("dialer-proxy");
            if plain["type"] == "wireguard" && plain.get("mtu").is_none() {
                plain["mtu"] = 1280.into();
            }
            // Preserve World-specific TLS, framing and Snell/Restls
            // first-packet behavior over a preceding transport too.
            if matches!(
                plain["type"].as_str(),
                Some(
                    "snell"
                        | "ss"
                        | "vmess"
                        | "trojan"
                        | "anytls"
                        | "vless"
                        | "ssr"
                        | "wireguard"
                        | "tuic"
                        | "hysteria2"
                        | "hy2"
                )
            ) && plain.get("reality-opts").is_none()
                && let Ok(Self::Front(mut f)) = Self::parse(&plain)
            {
                f.via = Some(via);
                return Ok(Self::Front(f));
            }
            let chain = crate::clients::Settings::parse(&plain, _local).map(|spec| {
                let udp = spec.udp;
                let Self::Front(mut front) = Self::front(FrontOptions::Client(spec), udp) else {
                    unreachable!()
                };
                front.via = Some(via);
                front.local_config = _local;
                front
            });
            // A two-hop SOCKS/HTTP landing retains its native handshake, CA
            // policy and standby pool. For deeper chains use its typed dialer.
            if let Ok(mut exit @ Self::Landing { .. }) = Self::parse(entry) {
                if let Self::Landing { nested, .. } = &mut exit {
                    *nested = chain.map(Box::new);
                }
                return Ok(exit);
            }
            return Ok(chain
                .map(Self::Front)
                .unwrap_or(Self::Unsupported("unsupported_fixed_exit")));
        }
        let primary = Self::parse(entry);
        #[cfg(world_clients)]
        if matches!(primary, Ok(Self::Unsupported(_)))
            && let Some(spec) = crate::clients::Settings::parse(entry, _local)
        {
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::Client(spec), udp));
        }
        primary
    }
    pub(super) fn parse(entry: &Value) -> io::Result<Self> {
        // All transport/security options must either be applied or leave this
        // node unusable. Mixed subscriptions can retain other protocol names.
        let protocol = entry["type"]
            .as_str()
            .ok_or_else(|| invalid("invalid node type"))?;
        if matches!(protocol, "direct" | "reject" | "dns" | "rematch") {
            use super::Route;
            if !entry.as_object().is_some_and(|m| {
                m.keys().all(|k| {
                    matches!(k.as_str(), "name" | "type")
                        || (protocol == "rematch"
                            && matches!(k.as_str(), "target-rematch-name" | "target-sub-rule"))
                })
            }) {
                return Ok(Self::Unsupported("unsupported_local_options"));
            }
            return Ok(Self::Local(match protocol {
                "direct" => Route::Direct,
                "reject" => Route::Reject,
                "dns" => Route::Dns,
                _ => {
                    let label = optional_text(entry, "target-rematch-name")?;
                    let table = optional_text(entry, "target-sub-rule")?;
                    if label.is_none() && table.is_none() {
                        return Err(invalid("empty rematch target"));
                    }
                    Route::Rematch { label, table }
                }
            }));
        }
        if protocol == "wireguard" {
            let Ok(spec) = crate::wireguard::Settings::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_wireguard_options"));
            };
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::WireGuard(spec), udp));
        }
        if protocol == "snell" {
            let Ok(spec) = crate::snell::Settings::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_snell_options"));
            };
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::Snell(spec), udp));
        }
        if protocol == "ssr" {
            let Ok(spec) = crate::ssr::Settings::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_ssr_options"));
            };
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::Ssr(spec), udp));
        }
        if protocol == "tuic" {
            let Ok(spec) = crate::tuic::Settings::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_transport_options"));
            };
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::Tuic(spec), udp));
        }
        if matches!(protocol, "ss" | "vmess") {
            let Ok(spec) = crate::proxy::Settings::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_transport_options"));
            };
            let udp = spec.udp;
            return Ok(Self::front(FrontOptions::Proxy(spec), udp));
        }
        if protocol == "vless" {
            return Ok(match crate::vless::Settings::parse(entry) {
                Ok(spec) => {
                    let udp = spec.udp;
                    Self::front(FrontOptions::Vless(spec), udp)
                }
                Err(_) if entry["skip-cert-verify"] == true => Self::Unsupported("tls_skip_verify"),
                Err(_) if entry.get("reality-opts").is_some() => {
                    Self::Unsupported("vless_reality_options")
                }
                Err(_) if entry["flow"].as_str().is_some_and(|flow| !flow.is_empty()) => {
                    Self::Unsupported("vless_flow_options")
                }
                Err(_) if entry.get("client-fingerprint").is_some() => {
                    Self::Unsupported("tls_client_fingerprint")
                }
                Err(_) => Self::Unsupported("unsupported_vless_options"),
            });
        }
        let common = [
            "type",
            "name",
            "server",
            "port",
            "udp",
            "sni",
            "servername",
            "ca-str",
            "skip-cert-verify",
            "tfo",
            "mptcp",
            "ip-version",
            "password",
            "tls",
        ];
        let extra: &[&str] = match protocol {
            "hysteria2" | "hy2" => &[
                "obfs",
                "obfs-password",
                "alpn",
                "ports",
                "hop-interval",
                "up",
                "down",
                "disable-loss-compensation",
                "fingerprint",
            ],
            "trojan" => &["network", "fingerprint", "ws-opts", "grpc-opts", "alpn"],
            "anytls" => &[
                "network",
                "alpn",
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
                "half-close-timeout",
                "client-fingerprint",
            ],
            "http" | "https" | "socks5" => &["username", "dialer-proxy"],
            _ => return Ok(Self::Unsupported("unsupported_protocol")),
        };
        let skip_verify = flag(entry, "skip-cert-verify")?.unwrap_or(false);
        if skip_verify && !matches!(protocol, "trojan" | "hy2" | "hysteria2") {
            return Ok(Self::Unsupported("tls_skip_verify"));
        }
        if flag(entry, "tfo")? == Some(true) {
            return Ok(Self::Unsupported("tcp_fast_open"));
        }
        if flag(entry, "mptcp")? == Some(true) {
            return Ok(Self::Unsupported("multipath_tcp"));
        }
        if entry.get("ip-version").is_some_and(|v| v != "dual") {
            return Ok(Self::Unsupported("node_ip_version"));
        }
        if protocol != "trojan" && entry.get("network").is_some_and(|v| v != "tcp") {
            return Ok(Self::Unsupported("unsupported_transport"));
        }
        if matches!(protocol, "hy2" | "hysteria2")
            && entry
                .get("alpn")
                .is_some_and(|v| v.as_array().is_none_or(|v| v.len() != 1 || v[0] != "h3"))
        {
            return Ok(Self::Unsupported("tls_alpn"));
        }
        if entry.as_object().is_none_or(|e| {
            e.keys()
                .any(|k| !common.contains(&k.as_str()) && !extra.contains(&k.as_str()))
        }) {
            return Ok(Self::Unsupported("unsupported_transport_options"));
        }
        let anytls = if protocol == "anytls" {
            if entry
                .get("client-fingerprint")
                .is_some_and(|s| s != "" && s != "none")
            {
                return Ok(Self::Unsupported("tls_client_fingerprint"));
            }
            match serde_json::from_value::<crate::anytls::Options>(entry.clone()) {
                Ok(value) if value.valid() => Some(value),
                _ => return Ok(Self::Unsupported("unsupported_anytls_options")),
            }
        } else {
            None
        };
        let udp = flag(entry, "udp")?.unwrap_or(matches!(protocol, "hysteria2" | "hy2"));
        let tls = flag(entry, "tls")?;
        let host = entry["server"]
            .as_str()
            .ok_or_else(|| invalid("missing node address"))?;
        let port = entry["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid("invalid node port"))?;
        let authority = Target::new(host, port)?;
        let ca = optional_text(entry, "ca-str")?;
        let sni = match (
            optional_text(entry, "sni")?,
            optional_text(entry, "servername")?,
        ) {
            (Some(a), Some(b)) if a != b => return Err(invalid("conflicting TLS server names")),
            (Some(name), _) | (_, Some(name)) => Some(name),
            _ => None,
        };
        let password = optional_text(entry, "password")?;
        if matches!(protocol, "socks5" | "http" | "https") {
            let via = optional_text(entry, "dialer-proxy")?;
            let credentials = match (optional_text(entry, "username")?, password) {
                (None, None) => None,
                (Some(user), Some(pass)) => Some((user, pass)),
                _ => return Err(invalid("incomplete landing credentials")),
            };
            let protocol = match (protocol, tls) {
                ("socks5", Some(true)) | ("https", Some(false)) => {
                    return Ok(Self::Unsupported("unsupported_landing_tls"));
                }
                ("http", Some(true)) => "https",
                (other, _) => other,
            };
            let landing = Arc::new(build_landing(
                host.into(),
                port,
                protocol,
                credentials,
                sni,
                ca,
            )?);
            let udp = udp && protocol == "socks5";
            return Ok(match via {
                Some(via) => Self::Landing {
                    via,
                    landing,
                    udp,
                    #[cfg(world_clients)]
                    nested: None,
                },
                None => Self::front(FrontOptions::Forward(landing), udp),
            });
        }
        if tls == Some(false) {
            return Ok(Self::Unsupported("front_requires_tls"));
        }
        let password = password.ok_or_else(|| invalid("missing front credential"))?;
        let peer = TlsPeer {
            authority: authority.to_string(),
            server_name: sni.unwrap_or_else(|| host.trim_matches(['[', ']']).into()),
            password,
            ca,
        };
        if let Some(options) = anytls {
            return Ok(Self::front(FrontOptions::AnyTls(peer, options), udp));
        }
        let fingerprint = match entry.get("fingerprint") {
            None => None,
            Some(Value::String(value)) => Some(value.as_str()),
            Some(_) => return Ok(Self::Unsupported("tls_certificate_fingerprint")),
        };
        let Some(certificate) =
            CertificatePolicy::from_options(skip_verify, peer.ca.as_deref(), fingerprint)
        else {
            return Ok(Self::Unsupported("tls_certificate_fingerprint"));
        };
        let options = if protocol == "trojan" {
            let carrier = crate::carrier::Carrier::parse(entry, &authority, true)?;
            let alpn = carrier.alpn(
                entry
                    .get("alpn")
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()?,
                true,
            )?;
            FrontOptions::Trojan {
                peer,
                certificate,
                carrier,
                alpn,
            }
        } else {
            let obfs = match (
                optional_text(entry, "obfs")?.as_deref(),
                optional_text(entry, "obfs-password")?,
            ) {
                (None, None) => None,
                (Some("salamander"), Some(key)) if key.len() >= 4 => Some(key),
                _ => return Ok(Self::Unsupported("unsupported_obfuscation")),
            };
            let Ok(options) = crate::hy2::Options::parse(entry) else {
                return Ok(Self::Unsupported("unsupported_hysteria2_options"));
            };
            FrontOptions::Hysteria2 {
                peer,
                certificate,
                obfs,
                options,
            }
        };
        Ok(Self::front(options, udp))
    }
}
