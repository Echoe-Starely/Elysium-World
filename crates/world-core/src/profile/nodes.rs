use std::{
    io,
    sync::{Arc, OnceLock},
};

use serde_json::Value;

use super::invalid;
use crate::config::{Front, Landing, build_front, build_landing};
use crate::socks::Target;

pub(super) enum Node {
    Front(FrontNode),
    Landing {
        via: String,
        landing: Arc<Landing>,
        udp: bool,
    },
    Unsupported(&'static str),
}

// Large subscriptions can list thousands of unused nodes. Allocate their TLS
// verifier/session state only when a selection actually resolves to that node.
pub(super) struct FrontNode {
    pub(super) udp: bool,
    pub(super) binding: Option<crate::dns::provider_hosts::Binding>,
    pub(super) local_config: bool,
    options: FrontOptions,
    transport: OnceLock<Arc<Front>>,
}

enum FrontOptions {
    Standard(StandardOptions),
    Vless(crate::vless::Settings),
}

struct StandardOptions {
    protocol: String,
    authority: String,
    server_name: String,
    password: String,
    obfs: Option<String>,
    ca: Option<String>,
    trojan_tls: Option<crate::trojan::CertificatePolicy>,
    anytls: Option<crate::anytls::Options>,
}

impl FrontNode {
    pub fn transport(&self) -> io::Result<Arc<Front>> {
        if let Some(front) = self.transport.get() {
            return Ok(front.clone());
        }
        let mut front = match &self.options {
            FrontOptions::Standard(spec) if let Some(policy) = spec.trojan_tls => {
                Front::Trojan(crate::trojan::TrojanFront::new(
                    spec.authority.clone(),
                    spec.server_name.clone(),
                    spec.password.clone(),
                    spec.ca.clone(),
                    policy,
                )?)
            }
            FrontOptions::Standard(spec) if let Some(options) = &spec.anytls => {
                Front::Anytls(crate::anytls::AnyTlsFront::new(
                    spec.authority.clone(),
                    spec.server_name.clone(),
                    spec.password.clone(),
                    spec.ca.clone(),
                    options.clone(),
                )?)
            }
            FrontOptions::Standard(spec) => build_front(
                &spec.protocol,
                spec.authority.clone(),
                spec.server_name.clone(),
                spec.password.clone(),
                spec.obfs.clone(),
                spec.ca.clone(),
            )?,
            FrontOptions::Vless(spec) => Front::Vless(spec.build()?),
        };
        let endpoint = front.endpoint_mut();
        endpoint.binding = self.binding.clone();
        if self.local_config {
            endpoint.authorize_configured_literal();
        }
        Ok(self.transport.get_or_init(|| Arc::new(front)).clone())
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
    pub(super) fn parse(entry: &Value) -> io::Result<Self> {
        // All transport/security options must either be applied or leave this
        // node unusable. Mixed subscriptions can retain other protocol names.
        let protocol = entry["type"]
            .as_str()
            .ok_or_else(|| invalid("invalid node type"))?;
        if protocol == "vless" {
            return Ok(match crate::vless::Settings::parse(entry) {
                Ok(spec) => Self::Front(FrontNode {
                    udp: spec.udp,
                    binding: None,
                    local_config: false,
                    options: FrontOptions::Vless(spec),
                    transport: OnceLock::new(),
                }),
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
            "hysteria2" | "hy2" => &["obfs", "obfs-password", "alpn"],
            "trojan" => &["network", "fingerprint"],
            "anytls" => &[
                "network",
                "alpn",
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
                "client-fingerprint",
            ],
            "http" | "https" | "socks5" => &["username", "dialer-proxy"],
            _ => return Ok(Self::Unsupported("unsupported_protocol")),
        };
        let skip_verify = flag(entry, "skip-cert-verify")?.unwrap_or(false);
        if skip_verify && protocol != "trojan" {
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
        if entry.get("network").is_some_and(|v| v != "tcp") {
            return Ok(Self::Unsupported("unsupported_transport"));
        }
        if protocol != "anytls"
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
        let trojan_tls = if protocol == "trojan" {
            let fingerprint = match entry.get("fingerprint") {
                None => None,
                Some(Value::String(value)) => Some(value.as_str()),
                Some(_) => return Ok(Self::Unsupported("tls_certificate_fingerprint")),
            };
            let Some(policy) = crate::trojan::CertificatePolicy::from_options(
                skip_verify,
                ca.as_deref(),
                fingerprint,
            ) else {
                return Ok(Self::Unsupported("tls_certificate_fingerprint"));
            };
            Some(policy)
        } else {
            None
        };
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
            let via = optional_text(entry, "dialer-proxy")?
                .ok_or_else(|| invalid("landing requires an explicit dialer-proxy"))?;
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
            return Ok(Self::Landing {
                udp: udp && protocol == "socks5",
                via,
                landing: Arc::new(build_landing(
                    host.into(),
                    port,
                    protocol,
                    credentials,
                    sni,
                    ca,
                )?),
            });
        }
        if tls == Some(false) {
            return Ok(Self::Unsupported("front_requires_tls"));
        }
        let password = password.ok_or_else(|| invalid("missing front credential"))?;
        let obfs = match (
            optional_text(entry, "obfs")?.as_deref(),
            optional_text(entry, "obfs-password")?,
        ) {
            (None, None) => None,
            (Some("salamander"), Some(key)) => Some(key),
            _ => return Ok(Self::Unsupported("unsupported_obfuscation")),
        };
        let protocol = if protocol == "hy2" {
            "hysteria2"
        } else {
            protocol
        };
        Ok(Self::Front(FrontNode {
            udp,
            binding: None,
            local_config: false,
            options: FrontOptions::Standard(StandardOptions {
                protocol: protocol.into(),
                authority: authority.to_string(),
                server_name: sni.unwrap_or_else(|| host.trim_matches(['[', ']']).into()),
                password,
                obfs,
                ca,
                anytls,
                trojan_tls,
            }),
            transport: OnceLock::new(),
        }))
    }
}
