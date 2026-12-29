//! SIP003 options. Only built-in codecs may be selected by subscriptions.
use super::invalid;
use crate::{
    BoxStream,
    obfs::{Simple, bridge},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
pub(super) enum Plugin {
    None,
    Obfs(Simple),
    Tls(std::sync::Arc<crate::outer::Outer>),
    Ws { mux: bool },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Ws {
    mode: Option<String>,
    host: Option<String>,
    path: Option<String>,
    tls: Option<bool>,
    mux: Option<bool>,
    headers: Option<BTreeMap<String, String>>,
    skip_cert_verify: Option<bool>,
    sni: Option<String>,
    ca_str: Option<String>,
    fingerprint: Option<String>,
}
impl Plugin {
    pub fn normalize(v: &mut Value) -> io::Result<Self> {
        let object = v.as_object_mut().ok_or_else(invalid)?;
        let Some(kind) = object.remove("plugin") else {
            return Ok(Self::None);
        };
        if object.get("type").is_none_or(|v| v != "ss")
            || ["network", "ws-opts", "grpc-opts"]
                .iter()
                .any(|k| object.contains_key(*k))
        {
            return Err(invalid());
        }
        let opts = object.remove("plugin-opts").ok_or_else(invalid)?;
        match kind.as_str() {
            Some("obfs" | "simple-obfs" | "obfs-local") => {
                if v["tls"] == true {
                    return Err(invalid());
                }
                Ok(Self::Obfs(Simple::parse(
                    &opts,
                    v["port"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(invalid)?,
                )?))
            }
            Some(kind @ ("shadow-tls" | "restls" | "jls")) => {
                if object.get("tls").is_some_and(|v| v != false) {
                    return Err(invalid());
                }
                let profile = object
                    .remove("client-fingerprint")
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|_| invalid())?;
                Ok(Self::Tls(crate::outer::Outer::parse(kind, opts, profile)?))
            }
            Some("v2ray-plugin") => {
                let opts: Ws = serde_json::from_value(opts).map_err(|_| invalid())?;
                if opts
                    .mode
                    .as_deref()
                    .is_some_and(|v| !matches!(v, "websocket" | "ws"))
                {
                    return Err(invalid());
                }
                let mut headers = opts.headers.unwrap_or_default();
                let host = opts
                    .host
                    .or_else(|| {
                        headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                            .map(|(_, v)| v.clone())
                    })
                    .unwrap_or_else(|| "bing.com".into());
                if !headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                    headers.insert("Host".to_owned(), host.clone());
                }
                let tls = opts.tls.or_else(|| v["tls"].as_bool()).unwrap_or(false);
                let name = opts.sni.or_else(|| {
                    (tls && v.get("sni").is_none() && v.get("servername").is_none()).then_some(host)
                });
                for (key, value) in [
                    ("tls", json!(tls)),
                    ("sni", json!(name)),
                    ("skip-cert-verify", json!(opts.skip_cert_verify)),
                    ("ca-str", json!(opts.ca_str)),
                    ("fingerprint", json!(opts.fingerprint)),
                ] {
                    if !value.is_null() {
                        if v.get(key).is_some_and(|old| old != &value) {
                            return Err(invalid());
                        }
                        v[key] = value;
                    }
                }
                v["network"] = "ws".into();
                v["ws-opts"] =
                    json!({"headers":headers,"path":opts.path.unwrap_or_else(||"/".into())});
                Ok(Self::Ws {
                    mux: opts.mux.unwrap_or(true),
                })
            }
            _ => Err(invalid()),
        }
    }
    pub async fn wrap(&self, mut wire: BoxStream) -> io::Result<BoxStream> {
        match self {
            Self::None | Self::Ws { mux: false } => Ok(wire),
            Self::Obfs(mode) => Ok(mode.wrap(wire)),
            Self::Tls(_) => Err(invalid()),
            Self::Ws { mux: true } => {
                // A dedicated Mux.Cool session for this encrypted TCP stream.
                wire.write_all(&[0, 12, 0, 0, 1, 0, 1, 0, 0, 1, 127, 0, 0, 1])
                    .await?;
                wire.flush().await?;
                Ok(bridge(move |local| async move {
                    let (mut from, mut to) = tokio::io::split(local);
                    let (mut input, mut output) = tokio::io::split(wire);
                    let send = async {
                        let mut b = vec![0; 16384];
                        loop {
                            let n = from.read(&mut b[8..]).await?;
                            if n == 0 {
                                break;
                            }
                            b[..8].copy_from_slice(&[0, 4, 0, 0, 2, 1, (n >> 8) as u8, n as u8]);
                            output.write_all(&b[..n + 8]).await?;
                            output.flush().await?;
                        }
                        output.write_all(&[0, 4, 0, 0, 3, 0]).await?;
                        output.shutdown().await
                    };
                    let recv = async {
                        let mut buf = vec![0; 65535];
                        loop {
                            let len = input.read_u16().await? as usize;
                            if !(4..=512).contains(&len) {
                                return Err(invalid());
                            }
                            input.read_exact(&mut buf[..len]).await?;
                            let (status, flags) = (buf[2], buf[3]);
                            if status != 4 && buf[..2] != [0, 0]
                                || !(1..=4).contains(&status)
                                || flags & !1 != 0
                            {
                                return Err(invalid());
                            }
                            if flags & 1 != 0 {
                                let n = input.read_u16().await? as usize;
                                input.read_exact(&mut buf[..n]).await?;
                                if status != 4 {
                                    to.write_all(&buf[..n]).await?
                                }
                            }
                            if status == 3 {
                                break;
                            }
                        }
                        to.shutdown().await
                    };
                    tokio::try_join!(send, recv)?;
                    Ok(())
                }))
            }
        }
    }
}
