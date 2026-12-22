//! Offline, content-addressed rule resources. Only the authenticated host downloads.
use crate::subscription::parse_resource_document;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_RESOURCE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SINGLE_BYTES: usize = 4 * 1024 * 1024;
pub type Snapshots = BTreeMap<String, String>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub name: String,
    pub url: String,
    pub size_limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "userAgent", skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
}
#[derive(Clone)]
struct Definition {
    name: String,
    behavior: String,
    format: String,
    url: Option<String>,
    payload: Option<Value>,
    limit: usize,
    user_agent: Option<String>,
    headers: BTreeMap<String, Vec<String>>,
}
fn definitions(document: &Value) -> Result<Vec<Definition>, &'static str> {
    let empty = json!({});
    let raw = document.get("rule-providers").unwrap_or(&empty);
    let raw = raw
        .as_object()
        .filter(|v| v.len() <= 64)
        .ok_or("invalid rule providers")?;
    let mut result = Vec::new();
    for (name, value) in raw {
        if name.is_empty()
            || name.starts_with(".world-geo")
            || name.len() > 128
            || name.chars().any(char::is_control)
        {
            return Err("invalid rule name");
        }
        let object = value.as_object().ok_or("invalid rule provider")?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "behavior"
                    | "format"
                    | "url"
                    | "path"
                    | "interval"
                    | "proxy"
                    | "size-limit"
                    | "payload"
                    | "header"
            )
        }) {
            return Err("unsupported rule provider option");
        }
        if value
            .get("proxy")
            .is_some_and(|v| !v.is_null() && !matches!(v.as_str(), Some("" | "DIRECT")))
        {
            return Err("unsupported rule download policy");
        }
        let behavior = value["behavior"]
            .as_str()
            .filter(|v| matches!(*v, "domain" | "ipcidr" | "classical"))
            .ok_or("invalid rule behavior")?;
        let format = match value.get("format") {
            None => "yaml",
            Some(v) => v.as_str().ok_or("invalid rule format")?,
        };
        if !matches!(format, "yaml" | "text" | "mrs") || format == "mrs" && behavior == "classical"
        {
            return Err("invalid rule format");
        }
        let limit = match value.get("size-limit") {
            None => MAX_SINGLE_BYTES,
            Some(v) => {
                let size = v.as_u64().ok_or("invalid rule size limit")?;
                if size == 0 {
                    MAX_SINGLE_BYTES
                } else {
                    usize::try_from(size)
                        .map_err(|_| "invalid rule size limit")?
                        .min(MAX_SINGLE_BYTES)
                }
            }
        };
        let (url, payload) = match value["type"].as_str() {
            Some("http") => {
                let url = value["url"].as_str().ok_or("missing rule URL")?;
                if url.len() > 8192
                    || url.chars().any(|c| c.is_control() || c.is_whitespace())
                    || !(url.starts_with("https://") || url.starts_with("http://"))
                {
                    return Err("invalid rule URL");
                }
                (Some(url.into()), None)
            }
            Some("inline") if format != "mrs" => {
                let payload = value["payload"]
                    .as_array()
                    .filter(|v| v.len() <= 100_000)
                    .ok_or("invalid inline rules")?;
                if payload.iter().any(|v| {
                    v.as_str()
                        .is_none_or(|s| s.len() > 4096 || s.chars().any(char::is_control))
                }) {
                    return Err("invalid inline rules");
                }
                (None, Some(json!(payload)))
            }
            _ => return Err("unsupported rule provider type"),
        };
        let user_agent = crate::subscription_headers::user_agent(value.get("header"))?;
        let mut headers = crate::subscription_headers::headers(value.get("header"))?;
        headers.retain(|name, _| !name.eq_ignore_ascii_case("User-Agent"));
        result.push(Definition {
            name: name.clone(),
            behavior: behavior.into(),
            format: format.into(),
            url,
            payload,
            limit,
            user_agent,
            headers,
        });
    }
    for (kind, key, url) in [
        (
            "geosite",
            crate::geodata::SITE_KEY,
            crate::geodata::SITE_URL,
        ),
        ("geoip", crate::geodata::IP_KEY, crate::geodata::IP_URL),
    ] {
        if !crate::geodata::categories(document, kind)?.is_empty() {
            result.push(Definition {
                name: key.into(),
                behavior: kind.into(),
                format: kind.into(),
                url: Some(url.into()),
                payload: None,
                limit: MAX_SINGLE_BYTES,
                user_agent: None,
                headers: BTreeMap::new(),
            });
        }
    }
    Ok(result)
}
pub fn plan(input: &[u8]) -> Result<Vec<Request>, &'static str> {
    let document = parse_resource_document(input).map_err(|_| "invalid rule document")?;
    Ok(definitions(&document)?
        .into_iter()
        .filter_map(|d| {
            d.url.map(|url| Request {
                name: d.name,
                url,
                size_limit: if matches!(d.format.as_str(), "geoip" | "geosite") {
                    crate::geodata::MAX_DOWNLOAD_BYTES
                } else {
                    d.limit
                },
                user_agent: d.user_agent,
                headers: d.headers,
                kind: matches!(d.format.as_str(), "geoip" | "geosite").then_some(d.format),
            })
        })
        .collect())
}
pub(crate) fn snapshots_pending(document: &Value, snapshots: &Snapshots) -> bool {
    definitions(document)
        .map(|definitions| {
            definitions.iter().any(|definition| {
                definition.url.is_some() && !snapshots.contains_key(&definition.name)
            })
        })
        .unwrap_or(true)
}
pub fn encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 15) as usize] as char)
    }
    value
}
fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.len() > MAX_SINGLE_BYTES * 2 || !text.len().is_multiple_of(2) {
        return Err("invalid rule snapshot");
    }
    fn nibble(v: u8) -> Result<u8, &'static str> {
        match v {
            b'0'..=b'9' => Ok(v - b'0'),
            b'a'..=b'f' => Ok(v - b'a' + 10),
            _ => Err("invalid rule snapshot"),
        }
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|v| Ok(nibble(v[0])? * 16 + nibble(v[1])?))
        .collect()
}
fn validate_content(definition: &Definition, bytes: &[u8]) -> Result<(), &'static str> {
    if matches!(definition.format.as_str(), "mrs" | "geoip" | "geosite") {
        return Ok(());
    } // Binary grammar is parsed by the fixed core, not reimplemented here.
    let payload = if definition.format == "yaml" {
        let document = parse_resource_document(bytes).map_err(|_| "invalid rule YAML")?;
        document
            .get("payload")
            .and_then(Value::as_array)
            .filter(|v| v.len() <= 100_000)
            .ok_or("invalid rule payload")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("invalid rule entry"))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| "invalid rule text")?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .take(100_001)
            .map(str::to_owned)
            .collect()
    };
    if payload.len() > 100_000 {
        return Err("rule entry budget");
    }
    for item in payload {
        if item.is_empty() || item.len() > 4096 || item.chars().any(char::is_control) {
            return Err("invalid rule entry");
        }
        if definition.behavior == "classical" {
            let parts = item.split(',').map(str::trim).collect::<Vec<_>>();
            if !(parts.len() == 2
                || parts.len() == 3 && parts[2] == "no-resolve" && parts[0].contains("CIDR"))
                || parts.iter().any(|p| p.is_empty())
                || !matches!(
                    parts[0],
                    "DOMAIN"
                        | "DOMAIN-SUFFIX"
                        | "DOMAIN-KEYWORD"
                        | "IP-CIDR"
                        | "IP-CIDR6"
                        | "SRC-IP-CIDR"
                        | "SRC-IP-CIDR6"
                        | "DST-PORT"
                        | "SRC-PORT"
                        | "NETWORK"
                )
            {
                return Err("unsupported classical rule");
            }
            let value = parts[1];
            if parts[0].contains("CIDR") {
                let (ip, prefix) = value.split_once('/').ok_or("invalid rule CIDR")?;
                let ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "invalid rule CIDR")?;
                let prefix = prefix.parse::<u8>().map_err(|_| "invalid rule CIDR")?;
                if prefix > if ip.is_ipv4() { 32 } else { 128 }
                    || parts[0].ends_with('6') && ip.is_ipv4()
                {
                    return Err("invalid rule CIDR");
                }
            } else if parts[0].ends_with("PORT") {
                for range in value.split('/') {
                    let (first, last) = range.split_once('-').unwrap_or((range, range));
                    let first = first.parse::<u16>().map_err(|_| "invalid rule port")?;
                    let last = last.parse::<u16>().map_err(|_| "invalid rule port")?;
                    if first > last {
                        return Err("invalid rule port");
                    }
                }
            } else if parts[0] == "NETWORK" && !matches!(value, "tcp" | "udp") {
                return Err("invalid rule network");
            }
        }
    }
    Ok(())
}
pub fn validate(input: &[u8], snapshots: &Snapshots) -> Result<(), &'static str> {
    if snapshots.is_empty() {
        return Ok(());
    } // Existing node-only imports remain readable; applying rules still requires all resources.
    let document = parse_resource_document(input).map_err(|_| "invalid rule document")?;
    let definitions = definitions(&document)?;
    let mut total = 0usize;
    for (name, text) in snapshots {
        let definition = definitions
            .iter()
            .find(|d| &d.name == name && d.url.is_some())
            .ok_or("unknown rule snapshot")?;
        let bytes = decode(text)?;
        total = total.saturating_add(bytes.len());
        if bytes.is_empty() || bytes.len() > definition.limit || total > MAX_RESOURCE_BYTES {
            return Err("rule resource budget");
        }
        validate_content(definition, &bytes)?;
        if matches!(definition.format.as_str(), "geoip" | "geosite")
            && crate::geodata::project(&document, &definition.format, &bytes)? != bytes
        {
            return Err("unexpected geographic snapshot");
        }
    }
    // Older source snapshots may predate geographic resources. Keep them readable;
    // rule activation still requires the missing dat snapshots and fails until refreshed.
    if definitions
        .iter()
        .filter(|d| d.url.is_some() && !matches!(d.format.as_str(), "geosite" | "geoip"))
        .count()
        != snapshots
            .keys()
            .filter(|name| {
                !matches!(
                    name.as_str(),
                    crate::geodata::SITE_KEY | crate::geodata::IP_KEY
                )
            })
            .count()
    {
        return Err("missing rule snapshot");
    }
    Ok(())
}
pub struct Prepared {
    pub providers: Value,
    pub names: BTreeMap<String, String>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub behaviors: BTreeMap<String, String>,
}
pub fn prepare(document: &Value, snapshots: &Snapshots) -> Result<Prepared, &'static str> {
    let mut providers = serde_json::Map::new();
    let mut names = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut behaviors = BTreeMap::new();
    let definitions = definitions(document)?;
    let mut total = 0usize;
    for d in definitions {
        let id = format!("R{:x}", Sha256::digest(d.name.as_bytes()));
        if matches!(d.format.as_str(), "geoip" | "geosite") {
            let bytes = decode(
                snapshots
                    .get(&d.name)
                    .ok_or("missing geographic resource")?,
            )?;
            total = total.saturating_add(bytes.len());
            if total > MAX_RESOURCE_BYTES
                || crate::geodata::project(document, &d.format, &bytes)? != bytes
            {
                return Err("invalid geographic snapshot");
            }
            files.insert(
                if d.format == "geoip" {
                    "GeoIP.dat"
                } else {
                    "GeoSite.dat"
                }
                .into(),
                bytes,
            );
            names.insert(d.name.clone(), id);
            behaviors.insert(d.name, d.behavior);
            continue;
        }
        let provider = if let Some(payload) = &d.payload {
            let content = serde_json::to_vec(&json!({"payload":payload}))
                .map_err(|_| "invalid inline rules")?;
            let inline = Definition {
                format: "yaml".into(),
                ..d.clone()
            };
            validate_content(&inline, &content)?;
            json!({"type":"inline","behavior":d.behavior,"format":"yaml","payload":payload})
        } else {
            let mut bytes = decode(snapshots.get(&d.name).ok_or("missing rule resource")?)?;
            total = total.saturating_add(bytes.len());
            if bytes.is_empty() || bytes.len() > d.limit || total > MAX_RESOURCE_BYTES {
                return Err("rule resource budget");
            }
            validate_content(&d, &bytes)?;
            // The fixed core reads YAML payloads line by line. Normalize valid flow/anchor
            // syntax to a block list while retaining the exact original downloaded snapshot.
            if d.format == "yaml" {
                let value = parse_resource_document(&bytes).map_err(|_| "invalid rule YAML")?;
                let mut normalized = String::from("payload:\n");
                for item in value["payload"].as_array().ok_or("invalid rule payload")? {
                    normalized.push_str("  - ");
                    normalized
                        .push_str(&serde_json::to_string(item).map_err(|_| "invalid rule entry")?);
                    normalized.push('\n');
                }
                bytes = normalized.into_bytes();
                if bytes.len() > MAX_SINGLE_BYTES {
                    return Err("normalized rule resource budget");
                }
            }
            let filename = format!("world-rule-{:x}.{}", Sha256::digest(&bytes), d.format);
            files.insert(filename.clone(), bytes);
            json!({"type":"file","behavior":d.behavior,"format":d.format,"path":filename})
        };
        behaviors.insert(d.name.clone(), d.behavior);
        names.insert(d.name, id.clone());
        providers.insert(id, provider);
    }
    if snapshots.keys().any(|name| !names.contains_key(name)) {
        return Err("unknown rule resource");
    }
    Ok(Prepared {
        providers: Value::Object(providers),
        names,
        files,
        behaviors,
    })
}
