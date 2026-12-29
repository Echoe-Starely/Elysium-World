use serde_json::{Value, json};
use std::fmt;

pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreError {
    InputTooLarge,
    InvalidDocument,
    InvalidMode,
}
impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "World profile rejected: {self:?}")
    }
}
impl std::error::Error for CoreError {}

fn yaml_text(bytes: &[u8]) -> Result<&str, CoreError> {
    if bytes.is_empty() || bytes.len() > MAX_INPUT_BYTES {
        return Err(CoreError::InputTooLarge);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CoreError::InvalidDocument)?
        .trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Err(CoreError::InvalidDocument);
    }
    Ok(text)
}

fn parse_document(bytes: &[u8]) -> Result<Value, CoreError> {
    let text = yaml_text(bytes)?;
    if let Some(document) = crate::share::parse(text) {
        return document.ok_or(CoreError::InvalidDocument);
    }
    serde_saphyr::from_str::<Value>(text).map_err(|_| CoreError::InvalidDocument)
}

pub fn validate_yaml(bytes: &[u8]) -> Value {
    let Ok(text) = yaml_text(bytes) else {
        return json!({"valid": false});
    };
    if let Some(document) = crate::share::parse(text) {
        return json!({"valid":document.is_some()});
    }
    match serde_saphyr::from_str::<Value>(text) {
        Ok(value) => json!({"valid": value.is_object()}),
        Err(error) => match error.location() {
            Some(location) if location.line() > 0 && location.column() > 0 => {
                json!({"valid": false, "line": location.line(), "column": location.column()})
            }
            _ => json!({"valid": false}),
        },
    }
}

/// Prepare the routing document for the native system service.
pub fn render_document(bytes: &[u8], mode: &str) -> Result<Value, CoreError> {
    if !matches!(mode, "rule" | "global" | "direct") {
        return Err(CoreError::InvalidMode);
    }
    let mut document = parse_document(bytes)?;
    let object = document.as_object_mut().ok_or(CoreError::InvalidDocument)?;
    if object.contains_key("outbounds")
        || !["proxies", "proxy-providers", "proxy-groups"]
            .iter()
            .any(|key| object.contains_key(*key))
    {
        return Err(CoreError::InvalidDocument);
    }
    for field in [
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "authentication",
        "external-controller",
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-routing-mark",
        "external-ui",
        "external-ui-url",
        "external-ui-name",
        "secret",
        "elysium-native-source-file",
        "tunnels",
        "iptables",
        "routing-mark",
        "interface-name",
    ] {
        object.remove(field);
    }
    object.insert("mode".into(), json!(mode));
    if object
        .get("proxy-groups")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        let members: Vec<_> = object
            .get("proxies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|node| crate::subscription::named(node))
            .filter_map(|p| p["name"].as_str())
            .collect();
        let sources: Vec<_> = object
            .get("proxy-providers")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|p| p.keys())
            .collect();
        let mut selector = json!({"name":"World","type":"select","proxies":members});
        if !sources.is_empty() {
            selector["use"] = json!(sources);
        }
        if object
            .get("rules")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        {
            object.insert("rules".into(), json!(["MATCH,World"]));
        }
        object.insert("proxy-groups".into(), json!([selector]));
    }
    object.entry("proxy-groups").or_insert_with(|| json!([]));
    object.entry("rules").or_insert_with(|| json!([]));
    Ok(document)
}

/// Return the credential-free structural view consumed by the World panel.
pub fn inspect_document(bytes: &[u8]) -> Result<Value, CoreError> {
    let document = parse_document(bytes)?;
    let object = document.as_object().ok_or(CoreError::InvalidDocument)?;
    if object.contains_key("outbounds")
        || !["proxies", "proxy-providers", "proxy-groups"]
            .iter()
            .any(|key| object.contains_key(*key))
    {
        return Err(CoreError::InvalidDocument);
    }
    let nodes = document["proxies"].as_array().into_iter().flatten().filter_map(|proxy| {
        Some(json!({"name": proxy["name"].as_str()?.chars().take(128).collect::<String>(), "type": proxy["type"].as_str()?.to_owned()}))
    }).collect::<Vec<_>>();
    let groups = document["proxy-groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|group| {
            let object = group.as_object()?;
            let members = object
                .get("proxies")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Some(json!({
                "name": object.get("name")?.as_str()?,
                "type": object.get("type")?.as_str()?,
                "members": members,
                "providers": object.get("use").cloned().unwrap_or_else(|| json!([])),
            }))
        })
        .collect::<Vec<_>>();
    let rules = document["rules"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let providers = document["proxy-providers"].as_object().map(|items| items.iter().map(|(name, value)| json!({"name":name,"type":value["type"].as_str().unwrap_or("unknown")})).collect::<Vec<_>>()).unwrap_or_default();
    let rule_providers = document["rule-providers"].as_object().map(|items| items.iter().map(|(name, value)| json!({"name":name,"type":value["type"].as_str().unwrap_or("unknown"),"behavior":value["behavior"].as_str()})).collect::<Vec<_>>()).unwrap_or_default();
    Ok(
        json!({"schemaVersion":1,"dialect":"world","nodes":nodes,"groups":groups,"rules":rules,"proxyProviders":providers,"ruleProviders":rule_providers}),
    )
}

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn rejected(reason: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// The API worker passes private profile paths, never shell commands. Keep
/// both the raw parser and the native runtime compiler in the same release.
pub fn run(args: &[OsString]) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid profile request");
    let [verb, input, rest @ ..] = args else {
        return Err(invalid());
    };
    let reader: Box<dyn Read> = if input == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(File::open(input)?)
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let result = match (verb.to_str(), rest) {
        (Some("validate"), []) => validate_yaml(&bytes),
        (Some("inspect"), []) => inspect_document(&bytes).map_err(rejected)?,
        (Some("render"), [dest, mode]) => {
            let mode = mode.to_str().ok_or_else(invalid)?;
            let doc = render_document(&bytes, mode).map_err(rejected)?;
            let encoded = serde_json::to_vec_pretty(&doc)?;
            let dest = Path::new(dest);
            let temp = dest.with_file_name(format!(".world-profile-{}", std::process::id()));
            let mut out = OpenOptions::new()
                .mode(0o600)
                .write(true)
                .create_new(true)
                .open(&temp)?;
            if let Err(e) = out
                .write_all(&encoded)
                .and_then(|_| out.sync_all())
                .and_then(|_| fs::rename(&temp, dest))
            {
                let _ = fs::remove_file(temp);
                return Err(e);
            }
            json!({"status":"rendered", "mode":mode, "bytes":encoded.len()})
        }
        _ => return Err(invalid()),
    };
    serde_json::to_writer(io::stdout(), &result)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_extension_fields_and_rejects_invalid_sources() {
        let input = b"proxy-providers: {one: {type: http, url: private}}\ncustom: {tag: [1, 2]}\nsecret: private\nelysium-native-source-file: forged\n";
        let v = render_document(input, "global").unwrap();
        assert_eq!(v["custom"]["tag"], json!([1, 2]));
        assert!(v.get("secret").is_none() && v.get("elysium-native-source-file").is_none());
        assert!(
            !inspect_document(input)
                .unwrap()
                .to_string()
                .contains("private")
        );
        assert_eq!(validate_yaml(b"proxies: [")["valid"], false);
        assert!(render_document(input, "bad").is_err());
    }
    #[test]
    fn standalone_nodes_keep_a_default_selector_and_no_listeners() {
        let input = b"port: 80\nproxies:\n  - {name: test, type: trojan}\n";
        let value = render_document(input, "rule").unwrap();
        assert!(value.get("port").is_none());
        assert_eq!(value["proxy-groups"][0]["proxies"], json!(["test"]));
        assert_eq!(value["rules"], json!(["MATCH,World"]));
    }
}
