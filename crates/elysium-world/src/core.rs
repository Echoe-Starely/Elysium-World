use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::subscription::{Catalog, Dialect, NodeId, PersistentStore, SourceId, SubscriptionStore};
mod runtime;

pub const MIHOMO_VERSION: &str = "v1.19.34";
pub const MIHOMO_LINUX_AMD64_SHA256: &str =
    "5b6644c487e5dffae86b0e0e9bb5cec445579a3a9d03977c09576fee2aeefc01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreError {
    UnsupportedDialect,
    UnsupportedProtocol,
    UnreviewedOption,
    NodeMissing,
    InvalidListener,
    StorageUnavailable,
    CoreUnavailable,
    ValidationRejected,
    ValidationTimedOut,
    UnsupportedRule,
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "World core {:?}", self)
    }
}

impl std::error::Error for CoreError {}

/// A World-owned configuration. Subscription-wide listeners, DNS and scripts
/// are outside the selected node and cannot replace system services here.
pub struct MihomoConfiguration {
    document: Value,
    resources: std::collections::BTreeMap<String, Vec<u8>>,
}

impl MihomoConfiguration {
    pub(crate) fn set_controller_unix(&mut self, path: &Path) -> Result<(), CoreError> {
        let path = path
            .to_str()
            .filter(|value| {
                value.starts_with("/tmp/elysium-world-control/")
                    && value.len() <= 100
                    && !value.chars().any(char::is_control)
                    && !value.split('/').any(|part| part == ".." || part == ".")
            })
            .ok_or(CoreError::InvalidListener)?;
        self.document["external-controller-unix"] = json!(path);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn test_document(&self) -> &Value {
        &self.document
    }
    pub fn for_runtime_route(
        store: &SubscriptionStore,
        source: &SourceId,
        resolvers: &[IpAddr],
    ) -> Result<Self, CoreError> {
        let (exit, entry) = store
            .runtime_route(source)
            .map_err(|_| CoreError::NodeMissing)?;
        let selected = exit.selected.ok_or(CoreError::NodeMissing)?;
        let mut configuration = Self::transparent_node(
            &exit.catalog,
            selected,
            resolvers,
            entry.is_some()
                || exit
                    .catalog
                    .nodes()
                    .iter()
                    .find(|node| node.id == selected)
                    .and_then(|node| exit.catalog.node_configuration(node))
                    .is_some_and(|node| node.get("dialer-proxy").is_some())
                || store
                    .runtime
                    .as_ref()
                    .is_some_and(|r| r.mode == crate::runtime::ProxyMode::Rule),
        )?;
        if let Some(entry) = entry {
            let entry_id = entry
                .selected
                .filter(|id| *id != selected)
                .ok_or(CoreError::NodeMissing)?;
            let entry_config =
                Self::for_node(&entry.catalog, entry_id, ([127, 0, 0, 1], 17890).into())?;
            let mut proxy = entry_config.document["proxies"][0].clone();
            proxy["name"] = json!("WorldEntry");
            let proxies = configuration.document["proxies"]
                .as_array_mut()
                .ok_or(CoreError::ValidationRejected)?;
            let exit = &mut proxies[0];
            if matches!(exit["type"].as_str(), Some("hysteria2" | "tuic")) {
                return Err(CoreError::UnsupportedProtocol);
            }
            exit["dialer-proxy"] = json!("WorldEntry");
            exit["udp"] = json!(false);
            proxies.push(proxy);
            configuration.document["rules"] =
                json!(["DST-PORT,53,WorldDNS", "NETWORK,udp,REJECT", "MATCH,World"]);
        }
        runtime::configure(configuration, store, source)
    }

    pub fn for_transparent_node(
        catalog: &Catalog,
        selected: NodeId,
        resolvers: &[IpAddr],
    ) -> Result<Self, CoreError> {
        Self::transparent_node(catalog, selected, resolvers, false)
    }

    fn transparent_node(
        catalog: &Catalog,
        selected: NodeId,
        resolvers: &[IpAddr],
        explicit_entry: bool,
    ) -> Result<Self, CoreError> {
        let node = catalog
            .nodes()
            .iter()
            .find(|node| node.id == selected)
            .ok_or(CoreError::NodeMissing)?;
        if node.protocol == "http" {
            return Err(CoreError::UnsupportedProtocol);
        }
        if resolvers.is_empty()
            || resolvers.len() > 4
            || resolvers
                .iter()
                .any(|address| address.is_unspecified() || address.is_multicast())
        {
            return Err(CoreError::InvalidListener);
        }
        let mut value = Self::node(
            catalog,
            selected,
            ([127, 0, 0, 1], 17890).into(),
            explicit_entry,
        )?;
        let resolvers: Vec<_> = resolvers.iter().map(ToString::to_string).collect();
        value.document["listeners"] = json!([{"name":"world-transparent","type":"tproxy","listen":"::","port":17893,"udp":true}]);
        value.document["dns"] = json!({"enable":true,"listen":"127.0.0.1:17894","enhanced-mode":"redir-host",
            "ipv6":true,"nameserver":resolvers,"proxy-server-nameserver":resolvers,"default-nameserver":resolvers,
            "respect-rules":false,"use-hosts":false,"use-system-hosts":false});
        value.document["proxies"]
            .as_array_mut()
            .ok_or(CoreError::ValidationRejected)?
            .push(json!({"name":"WorldDNS","type":"dns"}));
        value.document["rules"] = json!(["DST-PORT,53,WorldDNS", "MATCH,World"]);
        Ok(value)
    }

    /// The first runtime adapter exposes an explicit loopback proxy. Transparent
    /// LAN interception will have a separate, authenticated system transaction.
    pub fn for_node(
        catalog: &Catalog,
        selected: NodeId,
        listen: SocketAddr,
    ) -> Result<Self, CoreError> {
        Self::node(catalog, selected, listen, false)
    }

    fn node(
        catalog: &Catalog,
        selected: NodeId,
        listen: SocketAddr,
        explicit_entry: bool,
    ) -> Result<Self, CoreError> {
        if !listen.ip().is_loopback() || listen.port() == 0 {
            return Err(CoreError::InvalidListener);
        }
        if catalog.dialect() != Dialect::Mihomo {
            return Err(CoreError::UnsupportedDialect);
        }
        let node = catalog
            .nodes()
            .iter()
            .find(|node| node.id == selected)
            .ok_or(CoreError::NodeMissing)?;
        let specific = match node.protocol.as_str() {
            "http" | "socks5" => &["username", "password"][..],
            "ss" => &["cipher", "password", "udp-over-tcp", "udp-over-tcp-version"][..],
            "trojan" => &["password", "sni"][..],
            "anytls" => &[
                "password",
                "sni",
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
                "client-metadata",
                "name-cert-verify",
                "disable-reuse",
            ][..],
            "vless" => &["uuid", "flow", "packet-encoding", "encryption"][..],
            "vmess" => &[
                "uuid",
                "alterId",
                "cipher",
                "packet-encoding",
                "global-padding",
                "authenticated-length",
            ][..],
            "hysteria2" => &[
                "password",
                "sni",
                "up",
                "down",
                "obfs",
                "obfs-password",
                "ports",
                "hop-interval",
            ][..],
            "tuic" => &[
                "uuid",
                "password",
                "sni",
                "congestion-controller",
                "udp-relay-mode",
                "reduce-rtt",
                "heartbeat-interval",
                "request-timeout",
                "max-udp-relay-packet-size",
            ][..],
            _ => return Err(CoreError::UnsupportedProtocol),
        };
        const COMMON: &[&str] = &[
            "name",
            "type",
            "server",
            "port",
            "udp",
            "tfo",
            "mptcp",
            "ip-version",
            "tls",
            "servername",
            "alpn",
            "skip-cert-verify",
            "name-cert-verify",
            "client-fingerprint",
            "fingerprint",
            "network",
            "ws-opts",
            "grpc-opts",
            "h2-opts",
            "http-opts",
            "reality-opts",
        ];
        let mut selected = catalog
            .node_configuration(node)
            .ok_or(CoreError::NodeMissing)?
            .clone();
        let object = selected.as_object_mut().ok_or(CoreError::NodeMissing)?;
        // Some subscriptions repeat the canonical Hysteria2 `ports` under `mport`.
        // Accept only a redundant alias; never silently discard conflicting hopping settings.
        if node.protocol == "hysteria2"
            && let Some(legacy) = object.remove("mport")
            && (!legacy.is_string() || object.get("ports") != Some(&legacy))
        {
            return Err(CoreError::UnreviewedOption);
        }
        if explicit_entry
            && let Some(dialer) = object.remove("dialer-proxy")
            && !dialer.is_string()
        {
            return Err(CoreError::UnreviewedOption);
        }
        if object
            .keys()
            .any(|key| !COMMON.contains(&key.as_str()) && !specific.contains(&key.as_str()))
        {
            return Err(CoreError::UnreviewedOption);
        }
        for (field, allowed) in [
            (
                "ws-opts",
                &[
                    "path",
                    "headers",
                    "max-early-data",
                    "early-data-header-name",
                    "v2ray-http-upgrade",
                    "v2ray-http-upgrade-fast-open",
                ][..],
            ),
            ("grpc-opts", &["grpc-service-name"][..]),
            ("h2-opts", &["host", "path"][..]),
            ("http-opts", &["method", "path", "headers"][..]),
            (
                "reality-opts",
                &["public-key", "short-id", "support-x25519mlkem768"][..],
            ),
        ] {
            if let Some(value) = object.get(field) {
                let value = value.as_object().ok_or(CoreError::UnreviewedOption)?;
                if value.keys().any(|key| !allowed.contains(&key.as_str())) {
                    return Err(CoreError::UnreviewedOption);
                }
            }
        }
        object.insert("name".into(), "WorldSelected".into());
        Ok(Self {
            resources: Default::default(),
            document: json!({
                "mixed-port":listen.port(), "bind-address":listen.ip().to_string(), "allow-lan":false,
                "mode":"rule", "log-level":"info", "ipv6":true,
                "external-controller":"", "external-controller-unix":"", "external-ui":"",
                "profile":{"store-selected":false,"store-fake-ip":false},
                "tun":{"enable":false}, "dns":{"enable":false},
                "proxies":[selected], "proxy-groups":[{"name":"World","type":"select","proxies":["WorldSelected"]}],
                "rules":["MATCH,World"]
            }),
        })
    }

    /// Writes credentials only to private runtime storage. Core parser output is
    /// suppressed because it can include subscription credentials and paths.
    pub fn check(&self, binary: &Path, runtime: &Path) -> Result<PathBuf, CoreError> {
        check_binary(binary)?;
        let storage = PersistentStore::open(runtime).map_err(|_| CoreError::StorageUnavailable)?;
        let validation_path = runtime.join("validation");
        let validation =
            PersistentStore::open(&validation_path).map_err(|_| CoreError::StorageUnavailable)?;
        let names = self.resources.keys().map(String::as_str).collect();
        validation
            .retire_rule_resources(&names)
            .map_err(|_| CoreError::StorageUnavailable)?;
        for (filename, bytes) in &self.resources {
            validation
                .publish_rule_resource(filename, bytes)
                .map_err(|_| CoreError::StorageUnavailable)?;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        if let Some(providers) = self
            .document
            .get("rule-providers")
            .and_then(Value::as_object)
        {
            for provider in providers.values().filter(|p| p["type"] == "file") {
                let behavior = provider["behavior"]
                    .as_str()
                    .ok_or(CoreError::ValidationRejected)?;
                if !matches!(behavior, "domain" | "ipcidr") {
                    continue;
                }
                let format = provider["format"]
                    .as_str()
                    .ok_or(CoreError::ValidationRejected)?;
                let filename = provider["path"]
                    .as_str()
                    .filter(|p| self.resources.contains_key(*p))
                    .ok_or(CoreError::ValidationRejected)?;
                let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
                // Core -t does not initialize file providers. Parse resources explicitly
                // with the same fixed core before publishing a seemingly valid config.
                let child = Command::new(binary)
                    .args(["convert-ruleset", behavior, format])
                    .arg(validation_path.join(filename))
                    .arg(null)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|_| CoreError::CoreUnavailable)?;
                wait_validation(child, deadline)?;
            }
        }
        let bytes =
            serde_json::to_vec(&self.document).map_err(|_| CoreError::ValidationRejected)?;
        validation
            .publish_candidate(&bytes)
            .map_err(|_| CoreError::StorageUnavailable)?;
        let configuration = validation_path.join("mihomo.candidate.json");
        let child = Command::new(binary)
            .arg("-t")
            .arg("-d")
            .arg(&validation_path)
            .arg("-f")
            .arg(&configuration)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| CoreError::CoreUnavailable)?;
        wait_validation(child, deadline)?;
        // All validation, including geodata recovery attempts, occurs off the published directory.
        for (filename, bytes) in &self.resources {
            storage
                .publish_rule_resource(filename, bytes)
                .map_err(|_| CoreError::StorageUnavailable)?;
        }
        storage
            .publish_runtime(&bytes)
            .map_err(|_| CoreError::StorageUnavailable)?;
        storage
            .retire_rule_resources(&self.resources.keys().map(String::as_str).collect())
            .map_err(|_| CoreError::StorageUnavailable)?;
        Ok(runtime.join("mihomo.json"))
    }
}

fn wait_validation(mut child: std::process::Child, deadline: Instant) -> Result<(), CoreError> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err(CoreError::ValidationRejected),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::CoreUnavailable);
            }
            Ok(None) => {}
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CoreError::ValidationTimedOut);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(crate) fn check_binary(path: &Path) -> Result<(), CoreError> {
    let file = std::fs::File::open(path).map_err(|_| CoreError::CoreUnavailable)?;
    let metadata = file.metadata().map_err(|_| CoreError::CoreUnavailable)?;
    if !metadata.is_file() || metadata.len() > 128 * 1024 * 1024 {
        return Err(CoreError::CoreUnavailable);
    }
    let mut file = file.take(128 * 1024 * 1024 + 1);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65_536];
    loop {
        let bytes = file
            .read(&mut buffer)
            .map_err(|_| CoreError::CoreUnavailable)?;
        if bytes == 0 {
            break;
        }
        hasher.update(&buffer[..bytes]);
    }
    if format!("{:x}", hasher.finalize()) != MIHOMO_LINUX_AMD64_SHA256 {
        return Err(CoreError::CoreUnavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
