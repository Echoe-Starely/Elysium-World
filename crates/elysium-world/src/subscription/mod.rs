//! Local, bounded subscription import. Parsing does not grant runtime capability.

mod providers;
pub(crate) use providers::document as parse_resource_document;
mod value;
pub use providers::{NodeGroup, ProviderRequest, ProviderState, ProviderStatus};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use value::Document;

pub const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_NODE_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Dialect {
    Mihomo,
    SingBox,
}

impl Dialect {
    fn fields(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Mihomo => ("proxies", "name", "port"),
            Self::SingBox => ("outbounds", "tag", "server_port"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportErrorCode {
    InputTooLarge,
    InvalidUtf8,
    RejectedDocument,
    UnknownFormat,
    AmbiguousFormat,
    InvalidCollection,
    TooManyEntries,
    InvalidNode,
    EmptyNodes,
    InvalidProvider,
    InvalidGroup,
    ProviderUnavailable,
    UnsupportedProviderOption,
}

/// Values and parser excerpts are deliberately absent from public errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportError {
    pub code: ImportErrorCode,
    pub item: Option<usize>,
    pub field: Option<&'static str>,
    pub line: Option<u64>,
    pub column: Option<u64>,
}

impl ImportError {
    fn new(code: ImportErrorCode) -> Self {
        Self {
            code,
            item: None,
            field: None,
            line: None,
            column: None,
        }
    }

    fn node(item: usize, field: &'static str) -> Self {
        Self {
            item: Some(item + 1),
            field: Some(field),
            ..Self::new(ImportErrorCode::InvalidNode)
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "subscription {:?}", self.code)?;
        if let Some(item) = self.item {
            write!(formatter, " at item {item}")?;
        }
        if let Some(field) = self.field {
            write!(formatter, " field {field}")?;
        }
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(formatter, " at line {line}, column {column}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ImportError {}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NodeId([u8; 32]);

impl NodeId {
    pub fn as_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = String::with_capacity(64);
        for byte in self.0 {
            text.push(HEX[(byte >> 4) as usize] as char);
            text.push(HEX[(byte & 15) as usize] as char);
        }
        text
    }
}

pub struct Node {
    pub id: NodeId,
    pub name: String,
    pub aliases: BTreeSet<String>,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    index: usize,
}

pub struct Catalog {
    dialect: Dialect,
    nodes: Vec<Node>,
    document: Value,
    input_bytes: usize,
    duplicate_entries: usize,
    other_entries: usize,
    groups: Vec<NodeGroup>,
    provider_membership: BTreeMap<String, Vec<usize>>,
    provider_hosts: BTreeMap<String, Value>,
    provider_statuses: BTreeMap<String, ProviderStatus>,
    top_level_count: usize,
}

impl fmt::Debug for Catalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Catalog")
            .field("dialect", &self.dialect)
            .field("nodes", &self.nodes.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub dialect: Dialect,
    pub nodes: usize,
    pub duplicate_entries: usize,
    pub preserved_non_node_entries: usize,
    pub runtime_validation_required: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_statuses: BTreeMap<String, ProviderStatus>,
}

impl Catalog {
    pub fn configuration_document(bytes: &[u8]) -> Result<Value, ImportError> {
        providers::document(bytes)
    }
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub fn groups(&self) -> &[NodeGroup] {
        &self.groups
    }

    /// Expanded names in subscription order, including any provider decorations.
    pub fn provider_members(&self, name: &str) -> Option<impl Iterator<Item = &str>> {
        let entries = self.document.get("proxies")?.as_array()?;
        Some(self.provider_membership.get(name)?.iter().map(|&index| {
            entries[index]["name"]
                .as_str()
                .expect("validated proxy name")
        }))
    }
    pub fn top_level_nodes(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.nodes
            .iter()
            .filter(|node| node.index < self.top_level_count)
            .map(|node| node.id)
    }

    pub fn provider_requests(bytes: &[u8]) -> Result<Vec<ProviderRequest>, ImportError> {
        providers::requests(bytes)
    }

    /// A remote provider contributes only its node list to the parent profile.
    pub fn validate_provider_payload(bytes: &[u8]) -> Result<(), ImportError> {
        Self::validated_provider_document(bytes).map(|_| ())
    }

    pub fn validated_provider_document(bytes: &[u8]) -> Result<Value, ImportError> {
        let doc = providers::document(bytes)?;
        if doc.get("proxy-providers").is_some()
            || !doc["proxies"].as_array().is_some_and(|nodes| {
                !nodes.is_empty()
                    && nodes.len() <= MAX_NODE_ENTRIES
                    && nodes
                        .iter()
                        .any(|node| named(node) && node["type"].is_string())
            })
        {
            return Err(ImportError::new(ImportErrorCode::InvalidProvider));
        }
        Ok(doc)
    }

    pub fn provider_hosts(&self) -> &BTreeMap<String, Value> {
        &self.provider_hosts
    }

    pub fn provider_statuses(&self) -> &BTreeMap<String, ProviderStatus> {
        &self.provider_statuses
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ImportError> {
        Self::parse_with_providers(bytes, &BTreeMap::new())
    }

    pub fn parse_with_providers(
        bytes: &[u8],
        resolved: &BTreeMap<String, String>,
    ) -> Result<Self, ImportError> {
        Self::parse_with_provider_statuses(bytes, resolved, &BTreeMap::new())
    }

    /// Parse a source while retaining usable providers when one or more remote
    /// downloads are pending. `pending` maps provider names to fixed,
    /// credential-free transport error codes supplied by the host.
    pub fn parse_with_provider_statuses(
        bytes: &[u8],
        resolved: &BTreeMap<String, String>,
        pending: &BTreeMap<String, String>,
    ) -> Result<Self, ImportError> {
        Self::parse_catalog(bytes, resolved, pending, None)
    }

    /// Bound even the intermediate flattened group index when preparing a live route table.
    pub fn parse_for_routing(
        bytes: &[u8],
        resolved: &BTreeMap<String, String>,
    ) -> Result<Self, ImportError> {
        Self::parse_catalog(bytes, resolved, &BTreeMap::new(), Some(MAX_NODE_ENTRIES))
    }

    fn parse_catalog(
        bytes: &[u8],
        resolved: &BTreeMap<String, String>,
        pending: &BTreeMap<String, String>,
        group_member_budget: Option<usize>,
    ) -> Result<Self, ImportError> {
        if pending
            .values()
            .any(|error| !providers::valid_pending_error(error))
        {
            return Err(ImportError::new(ImportErrorCode::InvalidProvider));
        }
        let input_bytes = bytes
            .len()
            .saturating_add(resolved.values().map(String::len).sum::<usize>());
        if input_bytes > MAX_INPUT_BYTES {
            return Err(ImportError::new(ImportErrorCode::InputTooLarge));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ImportError::new(ImportErrorCode::InvalidUtf8))?
            .trim_start_matches('\u{feff}')
            .trim();
        Self::provider_requests(bytes)?;
        let (mut document, json) = parse_document(text)?;
        let routing = group_member_budget.is_some();
        if routing && let Some(list) = document.get_mut("proxies").and_then(Value::as_array_mut) {
            if list.len() > MAX_NODE_ENTRIES {
                return Err(ImportError::new(ImportErrorCode::TooManyEntries));
            }
            list.retain(named);
        }
        let top_level_count = document["proxies"].as_array().map_or(0, Vec::len);
        let mut expansion = providers::expand(&mut document, resolved, pending, routing)?;
        if routing && let Some(list) = document.get_mut("proxies").and_then(Value::as_array_mut) {
            for entry in list {
                normalize_node(entry);
            }
        }
        let root = document
            .as_object()
            .ok_or_else(|| ImportError::new(ImportErrorCode::UnknownFormat))?;
        let dialect = match (root.contains_key("proxies"), root.contains_key("outbounds")) {
            (true, false) => Dialect::Mihomo,
            (false, true) => Dialect::SingBox,
            (true, true) => return Err(ImportError::new(ImportErrorCode::AmbiguousFormat)),
            _ => return Err(ImportError::new(ImportErrorCode::UnknownFormat)),
        };
        if dialect == Dialect::SingBox && !json {
            return Err(ImportError::new(ImportErrorCode::RejectedDocument));
        }
        let (collection, name_field, port_field) = dialect.fields();
        let entries = document[collection]
            .as_array()
            .ok_or_else(|| ImportError::new(ImportErrorCode::InvalidCollection))?;
        if entries.len() > MAX_NODE_ENTRIES {
            return Err(ImportError::new(ImportErrorCode::TooManyEntries));
        }
        let mut nodes: Vec<Node> = Vec::new();
        let mut identities: BTreeMap<NodeId, usize> = BTreeMap::new();
        let mut duplicate_entries = 0;
        let mut other_entries = 0;
        for (index, entry) in entries.iter().enumerate() {
            entry
                .as_object()
                .ok_or_else(|| ImportError::node(index, collection))?;
            // Leave invalid rows in the routing document for per-node diagnostics.
            // Never create a usable endpoint or a catalog identity from a broken row.
            let kind = entry["type"].as_str().unwrap_or_default();
            let logical = dialect == Dialect::Mihomo && matches!(kind,
                "direct" | "dns" | "reject" | "rematch" | "tailscale" | "zerotier" | "easytier");
            let node_port = entry[port_field].as_u64().or_else(|| {
                if kind != "mieru" || entry.get(port_field).is_some() { return None; }
                entry["port-range"].as_str()?.split('-').next()?.parse().ok()
            });
            if routing
                && dialect == Dialect::Mihomo
                && !logical
                && (required_text(entry, "type", index).is_err()
                    || required_text(entry, "server", index).is_err()
                    || entry["server"]
                        .as_str()
                        .is_some_and(|s| s.chars().any(char::is_whitespace))
                    || !matches!(node_port, Some(1..=65535)))
            {
                continue;
            }
            let protocol = required_text(entry, "type", index)?;
            if dialect == Dialect::SingBox
                && matches!(
                    protocol,
                    "direct" | "block" | "dns" | "selector" | "urltest"
                )
            {
                other_entries += 1;
                continue;
            }
            let name = required_text(entry, name_field, index)?;
            // Logical outbounds have no network endpoint. The catalog uses
            // empty/zero only for display, never as an address to dial.
            let server = if logical { "" } else { required_text(entry, "server", index)? };
            if server.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ImportError::node(index, "server"));
            }
            let port = if logical { 0 } else { node_port
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| ImportError::node(index, port_field))? };
            // serde_json's default map is ordered. Every connection field,
            // including unknown options, participates in the identity.
            let id = node_identity(entry, collection, name_field)?;
            if let Some(&existing) = identities.get(&id) {
                let existing: &mut Node = &mut nodes[existing];
                if existing.name != name {
                    existing.aliases.insert(name.to_owned());
                }
                duplicate_entries += 1;
                continue;
            }
            identities.insert(id, nodes.len());
            nodes.push(Node {
                id,
                name: name.to_owned(),
                aliases: BTreeSet::new(),
                protocol: protocol.to_owned(),
                server: server.to_owned(),
                port,
                index,
            });
        }
        if nodes.is_empty() {
            return Err(ImportError::new(ImportErrorCode::EmptyNodes));
        }
        let provider_statuses = {
            let declared = document
                .get("proxy-providers")
                .and_then(Value::as_object)
                .into_iter()
                .flatten();
            let mut statuses = BTreeMap::new();
            for (name, provider) in declared {
                if provider["type"] == "inline" {
                    let count = provider["payload"].as_array().map_or(0, Vec::len);
                    statuses.insert(
                        name.clone(),
                        ProviderStatus {
                            status: ProviderState::Ready,
                            error: None,
                            node_count: count,
                        },
                    );
                } else if let Some(error) = pending.get(name) {
                    statuses.insert(
                        name.clone(),
                        ProviderStatus {
                            status: ProviderState::Pending,
                            error: Some(error.clone()),
                            node_count: 0,
                        },
                    );
                } else if resolved.contains_key(name) {
                    let count = expansion.membership.get(name).map_or(0, Vec::len);
                    statuses.insert(
                        name.clone(),
                        ProviderStatus {
                            status: ProviderState::Ready,
                            error: None,
                            node_count: count,
                        },
                    );
                }
            }
            statuses
        };
        let provider_membership = expansion.membership.clone();
        let provider_hosts = std::mem::take(&mut expansion.hosts);
        let groups = providers::groups(&document, &nodes, expansion, group_member_budget)?;
        // Remove group definitions whose dependency closure contains a pending
        // provider. Runtime graph construction must never see an empty or
        // unresolved selector. The exact input is retained separately.
        if !pending.is_empty() {
            let available: BTreeSet<_> = groups
                .iter()
                .filter(|group| group.kind == "group")
                .map(|group| group.name.as_str())
                .collect();
            if let Some(raw) = document
                .get_mut("proxy-groups")
                .and_then(Value::as_array_mut)
            {
                raw.retain(|group| {
                    group["name"]
                        .as_str()
                        .is_some_and(|name| available.contains(name))
                });
            }
        }
        Ok(Self {
            dialect,
            nodes,
            document,
            input_bytes,
            duplicate_entries,
            other_entries,
            groups,
            provider_membership,
            provider_hosts,
            provider_statuses,
            top_level_count,
        })
    }

    /// Original dialect and complete fields, for a future versioned core adapter.
    /// Contains credentials. Keep it out of logs and unauthenticated responses.
    pub fn document(&self) -> &Value {
        &self.document
    }

    pub fn node_configuration(&self, node: &Node) -> Option<&Value> {
        let stored = self.nodes.iter().find(|stored| stored.id == node.id)?;
        self.document[self.dialect.fields().0].get(stored.index)
    }

    pub fn summary(&self) -> ImportSummary {
        ImportSummary {
            dialect: self.dialect,
            nodes: self.nodes.len(),
            duplicate_entries: self.duplicate_entries,
            preserved_non_node_entries: self.other_entries,
            runtime_validation_required: true,
            provider_statuses: self.provider_statuses.clone(),
        }
    }
}

pub(crate) fn named(entry: &Value) -> bool {
    entry["name"]
        .as_str()
        .is_some_and(|n| !n.trim().is_empty() && n.len() <= 256 && !n.chars().any(char::is_control))
}

fn normalize_node(entry: &mut Value) {
    let Some(map) = entry.as_object_mut() else {
        return;
    };
    if let Some(protocol) = map.get("type").and_then(Value::as_str) {
        let kind = protocol.trim().to_ascii_lowercase();
        let kind = match kind.as_str() {
            "shadowsocks" => "ss",
            "shadowsocksr" | "shadowsocks-r" => "ssr",
            "wg" => "wireguard",
            "hy2" | "hysteria-2" => "hysteria2",
            other => other,
        };
        map.insert("type".into(), kind.into());
        if kind == "wireguard"
            && let Some(peers) = map.get_mut("peers").and_then(Value::as_array_mut)
        {
            for p in peers.iter_mut() {
                if let Some(port) = p["port"].as_str().and_then(|s| s.parse::<u16>().ok()) {
                    p["port"] = port.into();
                }
            }
            // The catalog identifies an interface by its first peer. Keep the
            // complete list in the node identity and validate all of it at dial time.
            if let Some(first) = peers.first() {
                let (server, port) = (first["server"].clone(), first["port"].clone());
                map.entry("server").or_insert(server);
                map.entry("port").or_insert(port);
            }
        }
        if matches!(kind, "hysteria2" | "hysteria") {
            if kind == "hysteria2" {
            for (legacy, key) in [
                ("mport", "ports"),
                ("auth", "password"),
                ("obfs_password", "obfs-password"),
                ("hopInterval", "hop-interval"),
            ] {
                if let Some(v) = map.remove(legacy) {
                    if map.get(key).is_some_and(|orig| orig != &v) {
                        map.insert(legacy.into(), v);
                    } else {
                        map.insert(key.into(), v);
                    }
                }
            }
            }
            if !map.contains_key("port")
                && let Some(s) = map.get("ports").and_then(Value::as_str)
            {
                if let Some(n) = s
                    .split(['-', ':', ',', '/'])
                    .next()
                    .and_then(|v| v.trim().parse::<u16>().ok())
                {
                    map.insert("port".into(), n.into());
                }
            }
        }
    }
    for key in ["port", "alterId", "version"] {
        if let Some(n) = map
            .get(key)
            .and_then(Value::as_str)
            .and_then(|v| v.parse::<u16>().ok())
        {
            map.insert(key.into(), n.into());
        }
    }
    if let Some(v) = map.get("alpn").and_then(Value::as_str) {
        map.insert(
            "alpn".into(),
            Value::Array(v.split(',').map(|a| a.trim().into()).collect()),
        );
    }
}

fn node_identity(entry: &Value, collection: &str, name_field: &str) -> Result<NodeId, ImportError> {
    let object = entry
        .as_object()
        .ok_or_else(|| ImportError::new(ImportErrorCode::InvalidNode))?;
    let mut hasher = Sha256::new();
    hasher.update(b"world/node/v1");
    hasher.update(collection.as_bytes());
    for (key, value) in object.iter().filter(|(key, _)| key.as_str() != name_field) {
        serde_json::to_writer(&mut hasher, &(key, value)).expect("JSON digest serialization");
    }
    Ok(NodeId(hasher.finalize().into()))
}

fn required_text<'a>(
    entry: &'a Value,
    field: &'static str,
    index: usize,
) -> Result<&'a str, ImportError> {
    entry[field]
        .as_str()
        .filter(|text| !text.trim().is_empty() && !text.chars().any(char::is_control))
        .ok_or_else(|| ImportError::node(index, field))
}

fn parse_document(text: &str) -> Result<(Value, bool), ImportError> {
    if let Some(document) = crate::share::parse(text) {
        return document
            .map(|v| (v, false))
            .ok_or_else(|| ImportError::new(ImportErrorCode::RejectedDocument));
    }
    if text.starts_with('<') || text.is_empty() {
        return Err(ImportError::new(ImportErrorCode::UnknownFormat));
    }
    if text.starts_with('{') || text.starts_with('[') {
        match serde_json::from_str::<Document>(text) {
            Ok(value) => return Ok((value.0, true)),
            Err(error) if text.starts_with("{\"") => {
                return Err(ImportError {
                    line: Some(error.line() as u64),
                    column: Some(error.column() as u64),
                    ..ImportError::new(ImportErrorCode::RejectedDocument)
                });
            }
            Err(_) => {}
        }
    }
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_documents: 1, max_depth: 64, max_nodes: 200_000, max_events: 400_000,
            max_total_scalar_bytes: MAX_INPUT_BYTES * 2, max_total_comment_bytes: MAX_INPUT_BYTES,
            max_anchors: 10_000, max_aliases: 20_000,
            max_recorded_anchor_events: 200_000, max_recorded_anchor_bytes: MAX_INPUT_BYTES,
            enforce_alias_anchor_ratio: false,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 200_000, max_replay_stack_depth: 32,
            max_alias_expansions_per_anchor: MAX_NODE_ENTRIES,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        reject_unsupported_tags: true,
        with_snippet: false,
        strict_booleans: true,
    };
    serde_saphyr::from_str_with_options::<Document>(text, options)
        .map(|value| (value.0, false))
        .map_err(|error| {
            let location = error.location();
            ImportError {
                line: location.map(|l| l.line()),
                column: location.map(|l| l.column()),
                ..ImportError::new(ImportErrorCode::RejectedDocument)
            }
        })
}

mod store;
pub use store::{ImportChange, NodeChoice, SourceId, SourceState, SubscriptionStore, UpdateError};

mod persistence;
pub use persistence::{PersistentStore, StorageError};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod provider_tests;
