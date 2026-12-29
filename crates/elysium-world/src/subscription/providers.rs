//! Provider resolution is supplied by the authenticated host, never by parsing.
use super::*;

pub const MAX_PROVIDERS: usize = 16;
const MAX_GROUPS: usize = 128;

#[derive(Serialize)]
pub struct ProviderRequest {
    pub name: String,
    pub url: String,
    #[serde(rename = "userAgent", skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeGroup {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub node_count: usize,
    #[serde(skip)]
    pub nodes: BTreeSet<NodeId>,
}

/// State captured for each remote provider during source import.
/// Pending providers do not produce placeholder nodes or implicit DIRECT nodes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProviderState {
    Ready,
    Pending,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderStatus {
    pub status: ProviderState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub node_count: usize,
}

pub(super) struct Expansion {
    pub membership: BTreeMap<String, Vec<usize>>,
    pub unavailable: BTreeSet<String>,
    pub hosts: BTreeMap<String, Value>,
}

pub(super) fn valid_pending_error(code: &str) -> bool {
    matches!(
        code,
        "world_provider_connect_failed"
            | "world_provider_timeout"
            | "world_provider_tls_failed"
            | "world_provider_http_unauthorized"
            | "world_provider_http_forbidden"
            | "world_provider_http_not_found"
            | "world_provider_http_rate_limited"
            | "world_provider_http_server_failed"
            | "world_provider_http_rejected"
            | "world_provider_tool_unavailable"
            | "world_provider_empty"
    )
}

fn invalid() -> ImportError {
    ImportError::new(ImportErrorCode::InvalidProvider)
}
fn group_error() -> ImportError {
    ImportError::new(ImportErrorCode::InvalidGroup)
}

fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

pub(crate) fn document(bytes: &[u8]) -> Result<Value, ImportError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(ImportError::new(ImportErrorCode::InputTooLarge));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid())?
        .trim_start_matches('\u{feff}')
        .trim();
    parse_document(text).map(|(document, _)| document)
}

/// URLs are private execution inputs. Do not expose this plan as an HTTP response.
pub fn requests(bytes: &[u8]) -> Result<Vec<ProviderRequest>, ImportError> {
    let value = document(bytes)?;
    let Some(providers) = value.get("proxy-providers") else {
        return Ok(Vec::new());
    };
    let providers = providers
        .as_object()
        .filter(|v| v.len() <= MAX_PROVIDERS)
        .ok_or_else(invalid)?;
    let mut result = Vec::new();
    for (name, provider) in providers {
        if !label(name) || !provider.is_object() {
            return Err(invalid());
        }
        // Applying these fields incorrectly would select a different route.
        for key in ["filter", "exclude-filter", "exclude-type"] {
            if provider
                .get(key)
                .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
            {
                return Err(ImportError::new(ImportErrorCode::UnsupportedProviderOption));
            }
        }
        if provider
            .get("proxy")
            .is_some_and(|value| !value.is_null() && !matches!(value.as_str(), Some("" | "DIRECT")))
        {
            return Err(ImportError::new(ImportErrorCode::UnsupportedProviderOption));
        }
        let user_agent = crate::subscription_headers::user_agent(provider.get("header"))
            .map_err(|_| ImportError::new(ImportErrorCode::UnsupportedProviderOption))?;
        let mut headers = crate::subscription_headers::headers(provider.get("header"))
            .map_err(|_| ImportError::new(ImportErrorCode::UnsupportedProviderOption))?;
        headers.retain(|name, _| !name.eq_ignore_ascii_case("User-Agent"));
        match provider["type"].as_str() {
            Some("inline") if provider["payload"].is_array() => {}
            Some("http") => {
                let url = provider["url"]
                    .as_str()
                    .filter(|url| url.len() <= 8192)
                    .ok_or_else(invalid)?;
                result.push(ProviderRequest {
                    name: name.clone(),
                    url: url.into(),
                    user_agent,
                    headers,
                });
            }
            _ => return Err(ImportError::new(ImportErrorCode::UnsupportedProviderOption)),
        }
    }
    Ok(result)
}

/// Flatten nodes into the private effective document while retaining group edges.
/// The store separately retains the exact original input and downloaded snapshots.
pub(super) fn expand(
    value: &mut Value,
    resolved: &BTreeMap<String, String>,
    pending: &BTreeMap<String, String>,
    routing: bool,
) -> Result<Expansion, ImportError> {
    let providers = value.get("proxy-providers").cloned();
    let Some(providers) = providers else {
        if !resolved.is_empty() || !pending.is_empty() {
            return Err(invalid());
        }
        return Ok(Expansion {
            membership: BTreeMap::new(),
            unavailable: BTreeSet::new(),
            hosts: BTreeMap::new(),
        });
    };
    if value.get("outbounds").is_some() {
        return Err(ImportError::new(ImportErrorCode::AmbiguousFormat));
    }
    let providers = providers.as_object().ok_or_else(invalid)?;
    if providers.len() > MAX_PROVIDERS
        || resolved.len() > MAX_PROVIDERS
        || pending.len() > MAX_PROVIDERS
    {
        return Err(invalid());
    }
    if resolved
        .keys()
        .any(|name| providers.get(name).is_none_or(|p| p["type"] != "http"))
        || pending
            .keys()
            .any(|name| providers.get(name).is_none_or(|p| p["type"] != "http"))
        || resolved.keys().any(|name| pending.contains_key(name))
    {
        return Err(invalid());
    }
    let root = value.as_object_mut().ok_or_else(invalid)?;
    let entries = root
        .entry("proxies")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(invalid)?;
    let mut membership = BTreeMap::new();
    let mut unavailable = BTreeSet::new();
    let mut hosts = BTreeMap::new();
    for (name, provider) in providers {
        if pending.contains_key(name) {
            unavailable.insert(name.clone());
            continue;
        }
        let payload = if provider["type"] == "inline" {
            provider["payload"].clone()
        } else {
            let bytes = resolved
                .get(name)
                .ok_or_else(|| ImportError::new(ImportErrorCode::ProviderUnavailable))?;
            let downloaded = document(bytes.as_bytes())?;
            // Provider downloads are node lists, not recursively executable configs.
            if downloaded.get("proxy-providers").is_some() {
                return Err(invalid());
            }
            if downloaded["dns"]["use-hosts"] != false && let Some(entries) = downloaded.get("hosts") {
                hosts.insert(name.clone(), entries.clone());
            }
            downloaded["proxies"].clone()
        };
        let payload = payload.as_array().ok_or_else(invalid)?;
        if entries.len().saturating_add(payload.len()) > MAX_NODE_ENTRIES {
            return Err(ImportError::new(ImportErrorCode::TooManyEntries));
        }
        let start = entries.len();
        let overrides = provider.get("override").filter(|v| !v.is_null());
        if overrides.is_some_and(|v| !v.is_object()) {
            return Err(invalid());
        }
        let decoration = |key: &str| -> Result<&str, ImportError> {
            match overrides.and_then(|v| v.get(key)) {
                None => Ok(""),
                Some(value) => value
                    .as_str()
                    .filter(|v| v.len() <= 128 && !v.chars().any(char::is_control))
                    .ok_or_else(invalid),
            }
        };
        let prefix = decoration("additional-prefix")?;
        let suffix = decoration("additional-suffix")?;
        for entry in payload {
            if routing && !super::named(entry) {
                continue;
            }
            let mut node = entry.clone();
            if let Some(overrides) = overrides.and_then(Value::as_object) {
                for (key, field) in overrides {
                    if matches!(key.as_str(), "additional-prefix" | "additional-suffix") {
                        continue;
                    }
                    if !matches!(
                        key.as_str(),
                        "udp"
                            | "tfo"
                            | "mptcp"
                            | "ip-version"
                            | "dialer-proxy"
                            | "skip-cert-verify"
                            | "name-cert-verify"
                    ) {
                        return Err(ImportError::new(ImportErrorCode::UnsupportedProviderOption));
                    }
                    node.as_object_mut()
                        .ok_or_else(invalid)?
                        .insert(key.clone(), field.clone());
                }
            }
            if !prefix.is_empty() || !suffix.is_empty() {
                let name = node
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                let decorated = format!("{prefix}{name}{suffix}");
                node.as_object_mut()
                    .ok_or_else(invalid)?
                    .insert("name".into(), decorated.into());
            }
            entries.push(node);
        }
        membership.insert(name.clone(), (start..entries.len()).collect());
    }
    Ok(Expansion {
        membership,
        unavailable,
        hosts,
    })
}

fn group_id(kind: &str, name: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"world/group/v1\0");
    hash.update(kind);
    hash.update(b"\0");
    hash.update(name);
    NodeId(hash.finalize().into()).as_hex()
}

pub(super) fn groups(
    value: &Value,
    nodes: &[Node],
    expansion: Expansion,
    group_member_budget: Option<usize>,
) -> Result<Vec<NodeGroup>, ImportError> {
    let Expansion {
        membership: providers,
        unavailable,
        ..
    } = expansion;
    let entries = value["proxies"].as_array();
    let external_indexes: BTreeSet<usize> = providers.values().flatten().copied().collect();
    let top_nodes = entries
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(index, _)| !external_indexes.contains(index))
        .map(|(_, entry)| node_identity(entry, "proxies", "name"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut provider_nodes = BTreeMap::new();
    for (name, indexes) in providers {
        let members = indexes
            .into_iter()
            .map(|index| node_identity(&entries.ok_or_else(group_error)?[index], "proxies", "name"))
            .collect::<Result<BTreeSet<_>, _>>()?;
        provider_nodes.insert(name, members);
    }
    let provider_ids: BTreeSet<_> = provider_nodes.values().flatten().copied().collect();
    let mut names: BTreeMap<&str, BTreeSet<NodeId>> = BTreeMap::new();
    for node in nodes {
        for name in
            std::iter::once(node.name.as_str()).chain(node.aliases.iter().map(String::as_str))
        {
            names.entry(name).or_default().insert(node.id);
        }
    }
    if group_member_budget.is_some() {
        // A named but malformed member still exists in the runtime graph. It
        // must be resolvable as unavailable, never as a missing selector edge.
        for entry in entries.into_iter().flatten() {
            if let Some(name) = entry["name"].as_str()
                && !names.contains_key(name)
            {
                names
                    .entry(name)
                    .or_default()
                    .insert(node_identity(entry, "proxies", "name")?);
            }
        }
    }
    let mut definitions = BTreeMap::new();
    if let Some(raw) = value.get("proxy-groups") {
        let raw = raw
            .as_array()
            .filter(|raw| raw.len() <= MAX_GROUPS)
            .ok_or_else(group_error)?;
        for group in raw {
            let name = group["name"]
                .as_str()
                .filter(|name| label(name))
                .ok_or_else(group_error)?;
            if definitions.insert(name.to_owned(), group).is_some() {
                return Err(group_error());
            }
            for key in ["filter", "exclude-filter", "exclude-type"] {
                if group
                    .get(key)
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                {
                    return Err(ImportError::new(ImportErrorCode::UnsupportedProviderOption));
                }
            }
        }
    }
    struct Graph<'a> {
        definitions: &'a BTreeMap<String, &'a Value>,
        providers: &'a BTreeMap<String, BTreeSet<NodeId>>,
        nodes: &'a [Node],
        provider_nodes: &'a BTreeSet<NodeId>,
        top_nodes: &'a BTreeSet<NodeId>,
        names: &'a BTreeMap<&'a str, BTreeSet<NodeId>>,
        unavailable: &'a BTreeSet<String>,
        visiting: BTreeSet<String>,
        cache: BTreeMap<String, Option<BTreeSet<NodeId>>>,
        edges: usize,
        remaining_members: Option<usize>,
    }
    impl Graph<'_> {
        fn resolve(&mut self, name: &str) -> Result<Option<BTreeSet<NodeId>>, ImportError> {
            if let Some(cached) = self.cache.get(name) {
                return Ok(cached.clone());
            }
            if self.visiting.len() >= 16 || !self.visiting.insert(name.into()) {
                return Err(group_error());
            }
            let group = *self.definitions.get(name).ok_or_else(group_error)?;
            let mut members = BTreeSet::new();
            if group["include-all"] == true {
                members.extend(self.nodes.iter().map(|node| node.id));
            }
            if group["include-all-proxies"] == true {
                members.extend(self.top_nodes);
            }
            if group["include-all-providers"] == true {
                members.extend(self.provider_nodes);
            }
            for field in ["proxies", "use"] {
                if let Some(list) = group.get(field) {
                    for target in list.as_array().ok_or_else(group_error)? {
                        self.edges += 1;
                        if self.edges > MAX_NODE_ENTRIES {
                            return Err(group_error());
                        }
                        let target = target.as_str().ok_or_else(group_error)?;
                        if field == "use" {
                            if self.unavailable.contains(target) {
                                self.visiting.remove(name);
                                self.cache.insert(name.into(), None);
                                return Ok(None);
                            }
                            members.extend(self.providers.get(target).ok_or_else(group_error)?);
                        } else if matches!(target, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS") {
                            continue;
                        } else if self.definitions.contains_key(target) {
                            let Some(resolved) = self.resolve(target)? else {
                                self.visiting.remove(name);
                                self.cache.insert(name.into(), None);
                                return Ok(None);
                            };
                            members.extend(resolved);
                        } else {
                            let found = self.names.get(target).ok_or_else(group_error)?;
                            if found.len() != 1 {
                                return Err(group_error());
                            }
                            members.extend(found);
                        }
                    }
                }
            }
            self.visiting.remove(name);
            if let Some(remaining) = &mut self.remaining_members {
                *remaining = remaining
                    .checked_sub(members.len())
                    .ok_or_else(group_error)?;
            }
            self.cache.insert(name.into(), Some(members.clone()));
            Ok(Some(members))
        }
    }
    let mut graph = Graph {
        definitions: &definitions,
        providers: &provider_nodes,
        nodes,
        provider_nodes: &provider_ids,
        top_nodes: &top_nodes,
        names: &names,
        unavailable: &unavailable,
        visiting: BTreeSet::new(),
        cache: BTreeMap::new(),
        edges: 0,
        remaining_members: group_member_budget,
    };
    let mut result = Vec::new();
    for name in definitions.keys() {
        let Some(members) = graph.resolve(name)? else {
            continue;
        };
        result.push(NodeGroup {
            id: group_id("group", name),
            name: name.clone(),
            kind: "group",
            node_count: members.len(),
            nodes: members,
        });
    }
    for (name, members) in provider_nodes {
        result.push(NodeGroup {
            id: group_id("provider", &name),
            name,
            kind: "provider",
            node_count: members.len(),
            nodes: members,
        });
    }
    Ok(result)
}
