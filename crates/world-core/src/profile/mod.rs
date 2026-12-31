//! A validated snapshot of the subscription, selected group members and TCP routes.
mod automatic;
mod desktop;
mod nodes;
pub(crate) mod resources;
mod rules;
mod source;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use elysium_world::subscription::{Catalog, Dialect, MAX_NODE_ENTRIES};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    config::{Front, Landing},
    diagnostics::RejectReason,
    socks::Target,
};
use nodes::Node;
use rules::{Match, Rule};
pub(crate) use source::Inputs;
pub(crate) use source::{ProviderErrors, refresh as refresh_inputs};

#[derive(Clone, Copy)]
pub(crate) enum ProcessOrigin {
    LanClient,
    Unattributed,
    Transparent(std::net::IpAddr),
}

impl ProcessOrigin {
    pub(crate) fn transparent(peer: std::net::IpAddr) -> Self {
        Self::Transparent(peer.to_canonical())
    }

    pub(crate) fn resolve(self) -> Self {
        let Self::Transparent(peer) = self else {
            return self;
        };
        #[cfg(target_os = "linux")]
        if !peer.is_loopback()
            && let Ok(mut interfaces) = nix::ifaddrs::getifaddrs()
        {
            let local = interfaces.any(|interface| {
                interface.address.is_some_and(|addr| {
                    addr.as_sockaddr_in()
                        .is_some_and(|a| std::net::IpAddr::V4(a.ip()) == peer)
                        || addr
                            .as_sockaddr_in6()
                            .is_some_and(|a| std::net::IpAddr::V6(a.ip()).to_canonical() == peer)
                })
            });
            if !local {
                return Self::LanClient;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = peer;
        Self::Unattributed
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Clone)]
pub(crate) enum Route {
    Dns,
    Rematch {
        label: Option<String>,
        table: Option<String>,
    },
    Proxy {
        front: Arc<Front>,
        landing: Option<Arc<Landing>>,
        udp: bool,
    },
    Direct,
    DesktopFront,
    Reject,
}

impl Route {
    pub(crate) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dns, Self::Dns)
            | (Self::Direct, Self::Direct)
            | (Self::DesktopFront, Self::DesktopFront)
            | (Self::Reject, Self::Reject) => true,
            (Self::Rematch { label: a, table: x }, Self::Rematch { label: b, table: y }) => {
                a == b && x == y
            }
            (
                Self::Proxy {
                    front: a,
                    landing: x,
                    udp: ua,
                },
                Self::Proxy {
                    front: b,
                    landing: y,
                    udp: ub,
                },
            ) => {
                ua == ub
                    && Arc::ptr_eq(a, b)
                    && match (x, y) {
                        (None, None) => true,
                        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GlobalOutboundError {
    Required,
    Ambiguous,
    Unusable,
}

impl GlobalOutboundError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Required => "world_global_outbound_required",
            Self::Ambiguous => "world_global_outbound_ambiguous",
            Self::Unusable => "world_global_outbound_unusable",
        }
    }
}

impl From<GlobalOutboundError> for io::Error {
    fn from(error: GlobalOutboundError) -> Self {
        invalid(error.code())
    }
}

struct Graph {
    desktop: desktop::DesktopFronts,
    local_rules: bool,
    groups: BTreeMap<String, Vec<String>>,
    automatic: BTreeMap<String, automatic::Automatic>,
    nodes: BTreeMap<String, Node>,
    unusable_subscription: Option<&'static str>,
    rules: Vec<Rule>,
    primary_count: usize,
    tables: BTreeMap<String, std::ops::Range<usize>>,
    has_resolving_rules: bool,
    rule_titles: Vec<String>,
    public_nodes: BTreeMap<String, Value>,
    fingerprint: [u8; 32],
    preconnect: bool,
    dns: Option<Arc<crate::dns::Policy>>,
}

pub(crate) struct Profile {
    graph: Arc<Graph>,
    selections: BTreeMap<String, String>,
    routes: Vec<Route>,
    standby: RwLock<StandbySetting>,
    #[cfg(target_os = "linux")]
    pub(crate) udp_rejections: Arc<crate::udp_route::RejectCache>,
    #[cfg(target_os = "linux")]
    pub(crate) proxy_quic: Arc<crate::transparent::proxy_quic::Detector>,
}

struct StandbySetting {
    configured: Option<bool>,
    pool: Option<Arc<crate::preconnect::Standby>>,
}

fn supported_fields(value: &Value, fields: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.keys().all(|k| fields.contains(&k.as_str())))
}

fn reserved(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "GLOBAL" | "COMPATIBLE"
    )
}

/// Account for repeated references across groups, including JSON quoting in status.
/// The remaining 1 MiB of the control reply budget covers bounded group names,
/// selections, registered profile IDs and the response envelope.
struct MemberBudget {
    count: usize,
    json_bytes: usize,
}
impl MemberBudget {
    fn new() -> Self {
        Self {
            count: MAX_NODE_ENTRIES,
            json_bytes: 3 * 1024 * 1024,
        }
    }
    fn take(&mut self, member: &str) -> io::Result<()> {
        // Node and group labels have already passed control-character validation.
        let escaped = member.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
        self.count = self
            .count
            .checked_sub(1)
            .ok_or_else(|| invalid("too many expanded group members"))?;
        self.json_bytes = self
            .json_bytes
            .checked_sub(member.len() + escaped + 3)
            .ok_or_else(|| invalid("expanded group labels exceed status budget"))?;
        Ok(())
    }
}

type GroupMembers = BTreeMap<String, Vec<String>>;
type AutoGroups = BTreeMap<String, automatic::Automatic>;
fn groups_from(catalog: &Catalog, names: &[&str]) -> io::Result<(GroupMembers, AutoGroups)> {
    let mut groups = BTreeMap::new();
    let mut automatic = BTreeMap::new();
    let mut budget = MemberBudget::new();
    let doc = catalog.document();
    let defs = doc.get("proxy-groups").and_then(Value::as_array);
    if defs.is_none_or(Vec::is_empty) && doc.get("rules").is_none() {
        // A pure node-list subscription has no policy. Make its first node
        // selectable by name, preserving the provider's original order.
        for name in names {
            budget.take(name)?;
        }
        groups.insert(
            "Proxies".into(),
            names.iter().map(|s| (*s).into()).collect(),
        );
        return Ok((groups, automatic));
    }
    let supplied: BTreeSet<_> = catalog
        .provider_statuses()
        .keys()
        .flat_map(|provider| catalog.provider_members(provider).into_iter().flatten())
        .collect();
    for def in defs.into_iter().flatten() {
        let name = def["name"]
            .as_str()
            .ok_or_else(|| invalid("invalid policy group"))?;
        let auto = matches!(def["type"].as_str(), Some("fallback" | "url-test"));
        if (!auto && def["type"] != "select")
            || !def.as_object().is_some_and(|obj| {
                obj.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "name"
                            | "type"
                            | "proxies"
                            | "use"
                            | "include-all"
                            | "include-all-proxies"
                            | "include-all-providers"
                            | "icon"
                            | "hidden"
                    ) || auto
                        && matches!(
                            k.as_str(),
                            "url"
                                | "interval"
                                | "timeout"
                                | "tolerance"
                                | "lazy"
                                | "expected-status"
                                | "disable-udp"
                        )
                })
            })
        {
            return Err(invalid("unsupported policy group type or option"));
        }
        if auto {
            automatic.insert(name.to_owned(), automatic::Automatic::parse(def)?);
        }
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        let mut add = |member: &str| -> io::Result<()> {
            if reserved(member) && !matches!(member, "DIRECT" | "REJECT") {
                return Err(invalid("unsupported builtin policy"));
            }
            if seen.insert(member.to_owned()) {
                budget.take(member)?;
                members.push(member.to_owned());
            }
            Ok(())
        };
        for member in def["proxies"].as_array().into_iter().flatten() {
            add(member
                .as_str()
                .ok_or_else(|| invalid("invalid group member"))?)?;
        }
        for provider in def["use"].as_array().into_iter().flatten() {
            let members = provider
                .as_str()
                .and_then(|p| catalog.provider_members(p))
                .ok_or_else(|| invalid("unknown proxy provider"))?;
            for member in members {
                add(member)?;
            }
        }
        let flag = |key| {
            def.get(key)
                .map(|v| v.as_bool().ok_or_else(|| invalid("invalid group flag")))
                .transpose()
        };
        let all = flag("include-all")?.unwrap_or(false);
        let local = flag("include-all-proxies")?.unwrap_or(false);
        let remote = flag("include-all-providers")?.unwrap_or(false);
        if all || local || remote {
            for &member in names {
                if all
                    || (local && !supplied.contains(member))
                    || (remote && supplied.contains(member))
                {
                    add(member)?;
                }
            }
        }
        if members.is_empty() || groups.insert(name.into(), members).is_some() {
            return Err(invalid("empty or duplicate policy group"));
        }
    }
    Ok((groups, automatic))
}

impl Graph {
    #[cfg(test)]
    fn compile(catalog: Catalog) -> io::Result<Self> {
        Self::compile_at(catalog, Path::new("."), false)
    }
    fn compile_at(catalog: Catalog, base: &Path, allow_files: bool) -> io::Result<Self> {
        let doc = catalog.document();
        if catalog.dialect() != Dialect::Mihomo
            || !supported_fields(
                doc,
                &[
                    "proxies",
                    "proxy-providers",
                    "proxy-groups",
                    "rules",
                    "sub-rules",
                    "mode",
                    "elysium-socks5-preconnect",
                    "elysium-desktop-fronts",
                    "elysium-anytls-preconnect",
                    "rule-providers",
                    "elysium-geosite-file",
                    "elysium-geoip-file",
                    "dns",
                    "hosts",
                    "ipv6",
                ],
            )
            || doc.get("mode").is_some_and(|v| v != "rule")
        {
            return Err(invalid("unsupported profile setting or mode"));
        }
        let preconnect = doc
            .get("elysium-socks5-preconnect")
            .map(|flag| {
                flag.as_bool()
                    .ok_or_else(|| invalid("invalid landing preconnect switch"))
            })
            .transpose()?
            .unwrap_or(false);
        // Older World exports may also contain this experimental flag. All three
        // fronts now follow the shared switch, including when this old flag is false.
        if doc
            .get("elysium-anytls-preconnect")
            .is_some_and(|v| !v.is_boolean())
        {
            return Err(invalid("invalid legacy AnyTLS preconnect flag"));
        }
        for provider in doc["proxy-providers"]
            .as_object()
            .into_iter()
            .flat_map(|p| p.values())
        {
            if !supported_fields(
                provider,
                &[
                    "type",
                    "url",
                    "path",
                    "interval",
                    "header",
                    "proxy",
                    "health-check",
                    "override",
                    "payload",
                ],
            ) {
                return Err(invalid("unsupported proxy provider option"));
            }
        }
        let mut nodes = BTreeMap::new();
        let mut public_nodes = BTreeMap::new();
        let provider_by_node: BTreeMap<_, _> = catalog
            .provider_statuses()
            .keys()
            .flat_map(|provider| {
                catalog
                    .provider_members(provider)
                    .into_iter()
                    .flatten()
                    .map(move |node| (node, provider))
            })
            .collect();
        let mut names = Vec::new();
        if !allow_files
            && (doc.get("rule-providers").is_some()
                || doc.get("elysium-geosite-file").is_some()
                || doc.get("elysium-geoip-file").is_some()
                || doc["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .any(|v| {
                        v.starts_with("GEOIP,")
                            || v.starts_with("GEOSITE,")
                            || v.starts_with("RULE-SET,")
                    }))
        {
            return Err(invalid(
                "remote profile cannot reference local rule resources",
            ));
        }
        let resources = resources::Resources::load(doc, base)?;
        let dns = crate::dns::Policy::parse(doc, &resources)?;
        let provider_hosts = catalog
            .provider_hosts()
            .iter()
            .map(|(provider, raw)| Ok((provider, crate::dns::provider_hosts::Hosts::new(raw)?)))
            .collect::<io::Result<BTreeMap<_, _>>>()?;
        let system_hosts = if dns.is_none() && !provider_hosts.is_empty() {
            crate::dns::policy::system_hosts()
        } else {
            BTreeMap::new()
        };
        let mut digest = Sha256::new();
        for entry in doc["proxies"]
            .as_array()
            .ok_or_else(|| invalid("missing nodes"))?
        {
            let name = entry["name"]
                .as_str()
                .ok_or_else(|| invalid("invalid node name"))?;
            if name.trim().is_empty()
                || name.len() > 256
                || name.chars().any(char::is_control)
                || reserved(name)
                || nodes.contains_key(name)
            {
                return Err(invalid("invalid, reserved or duplicate node name"));
            }
            names.push(name);
            let local_config = allow_files && !provider_by_node.contains_key(name);
            let mut node = Node::configured(entry, local_config)
                .unwrap_or(Node::Unsupported("unsupported_node_options"));
            // A rejected fixed exit must never turn into a plain first-hop route.
            if entry.get("dialer-proxy").is_some() && matches!(node, Node::Unsupported(_)) {
                node = Node::Unsupported("unsupported_fixed_exit");
            }
            let (unsupported_reason, udp) = match &node {
                Node::Local(_) => (None, true),
                Node::Front(n) => (None, n.udp),
                Node::Landing { udp, .. } => (None, *udp),
                Node::Unsupported(reason) => (Some(reason), false),
            };
            let mut summary = serde_json::json!({"type":entry["type"].as_str().unwrap_or("unknown"),"udp":udp,"supported":unsupported_reason.is_none(),
                "unsupportedReason":unsupported_reason,
                "dialer-proxy":entry["dialer-proxy"].as_str(),"provider":provider_by_node.get(name)});
            let transport = match &mut node {
                Node::Front(front) => Some(front),
                #[cfg(world_clients)]
                Node::Landing { nested, .. } => nested.as_deref_mut(),
                _ => None,
            };
            if let Some(front) = transport
                && entry.get("server").is_some()
            {
                front.local_config = local_config;
                use crate::dns::provider_hosts::Binding;
                let endpoint = if entry["type"] == "tuic" && entry.get("ip").is_some() {
                    &entry["ip"]
                } else {
                    &entry["server"]
                };
                let server = endpoint
                    .as_str()
                    .ok_or_else(|| invalid("missing node address"))?;
                if let Some(hosts) = provider_by_node
                    .get(name)
                    .and_then(|p| provider_hosts.get(p))
                {
                    front.binding = hosts.binding(server, dns.as_deref(), &system_hosts)?;
                    for (target, binding) in front.extra_endpoints() {
                        if let Some(host) = target.domain() {
                            *binding = hosts.binding(host, dns.as_deref(), &system_hosts)?;
                            digest.update(serde_json::to_vec(&(name, host, binding))?);
                        }
                    }
                    if let Some(binding) = &front.binding {
                        digest.update(serde_json::to_vec(&(name, binding))?);
                    }
                }
                let kind = if entry["type"] == "hy2" {
                    "hysteria2".into()
                } else {
                    entry["type"].clone()
                };
                summary["desktopFront"] = serde_json::json!({
                    "server":server, "port":entry["port"], "type":kind
                });
                let original = server.trim_end_matches('.').to_ascii_lowercase();
                let host = match &front.binding {
                    Some(Binding::Alias(alias)) => alias.as_str(),
                    _ => original.as_str(),
                };
                let canonical = dns.as_ref().map_or(host, |p| p.canonical_host(host));
                let ips = match &front.binding {
                    Some(Binding::Addresses(ips)) => Some(ips.as_slice()),
                    _ => dns
                        .as_ref()
                        .and_then(|p| p.static_front_ips(canonical))
                        .or_else(|| system_hosts.get(canonical).map(Vec::as_slice)),
                };
                if let Some([ip]) = ips
                    && crate::dns::provider_hosts::public_address(*ip)
                {
                    summary["desktopFront"]["address"] = serde_json::json!(ip.to_canonical());
                } else if ips.is_none() && entry["type"] == "trojan" && canonical != original {
                    summary["desktopFront"]["alias"] = serde_json::json!(canonical);
                }
            }
            if node.via().is_some() {
                // A downstream hop is never an independently dialable front.
                summary.as_object_mut().unwrap().remove("desktopFront");
            }
            public_nodes.insert(name.into(), summary);
            nodes.insert(name.into(), node);
        }
        let (groups, automatic) = groups_from(&catalog, &names)?;
        if groups
            .keys()
            .any(|name| (name != "GLOBAL" && reserved(name)) || nodes.contains_key(name))
        {
            return Err(invalid("policy group name collision"));
        }
        let mut rules = rules::compile(doc, &resources)?;
        let primary_count = rules.len();
        let mut tables = BTreeMap::new();
        if let Some(raw) = doc.get("sub-rules") {
            let groups = raw
                .as_object()
                .ok_or_else(|| invalid("invalid sub-rules"))?;
            for (name, list) in groups {
                let start = rules.len();
                if name.is_empty()
                    || name.len() > 256
                    || start + list.as_array().map_or(0, Vec::len) > 100_000
                {
                    return Err(invalid("invalid sub-rule table"));
                }
                rules.extend(rules::compile(
                    &serde_json::json!({"rules":list}),
                    &resources,
                )?);
                tables.insert(name.clone(), start..rules.len());
            }
        }
        for node in nodes.values() {
            if let Node::Local(Route::Rematch {
                table: Some(table), ..
            }) = node
                && !tables.contains_key(table)
            {
                return Err(invalid("missing rematch sub-rule table"));
            }
        }
        let rule_titles = doc["rules"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .take(1024)
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_else(|| vec!["MATCH,Proxies".into()]);
        digest.update(serde_json::to_vec(doc)?);
        digest.update(resources.fingerprint());
        let fingerprint = digest.finalize().into();
        let unusable_subscription = if nodes.is_empty()
            || nodes
                .values()
                .any(|node| !matches!(node, Node::Unsupported(_)))
        {
            None
        } else if nodes
            .values()
            .all(|node| matches!(node, Node::Unsupported("tls_client_fingerprint")))
        {
            Some("tls_client_fingerprint")
        } else {
            Some("no_supported_nodes")
        };
        Ok(Self {
            desktop: desktop::DesktopFronts::compile(
                doc.get("elysium-desktop-fronts"),
                allow_files,
                &public_nodes,
                &nodes,
            )?,
            local_rules: allow_files,
            groups,
            automatic,
            nodes,
            unusable_subscription,
            has_resolving_rules: rules.iter().any(|r| r.matcher.may_resolve()),
            primary_count,
            tables,
            rules,
            rule_titles,
            public_nodes,
            fingerprint,
            preconnect,
            dns,
        })
    }

    fn resolve(
        &self,
        name: &str,
        choices: &BTreeMap<String, String>,
        path: &mut BTreeSet<String>,
        memo: &mut BTreeMap<String, (Route, usize)>,
    ) -> io::Result<Route> {
        // Memoization must not turn the depth bound into an ordering
        // dependency when lower-numbered hops were resolved first.
        if let Some((found, depth)) = memo.get(name) {
            if path.len() + depth > 32 {
                return Err(invalid("outbound route too deep"));
            }
            return Ok(found.clone());
        }
        if path.len() >= 32 || !path.insert(name.into()) {
            return Err(invalid("cyclic outbound route"));
        }
        let route = match name {
            "DIRECT" => Route::Direct,
            "REJECT" => Route::Reject,
            _ if choices.contains_key(name) => {
                // An offline, supported candidate is usable after network recovery.
                // A subscription of intrinsically incompatible nodes never is.
                if self.automatic.contains_key(name)
                    && let Some(reason) = self.unusable_subscription
                {
                    return Err(invalid(reason));
                }
                let mut route = self.resolve(&choices[name], choices, path, memo)?;
                if let Some(auto) = self.automatic.get(name) {
                    if let Route::Proxy { udp, .. } = &mut route {
                        *udp &= !auto.disable_udp;
                    } else {
                        route = Route::Reject;
                    }
                }
                route
            }
            _ => match self.nodes.get(name) {
                Some(Node::Local(route)) => route.clone(),
                #[cfg(world_clients)]
                Some(Node::Front(front)) if front.via.is_some() => {
                    let via = front.via.as_deref().unwrap();
                    let previous = self.resolve(via, choices, path, memo)?;
                    if matches!(previous, Route::Reject) && self.auto_in_chain(via, choices) {
                        Route::Reject
                    } else {
                        front.through(previous)?
                    }
                }
                Some(Node::Front(front)) => Route::Proxy {
                    front: front.transport()?,
                    landing: None,
                    udp: front.udp,
                },
                Some(Node::Landing {
                    via,
                    landing,
                    udp,
                    #[cfg(world_clients)]
                    nested,
                }) => {
                    let via_route = self.resolve(via, choices, path, memo)?;
                    if matches!(via_route, Route::Reject) && self.auto_in_chain(via, choices) {
                        path.remove(name);
                        return Ok(Route::Reject);
                    }
                    #[cfg(world_clients)]
                    if matches!(
                        via_route,
                        Route::Proxy {
                            landing: Some(_),
                            ..
                        }
                    ) {
                        let node = nested
                            .as_ref()
                            .ok_or_else(|| invalid("unsupported nested landing"))?;
                        let route = node.through(via_route)?;
                        path.remove(name);
                        memo.insert(name.to_owned(), (route.clone(), 1 + memo[via].1));
                        return Ok(route);
                    }
                    let Route::Proxy {
                        front,
                        landing: None,
                        udp: front_udp,
                    } = via_route
                    else {
                        return Err(invalid("fixed exit requires a supported front proxy"));
                    };
                    Route::Proxy {
                        front,
                        landing: Some(landing.clone()),
                        udp: front_udp && *udp,
                    }
                }
                Some(Node::Unsupported(reason)) => {
                    return Err(invalid(reason));
                }
                None => return Err(invalid("unknown outbound or policy group")),
            },
        };
        path.remove(name);
        let next = choices
            .get(name)
            .map(String::as_str)
            .or_else(|| self.nodes.get(name).and_then(Node::via));
        let depth = 1 + next.and_then(|n| memo.get(n)).map_or(0, |(_, d)| *d);
        memo.insert(name.into(), (route.clone(), depth));
        Ok(route)
    }
    /// Only an unconfigured selector may replace an unusable default. Follow
    /// nested selectors first, so a good child keeps its place in its parent.
    /// None denotes an explicit policy, an automatic selector, or a fixed exit.
    fn choose_default(
        &self,
        name: &str,
        saved: &BTreeMap<String, String>,
        selected: &mut BTreeMap<String, String>,
        checked: &mut BTreeMap<String, Option<bool>>,
        depth: usize,
    ) -> Option<bool> {
        match self.nodes.get(name) {
            Some(Node::Local(_)) => return None,
            Some(Node::Front(front)) if front.via.is_some() => return None,
            Some(Node::Front(front)) => return Some(front.transport().is_ok()),
            Some(Node::Unsupported("unsupported_fixed_exit") | Node::Landing { .. }) => {
                return None;
            }
            Some(Node::Unsupported(_)) => return Some(false),
            None => {}
        }
        let members = self.groups.get(name)?;
        if depth >= 32 || saved.contains_key(name) || self.automatic.contains_key(name) {
            return None;
        }
        if let Some(&state) = checked.get(name) {
            return state;
        }
        checked.insert(name.to_owned(), None);
        let mut state = self.choose_default(&members[0], saved, selected, checked, depth + 1);
        if state == Some(false) {
            for next in &members[1..] {
                if self.choose_default(next, saved, selected, checked, depth + 1) == Some(true) {
                    selected.insert(name.to_owned(), next.clone());
                    state = Some(true);
                    break;
                }
            }
        }
        checked.insert(name.to_owned(), state);
        state
    }

    fn auto_in_chain(&self, start: &str, choices: &BTreeMap<String, String>) -> bool {
        let mut name = start;
        for _ in 0..32 {
            if self.automatic.contains_key(name) {
                return true;
            }
            let Some(next) = choices
                .get(name)
                .map(String::as_str)
                .or_else(|| self.nodes.get(name).and_then(Node::via))
            else {
                return false;
            };
            name = next;
        }
        false
    }
}

impl Profile {
    pub(crate) fn desktop_front(
        &self,
        client: std::net::IpAddr,
        target: &Target,
        address: Option<std::net::IpAddr>,
        udp: bool,
    ) -> Option<&str> {
        self.graph.desktop.find(client, target, address, udp)
    }
    pub(crate) fn desktop_alias(
        &self,
        client: std::net::IpAddr,
        target: &Target,
    ) -> Option<(&str, &str)> {
        self.graph.desktop.alias_candidate(client, target)
    }
    pub(crate) async fn read_inputs(
        source: &str,
        base: &Path,
        offline: bool,
        seeds: &BTreeMap<String, std::path::PathBuf>,
    ) -> io::Result<Inputs> {
        tokio::time::timeout(
            Duration::from_secs(30),
            source::read(source, base, offline, seeds),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "subscription refresh deadline elapsed",
            )
        })?
    }

    pub(crate) async fn compile(
        inputs: Inputs,
        choices: &BTreeMap<String, String>,
        source: &str,
        base: &Path,
        landing_preconnect: Option<bool>,
    ) -> io::Result<(Inputs, Self)> {
        let choices = choices.clone();
        let allow_files = !source.starts_with("https://") && !source.starts_with("http://");
        let base = if allow_files {
            base.join(source).parent().unwrap_or(base).to_owned()
        } else {
            base.to_owned()
        };
        tokio::task::spawn_blocking(move || {
            let graph = inputs.compile(&base, allow_files)?;
            let profile = Self::from_graph(Arc::new(graph), &choices, landing_preconnect)?;
            Ok((inputs, profile))
        })
        .await
        .map_err(|_| io::Error::other("policy compiler stopped"))?
    }

    fn from_graph(
        graph: Arc<Graph>,
        choices: &BTreeMap<String, String>,
        configured: Option<bool>,
    ) -> io::Result<Self> {
        if choices.keys().any(|name| !graph.groups.contains_key(name)) {
            return Err(invalid("saved policy group is absent in candidate profile"));
        }
        let mut selections = BTreeMap::new();
        for (group, members) in &graph.groups {
            let member = match choices.get(group) {
                Some(member) if members.contains(member) => member,
                Some(member) if graph.automatic.contains_key(group) && member == "REJECT" => member,
                Some(_) if !graph.automatic.contains_key(group) => {
                    return Err(invalid("selected member is absent from candidate group"));
                }
                // Subscription refresh may remove the last health-check winner.
                // Manual selections still require the exact member.
                _ => &members[0],
            };
            selections.insert(group.clone(), member.clone());
        }
        let mut checked = BTreeMap::new();
        for group in graph.groups.keys() {
            graph.choose_default(group, choices, &mut selections, &mut checked, 0);
        }
        for group in graph.automatic.keys() {
            // Offline compilation never issues a probe. Use the saved protected
            // member if available, otherwise the first resolvable protected member.
            if choices.get(group).is_some_and(|name| name == "REJECT") {
                continue;
            }
            let chosen = std::iter::once(&selections[group])
                .chain(graph.groups[group].iter())
                .find(|member| {
                    matches!(
                        graph.resolve(
                            member,
                            &selections,
                            &mut BTreeSet::from([group.clone()]),
                            &mut BTreeMap::new()
                        ),
                        Ok(Route::Proxy { .. })
                    )
                })
                .cloned()
                .unwrap_or_else(|| "REJECT".into());
            selections.insert(group.clone(), chosen);
        }
        let mut memo = BTreeMap::new();
        let mut path = BTreeSet::new();
        // Even a currently dormant fixed exit must have a usable front. A
        // selector that points it at DIRECT cannot enter a published snapshot.
        for (name, node) in &graph.nodes {
            if node.via().is_some() {
                graph.resolve(name, &selections, &mut path, &mut memo)?;
            }
        }
        let mut routes = Vec::with_capacity(graph.rules.len());
        for rule in &graph.rules {
            routes.push(graph.resolve(&rule.policy, &selections, &mut path, &mut memo)?);
        }
        Ok(Self {
            standby: RwLock::new(StandbySetting {
                configured,
                pool: configured.unwrap_or(graph.preconnect).then(Arc::default),
            }),
            #[cfg(target_os = "linux")]
            udp_rejections: Arc::default(),
            #[cfg(target_os = "linux")]
            proxy_quic: Arc::default(),
            graph,
            selections,
            routes,
        })
    }

    pub(crate) fn standby(&self) -> Option<Arc<crate::preconnect::Standby>> {
        self.standby
            .read()
            .expect("standby setting poisoned")
            .pool
            .clone()
    }
    pub(crate) fn preconnect_override(&self) -> Option<bool> {
        self.standby
            .read()
            .expect("standby setting poisoned")
            .configured
    }
    pub(crate) fn set_preconnect(&self, enabled: bool) -> bool {
        let mut setting = self.standby.write().expect("standby setting poisoned");
        setting.configured = Some(enabled);
        if setting.pool.is_some() == enabled {
            return false;
        }
        if let Some(old) = setting.pool.take() {
            old.retire();
        } else {
            setting.pool = Some(Arc::default());
        }
        true
    }
    pub(crate) fn select(&self, group: &str, member: &str) -> io::Result<Self> {
        if self.graph.automatic.contains_key(group) {
            return Err(invalid("automatic group is managed by health checks"));
        }
        if !self
            .graph
            .groups
            .get(group)
            .is_some_and(|m| m.iter().any(|m| m == member))
        {
            return Err(invalid("unknown policy group or member"));
        }
        let mut choices = self.selections.clone();
        choices.insert(group.into(), member.into());
        // Verify explicitly selected dormant members as well as active rules.
        self.graph
            .resolve(group, &choices, &mut BTreeSet::new(), &mut BTreeMap::new())?;
        Self::from_graph(self.graph.clone(), &choices, self.preconnect_override())
    }
    pub(crate) fn apply_health(&self, group: &str, member: &str) -> io::Result<Self> {
        if !self.graph.automatic.contains_key(group) {
            return Err(invalid("automatic group is absent"));
        }
        if member != "REJECT" {
            if !self.graph.groups[group].iter().any(|m| m == member) {
                return Err(invalid("unknown automatic group member"));
            }
            self.auto_member(group, member)?;
        }
        let mut choices = self.selections.clone();
        choices.insert(group.into(), member.into());
        Self::from_graph(self.graph.clone(), &choices, self.preconnect_override())
    }
    fn auto_member(&self, group: &str, member: &str) -> io::Result<Route> {
        let route = self.graph.resolve(
            member,
            &self.selections,
            &mut BTreeSet::from([group.to_owned()]),
            &mut BTreeMap::new(),
        )?;
        match route {
            Route::Proxy { .. } => Ok(route),
            _ => Err(invalid("automatic route requires a front")),
        }
    }
    pub(crate) fn automatic(&self) -> &AutoGroups {
        &self.graph.automatic
    }
    pub(crate) fn group_types(&self) -> BTreeMap<&str, &str> {
        self.graph
            .groups
            .keys()
            .map(|g| {
                (
                    g.as_str(),
                    self.graph
                        .automatic
                        .get(g)
                        .map(|a| a.kind())
                        .unwrap_or("Selector"),
                )
            })
            .collect()
    }
    pub(crate) fn notify_failure(&self, chain: &[String]) {
        for hop in chain {
            if let Some(auto) = self.graph.automatic.get(hop) {
                auto.touch(true);
            }
        }
    }
    pub(crate) fn groups(&self) -> &BTreeMap<String, Vec<String>> {
        &self.graph.groups
    }
    pub(crate) fn with_selections(&self) -> io::Result<Self> {
        Self::from_graph(
            self.graph.clone(),
            &self.selections,
            self.preconnect_override(),
        )
    }
    pub(crate) fn nodes(&self) -> &BTreeMap<String, Value> {
        &self.graph.public_nodes
    }
    pub(crate) fn rules(&self) -> &[String] {
        &self.graph.rule_titles
    }
    pub(crate) fn rule_count(&self) -> usize {
        self.graph.rules.len()
    }
    pub(crate) fn named(&self, name: &str) -> io::Result<Route> {
        self.graph.resolve(
            name,
            &self.selections,
            &mut BTreeSet::new(),
            &mut BTreeMap::new(),
        )
    }
    fn global_proxy(&self, name: &str) -> Result<Route, GlobalOutboundError> {
        match self.named(name) {
            Ok(route @ Route::Proxy { .. }) => Ok(route),
            _ => Err(GlobalOutboundError::Unusable),
        }
    }

    pub(crate) fn selected_global_outbound(
        &self,
        configured: Option<&str>,
    ) -> Result<(String, Route), GlobalOutboundError> {
        if let Some(name) = configured.filter(|name| *name != "GLOBAL") {
            return Ok((name.into(), self.global_proxy(name)?));
        }

        // World is emitted by the profile generator. Older Elysium profiles
        // use 全部. If both are present they must agree on the actual route.
        let mut primary = ["World", "全部"]
            .into_iter()
            .filter(|name| self.selections.contains_key(*name));
        if let Some(name) = primary.next() {
            let route = self.global_proxy(name)?;
            if let Some(other) = primary.next()
                && !route.same(&self.global_proxy(other)?)
            {
                return Err(GlobalOutboundError::Ambiguous);
            }
            return Ok((name.into(), route));
        }

        // Existing manual selectors can identify one distinct landing chain.
        // An imported GLOBAL group has a separate selection and supplies no intent here.
        let mut selected: Option<(String, Route)> = None;
        for (group, member) in &self.selections {
            if group == "GLOBAL"
                || self.graph.automatic.contains_key(group)
                || self.graph.nodes.get(member).and_then(Node::via).is_none()
            {
                continue;
            }
            let route = self.global_proxy(group)?;
            if let Some((_, previous)) = &selected {
                if !previous.same(&route) {
                    return Err(GlobalOutboundError::Ambiguous);
                }
            } else {
                selected = Some((group.clone(), route));
            }
        }
        selected.ok_or(GlobalOutboundError::Required)
    }

    pub(crate) fn chain(&self, policy: &str) -> Vec<String> {
        let mut name = policy;
        let mut chain = Vec::new();
        while chain.len() < 32 {
            chain.push(name.to_owned());
            if let Some(auto) = self.graph.automatic.get(name) {
                auto.touch(false);
            }
            if let Some(next) = self.selections.get(name) {
                name = next;
            } else if let Some(via) = self.graph.nodes.get(name).and_then(Node::via) {
                name = via;
            } else {
                break;
            }
        }
        chain
    }
    pub(crate) fn selections(&self) -> &BTreeMap<String, String> {
        &self.selections
    }
    pub(crate) fn dns(&self) -> Option<Arc<crate::dns::Policy>> {
        self.graph.dns.clone()
    }
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.graph.fingerprint
    }

    pub(crate) fn diagnostic_node_ids(
        &self,
        profile_id: &str,
    ) -> BTreeMap<&str, crate::path_events::NodeId> {
        self.graph
            .nodes
            .iter()
            .filter_map(|(name, node)| {
                matches!(node, Node::Front(_) | Node::Landing { .. }).then(|| {
                    (
                        name.as_str(),
                        crate::path_events::node_id(profile_id, &self.graph.fingerprint, name),
                    )
                })
            })
            .collect()
    }

    pub(crate) fn diagnostic_path(
        &self,
        profile_id: &str,
        route: &Route,
        chain: &[String],
    ) -> crate::path_events::Path {
        let mut path = crate::path_events::Path::from_route(Some(route));
        let Route::Proxy { udp, .. } = route else {
            return path;
        };
        let mut front_disabled = false;
        let mut landing_disabled = false;
        for name in chain {
            let id = || crate::path_events::node_id(profile_id, &self.graph.fingerprint, name);
            match self.graph.nodes.get(name) {
                Some(Node::Front(node)) if node.via.is_some() => {
                    path.landing.get_or_insert_with(id);
                    landing_disabled |= !node.udp;
                }
                Some(Node::Front(node)) => {
                    path.front = Some(id());
                    front_disabled = !node.udp;
                }
                Some(Node::Landing { udp, .. }) => {
                    path.landing.get_or_insert_with(id);
                    landing_disabled |= !udp;
                }
                _ => (),
            }
        }
        if !udp {
            path.udp_disabled = Some(match (front_disabled, landing_disabled) {
                (true, false) => "front-udp-disabled",
                (false, true) => "landing-udp-disabled",
                _ => "chain-udp-disabled",
            });
        }
        path
    }

    /// Domain and address rules can both use an already known destination IP.
    /// A bare IP must satisfy an explicit IP rule or an unambiguous default.
    pub(crate) fn route(&self, target: &Target) -> &Route {
        self.decision(target).1
    }
    pub(crate) fn decision(&self, target: &Target) -> (&str, &Route) {
        self.decision_with_address(target, target.ip())
    }
    pub(crate) fn decision_with_address(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
    ) -> (&str, &Route) {
        self.decision_from(target, address, ProcessOrigin::Unattributed)
    }
    pub(crate) fn decision_from(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: ProcessOrigin,
    ) -> (&str, &Route) {
        let (policy, route, _) = self.decision_details(target, address, source);
        (policy, route)
    }

    pub(crate) fn decision_details(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: ProcessOrigin,
    ) -> (&str, &Route, RejectReason) {
        self.evaluate(target, address, source, AddressLookup::Unavailable)
            .unwrap_or(("REJECT", &Route::Reject, RejectReason::NoMatchingRule))
    }

    pub(crate) fn decide_or_resolve(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: ProcessOrigin,
    ) -> Option<(&str, &Route, RejectReason)> {
        let lookup = if address.is_none()
            && target.domain().is_some()
            && self.graph.has_resolving_rules
            && self.graph.dns.is_some()
        {
            AddressLookup::Ask
        } else {
            AddressLookup::Unavailable
        };
        self.evaluate(target, address, source, lookup)
    }

    pub(crate) fn resolved_route(
        &self,
        target: &Target,
        address: std::net::IpAddr,
        source: ProcessOrigin,
    ) -> (&str, &Route, RejectReason) {
        self.evaluate(target, None, source, AddressLookup::Answer(address))
            .unwrap_or(("REJECT", &Route::Reject, RejectReason::NoMatchingRule))
    }

    pub(crate) fn explicitly_routes_private_ip(
        &self,
        target: &Target,
        source: ProcessOrigin,
    ) -> bool {
        self.graph.local_rules
            && target.ip().is_some_and(|ip| {
                crate::private_peer::is_private_unicast(ip)
                    && (ip.is_ipv4() || self.graph.dns.as_ref().is_none_or(|dns| dns.front_ipv6))
                    && self
                        .evaluate(target, Some(ip), source, AddressLookup::ExplicitPrivate)
                        .is_some_and(|(_, route, _)| matches!(route, Route::Direct))
            })
    }

    fn evaluate(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: ProcessOrigin,
        lookup: AddressLookup,
    ) -> Option<(&str, &Route, RejectReason)> {
        let mut label = "";
        let mut range = 0..self.graph.primary_count;
        // Rematching changes only policy metadata. Keep all destination and
        // process checks, and bound cycles without falling through to DIRECT.
        for _ in 0..16 {
            let result =
                self.evaluate_table(target, address, source, lookup, label, range.clone())?;
            let Route::Rematch { label: next, table } = result.1 else {
                return Some(result);
            };
            if let Some(value) = next {
                label = value;
            }
            if let Some(name) = table {
                range = self.graph.tables[name].clone();
            }
        }
        Some(("REJECT", &Route::Reject, RejectReason::NoMatchingRule))
    }

    fn evaluate_table(
        &self,
        target: &Target,
        mut address: Option<std::net::IpAddr>,
        mut source: ProcessOrigin,
        lookup: AddressLookup,
        label: &str,
        range: std::ops::Range<usize>,
    ) -> Option<(&str, &Route, RejectReason)> {
        let mut unknown: Option<&Route> = None;
        let mut conflict = false;
        let mut process_route: Option<&Route> = None;
        for (rule, route) in self.graph.rules[range.clone()]
            .iter()
            .zip(&self.routes[range])
        {
            if matches!(rule.matcher, rules::Matcher::ProcessName) {
                // Determine ownership only when a process rule is reached. Reuse
                // that answer until this decision is complete.
                source = source.resolve();
            }
            let mut matched = match &rule.matcher {
                rules::Matcher::Rematch(values) if values.iter().any(|s| s == label) => Match::Yes,
                _ => rule.matcher.test(target, address, source),
            };
            if matches!(matched, Match::NeedsAddress) {
                match lookup {
                    AddressLookup::Ask => return None,
                    AddressLookup::Unavailable | AddressLookup::ExplicitPrivate => {
                        matched = Match::Unknown
                    }
                    AddressLookup::Answer(ip) => {
                        // no-resolve rules preceding this point have already been
                        // evaluated without an address. Never replay them with it.
                        address = Some(ip);
                        matched = rule.matcher.test(target, address, source);
                    }
                }
            }
            match matched {
                Match::No => continue,
                Match::UnknownProcess => {
                    // Locally originated SOCKS requests carry no process identity.
                    // Only proceed if every possible process decision has the same exit.
                    if process_route.is_some_and(|prev| !prev.same(route)) {
                        return Some(("REJECT", &Route::Reject, RejectReason::ProcessRuleConflict));
                    }
                    process_route = Some(route);
                }
                Match::Unknown | Match::NeedsAddress => {
                    conflict |= unknown.is_some_and(|prev| !prev.same(route));
                    unknown = Some(route);
                }
                // On IP-only requests an explicit address rule can be proven
                // without inferring a domain from some other client's DNS.
                Match::Address if process_route.is_some_and(|prev| !prev.same(route)) => {
                    return Some(("REJECT", &Route::Reject, RejectReason::ProcessRuleConflict));
                }
                Match::Address => {
                    if matches!(lookup, AddressLookup::ExplicitPrivate)
                        && !matches!(&rule.matcher, rules::Matcher::Cidr(net, _)
                            if crate::private_peer::is_private_unicast(net.network())
                                && crate::private_peer::is_private_unicast(net.broadcast()))
                    {
                        return None;
                    }
                    return Some((&rule.policy, route, RejectReason::Rule));
                }
                Match::Yes => {
                    if matches!(lookup, AddressLookup::ExplicitPrivate) {
                        return None;
                    }
                    return Some(if process_route.is_some_and(|prev| !prev.same(route)) {
                        ("REJECT", &Route::Reject, RejectReason::ProcessRuleConflict)
                    } else if conflict || unknown.is_some_and(|prev| !prev.same(route)) {
                        let reason = if target.domain().is_none() {
                            RejectReason::MissingDomain
                        } else {
                            RejectReason::AddressUnavailable
                        };
                        ("REJECT", &Route::Reject, reason)
                    } else {
                        (&rule.policy, route, RejectReason::Rule)
                    });
                }
            }
        }
        Some(("REJECT", &Route::Reject, RejectReason::NoMatchingRule))
    }
}

#[derive(Clone, Copy)]
enum AddressLookup {
    Unavailable,
    Ask,
    Answer(std::net::IpAddr),
    ExplicitPrivate,
}
