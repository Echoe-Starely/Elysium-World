//! Versioned runtime choices. Credentials and core configuration stay private.
use crate::subscription::{Catalog, NodeId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Rule,
    #[default]
    Global,
    Direct,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSettings {
    pub mode: ProxyMode,
    #[serde(default)]
    pub choices: BTreeMap<String, String>,
}

#[derive(Clone, Serialize)]
pub struct Target {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub selected: Target,
    pub final_target: Target,
    pub total: usize,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip)]
    pub members: Vec<Target>,
}

pub struct RuntimeGroups {
    pub groups: Vec<Group>,
    pub names: BTreeMap<String, String>,
    pub targets: BTreeMap<String, Target>,
}

fn node_id(id: NodeId) -> String {
    format!("N{}", id.as_hex())
}
fn group_id(id: &str) -> String {
    format!("G{id}")
}

impl RuntimeGroups {
    pub fn build(catalog: &Catalog, settings: &RuntimeSettings) -> Result<Self, &'static str> {
        if settings.choices.len() > 128 {
            return Err("too many group choices");
        }
        let mut names = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        let mut node_names = BTreeSet::new();
        let mut targets = BTreeMap::new();
        for node in catalog.nodes() {
            let target = Target {
                id: node_id(node.id),
                name: node.name.chars().take(128).collect(),
                kind: "node",
                protocol: Some(node.protocol.clone()),
            };
            targets.insert(target.id.clone(), target.clone());
            for name in std::iter::once(&node.name).chain(node.aliases.iter()) {
                node_names.insert(name.clone());
                if names
                    .insert(name.clone(), target.id.clone())
                    .is_some_and(|old| old != target.id)
                {
                    ambiguous.insert(name.clone());
                }
            }
        }
        for name in ambiguous {
            names.remove(&name);
        }
        for group in catalog.groups().iter().filter(|g| g.kind == "group") {
            let target = Target {
                id: group_id(&group.id),
                name: group.name.clone(),
                kind: "group",
                protocol: None,
            };
            if node_names.contains(&group.name)
                || names
                    .insert(group.name.clone(), target.id.clone())
                    .is_some()
            {
                return Err("ambiguous group name");
            }
            targets.insert(target.id.clone(), target);
        }
        for builtin in ["DIRECT", "REJECT"] {
            if node_names.contains(builtin)
                || names.insert(builtin.into(), builtin.into()).is_some()
            {
                return Err("reserved proxy name");
            }
            targets.insert(
                builtin.into(),
                Target {
                    id: builtin.into(),
                    name: builtin.into(),
                    kind: "builtin",
                    protocol: None,
                },
            );
        }
        let mut groups = Vec::new();
        let mut total_members = 0usize;
        if let Some(raw) = catalog.document().get("proxy-groups") {
            for group in raw.as_array().ok_or("invalid groups")? {
                let kind = group["type"]
                    .as_str()
                    .filter(|kind| {
                        matches!(*kind, "select" | "url-test" | "fallback" | "load-balance")
                    })
                    .ok_or("unsupported runtime group type")?;
                if group.as_object().ok_or("invalid group")?.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "name"
                            | "type"
                            | "proxies"
                            | "use"
                            | "include-all"
                            | "include-all-proxies"
                            | "include-all-providers"
                            | "filter"
                            | "exclude-filter"
                            | "exclude-type"
                            | "icon"
                            | "hidden"
                            | "url"
                            | "interval"
                            | "timeout"
                            | "tolerance"
                            | "lazy"
                            | "expected-status"
                            | "max-failed-times"
                            | "strategy"
                            | "disable-udp"
                    )
                }) {
                    return Err("unsupported runtime group option");
                }
                for (field, upper) in [
                    ("interval", 31 * 24 * 60 * 60),
                    ("timeout", 30_000),
                    ("tolerance", 60_000),
                    ("max-failed-times", 100),
                ] {
                    if group
                        .get(field)
                        .is_some_and(|value| value.as_u64().is_none_or(|number| number > upper))
                    {
                        return Err("invalid runtime group health check");
                    }
                }
                for field in ["lazy", "disable-udp"] {
                    if group.get(field).is_some_and(|value| !value.is_boolean()) {
                        return Err("invalid runtime group flag");
                    }
                }
                if group.get("url").is_some_and(|value| {
                    value.as_str().is_none_or(|text| {
                        text.len() > 8192
                            || text.chars().any(|c| c.is_control() || c.is_whitespace())
                            || !(text.starts_with("https://") || text.starts_with("http://"))
                    })
                }) {
                    return Err("invalid runtime health URL");
                }
                if group.get("expected-status").is_some_and(|value| {
                    if let Some(status) = value.as_u64() {
                        return !(100..=599).contains(&status);
                    }
                    value.as_str().is_none_or(|text| {
                        text.is_empty()
                            || text.len() > 128
                            || !text
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || b"/-*,".contains(&byte))
                    })
                }) {
                    return Err("invalid runtime expected status");
                }
                if group.get("strategy").is_some_and(|value| {
                    kind != "load-balance"
                        || !matches!(
                            value.as_str(),
                            Some("consistent-hashing" | "round-robin" | "sticky-sessions")
                        )
                }) {
                    return Err("invalid runtime load balance strategy");
                }
                let name = group["name"].as_str().ok_or("invalid group name")?;
                let id = names.get(name).ok_or("missing group")?.clone();
                if kind != "select" && settings.choices.contains_key(&id) {
                    return Err("automatic group cannot be manually selected");
                }
                let mut ids = Vec::new();
                if let Some(list) = group.get("proxies") {
                    for item in list.as_array().ok_or("invalid members")? {
                        ids.push(
                            names
                                .get(item.as_str().ok_or("invalid member")?)
                                .ok_or("unknown member")?
                                .clone(),
                        );
                    }
                }
                for flag in [
                    "include-all",
                    "include-all-proxies",
                    "include-all-providers",
                ] {
                    if group[flag] == true {
                        let included = if flag == "include-all-proxies" {
                            catalog.top_level_nodes().collect::<BTreeSet<_>>()
                        } else {
                            catalog
                                .groups()
                                .iter()
                                .filter(|p| p.kind == "provider")
                                .flat_map(|p| p.nodes.iter().copied())
                                .collect::<BTreeSet<_>>()
                        };
                        for node in catalog.nodes() {
                            let yes = flag == "include-all" || included.contains(&node.id);
                            if yes {
                                ids.push(node_id(node.id));
                            }
                        }
                    }
                }
                if let Some(list) = group.get("use") {
                    for provider in list.as_array().ok_or("invalid providers")? {
                        let provider = catalog
                            .groups()
                            .iter()
                            .find(|p| {
                                p.kind == "provider" && Some(p.name.as_str()) == provider.as_str()
                            })
                            .ok_or("missing provider")?;
                        for node in catalog
                            .nodes()
                            .iter()
                            .filter(|n| provider.nodes.contains(&n.id))
                        {
                            ids.push(node_id(node.id));
                        }
                    }
                }
                let mut seen = BTreeSet::new();
                ids.retain(|id| seen.insert(id.clone()));
                total_members = total_members.saturating_add(ids.len());
                if total_members > 100_000 {
                    return Err("runtime group member budget exceeded");
                }
                if ids.is_empty() {
                    return Err("empty selector group");
                }
                let selected = settings.choices.get(&id).unwrap_or(&ids[0]);
                if !ids.contains(selected) {
                    return Err("stale group choice");
                }
                let selected = targets
                    .get(selected)
                    .ok_or("missing selected target")?
                    .clone();
                let members = ids.iter().map(|id| targets[id].clone()).collect::<Vec<_>>();
                groups.push(Group {
                    id,
                    name: name.into(),
                    final_target: selected.clone(),
                    selected,
                    total: members.len(),
                    kind: kind.into(),
                    members,
                });
            }
        }
        if settings
            .choices
            .keys()
            .any(|id| !groups.iter().any(|g| &g.id == id))
        {
            return Err("stale group");
        }
        // The catalog checks group references; additionally check node dialer edges.
        let mut edges = BTreeMap::new();
        for group in &groups {
            edges.insert(
                group.id.clone(),
                group
                    .members
                    .iter()
                    .map(|m| m.id.clone())
                    .collect::<Vec<_>>(),
            );
        }
        for node in catalog.nodes() {
            if let Some(dialer) = catalog
                .node_configuration(node)
                .and_then(|v| v.get("dialer-proxy"))
            {
                let target = names
                    .get(dialer.as_str().ok_or("invalid dialer")?)
                    .ok_or("unknown dialer")?;
                edges.insert(node_id(node.id), vec![target.clone()]);
            }
        }
        fn check(
            id: &str,
            edges: &BTreeMap<String, Vec<String>>,
            visiting: &mut BTreeSet<String>,
            done: &mut BTreeSet<String>,
        ) -> Result<(), &'static str> {
            if done.contains(id) {
                return Ok(());
            }
            if visiting.len() >= 32 || !visiting.insert(id.into()) {
                return Err("cyclic runtime route");
            }
            if let Some(targets) = edges.get(id) {
                for target in targets {
                    check(target, edges, visiting, done)?;
                }
            }
            visiting.remove(id);
            done.insert(id.into());
            Ok(())
        }
        let mut done = BTreeSet::new();
        for id in edges.keys() {
            check(id, &edges, &mut BTreeSet::new(), &mut done)?;
        }
        let selected = groups
            .iter()
            .map(|g| (g.id.clone(), g.selected.clone()))
            .collect::<BTreeMap<_, _>>();
        for group in &mut groups {
            let mut target = group.selected.clone();
            for _ in 0..32 {
                if target.kind != "group" {
                    break;
                }
                target = selected.get(&target.id).ok_or("missing selection")?.clone();
            }
            group.final_target = target;
        }
        Ok(Self {
            groups,
            names,
            targets,
        })
    }
}
