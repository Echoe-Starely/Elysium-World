use super::*;
use crate::runtime::{ProxyMode, RuntimeGroups};

pub(super) fn configure(
    mut base: MihomoConfiguration,
    store: &SubscriptionStore,
    source: &SourceId,
) -> Result<MihomoConfiguration, CoreError> {
    let settings = store.runtime.clone().unwrap_or_default();
    let (exit, entry) = store
        .runtime_route(source)
        .map_err(|_| CoreError::NodeMissing)?;
    let graph =
        RuntimeGroups::build(&exit.catalog, &settings).map_err(|_| CoreError::UnsupportedRule)?;
    let empty_resources = Default::default();
    let resources = crate::rule_resources::prepare(
        if settings.mode == ProxyMode::Rule {
            exit.catalog.document()
        } else {
            &Value::Null
        },
        if settings.mode == ProxyMode::Rule {
            &exit.resources
        } else {
            &empty_resources
        },
    )
    .map_err(|_| CoreError::UnsupportedRule)?;
    let selected = exit.selected.ok_or(CoreError::NodeMissing)?;
    let mut proxies = Vec::new();
    let mut chained = entry.is_some();
    for node in exit
        .catalog
        .nodes()
        .iter()
        .filter(|node| node.id == selected)
        .chain(
            exit.catalog
                .nodes()
                .iter()
                .filter(|node| node.id != selected),
        )
    {
        let configuration = MihomoConfiguration::node(
            &exit.catalog,
            node.id,
            ([127, 0, 0, 1], 17890).into(),
            true,
        )?;
        let mut proxy = configuration.document["proxies"][0].clone();
        proxy["name"] = json!(format!("N{}", node.id.as_hex()));
        if node.id == selected && entry.is_some() {
            proxy["dialer-proxy"] = json!("WorldEntry");
            proxy["udp"] = json!(false);
        } else if let Some(dialer) = exit
            .catalog
            .node_configuration(node)
            .and_then(|v| v.get("dialer-proxy"))
        {
            let name = dialer
                .as_str()
                .and_then(|name| graph.names.get(name))
                .ok_or(CoreError::UnsupportedRule)?;
            proxy["dialer-proxy"] = json!(name);
            proxy["udp"] = json!(false);
            chained |= settings.mode == ProxyMode::Rule || node.id == selected;
        }
        proxies.push(proxy);
    }
    if let Some(entry) = entry {
        let configuration = MihomoConfiguration::for_node(
            &entry.catalog,
            entry.selected.ok_or(CoreError::NodeMissing)?,
            ([127, 0, 0, 1], 17890).into(),
        )?;
        let mut proxy = configuration.document["proxies"][0].clone();
        proxy["name"] = json!("WorldEntry");
        proxies.push(proxy);
    }
    proxies.push(json!({"name":"WorldDNS","type":"dns"}));
    let mut groups =
        vec![json!({"name":"World","type":"select","proxies":[format!("N{}",selected.as_hex())]})];
    for group in &graph.groups {
        let members = if group.kind == "select" {
            std::iter::once(group.selected.id.clone())
                .chain(
                    group
                        .members
                        .iter()
                        .filter(|member| member.id != group.selected.id)
                        .map(|member| member.id.clone()),
                )
                .collect::<Vec<_>>()
        } else {
            group
                .members
                .iter()
                .map(|member| member.id.clone())
                .collect::<Vec<_>>()
        };
        let mut generated = json!({"name":group.id,"type":group.kind,"proxies":members});
        if let Some(original) =
            exit.catalog.document()["proxy-groups"]
                .as_array()
                .and_then(|groups| {
                    groups
                        .iter()
                        .find(|original| original["name"] == group.name)
                })
        {
            for key in [
                "url",
                "interval",
                "timeout",
                "tolerance",
                "lazy",
                "expected-status",
                "max-failed-times",
                "strategy",
                "disable-udp",
            ] {
                if let Some(value) = original.get(key) {
                    generated[key] = value.clone();
                }
            }
        }
        if group.kind != "select" {
            generated["lazy"] = json!(true);
            let interval = generated["interval"]
                .as_u64()
                .filter(|seconds| *seconds > 0)
                .unwrap_or(300)
                .max(60);
            let timeout = generated["timeout"]
                .as_u64()
                .filter(|milliseconds| *milliseconds > 0)
                .unwrap_or(5000)
                .min(10_000);
            generated["interval"] = json!(interval);
            generated["timeout"] = json!(timeout);
        }
        groups.push(generated);
    }
    let mut rules = vec!["DST-PORT,53,WorldDNS".to_owned()];
    if chained && settings.mode != ProxyMode::Direct {
        rules.push("NETWORK,udp,REJECT".into());
    }
    if let Some(raw) = exit
        .catalog
        .document()
        .get("rules")
        .filter(|_| settings.mode == ProxyMode::Rule)
    {
        let raw = raw
            .as_array()
            .filter(|r| r.len() <= 10_000)
            .ok_or(CoreError::UnsupportedRule)?;
        for rule in raw {
            let rule = rule
                .as_str()
                .filter(|r| r.len() <= 4096 && !r.chars().any(char::is_control))
                .ok_or(CoreError::UnsupportedRule)?;
            let mut parts = rule.split(',').map(str::trim).collect::<Vec<_>>();
            let target = if matches!(parts.first().copied(), Some("GEOSITE" | "GEOIP")) {
                let filename = if parts[0] == "GEOSITE" {
                    "GeoSite.dat"
                } else {
                    "GeoIP.dat"
                };
                if !resources.files.contains_key(filename) {
                    return Err(CoreError::UnsupportedRule);
                }
                2
            } else if parts.first() == Some(&"RULE-SET") {
                if !(parts.len() == 3 || parts.len() == 4 && parts[3] == "no-resolve") {
                    return Err(CoreError::UnsupportedRule);
                }
                let original = parts[1];
                if !resources
                    .behaviors
                    .get(original)
                    .is_some_and(|b| matches!(b.as_str(), "domain" | "ipcidr" | "classical"))
                {
                    return Err(CoreError::UnsupportedRule);
                }
                if parts.len() == 4
                    && resources.behaviors.get(original).map(String::as_str) != Some("ipcidr")
                {
                    return Err(CoreError::UnsupportedRule);
                }
                parts[1] = resources
                    .names
                    .get(original)
                    .map(String::as_str)
                    .ok_or(CoreError::UnsupportedRule)?;
                2
            } else if parts.first() == Some(&"MATCH") && parts.len() == 2 {
                1
            } else if matches!(
                parts.first().copied(),
                Some(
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
            ) && (parts.len() == 3
                || parts.len() == 4 && parts[3] == "no-resolve" && parts[0].contains("CIDR"))
            {
                2
            } else {
                return Err(CoreError::UnsupportedRule);
            };
            if parts.iter().any(|p| p.is_empty()) {
                return Err(CoreError::UnsupportedRule);
            }
            parts[target] = graph
                .names
                .get(parts[target])
                .map(String::as_str)
                .ok_or(CoreError::UnsupportedRule)?;
            rules.push(parts.join(","));
        }
    }
    if !rules.iter().any(|r| r.starts_with("MATCH,")) {
        rules.push(
            if settings.mode == ProxyMode::Direct {
                "MATCH,DIRECT"
            } else {
                "MATCH,World"
            }
            .into(),
        );
    }
    base.document["proxies"] = json!(proxies);
    base.document["proxy-groups"] = json!(groups);
    base.document["rules"] = json!(rules);
    base.document["rule-providers"] = resources.providers;
    if resources.files.contains_key("GeoIP.dat") || resources.files.contains_key("GeoSite.dat") {
        base.document["geodata-mode"] = json!(true);
        base.document["geo-auto-update"] = json!(false);
        // The host must provide valid snapshots. Missing/corrupt data cannot trigger arbitrary downloads.
        base.document["geox-url"] = json!({"geosite":"http://127.0.0.1:9/world-offline-geosite","geoip":"http://127.0.0.1:9/world-offline-geoip",
            "mmdb":"http://127.0.0.1:9/world-offline-mmdb","asn":"http://127.0.0.1:9/world-offline-asn"});
    }
    base.resources = resources.files;
    Ok(base)
}
