use super::*;
use serde_json::json;

#[test]
fn complete_provider_plan_preserves_private_headers_and_anytls_dialer_override() {
    let original = bytes(
        json!({"proxies":[node("front",25090)],"proxy-groups":[{"name":"fronts","type":"select","proxies":["front"]}],
        "proxy-providers":{"p":{"type":"http","url":"https://example.invalid/private",
        "header":{"User-Agent":["mihomo/1.19.34"],"Authorization":["Bearer fixture"],"X-Device-Id":"fixture"},
        "override":{"dialer-proxy":"fronts","skip-cert-verify":false}}}}),
    );
    let plan = Catalog::provider_requests(&original).unwrap();
    assert_eq!(plan[0].user_agent.as_deref(), Some("mihomo/1.19.34"));
    assert_eq!(plan[0].headers["Authorization"], vec!["Bearer fixture"]);
    assert!(!plan[0].headers.contains_key("User-Agent"));
    let resolved = BTreeMap::from([(
        "p".into(),
        serde_json::to_string(&json!({"proxies":[{"name":"landing","type":"anytls",
        "server":"example.invalid","port":443,"password":"fixture","client-metadata":"fixture"}]}))
        .unwrap(),
    )]);
    let catalog = Catalog::parse_with_providers(&original, &resolved).unwrap();
    let landing = catalog
        .nodes()
        .iter()
        .find(|node| node.protocol == "anytls")
        .unwrap();
    let effective = catalog.node_configuration(landing).unwrap();
    assert_eq!(effective["dialer-proxy"], "fronts");
    assert_eq!(effective["skip-cert-verify"], false);
}

fn node(name: &str, port: u16) -> Value {
    json!({"name": name,"type":"socks5","server":"127.0.0.1","port":port})
}
fn bytes(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn inline_and_http_provider_nodes_are_selectable_and_group_edges_resolve() {
    let input = bytes(json!({"proxies":[node("landing", 21001)],
        "proxy-providers":{"airport":{"type":"http","url":"https://private.invalid/token"},
            "local":{"type":"inline","payload":[node("local", 21004)]}},
        "proxy-groups":[{"name":"机场节点","type":"select","use":["airport"]},
            {"name":"Proxies","type":"select","proxies":["机场节点","DIRECT"]},
            {"name":"落地","type":"select","proxies":["landing"]}]}));
    let downloads = BTreeMap::from([(
        "airport".into(),
        String::from_utf8(bytes(
            json!({"proxies":[node("Japan 01",21002),node("Japan 02",21003)]}),
        ))
        .unwrap(),
    )]);
    assert_eq!(Catalog::provider_requests(&input).unwrap().len(), 1);
    assert_eq!(
        Catalog::parse(&input).unwrap_err().code,
        ImportErrorCode::ProviderUnavailable
    );
    let catalog = Catalog::parse_with_providers(&input, &downloads).unwrap();
    assert_eq!(catalog.nodes().len(), 4);
    for name in ["机场节点", "Proxies"] {
        let group = catalog
            .groups()
            .iter()
            .find(|group| group.name == name)
            .unwrap();
        assert_eq!(group.node_count, 2);
        assert!(group.nodes.contains(&catalog.nodes()[1].id));
    }
    assert_eq!(
        catalog.node_configuration(&catalog.nodes()[2]).unwrap()["port"],
        21003
    );
    assert!(
        !serde_json::to_string(catalog.groups())
            .unwrap()
            .contains("private.invalid")
    );
}

#[test]
fn pending_provider_keeps_ready_nodes_and_only_usable_group_closure() {
    let input = bytes(json!({
        "proxies": [node("landing", 21001)],
        "proxy-providers": {
            "ready": {"type":"http", "url":"https://ready.invalid"},
            "pending": {"type":"http", "url":"https://pending.invalid"}
        },
        "proxy-groups": [
            {"name":"ready-group", "type":"select", "use":["ready"]},
            {"name":"pending-group", "type":"select", "use":["pending"]},
            {"name":"Proxies", "type":"select", "proxies":["ready-group", "pending-group"]}
        ]
    }));
    let resolved = BTreeMap::from([(
        "ready".into(),
        String::from_utf8(bytes(json!({"proxies":[node("front",21002)]}))).unwrap(),
    )]);
    let pending = BTreeMap::from([("pending".into(), "world_provider_http_forbidden".into())]);
    let catalog = Catalog::parse_with_provider_statuses(&input, &resolved, &pending).unwrap();
    assert_eq!(catalog.nodes().len(), 2);
    assert_eq!(catalog.provider_statuses()["ready"].status, ProviderState::Ready);
    assert_eq!(catalog.provider_statuses()["ready"].node_count, 1);
    assert_eq!(catalog.provider_statuses()["pending"].status, ProviderState::Pending);
    assert_eq!(catalog.provider_statuses()["pending"].node_count, 0);
    assert!(catalog.groups().iter().any(|group| group.name == "ready-group"));
    assert!(!catalog.groups().iter().any(|group| group.name == "pending-group"));
    assert!(!catalog.groups().iter().any(|group| group.name == "Proxies"));
    assert!(!catalog
        .document()
        .get("proxy-groups")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .any(|group| group["name"] == "pending-group"));
}

#[test]
fn providers_only_and_same_node_in_multiple_providers_keep_identity_and_membership() {
    let input = bytes(json!({"proxy-providers": {
        "one":{"type":"inline","payload":[node("original",22001)]},
        "two":{"type":"inline","payload":[node("alias",22001)]}}}));
    let catalog = Catalog::parse(&input).unwrap();
    assert_eq!(catalog.nodes().len(), 1);
    assert_eq!(catalog.groups().len(), 2);
    assert!(
        catalog
            .groups()
            .iter()
            .all(|g| g.nodes.contains(&catalog.nodes()[0].id))
    );
    assert!(catalog.nodes()[0].aliases.contains("alias"));
}

#[test]
fn provider_failure_and_unsupported_options_never_replace_saved_state() {
    let id = SourceId::new("home").unwrap();
    let mut store = SubscriptionStore::default();
    store
        .update(&id, 0, &bytes(json!({"proxies":[node("working",23001)]})))
        .unwrap();
    let input = bytes(
        json!({"proxy-providers":{"remote":{"type":"http","url":"https://example.invalid"}}}),
    );
    assert!(store.update(&id, 1, &input).is_err());
    assert_eq!(store.get(&id).unwrap().catalog.nodes()[0].name, "working");
    for provider in [
        json!({"type":"file","path":"/etc/shadow"}),
        json!({"type":"inline","payload":[],"filter":".*"}),
    ] {
        let input = bytes(json!({"proxy-providers":{"bad":provider}}));
        assert!(Catalog::provider_requests(&input).is_err());
    }
}

#[test]
fn invalid_group_edges_cycles_and_excessive_provider_counts_are_rejected() {
    for groups in [
        json!([{"name":"a","proxies":["b"]},{"name":"b","proxies":["a"]}]),
        json!([{"name":"a","use":["missing"]}]),
        json!([{"name":"a","proxies":["missing"]}]),
    ] {
        let input = bytes(json!({"proxies":[node("node",24001)],"proxy-groups":groups}));
        assert_eq!(
            Catalog::parse(&input).unwrap_err().code,
            ImportErrorCode::InvalidGroup
        );
    }
    let providers: serde_json::Map<_, _> = (0..17)
        .map(|n| (n.to_string(), json!({"type":"inline","payload":[]})))
        .collect();
    assert!(Catalog::provider_requests(&bytes(json!({"proxy-providers":providers}))).is_err());
}

#[test]
fn include_all_fields_preserve_top_level_and_provider_memberships_after_deduplication() {
    let input = bytes(json!({"proxies":[node("same",25001)],
        "proxy-providers":{"p":{"type":"inline","payload":[node("alias",25001),node("provider-only",25002)]}},
        "proxy-groups":[{"name":"top","include-all-proxies":true}, {"name":"providers","include-all-providers":true}]}));
    let catalog = Catalog::parse(&input).unwrap();
    assert_eq!(
        catalog
            .groups()
            .iter()
            .find(|g| g.name == "top")
            .unwrap()
            .node_count,
        1
    );
    assert_eq!(
        catalog
            .groups()
            .iter()
            .find(|g| g.name == "providers")
            .unwrap()
            .node_count,
        2
    );
}

#[test]
fn resolved_provider_input_has_a_combined_budget_and_never_follows_nested_providers() {
    let input =
        bytes(json!({"proxy-providers":{"p":{"type":"http","url":"https://example.invalid"}}}));
    let mut resolved = BTreeMap::from([("p".into(), " ".repeat(MAX_INPUT_BYTES))]);
    assert_eq!(
        Catalog::parse_with_providers(&input, &resolved)
            .unwrap_err()
            .code,
        ImportErrorCode::InputTooLarge
    );
    resolved.insert("p".into(), String::from_utf8(input.clone()).unwrap());
    assert_eq!(
        Catalog::parse_with_providers(&input, &resolved)
            .unwrap_err()
            .code,
        ImportErrorCode::InvalidProvider
    );
}

#[test]
fn direct_provider_download_and_name_decorations_preserve_identity_and_membership() {
    let input = bytes(
        json!({"proxy-providers":{"p":{"type":"inline","proxy":"DIRECT",
        "override":{"additional-prefix":"[p] ","additional-suffix":" / test"},"payload":[node("Japan",25101)]}},
        "proxy-groups":[{"name":"front","type":"select","use":["p"]}]}),
    );
    let catalog = Catalog::parse(&input).unwrap();
    assert_eq!(catalog.nodes()[0].name, "[p] Japan / test");
    let plain = Catalog::parse(&bytes(json!({"proxies":[node("Japan",25101)]}))).unwrap();
    assert_eq!(catalog.nodes()[0].id, plain.nodes()[0].id);
    assert_eq!(
        catalog
            .groups()
            .iter()
            .find(|g| g.name == "front")
            .unwrap()
            .node_count,
        1
    );
    assert!(
        catalog
            .node_configuration(&catalog.nodes()[0])
            .unwrap()
            .get("additional-prefix")
            .is_none()
    );
    for extra in [
        json!({"proxy":"Proxies"}),
        json!({"override":{"additional-prefix":12}}),
        json!({"override":{"additional-prefix":"bad\nname"}}),
        json!({"override":{"additional-prefix":"a".repeat(129)}}),
    ] {
        let mut provider = json!({"type":"inline","payload":[node("Japan",25101)]});
        provider
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(Catalog::parse(&bytes(json!({"proxy-providers":{"p":provider}}))).is_err());
    }
}
