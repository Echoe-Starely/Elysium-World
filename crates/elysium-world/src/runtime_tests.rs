use crate::{core::MihomoConfiguration, runtime::*, subscription::*};
use serde_json::json;

fn fixture() -> (SubscriptionStore, SourceId) {
    let source = SourceId::new("home").unwrap();
    let mut store = SubscriptionStore::default();
    let input = json!({"proxies":[{"name":"front-1","type":"socks5","server":"127.0.0.1","port":28001},
        {"name":"front-2","type":"socks5","server":"127.0.0.1","port":28002}],
        "proxy-groups":[{"name":"Proxies","type":"select","proxies":["front-1","front-2","DIRECT"]},
            {"name":"AI","type":"select","proxies":["Proxies","DIRECT"]}],
        "rules":["DOMAIN,direct.invalid,DIRECT","DOMAIN-SUFFIX,ai.invalid,AI","MATCH,Proxies"]});
    store
        .update(&source, 0, &serde_json::to_vec(&input).unwrap())
        .unwrap();
    let pinned = store
        .route_snapshot(
            NodeChoice {
                source: &source,
                revision: 1,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    (pinned, source)
}
#[test]
fn runtime_modes_generate_different_routes_while_preserving_owned_dns() {
    let (mut store, source) = fixture();
    for mode in [ProxyMode::Global, ProxyMode::Direct, ProxyMode::Rule] {
        store.runtime = Some(RuntimeSettings {
            mode,
            ..Default::default()
        });
        let config = MihomoConfiguration::for_runtime_route(
            &store,
            &source,
            &["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        // Module tests inspect the private document through a test-only accessor.
        let value = config.test_document();
        assert_eq!(value["mode"], "rule");
        assert_eq!(value["rules"][0], "DST-PORT,53,WorldDNS");
        assert_eq!(value["external-controller"], "");
        assert_eq!(value["proxies"].as_array().unwrap().len(), 3);
        assert_eq!(value["proxy-groups"].as_array().unwrap().len(), 3);
        let catalog = &store.get(&source).unwrap().catalog;
        for node in catalog.nodes() {
            let id = format!("N{}", node.id.as_hex());
            assert!(
                value["proxies"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|proxy| proxy["name"] == id)
            );
        }
        assert_eq!(
            value["proxy-groups"][0]["proxies"][0],
            format!(
                "N{}",
                store.get(&source).unwrap().selected.unwrap().as_hex()
            )
        );
        match mode {
            ProxyMode::Global => assert_eq!(
                value["rules"].as_array().unwrap().last().unwrap(),
                "MATCH,World"
            ),
            ProxyMode::Direct => assert_eq!(
                value["rules"].as_array().unwrap().last().unwrap(),
                "MATCH,DIRECT"
            ),
            ProxyMode::Rule => assert!(value["rules"].as_array().unwrap().iter().any(|r| {
                r.as_str()
                    .unwrap()
                    .starts_with("DOMAIN,direct.invalid,DIRECT")
            })),
        }
    }
}
#[test]
fn runtime_group_choices_preserve_nested_targets_and_reject_stale_targets() {
    let (mut store, source) = fixture();
    let state = store.get(&source).unwrap();
    let mut settings = RuntimeSettings {
        mode: ProxyMode::Rule,
        ..Default::default()
    };
    let graph = RuntimeGroups::build(&state.catalog, &settings).unwrap();
    let group = graph.groups.iter().find(|g| g.name == "Proxies").unwrap();
    let id = group.id.clone();
    settings
        .choices
        .insert(id.clone(), group.members[1].id.clone());
    let changed = RuntimeGroups::build(&state.catalog, &settings).unwrap();
    let ai = changed.groups.iter().find(|g| g.name == "AI").unwrap();
    assert_eq!(ai.selected.name, "Proxies");
    assert_eq!(ai.final_target.name, "front-2");
    store.runtime = Some(settings.clone());
    let config =
        MihomoConfiguration::for_runtime_route(&store, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    assert!(
        config.test_document()["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == id && g["proxies"][0] == changed.names["front-2"])
    );
    settings.choices.insert(
        id,
        "Nffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
    );
    assert!(RuntimeGroups::build(&store.get(&source).unwrap().catalog, &settings).is_err());
}
#[test]
fn unsupported_rules_and_unreviewed_group_options_never_generate_a_partial_rule_success() {
    for extra in [
        json!({"rules":["RULE-SET,private,Proxies"]}),
        json!({"rules":["GEOIP,CN,DIRECT"]}),
        json!({"proxy-groups":[{"name":"Proxies","type":"relay","proxies":["front"]}]}),
        json!({"proxy-groups":[{"name":"Proxies","type":"select","proxies":["front"],"interface-name":"unexpected"}]}),
    ] {
        let source = SourceId::new("home").unwrap();
        let mut store = SubscriptionStore::default();
        let mut value = json!({"proxies":[{"name":"front","type":"socks5","server":"127.0.0.1","port":28001}],"proxy-groups":[{"name":"Proxies","type":"select","proxies":["front"]}]});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        store
            .update(&source, 0, &serde_json::to_vec(&value).unwrap())
            .unwrap();
        let mut pinned = store
            .route_snapshot(
                NodeChoice {
                    source: &source,
                    revision: 1,
                    ordinal: 1,
                },
                None,
            )
            .unwrap();
        pinned.runtime = Some(RuntimeSettings {
            mode: ProxyMode::Rule,
            ..Default::default()
        });
        assert!(
            MihomoConfiguration::for_runtime_route(
                &pinned,
                &source,
                &["127.0.0.1".parse().unwrap()]
            )
            .is_err()
        );
    }
}

#[test]
fn automatic_groups_keep_mihomo_strategy_and_health_checks_and_reject_manual_choices() {
    for kind in ["url-test", "fallback", "load-balance"] {
        let source = SourceId::new("automatic").unwrap();
        let mut group = json!({"name":"automatic","type":kind,"proxies":["front-1","front-2"],
            "url":"https://www.gstatic.com/generate_204","interval":300,"timeout":5000,"lazy":true,"tolerance":50,
            "max-failed-times":3,"expected-status":"200/204","disable-udp":false});
        if kind == "load-balance" {
            group["strategy"] = json!("consistent-hashing");
        }
        if kind == "fallback" {
            group["expected-status"] = json!(204);
        }
        let input = json!({"proxies":[{"name":"front-1","type":"anytls","server":"example.invalid","port":443,"password":"fixture"},
            {"name":"front-2","type":"socks5","server":"127.0.0.1","port":28001}],"proxy-groups":[group.clone()],"rules":["MATCH,automatic"]});
        let mut store = SubscriptionStore::default();
        store
            .update(&source, 0, &serde_json::to_vec(&input).unwrap())
            .unwrap();
        let mut pinned = store
            .route_snapshot(
                NodeChoice {
                    source: &source,
                    revision: 1,
                    ordinal: 1,
                },
                None,
            )
            .unwrap();
        pinned.runtime = Some(RuntimeSettings {
            mode: ProxyMode::Rule,
            ..Default::default()
        });
        let graph = RuntimeGroups::build(
            &pinned.get(&source).unwrap().catalog,
            pinned.runtime.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(graph.groups[0].kind, kind);
        assert_eq!(
            graph.groups[0].members[0].protocol.as_deref(),
            Some("anytls")
        );
        let configuration = MihomoConfiguration::for_runtime_route(
            &pinned,
            &source,
            &["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let output = &configuration.test_document()["proxy-groups"][1];
        for key in [
            "type",
            "url",
            "interval",
            "timeout",
            "lazy",
            "tolerance",
            "expected-status",
            "disable-udp",
        ] {
            assert_eq!(output[key], group[key]);
        }
        if kind == "load-balance" {
            assert_eq!(output["strategy"], "consistent-hashing");
        }
        pinned.runtime.as_mut().unwrap().choices.insert(
            graph.groups[0].id.clone(),
            graph.groups[0].members[1].id.clone(),
        );
        assert!(
            RuntimeGroups::build(
                &pinned.get(&source).unwrap().catalog,
                pinned.runtime.as_ref().unwrap()
            )
            .is_err()
        );
    }
}
#[test]
fn node_dialer_group_cycles_are_rejected() {
    let value = json!({"proxies":[{"name":"landing","type":"socks5","server":"127.0.0.1","port":28001,"dialer-proxy":"loop"}],"proxy-groups":[{"name":"loop","type":"select","proxies":["landing"]}]});
    let catalog = Catalog::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(RuntimeGroups::build(&catalog, &RuntimeSettings::default()).is_err());
}

#[test]
fn global_mode_keeps_imported_anytls_chain_and_ignores_unselected_subscription_rules() {
    let source = SourceId::new("chain").unwrap();
    let input = json!({"proxies":[
        {"name":"landing","type":"socks5","server":"127.0.0.1","port":28002,"dialer-proxy":"fronts"},
        {"name":"front","type":"anytls","server":"example.invalid","port":443,"password":"fixture","client-metadata":"fixture"}],
        "proxy-groups":[{"name":"fronts","type":"select","proxies":["front"]}],
        "rules":["UNSUPPORTED,FIXTURE,fronts"]});
    let mut store = SubscriptionStore::default();
    store
        .update(&source, 0, &serde_json::to_vec(&input).unwrap())
        .unwrap();
    let pinned = store
        .route_snapshot(
            NodeChoice {
                source: &source,
                revision: 1,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    let config =
        MihomoConfiguration::for_runtime_route(&pinned, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    let document = config.test_document();
    assert_eq!(
        document["proxies"][0]["dialer-proxy"],
        document["proxy-groups"][1]["name"]
    );
    assert_eq!(document["proxies"][1]["type"], "anytls");
    assert_eq!(
        document["rules"].as_array().unwrap().last().unwrap(),
        "MATCH,World"
    );
    assert!(!document["rules"].to_string().contains("UNSUPPORTED"));
    let mut cyclic = input.clone();
    cyclic["proxy-groups"][0]["proxies"] = json!(["landing"]);
    let mut store = SubscriptionStore::default();
    store
        .update(&source, 0, &serde_json::to_vec(&cyclic).unwrap())
        .unwrap();
    let pinned = store
        .route_snapshot(
            NodeChoice {
                source: &source,
                revision: 1,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    assert!(
        MihomoConfiguration::for_runtime_route(&pinned, &source, &["127.0.0.1".parse().unwrap()])
            .is_err()
    );
}

#[test]
fn runtime_modes_and_choices_survive_private_storage_and_legacy_defaults() {
    let (mut store, source) = fixture();
    let path = std::env::temp_dir().join(format!("elysium-world-runtime-{}", std::process::id()));
    let storage = PersistentStore::open(&path).unwrap();
    storage.save(&store).unwrap();
    assert_eq!(
        storage.load().unwrap().runtime.unwrap_or_default().mode,
        ProxyMode::Global
    );
    let mut settings = RuntimeSettings {
        mode: ProxyMode::Rule,
        ..Default::default()
    };
    let graph = RuntimeGroups::build(&store.get(&source).unwrap().catalog, &settings).unwrap();
    let group = &graph.groups[0];
    settings
        .choices
        .insert(group.id.clone(), group.members[1].id.clone());
    store.runtime = Some(settings.clone());
    storage.save(&store).unwrap();
    drop(storage);
    let storage = PersistentStore::open(&path).unwrap();
    let restored = storage.load().unwrap();
    assert_eq!(restored.runtime.as_ref().unwrap().mode, ProxyMode::Rule);
    assert_eq!(restored.runtime.unwrap().choices, settings.choices);
    drop(storage);
    std::fs::remove_file(path.join("state.json")).unwrap();
    std::fs::remove_file(path.join("state.lock")).unwrap();
    std::fs::remove_dir(path).unwrap();
}
