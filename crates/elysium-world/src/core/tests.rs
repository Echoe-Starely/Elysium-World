use super::*;

fn catalog(extra: Value) -> Catalog {
    let mut node = json!({"name":"original","type":"http","server":"127.0.0.1","port":12345});
    node.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    Catalog::parse_with_providers(
        &serde_json::to_vec(&json!({
            "proxies":[node],"mixed-port":9999,"external-controller":"0.0.0.0:9090",
            "tun":{"enable":true},"dns":{"enable":true,"listen":"0.0.0.0:53"},
            "proxy-providers":{"untrusted":{"type":"http","url":"https://private-token.invalid"}}
        }))
        .unwrap(),
        &std::collections::BTreeMap::from([("untrusted".into(), "proxies: []".into())]),
    )
    .unwrap()
}

#[test]
fn only_selected_node_enters_controlled_runtime_configuration() {
    let catalog = catalog(json!({"password":"private-token","tls":true,"skip-cert-verify":false}));
    let config = MihomoConfiguration::for_node(
        &catalog,
        catalog.nodes()[0].id,
        "127.0.0.1:17890".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(config.document["mixed-port"], 17890);
    assert_eq!(config.document["bind-address"], "127.0.0.1");
    assert_eq!(config.document["allow-lan"], false);
    assert_eq!(config.document["external-controller"], "");
    assert_eq!(config.document["dns"]["enable"], false);
    assert_eq!(config.document["tun"]["enable"], false);
    assert!(config.document.get("proxy-providers").is_none());
    assert_eq!(config.document["proxies"][0]["password"], "private-token");
    assert_eq!(config.document["proxies"][0]["name"], "WorldSelected");
}

#[test]
fn unknown_protocol_and_options_require_adapter_review() {
    for (extra, error) in [
        (json!({"type":"future"}), CoreError::UnsupportedProtocol),
        (
            json!({"vendor-field":"retained"}),
            CoreError::UnreviewedOption,
        ),
        (
            json!({"ws-opts":{"unknown":"retained"}}),
            CoreError::UnreviewedOption,
        ),
        (
            json!({"dialer-proxy":"external-group"}),
            CoreError::UnreviewedOption,
        ),
    ] {
        let catalog = catalog(extra);
        assert!(
            matches!(MihomoConfiguration::for_node(&catalog,catalog.nodes()[0].id,"127.0.0.1:17890".parse().unwrap()),Err(actual) if actual == error)
        );
    }
}

#[test]
fn explicit_proxy_listener_is_loopback_and_nonzero() {
    let catalog = catalog(json!({}));
    for listen in ["0.0.0.0:17890", "192.168.1.1:17890", "127.0.0.1:0"] {
        assert!(matches!(
            MihomoConfiguration::for_node(&catalog, catalog.nodes()[0].id, listen.parse().unwrap()),
            Err(CoreError::InvalidListener)
        ));
    }
}

#[test]
fn hysteria_redundant_legacy_port_alias_is_removed_but_conflicts_require_review() {
    for (extra, accepted) in [
        (json!({"ports":"20000-21000","mport":"20000-21000"}), true),
        (json!({"mport":"20000-21000"}), false),
        (json!({"ports":"20000-21000","mport":"30000-31000"}), false),
    ] {
        let mut input = json!({"name":"hy2","type":"hysteria2","server":"example.invalid","port":443,"password":"test"});
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let catalog =
            Catalog::parse(&serde_json::to_vec(&json!({"proxies":[input]})).unwrap()).unwrap();
        let config = MihomoConfiguration::for_node(
            &catalog,
            catalog.nodes()[0].id,
            "127.0.0.1:17890".parse().unwrap(),
        );
        assert_eq!(config.is_ok(), accepted);
        if let Ok(config) = config {
            assert!(config.document["proxies"][0].get("mport").is_none());
        }
    }
}

#[test]
fn transparent_configuration_uses_owned_listeners_and_base_resolvers() {
    let catalog = catalog(json!({"type":"ss","cipher":"aes-128-gcm","password":"private-token"}));
    let selected = catalog.nodes()[0].id;
    let config = MihomoConfiguration::for_transparent_node(
        &catalog,
        selected,
        &["10.70.1.2".parse().unwrap()],
    )
    .unwrap();
    assert_eq!(config.document["listeners"][0]["port"], 17893);
    assert_eq!(config.document["listeners"][0]["udp"], true);
    assert_eq!(config.document["dns"]["listen"], "127.0.0.1:17894");
    assert_eq!(config.document["dns"]["enhanced-mode"], "redir-host");
    assert_eq!(config.document["dns"]["nameserver"][0], "10.70.1.2");
    assert_eq!(config.document["external-controller"], "");
    assert_eq!(config.document["proxies"][1]["type"], "dns");
    assert_eq!(config.document["rules"][0], "DST-PORT,53,WorldDNS");
    for resolvers in [
        vec![],
        vec!["0.0.0.0".parse().unwrap()],
        vec!["224.0.0.1".parse().unwrap()],
    ] {
        assert!(matches!(
            MihomoConfiguration::for_transparent_node(&catalog, selected, &resolvers),
            Err(CoreError::InvalidListener)
        ));
    }
}

#[test]
fn pinned_two_hop_route_keeps_order_and_rejects_stale_choices() {
    use crate::subscription::{NodeChoice, SourceId, SubscriptionStore};
    let source = SourceId::new("home").unwrap();
    let bytes = br#"{"proxies":[{"name":"entry","type":"socks5","server":"127.0.0.1","port":12001},{"name":"exit","type":"socks5","server":"127.0.0.1","port":12002}]}"#;
    let mut store = SubscriptionStore::default();
    store.update(&source, 0, bytes).unwrap();
    let choice = |ordinal, revision| NodeChoice {
        source: &source,
        revision,
        ordinal,
    };
    assert!(
        store
            .route_snapshot(choice(2, 9), Some(choice(1, 1)))
            .is_err()
    );
    assert!(
        store
            .route_snapshot(choice(1, 1), Some(choice(1, 1)))
            .is_err()
    );
    let snapshot = store
        .route_snapshot(choice(2, 1), Some(choice(1, 1)))
        .unwrap();
    let configuration =
        MihomoConfiguration::for_runtime_route(&snapshot, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    assert_eq!(configuration.document["proxies"][0]["port"], 12002);
    assert_eq!(
        configuration.document["proxies"][0]["dialer-proxy"],
        "WorldEntry"
    );
    assert_eq!(configuration.document["proxies"][2]["port"], 12001);
    assert_eq!(configuration.document["rules"][1], "NETWORK,udp,REJECT");
    store.update(&source, 1, bytes).unwrap();
    assert_eq!(snapshot.runtime_route(&source).unwrap().0.revision, 1);
    assert!(snapshot.selected_source_snapshot(&source).is_ok());
    let single = store.route_snapshot(choice(2, 2), None).unwrap();
    let single_config =
        MihomoConfiguration::for_runtime_route(&single, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    assert!(
        single_config.document["proxies"][0]
            .get("dialer-proxy")
            .is_none()
    );
}

#[test]
fn imported_provider_entry_and_landing_chain_is_preserved_without_reselecting_its_entry() {
    use crate::subscription::{NodeChoice, SourceId, SubscriptionStore};
    let source = SourceId::new("home").unwrap();
    let input = br#"{"proxies":[{"name":"landing","type":"socks5","server":"127.0.0.1","port":26002,"dialer-proxy":"Proxies"}],"proxy-providers":{"airport":{"type":"inline","payload":[{"name":"front","type":"socks5","server":"127.0.0.1","port":26001}]}},"proxy-groups":[{"name":"Proxies","use":["airport"],"type":"select"}]}"#;
    let mut store = SubscriptionStore::default();
    store.update(&source, 0, input).unwrap();
    let choice = |ordinal| NodeChoice {
        source: &source,
        revision: 1,
        ordinal,
    };
    let single = store.route_snapshot(choice(1), None).unwrap();
    let imported =
        MihomoConfiguration::for_runtime_route(&single, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    let landing = imported.document["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["port"] == 26002)
        .unwrap();
    assert!(landing["dialer-proxy"].as_str().unwrap().starts_with('G'));
    assert_eq!(
        imported.document["rules"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "MATCH,World"
    );
    let chain = store.route_snapshot(choice(1), Some(choice(2))).unwrap();
    let config =
        MihomoConfiguration::for_runtime_route(&chain, &source, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    assert_eq!(config.document["proxies"][0]["dialer-proxy"], "WorldEntry");
    assert_eq!(config.document["proxies"][2]["port"], 26001);
}

#[test]
fn anytls_official_session_metadata_and_tls_name_options_survive_controlled_runtime() {
    let original = json!({"name":"anytls fixture","type":"anytls","server":"example.invalid","port":443,
        "password":"fixture","sni":"tls.invalid","name-cert-verify":"tls.invalid","udp":true,
        "client-fingerprint":"chrome","alpn":["h2","http/1.1"],"skip-cert-verify":false,
        "client-metadata":"fixture-metadata","idle-session-check-interval":30,"idle-session-timeout":30,
        "min-idle-session":1,"disable-reuse":false});
    let catalog =
        Catalog::parse(&serde_json::to_vec(&json!({"proxies":[original]})).unwrap()).unwrap();
    let configuration = MihomoConfiguration::for_node(
        &catalog,
        catalog.nodes()[0].id,
        "127.0.0.1:17890".parse().unwrap(),
    )
    .unwrap();
    let node = &configuration.document["proxies"][0];
    for key in original
        .as_object()
        .unwrap()
        .keys()
        .filter(|key| key.as_str() != "name")
    {
        assert_eq!(
            node[key], original[key],
            "official AnyTLS option lost: {key}"
        );
    }
}
