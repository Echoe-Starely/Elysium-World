use serde_json::json;

use super::*;

const PROVIDER: &[u8] = br#"proxies:
  - name: home
    type: vless
    server: example.invalid
    port: 443
    uuid: sample-private-credential
    tls: true
    network: ws
    ws-opts:
      path: /connection
      headers:
        Host: transport.invalid
    reality-opts:
      public-key: sample-public-key
      short-id: abcd
    vendor-option: keep-me
"#;

fn mihomo(name: &str, password: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"proxies":[{
        "name":name, "type":"trojan", "server":"example.invalid", "port":443,
        "password":password, "sni":"tls.invalid", "skip-cert-verify":false
    }]}))
    .unwrap()
}

#[test]
fn mihomo_preserves_nested_security_transport_and_unknown_fields() {
    let catalog = Catalog::parse(PROVIDER).unwrap();
    let node = &catalog.nodes[0];
    assert_eq!(catalog.dialect, Dialect::Mihomo);
    assert_eq!((node.name.as_str(), node.port), ("home", 443));
    let original = catalog.node_configuration(node).unwrap();
    assert_eq!(original["uuid"], "sample-private-credential");
    assert_eq!(original["ws-opts"]["headers"]["Host"], "transport.invalid");
    assert_eq!(original["reality-opts"]["short-id"], "abcd");
    assert_eq!(original["vendor-option"], "keep-me");
    assert!(catalog.summary().runtime_validation_required);
}

#[test]
fn singbox_keeps_roles_global_sections_and_connection_fields() {
    let bytes = serde_json::to_vec(&json!({
        "outbounds":[
            {"tag":"node", "type":"vless", "server":"2001:db8::1", "server_port":443,
                "uuid":"private-id", "tls":{"enabled":true,"reality":{"public_key":"key","short_id":"ab"}},
                "transport":{"type":"ws","path":"/ws"}},
            {"type":"direct","tag":"direct"},
            {"type":"selector","tag":"select","outbounds":["node","direct"]}
        ],
        "dns":{"servers":[{"type":"local","tag":"local"}]},
        "route":{"final":"select"}
    })).unwrap();
    let catalog = Catalog::parse(&bytes).unwrap();
    assert_eq!(catalog.dialect, Dialect::SingBox);
    assert_eq!(catalog.nodes.len(), 1);
    assert_eq!(catalog.summary().preserved_non_node_entries, 2);
    assert_eq!(catalog.document()["route"]["final"], "select");
    assert_eq!(
        catalog.document()["outbounds"][0]["transport"]["path"],
        "/ws"
    );
}

#[test]
fn bom_crlf_unicode_and_flow_yaml_are_accepted() {
    let input = "\u{feff}proxies:\r\n- {name: 家庭线路, type: socks5, server: '2001:db8::2', port: 1080}\r\n";
    let catalog = Catalog::parse(input.as_bytes()).unwrap();
    assert_eq!(catalog.nodes[0].name, "家庭线路");
    let flow = "{proxies: [{name: demo, type: http, server: proxy.invalid, port: 8080}]}";
    assert_eq!(Catalog::parse(flow.as_bytes()).unwrap().nodes.len(), 1);
}

#[test]
fn yaml_anchors_and_merges_preserve_explicit_overrides() {
    let input = "defaults: &common {type: http, server: a.invalid, port: 443, tls: true}\nproxies:\n- <<: *common\n  name: a\n  port: 8443\n";
    let catalog = Catalog::parse(input.as_bytes()).unwrap();
    assert_eq!(catalog.nodes[0].port, 8443);
    assert_eq!(
        catalog.node_configuration(&catalog.nodes[0]).unwrap()["tls"],
        true
    );
}

#[test]
fn identity_survives_names_order_and_object_key_order() {
    let before = Catalog::parse(&mihomo("old", "same")).unwrap();
    let after = Catalog::parse(br#"{"proxies":[{"password":"same","port":443,"server":"example.invalid","type":"trojan","name":"new","skip-cert-verify":false,"sni":"tls.invalid"}]}"#).unwrap();
    assert_eq!(before.nodes[0].id, after.nodes[0].id);
}

#[test]
fn different_credentials_tls_and_unknown_fields_are_distinct() {
    let base = Catalog::parse(&mihomo("same name", "password-one")).unwrap();
    let mut document = base.document().clone();
    let first = document["proxies"][0].clone();
    let mut password = first.clone();
    password["password"] = "password-two".into();
    let mut tls = first.clone();
    tls["skip-cert-verify"] = true.into();
    let mut extra = first.clone();
    extra["vendor-extra"] = "changes-connection".into();
    document["proxies"] = json!([first, password, tls, extra]);
    let catalog = Catalog::parse(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(catalog.nodes.len(), 4);
    assert_eq!(catalog.summary().duplicate_entries, 0);
}

#[test]
fn exact_duplicates_keep_all_names_and_original_entries() {
    let mut value: serde_json::Value = serde_json::from_slice(&mihomo("first", "same")).unwrap();
    let mut renamed = value["proxies"][0].clone();
    renamed["name"] = "alternate".into();
    value["proxies"]
        .as_array_mut()
        .unwrap()
        .extend([renamed.clone(), renamed]);
    let catalog = Catalog::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert_eq!(catalog.nodes.len(), 1);
    assert_eq!(catalog.summary().duplicate_entries, 2);
    assert!(catalog.nodes[0].aliases.contains("alternate"));
    assert_eq!(catalog.document()["proxies"].as_array().unwrap().len(), 3);
}

#[test]
fn unknown_protocols_stay_available_for_explicit_runtime_review() {
    let data = br#"{"proxies":[{"name":"future","type":"future-protocol","server":"example.invalid","port":1234,"future-opts":{"key":"retained"}}]}"#;
    let catalog = Catalog::parse(data).unwrap();
    assert_eq!(catalog.nodes[0].protocol, "future-protocol");
    assert_eq!(
        catalog.document()["proxies"][0]["future-opts"]["key"],
        "retained"
    );
    assert!(catalog.summary().runtime_validation_required);
}

#[test]
fn duplicate_keys_at_any_depth_are_rejected() {
    for data in [
        "proxies: []\nproxies: []",
        "proxies: [{name: n, type: http, server: a, port: 80, tls: {sni: a, sni: b}}]",
        r#"{"proxies":[],"proxies":[]}"#,
        r#"{"outbounds":[{"type":"http","tag":"n","server":"a","server_port":80,"tls":{"enabled":true,"enabled":false}}]}"#,
    ] {
        assert_eq!(
            Catalog::parse(data.as_bytes()).unwrap_err().code,
            ImportErrorCode::RejectedDocument
        );
    }
}

#[test]
fn empty_unknown_and_ambiguous_documents_are_rejected() {
    for (data, code) in [
        ("", ImportErrorCode::UnknownFormat),
        (
            "<html>authentication failed</html>",
            ImportErrorCode::UnknownFormat,
        ),
        ("proxies: []", ImportErrorCode::EmptyNodes),
        (
            "{\"outbounds\":[{\"type\":\"direct\"}]}",
            ImportErrorCode::EmptyNodes,
        ),
        (
            "proxies: []\noutbounds: []",
            ImportErrorCode::AmbiguousFormat,
        ),
        (
            "proxy-providers: {remote: {type: http, url: 'https://secret.invalid/token'}}",
            ImportErrorCode::ProviderUnavailable,
        ),
        ("proxies: wrong-type", ImportErrorCode::InvalidCollection),
    ] {
        assert_eq!(Catalog::parse(data.as_bytes()).unwrap_err().code, code);
    }
}

#[test]
fn errors_locate_invalid_nodes_without_echoing_values() {
    let data = br#"{"proxies":[{"name":"n","type":"http","server":"a","port":"secret-password"}]}"#;
    let error = Catalog::parse(data).unwrap_err();
    assert_eq!((error.item, error.field), (Some(1), Some("port")));
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        serde_json::to_string(&error).unwrap(),
    ] {
        assert!(!rendered.contains("secret-password"));
    }
    let malformed = Catalog::parse(b"proxies: [secret-password\n").unwrap_err();
    assert!(malformed.line.is_some());
    assert!(!malformed.to_string().contains("secret-password"));
}

#[test]
fn debug_and_summary_omit_endpoint_and_credentials() {
    let catalog = Catalog::parse(PROVIDER).unwrap();
    for output in [
        format!("{catalog:?}"),
        serde_json::to_string(&catalog.summary()).unwrap(),
    ] {
        for secret in [
            "sample-private-credential",
            "example.invalid",
            "transport.invalid",
            "sample-public-key",
        ] {
            assert!(!output.contains(secret));
        }
    }
}

#[test]
fn unsupported_tags_multiple_documents_and_alias_cycles_are_rejected() {
    for input in [
        "proxies: !include /etc/passwd",
        "proxies: !private-tag []",
        "proxies: []\n---\nproxies: []",
        "proxies: &cycle [*cycle]",
    ] {
        assert_eq!(
            Catalog::parse(input.as_bytes()).unwrap_err().code,
            ImportErrorCode::RejectedDocument
        );
    }
}

#[test]
fn shared_templates_work_with_many_nodes_and_excessive_aliases_are_rejected() {
    let mut input =
        String::from("defaults: &common {type: http, server: a.invalid, port: 443}\nproxies:\n");
    for index in 0..256 {
        input.push_str(&format!("- <<: *common\n  name: node-{index}\n"));
    }
    let catalog = Catalog::parse(input.as_bytes()).unwrap();
    assert_eq!(catalog.nodes.len(), 1);
    assert_eq!(catalog.summary().duplicate_entries, 255);
    assert_eq!(catalog.nodes[0].aliases.len(), 255);
    let aliases = std::iter::repeat_n("*node", 20_001)
        .collect::<Vec<_>>()
        .join(",");
    let input = format!(
        "defaults: &node {{name: n, type: http, server: a.invalid, port: 80}}\nproxies: [{aliases}]"
    );
    assert_eq!(
        Catalog::parse(input.as_bytes()).unwrap_err().code,
        ImportErrorCode::RejectedDocument
    );
}

#[test]
fn input_scalar_depth_and_node_count_limits_are_enforced() {
    assert_eq!(
        Catalog::parse(&vec![b' '; MAX_INPUT_BYTES + 1])
            .unwrap_err()
            .code,
        ImportErrorCode::InputTooLarge
    );
    assert_eq!(
        Catalog::parse(&[0xff]).unwrap_err().code,
        ImportErrorCode::InvalidUtf8
    );
    let huge_scalar = format!("proxies: [{{name: \"{}\"}}]", "x".repeat(65_537));
    let deep = format!("proxies: {}0{}", "[".repeat(100), "]".repeat(100));
    for data in [huge_scalar, deep] {
        assert_eq!(
            Catalog::parse(data.as_bytes()).unwrap_err().code,
            ImportErrorCode::RejectedDocument
        );
    }
    let nodes = format!(
        "proxies: [{}]",
        std::iter::repeat_n("{}", MAX_NODE_ENTRIES + 1)
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        Catalog::parse(nodes.as_bytes()).unwrap_err().code,
        ImportErrorCode::TooManyEntries
    );
}

#[test]
fn failing_one_source_preserves_both_catalogs_and_selection() {
    let mut store = SubscriptionStore::default();
    let first = SourceId::new("first").unwrap();
    let other = SourceId::new("other").unwrap();
    store.update(&first, 0, PROVIDER).unwrap();
    store
        .update(&other, 0, &mihomo("other", "other-password"))
        .unwrap();
    let selected = store.get(&first).unwrap().catalog.nodes[0].id;
    assert_eq!(store.select(&first, 1, selected), Ok(2));
    assert!(matches!(
        store.update(&first, 2, b"proxies: []"),
        Err(UpdateError::Import(_))
    ));
    assert_eq!(store.get(&first).unwrap().selected, Some(selected));
    assert_eq!(store.get(&first).unwrap().revision, 2);
    assert!(store.get(&first).unwrap().last_error.is_some());
    assert_eq!(store.get(&other).unwrap().revision, 1);
    assert_eq!(store.get(&other).unwrap().catalog.nodes[0].name, "other");
    let renamed = String::from_utf8(PROVIDER.to_vec())
        .unwrap()
        .replace("name: home", "name: renamed");
    let change = store.update(&first, 2, renamed.as_bytes()).unwrap();
    assert_eq!((change.added, change.removed, change.renamed), (0, 0, 1));
    assert_eq!(store.get(&first).unwrap().selected, Some(selected));
    assert!(store.get(&first).unwrap().last_error.is_none());
}

#[test]
fn credential_changes_remove_selection_and_stale_updates_are_rejected() {
    let mut store = SubscriptionStore::default();
    let source = SourceId::new("first").unwrap();
    store
        .update(&source, 0, &mihomo("n", "old-password"))
        .unwrap();
    let selected = store.get(&source).unwrap().catalog.nodes[0].id;
    store.select(&source, 1, selected).unwrap();
    assert_eq!(
        store.update(&source, 1, b"invalid"),
        Err(UpdateError::RevisionConflict)
    );
    assert!(store.get(&source).unwrap().last_error.is_none());
    let change = store
        .update(&source, 2, &mihomo("n", "new-password"))
        .unwrap();
    assert_eq!((change.added, change.removed), (1, 1));
    assert!(change.selection_removed);
    assert_eq!(store.get(&source).unwrap().selected, None);
    assert_eq!(
        store.select(&source, 3, selected),
        Err(UpdateError::NodeMissing)
    );
}

#[test]
fn source_handles_and_store_source_limit_are_checked() {
    for source in [
        "",
        "https://subscription.invalid/token",
        "../bad",
        "bad\nsource",
    ] {
        assert!(SourceId::new(source).is_none());
    }
    let mut store = SubscriptionStore::default();
    for index in 0..64 {
        store
            .update(
                &SourceId::new(&format!("source-{index}")).unwrap(),
                0,
                PROVIDER,
            )
            .unwrap();
    }
    assert_eq!(
        store.update(&SourceId::new("source-65").unwrap(), 0, PROVIDER),
        Err(UpdateError::StoreLimit)
    );
    assert!(store.get(&SourceId::new("source-0").unwrap()).is_some());
}
