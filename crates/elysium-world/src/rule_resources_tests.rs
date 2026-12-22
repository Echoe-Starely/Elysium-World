use crate::{
    core::MihomoConfiguration,
    rule_resources::*,
    runtime::{ProxyMode, RuntimeSettings},
    subscription::*,
};
use serde_json::json;
use std::collections::BTreeMap;
fn input() -> Vec<u8> {
    serde_json::to_vec(&json!({"proxies":[{"name":"n","type":"socks5","server":"127.0.0.1","port":27801}],
    "proxy-groups":[{"name":"Proxies","type":"select","proxies":["n"]}],
    "rule-providers":{"a":{"type":"http","behavior":"domain","format":"yaml","url":"https://example.invalid/private","path":"/etc/shadow"}},
    "rules":["RULE-SET,a,Proxies","MATCH,DIRECT"]})).unwrap()
}
#[test]
fn pending_resources_keep_complete_input_and_global_nodes_refresh_without_replacing_pinned_generation()
 {
    let id = SourceId::new("pending").unwrap();
    let original = input();
    let mut store = SubscriptionStore::default();
    store.update(&id, 0, &original).unwrap();
    assert!(store.get(&id).unwrap().requires_rule_refresh());
    assert_eq!(
        store.get(&id).unwrap().original_input().as_bytes(),
        original
    );
    let mut active = store
        .route_snapshot(
            NodeChoice {
                source: &id,
                revision: 1,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    assert!(
        MihomoConfiguration::for_runtime_route(&active, &id, &["127.0.0.1".parse().unwrap()])
            .is_ok()
    );
    active.runtime = Some(RuntimeSettings {
        mode: ProxyMode::Rule,
        ..Default::default()
    });
    assert!(
        MihomoConfiguration::for_runtime_route(&active, &id, &["127.0.0.1".parse().unwrap()])
            .is_err()
    );
    assert!(store.refresh_resources(&id, 1, &Snapshots::new()).is_err());
    assert_eq!(store.get(&id).unwrap().revision, 1);
    let valid = Snapshots::from([("a".into(), encode(b"payload: [example.invalid]\n"))]);
    assert!(matches!(
        store.refresh_resources(&id, 2, &valid),
        Err(UpdateError::RevisionConflict)
    ));
    let malformed = Snapshots::from([("a".into(), encode(b"not a valid resource payload"))]);
    assert!(store.refresh_resources(&id, 1, &malformed).is_err());
    assert_eq!(store.get(&id).unwrap().revision, 1);
    let change = store.refresh_resources(&id, 1, &valid).unwrap();
    assert_eq!(change.revision, 2);
    assert!(!store.get(&id).unwrap().requires_rule_refresh());
    assert_eq!(
        store.get(&id).unwrap().original_input().as_bytes(),
        original
    );
    assert_eq!(active.get(&id).unwrap().revision, 1);
    assert!(active.get(&id).unwrap().requires_rule_refresh());
    let mut updated = store
        .route_snapshot(
            NodeChoice {
                source: &id,
                revision: 2,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    updated.runtime = Some(RuntimeSettings {
        mode: ProxyMode::Rule,
        ..Default::default()
    });
    assert!(
        MihomoConfiguration::for_runtime_route(&updated, &id, &["127.0.0.1".parse().unwrap()])
            .is_ok()
    );
}
#[test]
fn rule_resources_are_offline_owned_and_keep_format_in_cache_identity() {
    let document: serde_json::Value = serde_json::from_slice(&input()).unwrap();
    let snapshots = Snapshots::from([("a".into(), encode(b"payload: [example.invalid]\n"))]);
    let prepared = prepare(&document, &snapshots).unwrap();
    let provider = prepared
        .providers
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(provider["type"], "file");
    assert!(provider.get("url").is_none());
    let path = provider["path"].as_str().unwrap();
    assert!(path.starts_with("world-rule-"));
    assert!(path.ends_with(".yaml"));
    assert!(!path.contains('/'));
    assert_eq!(prepared.files[path], b"payload:\n  - \"example.invalid\"\n");
    assert!(prepare(&document, &Snapshots::new()).is_err());
    assert!(
        validate(
            &input(),
            &Snapshots::from([("unknown".into(), encode(b"x"))])
        )
        .is_err()
    );
}

#[test]
fn prior_rule_snapshots_without_geodata_remain_readable_but_cannot_apply_geo_rules() {
    let mut document: serde_json::Value = serde_json::from_slice(&input()).unwrap();
    document["rules"] = json!(["GEOSITE,cn,Proxies", "RULE-SET,a,Proxies", "MATCH,DIRECT"]);
    let bytes = serde_json::to_vec(&document).unwrap();
    let snapshots = Snapshots::from([("a".into(), encode(b"payload: [example.invalid]\n"))]);
    assert!(validate(&bytes, &snapshots).is_ok());
    assert!(prepare(&document, &snapshots).is_err());
}
#[test]
fn unsupported_or_recursive_resource_semantics_are_rejected() {
    let mut document: serde_json::Value = serde_json::from_slice(&input()).unwrap();
    for provider in [
        json!({"type":"file","behavior":"domain","path":"/etc/shadow"}),
        json!({"type":"http","behavior":"classical","format":"mrs","url":"https://example.invalid"}),
        json!({"type":"http","behavior":"domain","url":"file:///etc/shadow"}),
        json!({"type":"http","behavior":"domain","url":"https://example.invalid","proxy":"Proxies"}),
    ] {
        document["rule-providers"]["a"] = provider;
        assert!(plan(&serde_json::to_vec(&document).unwrap()).is_err());
    }
    document["rule-providers"]["a"] =
        json!({"type":"inline","behavior":"classical","payload":["GEOSITE,cn"]});
    assert!(prepare(&document, &Snapshots::new()).is_err());
    document["rule-providers"]["a"] =
        json!({"type":"inline","behavior":"classical","payload":["DOMAIN-SUFFIX,example.invalid"]});
    assert!(prepare(&document, &Snapshots::new()).is_ok());
}
#[test]
fn rule_snapshot_pins_bytes_survives_restart_and_rejects_bad_refresh() {
    let id = SourceId::new("home").unwrap();
    let original = input();
    let snapshots = Snapshots::from([("a".into(), encode(b"payload: [example.invalid]\n"))]);
    let mut store = SubscriptionStore::default();
    store
        .update_with_resources(&id, 0, &original, &BTreeMap::new(), &snapshots)
        .unwrap();
    let mut pinned = store
        .route_snapshot(
            NodeChoice {
                source: &id,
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
    let path = std::env::temp_dir().join(format!("elysium-rules-test-{}", std::process::id()));
    let storage = PersistentStore::open(&path).unwrap();
    storage.save(&pinned).unwrap();
    drop(storage);
    let storage = PersistentStore::open(&path).unwrap();
    let loaded = storage.load().unwrap();
    let configuration =
        MihomoConfiguration::for_runtime_route(&loaded, &id, &["127.0.0.1".parse().unwrap()])
            .unwrap();
    assert!(
        configuration.test_document()["rules"][1]
            .as_str()
            .unwrap()
            .starts_with("RULE-SET,R")
    );
    let bad = Snapshots::from([("a".into(), "not hex".into())]);
    assert!(
        store
            .update_with_resources(&id, 1, &original, &BTreeMap::new(), &bad)
            .is_err()
    );
    assert_eq!(store.get(&id).unwrap().revision, 1);
    let changed = Snapshots::from([("a".into(), encode(b"payload: [changed.invalid]\n"))]);
    store
        .update_with_resources(&id, 1, &original, &BTreeMap::new(), &changed)
        .unwrap();
    assert_eq!(loaded.get(&id).unwrap().resources, snapshots);
    drop(storage);
    std::fs::remove_file(path.join("state.json")).unwrap();
    std::fs::remove_file(path.join("state.lock")).unwrap();
    std::fs::remove_dir(path).unwrap();
}
