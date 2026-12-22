use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::subscription::UpdateError;

static NEXT: AtomicU64 = AtomicU64::new(0);
const INPUT: &[u8] = b"proxies: [{name: saved, type: http, server: example.invalid, port: 8080, password: private-test-token}]";

#[test]
fn legacy_top_level_only_state_still_loads_and_pins_until_explicit_provider_refresh() {
    use crate::subscription::NodeChoice;
    let path = Directory::new();
    let source = SourceId::new("old-source").unwrap();
    let input = "proxies: [{name: old, type: socks5, server: 127.0.0.1, port: 27001}]\nproxy-providers: {p: {type: http, url: 'https://example.invalid/provider'}}\nproxy-groups: [{name: Proxies, type: select, use: [p]}]\n";
    let disk = PersistentStore::open(&path.0).unwrap();
    let old = serde_json::json!({"schemaVersion":1,"sources":[{"id":"old-source","revision":7,"input":input,"selected":null}]});
    disk.publish("state.json", &serde_json::to_vec(&old).unwrap())
        .unwrap();
    let state = disk.load().unwrap();
    assert!(state.get(&source).unwrap().requires_provider_refresh());
    let snapshot = state
        .route_snapshot(
            NodeChoice {
                source: &source,
                revision: 7,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    assert_eq!(snapshot.get(&source).unwrap().original_input(), input);
    assert_eq!(
        snapshot.get(&source).unwrap().catalog.nodes()[0].name,
        "old"
    );
    let mut refreshed = state;
    let providers = BTreeMap::from([(
        "p".into(),
        "proxies: [{name: new, type: socks5, server: 127.0.0.1, port: 27002}]".into(),
    )]);
    refreshed
        .update_with_providers(&source, 7, input.as_bytes(), &providers)
        .unwrap();
    assert!(!refreshed.get(&source).unwrap().requires_provider_refresh());
    assert_eq!(refreshed.get(&source).unwrap().catalog.nodes().len(), 2);
}

#[test]
fn provider_snapshots_and_original_text_survive_reopen_and_route_pinning() {
    use crate::subscription::NodeChoice;
    let path = Directory::new();
    let source = SourceId::new("provider-source").unwrap();
    let input =
        b"proxy-providers: {airport: {type: http, url: 'https://private.invalid/source'}}\n";
    let payloads = BTreeMap::from([(
        "airport".into(),
        "proxies: [{name: Japan, type: socks5, server: 127.0.0.1, port: 25001}]".into(),
    )]);
    {
        let disk = PersistentStore::open(&path.0).unwrap();
        let mut state = disk.load().unwrap();
        state
            .update_with_providers(&source, 0, input, &payloads)
            .unwrap();
        disk.save(&state).unwrap();
    }
    let disk = PersistentStore::open(&path.0).unwrap();
    let state = disk.load().unwrap();
    assert_eq!(
        state.get(&source).unwrap().original_input().as_bytes(),
        input
    );
    let pinned = state
        .route_snapshot(
            NodeChoice {
                source: &source,
                revision: 1,
                ordinal: 1,
            },
            None,
        )
        .unwrap();
    assert_eq!(pinned.get(&source).unwrap().providers, payloads);
    assert_eq!(
        pinned.get(&source).unwrap().catalog.nodes()[0].name,
        "Japan"
    );
}

#[test]
fn pending_provider_status_and_original_yaml_survive_reopen() {
    let path = Directory::new();
    let source = SourceId::new("partial-source").unwrap();
    let input = br#"proxies: [{name: landing, type: socks5, server: 127.0.0.1, port: 25000}]
proxy-providers:
  ready: {type: http, url: 'https://ready.invalid'}
  blocked: {type: http, url: 'https://blocked.invalid'}
proxy-groups:
  - {name: ready-group, type: select, use: [ready]}
  - {name: blocked-group, type: select, use: [blocked]}
"#;
    let payloads = BTreeMap::from([(
        "ready".into(),
        "proxies: [{name: front, type: socks5, server: 127.0.0.1, port: 25001}]".into(),
    )]);
    let pending = BTreeMap::from([("blocked".into(), "world_provider_http_forbidden".into())]);
    {
        let disk = PersistentStore::open(&path.0).unwrap();
        let mut state = disk.load().unwrap();
        state
            .update_with_provider_statuses(&source, 0, input, &payloads, &pending, &BTreeMap::new())
            .unwrap();
        disk.save(&state).unwrap();
    }
    let disk = PersistentStore::open(&path.0).unwrap();
    let state = disk.load().unwrap();
    let restored = state.get(&source).unwrap();
    assert_eq!(restored.original_input().as_bytes(), input);
    assert_eq!(restored.providers, payloads);
    assert_eq!(
        restored.provider_statuses()["blocked"].error.as_deref(),
        Some("world_provider_http_forbidden")
    );
    assert!(restored.requires_provider_refresh());
    assert_eq!(restored.catalog.nodes().len(), 2);
    assert!(restored
        .catalog
        .groups()
        .iter()
        .any(|group| group.name == "ready-group"));
    assert!(!restored
        .catalog
        .groups()
        .iter()
        .any(|group| group.name == "blocked-group"));
}

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let parent = std::env::temp_dir();
        let path = parent.join(format!(
            "elysium-world-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(!path.exists());
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        for name in ["state.json", "state.next", "state.lock"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn catalog_and_selection_survive_reopen_and_failed_import() {
    let path = Directory::new();
    let id = SourceId::new("source-one").unwrap();
    let node;
    {
        let disk = PersistentStore::open(&path.0).unwrap();
        let mut state = disk.load().unwrap();
        state.update(&id, 0, INPUT).unwrap();
        node = state.get(&id).unwrap().catalog.nodes()[0].id;
        state.select(&id, 1, node).unwrap();
        disk.save(&state).unwrap();
    }
    let disk = PersistentStore::open(&path.0).unwrap();
    let mut restored = disk.load().unwrap();
    assert_eq!(restored.get(&id).unwrap().selected, Some(node));
    assert_eq!(restored.get(&id).unwrap().revision, 2);
    assert_eq!(
        restored.get(&id).unwrap().catalog.document()["proxies"][0]["password"],
        "private-test-token"
    );
    assert!(restored.update(&id, 2, b"proxies: []").is_err());
    disk.save(&restored).unwrap();
    assert_eq!(disk.load().unwrap().get(&id).unwrap().selected, Some(node));
    assert!(!format!("{restored:?}").contains("private-test-token"));
}

#[test]
fn exclusive_lock_releases_when_the_handle_closes() {
    let path = Directory::new();
    let first = PersistentStore::open(&path.0).unwrap();
    assert!(matches!(
        PersistentStore::open(&path.0),
        Err(StorageError::Busy)
    ));
    drop(first);
    assert!(PersistentStore::open(&path.0).is_ok());
}

#[test]
fn applied_source_snapshot_survives_a_different_candidate_and_reopen() {
    let candidates = Directory::new();
    let applied = Directory::new();
    let source = SourceId::new("home").unwrap();
    let unrelated = SourceId::new("other").unwrap();
    let disk = PersistentStore::open(&candidates.0).unwrap();
    let mut state = disk.load().unwrap();
    state.update(&source, 0, INPUT).unwrap();
    state.update(&unrelated, 0, INPUT).unwrap();
    let selected = state.get(&source).unwrap().catalog.nodes()[0].id;
    assert_eq!(
        state.selected_source_snapshot(&source).unwrap_err(),
        UpdateError::NodeMissing
    );
    state.select(&source, 1, selected).unwrap();
    {
        let snapshot = state.selected_source_snapshot(&source).unwrap();
        assert_eq!(snapshot.iter().count(), 1);
        assert!(snapshot.get(&unrelated).is_none());
        let applied_disk = PersistentStore::open(&applied.0).unwrap();
        applied_disk.save(&snapshot).unwrap();
    }
    let replaced = std::str::from_utf8(INPUT)
        .unwrap()
        .replace("private-test-token", "different-token");
    state.update(&source, 2, replaced.as_bytes()).unwrap();
    assert!(state.get(&source).unwrap().selected.is_none());
    disk.save(&state).unwrap();
    drop(disk);
    let snapshot = PersistentStore::open(&applied.0).unwrap().load().unwrap();
    assert_eq!(snapshot.get(&source).unwrap().revision, 2);
    assert_eq!(snapshot.get(&source).unwrap().selected, Some(selected));
    assert_eq!(
        snapshot.get(&source).unwrap().catalog.document()["proxies"][0]["password"],
        "private-test-token"
    );
    assert_ne!(
        PersistentStore::open(&candidates.0)
            .unwrap()
            .load()
            .unwrap()
            .get(&source)
            .unwrap()
            .catalog
            .nodes()[0]
            .id,
        selected
    );
}

#[test]
fn abandoned_temporary_file_keeps_last_published_state() {
    let path = Directory::new();
    let id = SourceId::new("one").unwrap();
    {
        let disk = PersistentStore::open(&path.0).unwrap();
        let mut state = disk.load().unwrap();
        state.update(&id, 0, INPUT).unwrap();
        disk.save(&state).unwrap();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        private_options(&mut options);
        options
            .open(path.0.join("state.next"))
            .unwrap()
            .write_all(b"incomplete secret data")
            .unwrap();
    }
    let disk = PersistentStore::open(&path.0).unwrap();
    assert_eq!(disk.load().unwrap().get(&id).unwrap().revision, 1);
    assert!(!path.0.join("state.next").exists());
}

#[test]
fn invalid_state_never_becomes_an_empty_success() {
    let path = Directory::new();
    let disk = PersistentStore::open(&path.0).unwrap();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    private_options(&mut options);
    let mut file = options.open(path.0.join("state.json")).unwrap();
    for content in [b"{".as_slice(),br#"{"schemaVersion":99,"sources":[]}"#,
        br#"{"schemaVersion":1,"sources":[{"id":"one","revision":0,"input":"proxies: []","selected":null}]}"#] {
        file.set_len(0).unwrap();
        use std::io::Seek;
        file.rewind().unwrap();
        file.write_all(content).unwrap();
        assert!(matches!(disk.load(),Err(StorageError::InvalidState)));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn permissions_hardlinks_and_symbolic_links_are_rejected() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let path = Directory::new();
    {
        let disk = PersistentStore::open(&path.0).unwrap();
        disk.save(&SubscriptionStore::default()).unwrap();
    }
    fs::set_permissions(path.0.join("state.json"), fs::Permissions::from_mode(0o644)).unwrap();
    let disk = PersistentStore::open(&path.0).unwrap();
    assert!(matches!(disk.load(), Err(StorageError::UntrustedPath)));
    fs::set_permissions(path.0.join("state.json"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(path.0.join("state.json"), path.0.join("state.next")).unwrap();
    assert!(matches!(disk.load(), Err(StorageError::UntrustedPath)));
    fs::remove_file(path.0.join("state.next")).unwrap();
    fs::remove_file(path.0.join("state.json")).unwrap();
    symlink("/etc/passwd", path.0.join("state.json")).unwrap();
    assert!(matches!(disk.load(), Err(StorageError::UntrustedPath)));
    fs::remove_file(path.0.join("state.json")).unwrap();
    symlink("/missing-world-state", path.0.join("state.json")).unwrap();
    assert!(matches!(disk.load(), Err(StorageError::UntrustedPath)));
}
