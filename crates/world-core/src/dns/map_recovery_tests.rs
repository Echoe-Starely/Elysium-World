use super::*;

fn restored(map: &FakeIp, addr: IpAddr) -> Option<String> {
    restore(Some(map), dns_target(addr))
        .ok()
        .map(|target| target.to_string())
}

#[tokio::test]
async fn recover_checks_both_name_and_slot_and_never_appends() {
    let dir = Dir::new();
    let file = dir.ledger();
    let marker = dir.0.join("map.namespace");
    let map = FakeIp::open(&file).unwrap();
    let a = map.address("one.test".into(), false).await.unwrap();
    let aaaa = map.address("one.test".into(), true).await.unwrap();
    let other = map.address("two.test".into(), false).await.unwrap();
    drop(map);
    let before = (fs::read(&file).unwrap(), fs::read(&marker).unwrap());
    let map = FakeIp::open(&file).unwrap();
    for ip in [a, aaaa, other] {
        assert!(map.issued(ip));
        assert!(restored(&map, ip).is_none());
    }
    for host in ["two.test", "new.test", "one.test.invalid", "one.test.."] {
        assert!(map.recover(a, host).is_err());
        assert!(restored(&map, aaaa).is_none());
    }
    assert!(map.recover(other, "one.test").is_err());
    map.recover(aaaa, "ONE.TEST.").unwrap();
    map.recover(a, "one.test").unwrap();
    assert!(map.recover(a, "two.test").is_err());
    for ip in [a, aaaa, "::ffff:198.18.0.1".parse().unwrap()] {
        assert_eq!(restored(&map, ip).as_deref(), Some("one.test:443"));
    }
    assert!(restored(&map, other).is_none());
    assert_eq!(map.address("one.test".into(), true).await.unwrap(), aaaa);
    drop(map);
    assert_eq!(
        before,
        (fs::read(&file).unwrap(), fs::read(&marker).unwrap())
    );
    let map = FakeIp::open(&file).unwrap();
    assert!(restored(&map, a).is_none());
}

#[tokio::test]
async fn recover_rejects_foreign_namespaces_legacy_pool_and_unissued_slots() {
    let dir = Dir::new();
    let other = Dir::new();
    let map = FakeIp::open_for_migration(&dir.ledger(), true).unwrap();
    let unrelated = FakeIp::open_for_migration(&other.ledger(), true).unwrap();
    let native: IpAddr = "198.19.0.1".parse().unwrap();
    assert!(!map.issued(native));
    assert!(map.recover(native, "native.test").is_err());
    assert_eq!(
        map.address("native.test".into(), false).await.unwrap(),
        native
    );
    assert_eq!(
        unrelated.address("other.test".into(), false).await.unwrap(),
        native
    );
    drop(map);
    let map = FakeIp::open_for_migration(&dir.ledger(), true).unwrap();
    assert!(map.issued(native));
    assert!(map.recover(native, "other.test").is_err());
    for host in [
        "198.18.0.0",
        "198.18.0.1",
        "198.18.255.255",
        "198.19.0.0",
        "198.19.0.2",
        "198.19.255.255",
        "203.0.113.1",
        "2001:db8::1",
        "fdfe:dcba:9876::1",
        "fdfe:dcba:9876::1:0",
        "fdfe:dcba:9876::ffff:ffff",
        "::ffff:198.18.0.1",
    ] {
        let ip = host.parse().unwrap();
        assert!(!map.issued(ip), "{host}");
        assert!(map.recover(ip, "native.test").is_err(), "{host}");
    }
    assert!(restored(&map, native).is_none());
    map.recover("::ffff:198.19.0.1".parse().unwrap(), "native.test")
        .unwrap();
    assert_eq!(
        restored(&map, "fdfe:dcba:9876::1:1".parse().unwrap()).as_deref(),
        Some("native.test:443")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_racing_dns_and_wrong_names_keeps_one_binding() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let a = map.address("race.test".into(), false).await.unwrap();
    let aaaa = map.address("race.test".into(), true).await.unwrap();
    drop(map);
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..24 {
        let map = map.clone();
        tasks.spawn(async move {
            let ip = if i % 2 == 0 { a } else { aaaa };
            match i % 3 {
                0 => map.recover(ip, "race.test").unwrap(),
                1 => assert!(map.recover(ip, "wrong.test").is_err()),
                _ => assert_eq!(
                    map.address("race.test".into(), i % 2 == 1).await.unwrap(),
                    ip
                ),
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    for ip in [a, aaaa] {
        assert_eq!(restored(&map, ip).as_deref(), Some("race.test:443"));
    }
    assert!(!map.issued("198.18.0.2".parse().unwrap()));
}

#[tokio::test]
async fn recovery_needs_the_original_name_after_repairing_a_short_marker() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let ip = map.address("committed.test".into(), false).await.unwrap();
    drop(map);
    // Simulate a crash between the ledger fsync and the marker fsync.
    let marker = dir.0.join("map.namespace");
    fs::OpenOptions::new()
        .write(true)
        .open(&marker)
        .unwrap()
        .set_len(16)
        .unwrap();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    assert_eq!(fs::metadata(marker).unwrap().len(), 17);
    assert!(map.issued(ip));
    assert!(map.recover(ip, "other.test").is_err());
    assert!(restored(&map, ip).is_none());
    map.recover(ip, "committed.test").unwrap();
    assert_ne!(map.address("other.test".into(), false).await.unwrap(), ip);
    assert_eq!(restored(&map, ip).as_deref(), Some("committed.test:443"));
}
