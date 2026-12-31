use super::{Dir, upstream, upstream_addresses};
use crate::dns::Policy;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::time::Instant;

const OLD: [u8; 4] = [93, 184, 216, 34];
const CURRENT: [u8; 4] = [93, 184, 216, 35];

fn policy(doc: Value) -> Arc<Policy> {
    let dir = Dir::new();
    let res = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    Policy::parse(&doc, &res).unwrap().unwrap()
}

async fn verify(p: &Policy, name: &str, ip: [u8; 4]) -> bool {
    let expected = IpAddr::from(ip);
    p.verify_addresses(name, expected, Instant::now() + Duration::from_millis(750))
        .await
        .unwrap()
        .contains(&expected)
}

#[tokio::test]
async fn cold_backup_proof_is_not_a_dns_answer_or_a_new_dial_address() {
    let (main, primary, a) = upstream(OLD).await;
    let (other, backup, b) = upstream(CURRENT).await;
    let p = policy(json!({"dns":{"nameserver":[main],"fallback":[other]}}));
    let name = "media.test";
    assert!(verify(&p, name, CURRENT).await);
    assert!(verify(&p, name, CURRENT).await);
    assert!(verify(&p, name, OLD).await);
    assert_eq!(p.route_addresses(name).await.unwrap(), [IpAddr::from(OLD)]);
    assert_eq!(primary.load(Ordering::SeqCst), 1);
    assert_eq!(backup.load(Ordering::SeqCst), 1);
    let target = crate::socks::Target::new("93.184.216.35", 443).unwrap();
    assert_eq!(
        p.real_target([10, 0, 0, 8].into(), target.clone()).unwrap(),
        target
    );
    a.abort();
    b.abort();
}

#[tokio::test]
async fn concurrent_cache_misses_share_one_probe_and_backoff_is_exact() {
    let (main, primary, a) = upstream(OLD).await;
    let (other, backup, b) = upstream(CURRENT).await;
    let p = policy(json!({"dns":{"nameserver":[main],"fallback":[other]}}));
    let name = "retry.test";
    assert!(verify(&p, name, OLD).await);
    let (a1, a2, a3) = tokio::join!(
        verify(&p, name, CURRENT),
        verify(&p, name, CURRENT),
        verify(&p, name, CURRENT)
    );
    assert!(a1 && a2 && a3);
    assert_eq!(primary.load(Ordering::SeqCst), 2);
    assert_eq!(backup.load(Ordering::SeqCst), 1);
    let wrong = [93, 184, 216, 36];
    assert!(!verify(&p, name, wrong).await);
    assert!(!verify(&p, name, wrong).await);
    assert!(verify(&p, name, CURRENT).await);
    assert_eq!(primary.load(Ordering::SeqCst), 3);
    assert_eq!(backup.load(Ordering::SeqCst), 2);
    assert!(verify(&p, "different.test", CURRENT).await);
    assert_eq!(backup.load(Ordering::SeqCst), 3);
    a.abort();
    b.abort();
}

#[tokio::test]
async fn operator_overrides_and_scoped_names_never_leak_into_default_pools() {
    let (main, primary, a) = upstream(CURRENT).await;
    let (other, backup, b) = upstream(CURRENT).await;
    let (special, scoped, c) = upstream(OLD).await;
    let p = policy(
        json!({"hosts":{"fixed.test":"93.184.216.34","alias.test":"fixed.test"},
        "dns":{"nameserver":[main],"fallback":[other],"nameserver-policy":{"private.test":special}}}),
    );
    for name in [
        "private.test",
        "PRIVATE.Test.",
        "fixed.test",
        "alias.test",
        "ALIAS.TEST.",
    ] {
        assert!(!verify(&p, name, CURRENT).await);
    }
    assert_eq!(scoped.load(Ordering::SeqCst), 2);
    assert_eq!(primary.load(Ordering::SeqCst), 0);
    assert_eq!(backup.load(Ordering::SeqCst), 0);
    a.abort();
    b.abort();
    c.abort();
}

#[tokio::test]
async fn lazy_and_proxy_only_fallback_do_not_start_a_new_direct_query() {
    for key in ["fallback-lazy-query", "fallback-through-proxy"] {
        let (main, _, a) = upstream(OLD).await;
        let (other, backup, b) = upstream(CURRENT).await;
        let p = policy(json!({"dns":{"nameserver":[main],"fallback":[other],(key):true}}));
        assert!(!verify(&p, "scope.test", CURRENT).await);
        assert!(!verify(&p, "scope.test", CURRENT).await);
        assert_eq!(backup.load(Ordering::SeqCst), 0);
        a.abort();
        b.abort();
    }
}

#[tokio::test]
async fn reject_bad_backup_even_with_exact_public_hit_and_keep_main_cache() {
    for bad in [
        [192, 0, 2, 2],
        [127, 0, 0, 1],
        [10, 1, 2, 3],
        [198, 18, 0, 1],
    ] {
        let (main, _, a) = upstream(OLD).await;
        let (other, _, b) = upstream_addresses(vec![CURRENT, bad]).await;
        let p = policy(json!({"dns":{"nameserver":[main],"fallback":[other]}}));
        assert!(!verify(&p, "mixed.test", CURRENT).await);
        assert_eq!(
            p.route_addresses("mixed.test").await.unwrap(),
            [IpAddr::from(OLD)]
        );
        a.abort();
        b.abort();
    }
}
