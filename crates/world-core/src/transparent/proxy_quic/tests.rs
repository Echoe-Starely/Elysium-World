use super::*;
use crate::profile::Route;
use tokio::time::advance;

fn trial(d: &Arc<Detector>, path: Path, name: &str, attempt: u64) -> Trial {
    d.begin(
        path,
        &Target::new(name, 443).unwrap(),
        &attempt.to_be_bytes(),
    )
}

#[test]
fn only_identifiable_udp_proxy_paths_qualify() {
    for route in [
        None,
        Some(Route::Direct),
        Some(Route::Reject),
        Some(Route::Dns),
        Some(Route::DesktopFront),
    ] {
        assert!(!Path::from_route(route.as_ref()).can_measure_quic());
    }
    assert!(Path::test_proxy("a", None).can_measure_quic());
    let mut chain = Path::test_proxy("a", Some("b"));
    assert!(chain.can_measure_quic());
    chain.udp_disabled = Some("chain-udp-disabled");
    assert!(!chain.can_measure_quic());
    chain.udp_disabled = None;
    chain.landing = None;
    assert!(!chain.can_measure_quic());
}

#[tokio::test(start_paused = true)]
async fn retransmission_is_not_independent_evidence_and_hold_is_local() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    for _ in 0..5 {
        let a = trial(&d, p, "image.test", 1);
        assert!(!a.fallback);
        a.timed_out();
    }
    assert_eq!(d.status()["paths"][0]["state"], "suspect");
    trial(&d, p, "image.test", 2).timed_out();
    let hint = trial(&d, p, "image.test", 3);
    assert!(hint.fallback);
    hint.fell_back();
    assert!(!trial(&d, p, "other.test", 4).fallback);
    let row = d.status();
    assert_eq!(row["paths"][0]["state"], "partial");
    assert_eq!(row["paths"][0]["timeouts"], 6);
    assert_eq!(row["paths"][0]["fastFallbacks"], 1);
    assert!(!row.to_string().contains(".test"));
    advance(COOLDOWN).await;
    assert!(!trial(&d, p, "image.test", 5).fallback);
}

#[tokio::test(start_paused = true)]
async fn distinct_destinations_trip_only_the_affected_path_and_recover() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", Some("two"));
    for (i, name) in ["a.test", "b.test", "c.test"].iter().enumerate() {
        let a = trial(&d, p, name, i as u64);
        assert!(!a.fallback);
        a.timed_out();
    }
    assert_eq!(d.status()["paths"][0]["cooldownMs"], 30000);
    assert!(trial(&d, p, "other.test", 6).fallback);
    for other in [
        Path::test_proxy("one", None),
        Path::test_proxy("one", Some("three")),
        Path::test_proxy("three", Some("two")),
    ] {
        assert!(!trial(&d, other, "a.test", 7).fallback);
    }
    assert!(!trial(&Arc::new(Detector::default()), p, "a.test", 8).fallback);
    advance(COOLDOWN).await;
    let a = trial(&d, p, "a.test", 9);
    assert!(!a.fallback);
    a.replied();
    assert!(!trial(&d, p, "b.test", 10).fallback);
}

#[tokio::test(start_paused = true)]
async fn success_cancels_path_cooldown_and_guards_against_late_timeouts() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    let early = trial(&d, p, "b.test", 1);
    let success = trial(&d, p, "b.test", 2);
    for i in 3..6 {
        trial(&d, p, &format!("site{i}.test"), i).timed_out();
    }
    assert!(trial(&d, p, "new.test", 6).fallback);
    success.replied();
    advance(Duration::from_millis(1)).await;
    early.timed_out();
    assert_eq!(d.status()["paths"][0]["state"], "reachable");
    for i in 7..12 {
        trial(&d, p, &format!("site{i}.test"), i).timed_out();
    }
    assert!(!trial(&d, p, "new.test", 12).fallback);
    trial(&d, p, "site7.test", 13).timed_out();
    assert!(trial(&d, p, "site7.test", 14).fallback);
    trial(&d, p, "site8.test", 15).replied();
    assert!(trial(&d, p, "site7.test", 16).fallback);
    advance(PATH_WINDOW).await;
    assert_eq!(d.status()["paths"][0]["state"], "suspect");
    advance(TARGET_WINDOW - PATH_WINDOW).await;
    assert_eq!(d.status()["paths"][0]["state"], "unknown");
}

#[tokio::test(start_paused = true)]
async fn another_working_site_does_not_hide_a_failing_destination() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    trial(&d, p, "image.test", 1).timed_out();
    let second = trial(&d, p, "image.test", 2);
    trial(&d, p, "site.test", 3).replied();
    second.timed_out();
    assert!(trial(&d, p, "image.test", 4).fallback);
    assert!(!trial(&d, p, "site.test", 5).fallback);
    assert_eq!(d.status()["paths"][0]["state"], "partial");
}

#[tokio::test(start_paused = true)]
async fn memory_and_evidence_are_bounded() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    trial(&d, p, "a.test", 1).timed_out();
    advance(PATH_WINDOW).await;
    trial(&d, p, "b.test", 2).timed_out();
    trial(&d, p, "c.test", 3).timed_out();
    assert!(!trial(&d, p, "a.test", 4).fallback);
    trial(&d, p, "new.test", 5).replied();
    advance(Duration::from_millis(1)).await;
    for i in 6..100 {
        trial(&d, p, &format!("site{i}.test"), i).timed_out();
    }
    assert_eq!(d.paths.lock().unwrap()[&p].misses.len(), TARGET_LIMIT);
    for i in 0..PATH_LIMIT + 1 {
        let other = Path::test_proxy(&i.to_string(), None);
        trial(&d, other, "other.test", 10);
    }
    assert_eq!(d.status()["paths"].as_array().unwrap().len(), PATH_LIMIT);
}

#[tokio::test(start_paused = true)]
async fn intermittent_silence_trips_only_this_target_and_recovers_without_extension() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", Some("two"));
    trial(&d, p, "image.test", 1).timed_out();
    advance(Duration::from_millis(63327)).await;
    let second = trial(&d, p, "image.test", 2);
    assert!(!second.fallback);
    let sibling = trial(&d, p, "image.test", 3);
    second.timed_out();
    let hint = trial(&d, p, "image.test", 4);
    assert!(hint.fallback);
    hint.fell_back();
    assert!(!trial(&d, p, "other.test", 5).fallback);
    let status = d.status();
    let row = &status["paths"][0];
    assert_eq!(row["state"], "partial");
    assert_eq!(row["blockedTargets"], 1);
    assert_eq!(row["intermittentTargetTrips"], 1);
    assert_eq!(row["fastFallbacks"], 1);
    assert_eq!(row["timeouts"], 2);
    assert_eq!(row["cooldownMs"], 0);
    assert!(!status.to_string().contains(".test"));
    let other = Path::test_proxy("one", Some("three"));
    assert!(!trial(&d, other, "image.test", 6).fallback);
    advance(Duration::from_secs(1)).await;
    sibling.timed_out();
    advance(COOLDOWN - Duration::from_secs(1)).await;
    let probe = trial(&d, p, "image.test", 7);
    assert!(!probe.fallback);
    probe.replied();
    assert!(!trial(&d, p, "image.test", 8).fallback);
}

#[tokio::test(start_paused = true)]
async fn target_and_path_windows_have_independent_cutoffs() {
    for (gap_ms, blocked, intermittent) in [
        (59999, true, 0),
        (60000, true, 1),
        (89999, true, 1),
        (90000, false, 0),
    ] {
        let d = Arc::new(Detector::default());
        let p = Path::test_proxy("one", None);
        trial(&d, p, "a.test", 1).timed_out();
        advance(Duration::from_millis(gap_ms)).await;
        trial(&d, p, "a.test", 2).timed_out();
        assert_eq!(trial(&d, p, "a.test", 3).fallback, blocked);
        assert_eq!(
            d.status()["paths"][0]["intermittentTargetTrips"],
            intermittent
        );
    }
}

#[tokio::test(start_paused = true)]
async fn old_failure_has_no_path_vote_until_the_target_fails_again() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    trial(&d, p, "a.test", 1).timed_out();
    advance(PATH_WINDOW).await;
    trial(&d, p, "b.test", 2).timed_out();
    trial(&d, p, "c.test", 3).timed_out();
    assert!(!trial(&d, p, "other.test", 4).fallback);
    trial(&d, p, "a.test", 5).timed_out();
    assert!(trial(&d, p, "other.test", 6).fallback);
    let row = &d.status()["paths"][0];
    assert_eq!(row["state"], "cooldown");
    assert_eq!(row["intermittentTargetTrips"], 0);
}

#[tokio::test(start_paused = true)]
async fn intermittent_retransmission_does_not_refresh_evidence_and_success_clears_it() {
    let d = Arc::new(Detector::default());
    let p = Path::test_proxy("one", None);
    trial(&d, p, "a.test", 1).timed_out();
    trial(&d, p, "b.test", 2).timed_out();
    advance(Duration::from_secs(63)).await;
    trial(&d, p, "a.test", 1).timed_out();
    assert!(!trial(&d, p, "a.test", 3).fallback);
    trial(&d, p, "b.test", 4).replied();
    advance(Duration::from_secs(1)).await;
    trial(&d, p, "b.test", 5).timed_out();
    assert!(!trial(&d, p, "b.test", 6).fallback);
    advance(Duration::from_secs(26)).await;
    trial(&d, p, "a.test", 7).timed_out();
    assert!(!trial(&d, p, "a.test", 8).fallback);
    assert_eq!(d.status()["paths"][0]["intermittentTargetTrips"], 0);
}
