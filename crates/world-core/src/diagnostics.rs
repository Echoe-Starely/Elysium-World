//! Process-local counters. Only fixed stage and ingress names leave this module.
use serde::Serialize;
use serde_json::{Value, json};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

#[derive(Default, Serialize)]
#[serde(transparent)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StandbyCounters {
    pub started: Counter,
    pub ready: Counter,
    pub method_ready: Counter,
    pub claimed: Counter,
    pub hit: Counter,
    pub miss: Counter,
    pub expired: Counter,
    pub renewal_started: Counter,
    pub renewal_ready: Counter,
    pub replaced: Counter,
    pub stale: Counter,
    pub prepare_timeout: Counter,
    pub prepare_error: Counter,
}

pub(crate) static STANDBY: LazyLock<Arc<StandbyCounters>> = LazyLock::new(Arc::default);

// Repeated exceptional events with the same key are counted instead of
// re-emitted inside one window; the first event of the next window reports
// how many were swallowed. Keeps repeated direct dial or timeout failures
// from flooding the system log while preserving the first cause and a
// periodic heartbeat summary.
const REPEAT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const REPEAT_WINDOW_MS: u64 = 60_000;
const REPEAT_CAP: usize = 512;

struct RepeatEntry {
    last: tokio::time::Instant,
    suppressed: u64,
}

static REPEATED: LazyLock<std::sync::Mutex<std::collections::HashMap<String, RepeatEntry>>> =
    LazyLock::new(Default::default);

/// Returns `(suppressed_count, emit_now)` for one repeated event key.
/// `emit_now` is true for the first event in a window; the returned count is
/// the number of events swallowed since the previous emission.
pub(crate) fn repeat_event(key: String) -> (u64, bool) {
    let now = tokio::time::Instant::now();
    let mut map = REPEATED.lock().expect("repeat limiter lock poisoned");
    if map.len() >= REPEAT_CAP && !map.contains_key(&key) {
        map.clear();
    }
    let entry = map.entry(key).or_insert(RepeatEntry {
        last: now,
        suppressed: 0,
    });
    if now.saturating_duration_since(entry.last) >= REPEAT_WINDOW {
        let count = entry.suppressed;
        entry.last = now;
        entry.suppressed = 0;
        (count, true)
    } else {
        entry.suppressed += 1;
        (entry.suppressed, false)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Source {
    Socks,
    TransparentTcp,
    #[cfg(any(target_os = "linux", test))]
    TransparentUdp,
}

const SOURCES: [&str; 3] = ["socks", "transparentTcp", "transparentUdp"];

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionCounts {
    pool_full: Counter,
    source_reserve: Counter,
}

static ADMISSION: LazyLock<[AdmissionCounts; SOURCES.len()]> = LazyLock::new(Default::default);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RejectReason {
    Rule,
    MissingDomain,
    AddressUnavailable,
    ProcessRuleConflict,
    NoMatchingRule,
    ModeOverride,
    Mixed,
}

const POLICY_REJECT_REASONS: [RejectReason; 7] = [
    RejectReason::Rule,
    RejectReason::MissingDomain,
    RejectReason::AddressUnavailable,
    RejectReason::ProcessRuleConflict,
    RejectReason::NoMatchingRule,
    RejectReason::ModeOverride,
    RejectReason::Mixed,
];
impl RejectReason {
    fn label(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::MissingDomain => "missing-domain",
            Self::AddressUnavailable => "address-unavailable",
            Self::ProcessRuleConflict => "process-rule-conflict",
            Self::NoMatchingRule => "no-matching-rule",
            Self::ModeOverride => "mode-override",
            Self::Mixed => "mixed",
        }
    }
}

static POLICY_REJECT_DETAILS: [[Counter; POLICY_REJECT_REASONS.len()]; SOURCES.len()] =
    [const { [const { Counter(AtomicU64::new(0)) }; POLICY_REJECT_REASONS.len()] }; SOURCES.len()];

fn report_reject_deltas(
    counts: [u64; SOURCES.len()],
    previous: &mut [u64; SOURCES.len()],
    mut report: impl FnMut(&str, u64, u64),
) {
    for ((source, total), last) in SOURCES.iter().zip(counts).zip(previous) {
        let delta = total.wrapping_sub(*last);
        if delta != 0 {
            report(source, delta, total);
            *last = total;
        }
    }
}

pub(crate) async fn log_policy_rejects() -> io::Result<()> {
    let mut previous = [0; SOURCES.len()];
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let counts = std::array::from_fn(|i| reject_total(POLICY_REJECT_DETAILS[i].iter().map(Counter::get)));
        report_reject_deltas(counts, &mut previous, |ingress, count, total| {
            eprintln!("world-policy-reject {}", json!({ "ingress": ingress, "count": count, "total": total }));
        });
    }
}

fn reject_total(counts: impl Iterator<Item = u64>) -> u64 {
    counts.fold(0, u64::wrapping_add)
}

const STAGES: &[&str] = &[
    "other",
    "ingress",
    "fake-ip",
    "policy",
    "policy-dns",
    "direct-dns",
    "direct",
    "front-open",
    "front-dns",
    "front-tcp",
    "front-fallback",
    "front-recovery",
    "front-tls",
    "front-certificate",
    "front-websocket",
    "front-reality",
    "front-stream",
    "hy2-session",
    "hy2-quic",
    "hy2-auth",
    "hy2-overlap",
    "trojan-command",
    "anytls-login",
    "anytls-stream",
    "vless-command",
    "stale-standby-redial",
    "socks-method",
    "socks-auth",
    "socks-connect",
    "landing-tls",
    "http-connect",
    "udp-route",
    "socks-associate",
    "udp-cache-hit",
    "udp-cache-record",
    "udp-relay",
    "udp-first-send",
    "udp-first-reply",
    "udp-transfer",
];

struct FailureCounts {
    errors: Counter,
    timeouts: Counter,
}

static FAILURES: [[FailureCounts; STAGES.len()]; SOURCES.len()] = [const {
    [const {
        FailureCounts {
            errors: Counter(AtomicU64::new(0)),
            timeouts: Counter(AtomicU64::new(0)),
        }
    }; STAGES.len()]
}; SOURCES.len()];

impl Source {
    pub(crate) fn pool_full(self) {
        ADMISSION[self as usize].pool_full.inc();
    }

    pub(crate) fn source_reserve(self) {
        ADMISSION[self as usize].source_reserve.inc();
    }

    pub(crate) fn policy_reject(self, reason: RejectReason) {
        POLICY_REJECT_DETAILS[self as usize][reason as usize].inc();
    }

    pub(crate) fn failure(self, stage: &str, kind: io::ErrorKind) {
        let index = STAGES.iter().position(|name| *name == stage).unwrap_or(0);
        let counts = &FAILURES[self as usize][index];
        if kind == io::ErrorKind::TimedOut {
            counts.timeouts.inc();
        } else {
            counts.errors.inc();
        }
    }
}

pub(crate) fn instance() -> &'static str {
    static INSTANCE: LazyLock<String> = LazyLock::new(|| format!("{:016x}", rand::random::<u64>()));
    &INSTANCE
}

pub(crate) fn status(standby: Option<&crate::preconnect::Standby>, capacity: &crate::capacity::FlowCapacity) -> Value {
    let mut failures = Vec::new();
    for (source, stages) in SOURCES.iter().zip(&FAILURES) {
        for (stage, counts) in STAGES.iter().zip(stages) {
            let errors = counts.errors.get();
            let timeouts = counts.timeouts.get();
            if errors != 0 || timeouts != 0 {
                failures.push(json!({ "ingress": source, "stage": stage, "errors": errors, "timeouts": timeouts }));
            }
        }
    }
    let mut preconnect = json!(&**STANDBY);
    preconnect["enabled"] = standby.is_some().into();
    preconnect["available"] = standby.is_some_and(|pool| pool.available()).into();
    let mut policy_rejects = Vec::with_capacity(SOURCES.len());
    let mut policy_reject_details = Vec::new();
    for (ingress, counters) in SOURCES.iter().zip(&POLICY_REJECT_DETAILS) {
        let counts = counters.each_ref().map(Counter::get);
        for (reason, count) in POLICY_REJECT_REASONS.into_iter().zip(counts) {
            if count != 0 {
                policy_reject_details.push(json!({ "ingress": ingress, "reason": reason.label(), "count": count }));
            }
        }
        policy_rejects.push(json!({ "ingress": ingress, "count": reject_total(counts.into_iter()) }));
    }
    let admission: serde_json::Map<_, _> = SOURCES.iter().zip(ADMISSION.iter())
        .map(|(name, counts)| (name.to_string(), json!(counts))).collect();
    json!({ "version": 1, "instance": instance(), "failures": failures, "policyRejects": policy_rejects, "policyRejectDetails": policy_reject_details, "admissionDenials": admission, "flowCapacity": capacity,
        "domainRecovery": &*crate::domain_recovery::COUNTS,
        "preconnect": preconnect, "recentDials": crate::timing::recent_dials(),
        "recentDirectDials": crate::timing::recent_direct_dials(), "recentPathEvents": crate::path_events::recent() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_summaries_are_exact_across_concurrent_writers_and_quiet_windows() {
        let counters: [Counter; SOURCES.len()] = Default::default();
        let mut previous = [0; SOURCES.len()];
        let mut sums = [0; SOURCES.len()];
        let mut sample = || report_reject_deltas(counters.each_ref().map(Counter::get), &mut previous, |source, delta, total| {
            let index = SOURCES.iter().position(|s| *s == source).unwrap();
            assert!(delta > 0);
            sums[index] += delta;
            assert_eq!(sums[index], total);
        });
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1_000 {
                        counters[0].inc();
                        counters[2].inc();
                    }
                });
            }
            for _ in 0..50 { sample(); }
        });
        sample();
        assert_eq!(sums, [4_000, 0, 4_000]);
        report_reject_deltas(counters.each_ref().map(Counter::get), &mut previous, |_, _, _| panic!("empty interval emitted"));
    }
}
