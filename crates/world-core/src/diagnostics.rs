//! Process-local counters and bounded diagnostic groups for management status.
use serde::Serialize;
use serde_json::{Value, json};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

#[cfg(any(target_os = "linux", test))]
mod udp_rejections;
#[cfg(target_os = "linux")]
pub(crate) use udp_rejections::record_udp_rejection;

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

/// Each address family has one transparent UDP listener and one receive loop.
/// Status readers may sample independently, including before a listener starts.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UdpIngress {
    buffer_bytes: AtomicUsize,
    overflow_enabled: AtomicBool,
    overflow_seen: AtomicBool,
    kernel_drops: AtomicU64,
    batch_peak: AtomicUsize,
    buffered_bytes_peak: AtomicUsize,
    received: AtomicU64,
    pub(crate) budget_drops: Counter,
    pub(crate) lookup_budget_drops: Counter,
    pub(crate) lookup_busy_drops: Counter,
    pub(crate) generation_drops: Counter,
    pub(crate) queue_full: Counter,
    pub(crate) queue_closed: Counter,
    pub(crate) invalid_datagrams: Counter,
    pub(crate) receive_retries: Counter,
}

static UDP_INGRESS: LazyLock<[UdpIngress; 2]> = LazyLock::new(Default::default);

pub(crate) fn udp_ingress(ipv4: bool) -> &'static UdpIngress {
    &UDP_INGRESS[usize::from(!ipv4)]
}

#[cfg(any(target_os = "linux", test))]
impl UdpIngress {
    pub(crate) fn configure(&self, buffer_bytes: usize, overflow_enabled: bool) {
        self.buffer_bytes.store(buffer_bytes, Ordering::Relaxed);
        self.overflow_enabled.store(overflow_enabled, Ordering::Relaxed);
    }

    /// SO_RXQ_OVFL reports a cumulative u32 on a later successful receive.
    /// The low half of the extended counter is the previous socket sample.
    pub(crate) fn observe_overflow(&self, total: u32) {
        let prior = self.kernel_drops.load(Ordering::Relaxed);
        let delta = total.wrapping_sub(prior as u32);
        if delta != 0 {
            self.kernel_drops.store(prior.wrapping_add(u64::from(delta)), Ordering::Relaxed);
        }
        if !self.overflow_seen.load(Ordering::Relaxed) {
            self.overflow_seen.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn observe_batch(&self, packets: usize, buffered_bytes: usize) {
        // A single writer per listener avoids a locked update for every batch.
        let received = self.received.load(Ordering::Relaxed);
        self.received.store(received.wrapping_add(packets as u64), Ordering::Relaxed);
        if packets > self.batch_peak.load(Ordering::Relaxed) {
            self.batch_peak.store(packets, Ordering::Relaxed);
        }
        if buffered_bytes > self.buffered_bytes_peak.load(Ordering::Relaxed) {
            self.buffered_bytes_peak.store(buffered_bytes, Ordering::Relaxed);
        }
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

pub(crate) fn status(
    standby: Option<&crate::preconnect::Standby>,
    capacity: &crate::capacity::FlowCapacity,
    dns: Option<&crate::dns::Policy>,
) -> Value {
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
    #[cfg(any(target_os = "linux", test))]
    let udp_policy_rejections = udp_rejections::snapshot();
    #[cfg(not(any(target_os = "linux", test)))]
    let udp_policy_rejections = Value::Null;
    json!({ "version": 1, "instance": instance(), "failures": failures, "policyRejects": policy_rejects, "policyRejectDetails": policy_reject_details, "admissionDenials": admission, "flowCapacity": capacity,
        "domainRecovery": &*crate::domain_recovery::COUNTS,
        "dnsUpstreams": dns.map(crate::dns::Policy::upstream_status),
        "dnsVerification": crate::dns::verification::snapshot(),
        "udpDomainRecovery": &*crate::domain_recovery::UDP_COUNTS,
        "udpRecheck": &*crate::dns::policy::udp_recheck::COUNTS,
        "udpPolicyRejections": udp_policy_rejections,
        "udpIngress": { "ipv4": udp_ingress(true), "ipv6": udp_ingress(false) },
        "preconnect": preconnect, "recentDials": crate::timing::recent_dials(),
        "recentDirectDials": crate::timing::recent_direct_dials(), "recentPathEvents": crate::path_events::recent() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_ingress_distinguishes_missing_zero_repeated_and_wrapped_reports() {
        let ingress = UdpIngress::default();
        assert_eq!(json!(ingress)["overflowEnabled"], false);
        ingress.configure(425_984, true);
        assert_eq!(json!(ingress)["overflowSeen"], false);
        ingress.observe_overflow(0);
        assert_eq!(json!(ingress)["overflowSeen"], true);
        assert_eq!(json!(ingress)["kernelDrops"], 0);
        for report in [7, 7, u32::MAX, 0, 3, 3] {
            ingress.observe_overflow(report);
        }
        assert_eq!(json!(ingress)["kernelDrops"], (1_u64 << 32) + 3);
        assert!(!std::ptr::eq(udp_ingress(true), udp_ingress(false)));
    }

    #[test]
    fn udp_ingress_preserves_independent_peaks_and_fixed_counter_names() {
        let ingress = UdpIngress::default();
        ingress.configure(425_984, true);
        ingress.observe_overflow(68);
        ingress.observe_overflow(68);
        ingress.observe_batch(16, 2048);
        ingress.observe_batch(4, 4096);
        ingress.observe_batch(1, 0);
        ingress.budget_drops.inc();
        ingress.lookup_budget_drops.inc();
        ingress.lookup_busy_drops.inc();
        ingress.generation_drops.inc();
        ingress.queue_full.inc();
        ingress.queue_closed.inc();
        ingress.invalid_datagrams.inc();
        ingress.receive_retries.inc();
        assert_eq!(json!(ingress), json!({
            "bufferBytes": 425984, "overflowEnabled": true, "overflowSeen": true,
            "kernelDrops": 68, "received": 21, "batchPeak": 16, "bufferedBytesPeak": 4096,
            "budgetDrops": 1, "lookupBudgetDrops": 1, "lookupBusyDrops": 1,
            "generationDrops": 1, "queueFull": 1, "queueClosed": 1,
            "invalidDatagrams": 1, "receiveRetries": 1
        }));
    }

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
