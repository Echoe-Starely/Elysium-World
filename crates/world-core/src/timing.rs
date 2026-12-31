use crate::{config::Front, path_events::Reset, profile::Route};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{cell::RefCell, future::Future, sync::OnceLock};
use tokio::time::Instant;

mod direct;
pub(crate) use direct::{direct_attempt, direct_result, recent_direct_dials};

fn flag(key: &str, cached: &'static OnceLock<bool>) -> bool {
    *cached.get_or_init(|| std::env::var_os(key).is_some_and(|v| v == "1"))
}

pub(crate) fn enabled() -> bool {
    static FLAG: OnceLock<bool> = OnceLock::new();
    flag("WORLD_CORE_TIMING", &FLAG)
}

pub(crate) fn overlap_enabled() -> bool {
    static FLAG: OnceLock<bool> = OnceLock::new();
    flag("WORLD_CORE_HY2_OVERLAP", &FLAG)
}

#[cfg(target_os = "linux")]
pub(crate) fn udp_cache_enabled() -> bool {
    static FLAG: OnceLock<bool> = OnceLock::new();
    flag("WORLD_CORE_UDP_REJECT_CACHE", &FLAG)
}

struct Attempt {
    stage: &'static str,
    trace: Option<Trace>,
    direct: Option<direct::DirectTrace>,
}

struct Trace {
    id: u64,
    connection: Option<u64>,
    transport: &'static str,
    route: &'static str,
    landing: bool,
    standby: &'static str,
    reason: Option<&'static str>,
    front: FrontAttempts,
    front_reuse: &'static str,
    start: Instant,
    since: Instant,
    spans: Vec<(&'static str, u128)>,
}

tokio::task_local! { static ATTEMPT: RefCell<Attempt>; }

pub(crate) fn measure<T>(
    transport: &'static str,
    route: &Route,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    scoped(transport, route, None, work)
}

// Forward the task-local future unchanged. An async wrapper keeps space
// for both its work argument and the scoped future throughout setup.
pub(crate) fn measure_connection<T>(
    id: u64,
    route: &Route,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    scoped("tcp", route, Some(id), work)
}

fn scoped<T>(
    transport: &'static str,
    route: &Route,
    connection: Option<u64>,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let direct = connection
        .filter(|_| matches!(route, Route::Direct))
        .map(|id| direct::DirectTrace::new_transport(id, transport));
    let connection = connection.filter(|_| matches!(route, Route::Proxy { .. }));
    let trace = (enabled() || connection.is_some()).then(|| {
        let (route, landing) = match route {
            Route::Direct => ("direct", false),
            Route::DesktopFront => ("desktop-front", false),
            Route::Dns => ("dns", false),
            Route::Rematch { .. } => ("rematch", false),
            Route::Reject => ("reject", false),
            Route::Proxy { front, landing, .. } => (
                match front.as_ref() {
                    Front::Proxy(p) => p.label(),
                    #[cfg(world_clients)]
                    Front::Client(p) => p.kind,
                    Front::WireGuard(_) => "wireguard",
                    Front::Snell(_) => "snell",
                    Front::Ssr(_) => "ssr",
                    Front::Tuic(_) => "tuic",
                    Front::Forward(_, s) => match s.protocol {
                        crate::config::LandingProtocol::Socks5 => "socks5",
                        crate::config::LandingProtocol::Https(..) => "https",
                        crate::config::LandingProtocol::Http => "http",
                    },
                    Front::Vless(_) => "vless",
                    Front::Hysteria2(_) => "hy2",
                    Front::Trojan(_) => "trojan",
                    Front::Anytls(_) => "anytls",
                },
                landing.is_some(),
            ),
        };
        let now = Instant::now();
        Trace {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            connection,
            transport,
            route,
            landing,
            standby: "off",
            reason: None,
            front: FrontAttempts::default(),
            front_reuse: "na",
            start: now,
            since: now,
            spans: Vec::new(),
        }
    });
    ATTEMPT.scope(
        RefCell::new(Attempt {
            stage: "route",
            trace,
            direct,
        }),
        work,
    )
}

// The socket's live connections list supplies the matching id. Keep no
// client address, hostname, credentials or request bytes in historical rows.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RecentDial {
    connection_id: String,
    route: &'static str,
    landing: bool,
    #[serde(flatten)]
    front: FrontAttempts,
    standby: &'static str,
    standby_reason: Option<&'static str>,
    result: &'static str,
    last_stage: &'static str,
    total_us: u64,
    stages_us: Vec<(&'static str, u128)>,
}
#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct FrontAttempts {
    candidate_count: usize,
    attempts: usize,
    recovery: Option<&'static str>,
    backup_won: bool,
}

pub(crate) fn client_request() -> bool {
    ATTEMPT
        .try_with(|cell| {
            cell.borrow()
                .trace
                .as_ref()
                .is_some_and(|trace| trace.connection.is_some())
        })
        .unwrap_or(false)
}

pub(crate) fn front_attempt(count: usize, recovery: Option<&'static str>) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().trace {
            trace.front.candidate_count = count;
            trace.front.attempts += 1;
            trace.front.recovery = recovery;
        }
    });
}

pub(crate) fn backup_won() {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().trace {
            trace.front.backup_won = true;
        }
    });
}

#[derive(Clone)]
pub(crate) struct DialRecord {
    at: Instant,
    dial: std::sync::Arc<RecentDial>,
    reset: Option<(Instant, &'static str, Reset)>,
}

impl DialRecord {
    pub(crate) fn observe_error(&self, kind: std::io::ErrorKind, phase: &'static str, reset: Reset) {
        if kind != std::io::ErrorKind::ConnectionReset {
            return;
        }
        let mut recent = RECENT.lock().expect("recent dials lock poisoned");
        // A long-lived relay may outlast the 64 most recent dials. Reinsert its
        // original dial when its reset is observed, keeping the same connection ID.
        recent.retain(|row| !std::sync::Arc::ptr_eq(&row.dial, &self.dial));
        let mut updated = self.clone();
        updated.reset = Some((Instant::now(), phase, reset));
        push_recent(&mut recent, updated);
    }
}

type Recent = std::collections::VecDeque<DialRecord>;
static RECENT: std::sync::LazyLock<std::sync::Mutex<Recent>> =
    std::sync::LazyLock::new(Default::default);

fn push_recent(recent: &mut Recent, row: DialRecord) {
    if recent.len() == 64 {
        recent.pop_front();
    }
    recent.push_back(row);
}

pub(crate) fn recent_dials() -> serde_json::Value {
    let recent = RECENT.lock().expect("recent dials lock poisoned").clone();
    let now = Instant::now();
    serde_json::Value::Array(
        recent
            .iter()
            .rev()
            .map(|record| {
                let age = |at| now.saturating_duration_since(at).as_millis() as u64;
                let mut row = serde_json::json!(record.dial.as_ref());
                row["ageMs"] = age(record.at).into();
                if let Some((at, phase, reset)) = record.reset {
                    row["resetPhase"] = phase.into();
                    row["resetAgeMs"] = age(at).into();
                    reset.annotate(&mut row);
                }
                row
            })
            .collect(),
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn measure_udp<T>(
    id: u64,
    route: &Route,
    work: impl Future<Output = T>,
) -> impl Future<Output = T> {
    scoped("udp", route, matches!(route, Route::Direct).then_some(id), work)
}

pub(crate) fn stage(name: &'static str) {
    let _ = ATTEMPT.try_with(|cell| {
        let mut attempt = cell.borrow_mut();
        let last = std::mem::replace(&mut attempt.stage, name);
        if last != name
            && let Some(trace) = &mut attempt.trace
        {
            let now = Instant::now();
            trace.spans.push((last, (now - trace.since).as_micros()));
            trace.since = now;
        }
    });
}

pub(crate) fn current() -> &'static str {
    ATTEMPT
        .try_with(|cell| cell.borrow().stage)
        .unwrap_or("route")
}

pub(crate) fn standby(state: &'static str) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().trace {
            trace.standby = state;
        }
    });
}

pub(crate) fn standby_reason(reason: &'static str) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().trace {
            trace.reason = Some(reason);
        }
    });
}

pub(crate) fn front_reuse(reused: bool) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().trace
            && trace.front_reuse == "na"
        {
            trace.front_reuse = if reused { "yes" } else { "no" };
        }
    });
}

// Only fixed phase names and protocol labels enter these records. In particular
// a SOCKS reply measures a round trip as observed here, not remote DNS or dial time in isolation.
pub(crate) fn finish(result: &'static str) -> Option<DialRecord> {
    finish_with_context(result, None)
}

pub(crate) fn finish_connection(
    result: &'static str,
    source: std::net::IpAddr,
    target: &crate::socks::Target,
) -> Option<DialRecord> {
    finish_with_context(result, Some((source, target)))
}

fn finish_with_context(
    result: &'static str,
    context: Option<(std::net::IpAddr, &crate::socks::Target)>,
) -> Option<DialRecord> {
    ATTEMPT.try_with(|cell| {
        let mut attempt = cell.borrow_mut();
        if let Some(direct) = attempt.direct.take() {
            direct.finish(result, attempt.stage, context);
        }
        let mut trace = attempt.trace.take()?;
        let now = Instant::now();
        let total_us = (now - trace.start).as_micros() as u64;
        trace.spans.push((attempt.stage, (now - trace.since).as_micros()));
        if enabled() {
            let spans = trace.spans.iter()
                .map(|(name, us)| format!("{name}:{us}"))
                .collect::<Vec<_>>()
                .join(",");
            let connection = trace.connection.map(|id| id.to_string()).unwrap_or_else(|| "-".into());
            eprintln!("dial-timing id={} transport={} route={} landing={} standby={} front_reuse={} result={} last={} total_us={} stages_us={} connection_id={}",
                trace.id, trace.transport, trace.route, trace.landing, trace.standby,
                trace.front_reuse, result, attempt.stage, total_us, spans, connection);
        }
        if let Some(id) = trace.connection {
            let record = RecentDial {
                connection_id: id.to_string(),
                route: trace.route,
                landing: trace.landing,
                front: trace.front,
                standby: trace.standby,
                standby_reason: trace.reason,
                result,
                last_stage: attempt.stage,
                total_us,
                stages_us: trace.spans,
            };
            let row = DialRecord { at: now, dial: std::sync::Arc::new(record), reset: None };
            push_recent(&mut RECENT.lock().expect("recent dials lock poisoned"), row.clone());
            Some(row)
        } else {
            None
        }
    }).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::ErrorKind, sync::Arc};
    use tokio::time::{advance, Duration};

    #[tokio::test(start_paused = true)]
    async fn late_tcp_reset_keeps_the_original_dial_and_ignores_ordinary_closure() {
        let front = crate::config::build_front("trojan", "192.0.2.10:443".into(),
            "front.test".into(), "private-test-password".into(), None, None).unwrap();
        let route = Route::Proxy { front: Arc::new(front), landing: None, udp: false };
        let id = u64::MAX - 512;
        let dial = measure_connection(id, &route, async {
            stage("front-tls");
            advance(Duration::from_millis(50)).await;
            finish("ok").unwrap()
        }).await;
        let read = || recent_dials().as_array().unwrap().iter()
            .filter(|row| row["connectionId"] == id.to_string()).cloned().collect::<Vec<_>>();
        for kind in [ErrorKind::UnexpectedEof, ErrorKind::BrokenPipe, ErrorKind::TimedOut] {
            dial.observe_error(kind, "relay", Reset::UNKNOWN);
        }
        assert!(read()[0].get("resetPhase").is_none());
        // Simulate the bounded history having dropped this specific row, without
        // disturbing measurements collected by tests running on other threads.
        RECENT.lock().unwrap().retain(|row| !Arc::ptr_eq(&row.dial, &dial.dial));
        advance(Duration::from_secs(5)).await;
        let failure = crate::relay::Failure {
            error: ErrorKind::ConnectionReset.into(),
            side: crate::relay::Side::Client,
            operation: crate::relay::Operation::Read,
            elapsed_ms: 5000,
        };
        let reset = Reset::relay(&crate::path_events::Path::from_route(Some(&route)), &failure);
        dial.observe_error(failure.error.kind(), "relay", reset);
        let records = read();
        assert_eq!(records.len(), 1);
        let row = &records[0];
        assert_eq!(row["resetPhase"], "relay");
        assert_eq!(row["resetSide"], "client");
        assert_eq!(row["resetOperation"], "read");
        assert_eq!(row["relayMs"], 5000);
        assert_eq!(row["resetAgeMs"], 0);
        assert_eq!(row["ageMs"], 5000);
        assert_eq!(row["totalUs"], 50000);
        assert_eq!(row["result"], "ok");
        assert_eq!(row["lastStage"], "front-tls");
        assert_eq!(row["standby"], "off");
        let serialized = row.to_string();
        for private in ["192.0.2.10", "front.test", "private-test-password"] {
            assert!(!serialized.contains(private));
        }
    }
}
