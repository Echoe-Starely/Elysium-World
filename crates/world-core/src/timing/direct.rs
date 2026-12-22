use super::ATTEMPT;
use crate::socks::Target;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
};
use tokio::time::Instant;

const HISTORY_LIMIT: usize = 64;
const ATTEMPT_LIMIT: usize = 32;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Candidate {
    index: usize,
    family: &'static str,
    trigger: &'static str,
    start_ms: u64,
    end_ms: u64,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DirectDial {
    connection_id: String,
    transport: &'static str,
    candidate_count: usize,
    attempt_count: usize,
    winner: Option<usize>,
    result: &'static str,
    last_stage: &'static str,
    total_ms: u64,
    attempts: Vec<Candidate>,
}

type History = VecDeque<(Instant, Arc<DirectDial>)>;
static RECENT: LazyLock<Mutex<History>> = LazyLock::new(Default::default);

pub(super) struct DirectTrace {
    start: Instant,
    dial: DirectDial,
}

impl DirectTrace {
    #[cfg(test)]
    pub(super) fn new(id: u64) -> Self {
        Self::new_transport(id, "tcp")
    }

    pub(super) fn new_transport(id: u64, transport: &'static str) -> Self {
        Self {
            start: Instant::now(),
            dial: DirectDial {
                connection_id: id.to_string(),
                transport,
                candidate_count: 0,
                attempt_count: 0,
                winner: None,
                result: "pending",
                last_stage: "direct",
                total_ms: 0,
                attempts: Vec::new(),
            },
        }
    }

    fn begin(&mut self, index: usize, total: usize, peer: SocketAddr, trigger: &'static str) {
        self.dial.candidate_count = total;
        self.dial.attempt_count += 1;
        let rows = &mut self.dial.attempts;
        if rows.len() == ATTEMPT_LIMIT {
            // Keep the first choice and both in-flight attempts. Thus even a late
            // winner is retained, and attemptCount reveals any omitted history.
            let Some(slot) = rows
                .iter()
                .rposition(|r| r.index != 1 && r.result != "pending")
            else {
                return;
            };
            rows.remove(slot);
        }
        rows.push(Candidate {
            index,
            family: if peer.is_ipv4() { "ipv4" } else { "ipv6" },
            trigger,
            start_ms: self.start.elapsed().as_millis() as u64,
            end_ms: 0,
            result: "pending",
            error: None,
        });
    }

    fn complete(&mut self, index: usize, result: Result<(), ErrorKind>) {
        let Some(row) = self.dial.attempts.iter_mut().find(|row| row.index == index) else {
            return;
        };
        row.end_ms = self.start.elapsed().as_millis() as u64;
        match result {
            Ok(()) => {
                row.result = "connected";
                self.dial.winner = Some(index);
            }
            Err(kind) => {
                row.result = if kind == ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "failed"
                };
                row.error = Some(match kind {
                    ErrorKind::ConnectionRefused => "connection-refused",
                    ErrorKind::ConnectionReset => "connection-reset",
                    ErrorKind::NetworkUnreachable => "network-unreachable",
                    ErrorKind::HostUnreachable => "host-unreachable",
                    ErrorKind::AddrNotAvailable => "address-unavailable",
                    ErrorKind::PermissionDenied => "permission-denied",
                    ErrorKind::TimedOut => "timeout",
                    _ => "io-error",
                });
            }
        }
    }

    fn settle(mut self, result: &str, stage: &'static str, now: Instant) -> DirectDial {
        self.dial.total_ms = now.saturating_duration_since(self.start).as_millis() as u64;
        self.dial.last_stage = stage;
        self.dial.result = match result {
            "ok" if self.dial.winner.is_some_and(|index| index > 1) => "backup",
            "ok" => "primary",
            "timeout" => "timeout",
            "closed" => "closed",
            "cancelled" => "cancelled",
            _ => "failed",
        };
        for row in &mut self.dial.attempts {
            if row.result == "pending" {
                row.end_ms = self.dial.total_ms;
                row.result = if result == "timeout" {
                    "timeout"
                } else {
                    "cancelled"
                };
            }
        }
        self.dial
    }

    pub(super) fn finish(
        self,
        result: &str,
        stage: &'static str,
        context: Option<(IpAddr, &Target)>,
    ) {
        let now = Instant::now();
        let dial = self.settle(result, stage, now);
        if dial.loggable() {
            if let Some((source, target)) = context {
                let host = match target.ip() {
                    Some(ip) => ip.to_string(),
                    None => target.domain().expect("target host").to_owned(),
                };
                let key = format!(
                    "direct|{source}|{host}|{}|{}|{}",
                    target.port(),
                    dial.result,
                    dial.last_stage
                );
                let (count, emit_now) = crate::diagnostics::repeat_event(key);
                if emit_now {
                    if count > 0 {
                        eprintln!(
                            "world-direct-target {}",
                            json!({
                                "instance": crate::diagnostics::instance(),
                                "connectionId": dial.connection_id,
                                "transport": dial.transport,
                                "source": source, "target": host, "port": target.port(),
                                "result": dial.result, "lastStage": dial.last_stage,
                                "repeatCount": count,
                                "windowMs": crate::diagnostics::REPEAT_WINDOW_MS,
                            })
                        );
                    }
                    dial.log(context, |event, value| eprintln!("{event} {value}"));
                }
            } else {
                dial.log(context, |event, value| eprintln!("{event} {value}"));
            }
        }
        let mut recent = RECENT.lock().expect("direct dial history lock poisoned");
        if recent.len() == HISTORY_LIMIT {
            recent.pop_front();
        }
        recent.push_back((now, Arc::new(dial)));
    }
}

impl DirectDial {
    fn loggable(&self) -> bool {
        !(matches!(self.result, "closed" | "cancelled")
            || (self.result == "primary" && self.attempt_count <= 1))
    }

    fn log(&self, context: Option<(IpAddr, &Target)>, mut emit: impl FnMut(&str, Value)) {
        if !self.loggable() {
            return;
        }
        let instance = crate::diagnostics::instance();
        if let Some((source, target)) = context {
            let host = match target.ip() {
                Some(ip) => ip.to_string(),
                None => target.domain().expect("target host").to_owned(),
            };
            // Only this context line contains endpoint identities. Give the
            // status ring the same privacy boundary as proxy dial history.
            emit(
                "world-direct-target",
                json!({
                    "instance": instance, "connectionId": self.connection_id,
                    "transport": self.transport,
                    "source": source, "target": host, "port": target.port(),
                    "result": self.result, "lastStage": self.last_stage,
                }),
            );
        }
        // Individual records fit in OpenWrt syslog even when DNS returns many
        // addresses. All share the instance/connection pair across restarts.
        for row in &self.attempts {
            let mut value = json!({
                "instance": instance, "connectionId": self.connection_id,
                "transport": self.transport, "result": self.result,
                "candidateCount": self.candidate_count, "attemptCount": self.attempt_count,
                "winner": self.winner, "index": row.index, "family": row.family,
                "trigger": row.trigger, "startMs": row.start_ms, "endMs": row.end_ms,
                "attemptResult": row.result,
            });
            if let Some(error) = row.error {
                value["error"] = error.into();
            }
            emit("world-direct-dial", value);
        }
    }
}

pub(crate) fn direct_attempt(index: usize, total: usize, peer: SocketAddr, trigger: &'static str) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().direct {
            trace.begin(index, total, peer, trigger);
        }
    });
}

pub(crate) fn direct_result(index: usize, result: Result<(), ErrorKind>) {
    let _ = ATTEMPT.try_with(|cell| {
        if let Some(trace) = &mut cell.borrow_mut().direct {
            trace.complete(index, result);
        }
    });
}

pub(crate) fn recent_direct_dials() -> Value {
    let snapshot = RECENT
        .lock()
        .expect("direct dial history lock poisoned")
        .clone();
    let now = Instant::now();
    Value::Array(
        snapshot
            .iter()
            .rev()
            .map(|(at, dial)| {
                let mut row = json!(dial.as_ref());
                row["ageMs"] = (now.saturating_duration_since(*at).as_millis() as u64).into();
                row
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::advance;

    fn peer() -> SocketAddr {
        "192.0.2.10:443".parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_primary_is_cancelled_only_after_backup_connects() {
        let mut trace = DirectTrace::new(12);
        trace.begin(1, 2, peer(), "primary");
        advance(Duration::from_millis(250)).await;
        trace.begin(2, 2, "[2001:db8::4]:443".parse().unwrap(), "staggered");
        advance(Duration::from_millis(3)).await;
        trace.complete(2, Ok(()));
        let dial = trace.settle("ok", "direct", Instant::now());
        let target = Target::new("cdn.example.test", 443).unwrap();
        let source = "192.0.2.11".parse().unwrap();
        let mut logs = Vec::new();
        dial.log(Some((source, &target)), |kind, row| {
            logs.push((kind.to_owned(), row))
        });
        assert_eq!(logs.len(), 3);
        assert_eq!(logs[0].0, "world-direct-target");
        assert_eq!(logs[0].1["target"], "cdn.example.test");
        assert_eq!(logs[0].1["source"], "192.0.2.11");
        assert_eq!(logs[0].1["port"], 443);
        let primary = &logs[1].1;
        let backup = &logs[2].1;
        for (kind, row) in &logs[1..] {
            assert_eq!(kind, "world-direct-dial");
            assert_eq!(row["instance"], logs[0].1["instance"]);
            assert_eq!(row["connectionId"], "12");
            assert_eq!(row["result"], "backup");
            assert_eq!(row["winner"], 2);
            assert_eq!(row["attemptCount"], 2);
            assert!(!row.to_string().contains("192.0.2."));
            assert!(row.to_string().len() < 512);
        }
        assert_eq!(primary["index"], 1);
        assert_eq!(primary["startMs"], 0);
        assert_eq!(primary["endMs"], 253);
        assert_eq!(primary["attemptResult"], "cancelled");
        assert_eq!(backup["family"], "ipv6");
        assert_eq!(backup["trigger"], "staggered");
        assert_eq!(backup["startMs"], 250);
        assert_eq!(backup["endMs"], 253);
        assert_eq!(backup["attemptResult"], "connected");
        let status = json!(dial).to_string();
        for private in ["192.0.2.", "2001:db8", "cdn.example.test"] {
            assert!(!status.contains(private));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_and_local_connect_failure_remain_distinct() {
        let mut trace = DirectTrace::new(13);
        trace.begin(1, 2, peer(), "primary");
        trace.complete(1, Err(ErrorKind::ConnectionRefused));
        trace.begin(2, 2, peer(), "after-error");
        advance(Duration::from_millis(600)).await;
        let dial = trace.settle("timeout", "direct", Instant::now());
        assert!(dial.winner.is_none());
        assert_eq!(dial.result, "timeout");
        assert_eq!(dial.attempts[0].error, Some("connection-refused"));
        assert_eq!(dial.attempts[0].result, "failed");
        assert_eq!(dial.attempts[1].result, "timeout");
        assert_eq!(dial.attempts[1].end_ms, 600);
    }

    #[tokio::test]
    async fn only_direct_history_retains_an_ordinary_direct_connection() {
        let id = u64::MAX - 555;
        super::super::measure_connection(id, &crate::profile::Route::Direct, async {
            direct_attempt(1, 2, peer(), "primary");
            direct_result(1, Ok(()));
            super::super::finish("ok");
        })
        .await;
        let status = recent_direct_dials();
        let row = status
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["connectionId"] == id.to_string())
            .unwrap();
        assert_eq!(row["result"], "primary");
        assert_eq!(row["candidateCount"], 2);
        assert_eq!(row["attemptCount"], 1);
        assert_eq!(row["attempts"][0]["result"], "connected");
        assert!(
            super::super::recent_dials()
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["connectionId"] != id.to_string())
        );
        let mut primary = DirectTrace::new(14);
        primary.begin(1, 1, peer(), "primary");
        primary.complete(1, Ok(()));
        primary
            .settle("ok", "direct", Instant::now())
            .log(None, |_, _| panic!("unexpected success log"));
    }

    #[test]
    fn large_answer_keeps_pending_primary_and_late_winner_with_bounded_details() {
        let total = ATTEMPT_LIMIT + 5;
        let mut trace = DirectTrace::new(15);
        trace.begin(1, total, peer(), "primary");
        for index in 2..total {
            trace.begin(index, total, peer(), "after-error");
            trace.complete(index, Err(ErrorKind::HostUnreachable));
        }
        trace.begin(total, total, peer(), "after-error");
        trace.complete(total, Ok(()));
        let dial = trace.settle("ok", "direct", Instant::now());
        assert_eq!(dial.attempt_count, total);
        assert_eq!(dial.attempts.len(), ATTEMPT_LIMIT);
        assert_eq!(dial.attempts[0].result, "cancelled");
        assert_eq!(dial.attempts.last().unwrap().index, total);
        assert_eq!(dial.winner, Some(total));
    }

    #[test]
    fn an_idle_or_revoked_udp_flow_does_not_log_a_connection_failure() {
        for status in ["closed", "cancelled"] {
            let mut trace = DirectTrace::new_transport(16, "udp");
            trace.begin(1, 1, peer(), "primary");
            let dial = trace.settle(status, "udp-first-reply", Instant::now());
            assert_eq!(dial.result, status);
            assert!(dial.winner.is_none());
            dial.log(None, |_, _| panic!("unexpected failure log"));
        }
    }
}
