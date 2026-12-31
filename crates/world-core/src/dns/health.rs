//! Per-upstream passive health checks. All probes are ordinary queries on
//! the configured path, so no extra names or background sockets are needed.
use super::{is_cooling_down, is_transport_failure};
use hickory_proto::{op::Message, rr::RecordType};
use serde_json::{Value, json};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

// A short remainder inherited from a caller or a lazy fallback is not
// enough evidence to suspend this server for unrelated requests.
const MIN_TIMEOUT_SAMPLE: Duration = Duration::from_millis(250);
const BACKOFF_SECONDS: [u64; 5] = [3, 6, 12, 24, 30];

#[derive(Default)]
pub(super) struct Health(Mutex<State>);

#[derive(Clone, Copy, Default)]
struct State {
    generation: u64,
    consecutive: usize,
    until: Option<Instant>,
    probes_in_flight: u8,
    successes: u64,
    timeouts: u64,
    short_timeouts: u64,
    connection_errors: u64,
    other_errors: u64,
    skipped: u64,
    probes: u64,
    recoveries: u64,
    last_latency_ms: Option<u64>,
    last_result: Option<&'static str>,
}

pub(super) struct Attempt {
    health: Arc<Health>,
    generation: u64,
    slot: u8,
}

impl Health {
    pub(super) fn begin(self: &Arc<Self>, kind: Option<RecordType>) -> Option<Attempt> {
        let mut s = self.0.lock().expect("DNS health lock poisoned");
        let mut slot = 0;
        if let Some(until) = s.until {
            // One probe per family lets A and AAAA recover together. All
            // other query types share a third slot, regardless of type.
            slot = match kind {
                Some(RecordType::A) => 1,
                Some(RecordType::AAAA) => 2,
                _ => 4,
            };
            if Instant::now() < until || s.probes_in_flight & slot != 0 {
                s.skipped += 1;
                return None;
            }
            s.probes_in_flight |= slot;
            s.probes += 1;
        }
        Some(Attempt {
            health: self.clone(),
            generation: s.generation,
            slot,
        })
    }

    pub(super) fn cooling_down(&self) -> bool {
        let s = self.0.lock().expect("DNS health lock poisoned");
        s.until.is_some_and(|until| Instant::now() < until)
    }

    pub(super) fn snapshot(&self, transport: &'static str) -> Value {
        let s = *self.0.lock().expect("DNS health lock poisoned");
        let now = Instant::now();
        let state = match s.until {
            Some(until) if until > now => "cooldown",
            Some(_) if s.probes_in_flight != 0 => "probing",
            Some(_) => "probe-ready",
            None if s.consecutive > 0 => "degraded",
            None if s.successes > 0 => "healthy",
            None => "unknown",
        };
        json!({
            "transport": transport,
            "state": state,
            "retryAfterMs": s.until.map_or(0, |t| t.saturating_duration_since(now).as_millis() as u64),
            "consecutiveFailures": s.consecutive,
            "successes": s.successes,
            "timeouts": s.timeouts,
            "shortTimeouts": s.short_timeouts,
            "connectionErrors": s.connection_errors,
            "otherErrors": s.other_errors,
            "skipped": s.skipped,
            "probes": s.probes,
            "recoveries": s.recoveries,
            "lastLatencyMs": s.last_latency_ms,
            "lastResult": s.last_result
        })
    }
}

impl Attempt {
    pub(super) fn finish(
        mut self,
        start: Instant,
        deadline: Instant,
        result: &io::Result<Message>,
    ) {
        let now = Instant::now();
        let mut s = self.health.0.lock().expect("DNS health lock poisoned");
        if s.generation == self.generation {
            s.probes_in_flight &= !self.slot;
        }
        self.slot = 0;
        s.last_latency_ms = Some(now.saturating_duration_since(start).as_millis() as u64);
        match result {
            Ok(_) => {
                // Valid NXDOMAIN and empty NOERROR both demonstrate reachability.
                s.successes += 1;
                s.last_result = Some("response");
                if s.until.take().is_some() {
                    s.recoveries += 1;
                }
                s.consecutive = 0;
                s.probes_in_flight = 0;
                s.generation = s.generation.wrapping_add(1);
                return;
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                if deadline.saturating_duration_since(start) < MIN_TIMEOUT_SAMPLE {
                    s.short_timeouts += 1;
                    s.last_result = Some("short-timeout");
                    return;
                }
                s.timeouts += 1;
                s.last_result = Some("timeout");
            }
            Err(e) if is_transport_failure(e) && !is_cooling_down(e) => {
                s.connection_errors += 1;
                s.last_result = Some("connection-error");
            }
            Err(_) => {
                // A rejection for a specific name, bad DNS data or a local
                // policy failure must not disable the server for other names.
                s.other_errors += 1;
                s.last_result = Some("other-error");
                return;
            }
        }
        // Outstanding requests from before a success or a trip cannot
        // re-open the circuit or multiply its delay during a burst.
        if s.generation != self.generation {
            return;
        }
        s.consecutive = s.consecutive.saturating_add(1);
        if s.consecutive >= 2 {
            let index = (s.consecutive - 2).min(BACKOFF_SECONDS.len() - 1);
            s.until = Some(now + Duration::from_secs(BACKOFF_SECONDS[index]));
            s.probes_in_flight = 0;
            s.generation = s.generation.wrapping_add(1);
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        // Pool races and family tail deadlines cancel unfinished work. A
        // cancelled probe must neither count as failure nor occupy its slot.
        if self.slot != 0 {
            let mut s = self.health.0.lock().expect("DNS health lock poisoned");
            if s.generation == self.generation {
                s.probes_in_flight &= !self.slot;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Server, exchange, invalid, question, temporary_dns_error};
    use super::*;
    use hickory_proto::op::ResponseCode;
    use tokio::time::advance;

    fn failure(attempt: Attempt, kind: io::ErrorKind, budget_ms: u64) {
        let now = Instant::now();
        attempt.finish(
            now,
            now + Duration::from_millis(budget_ms),
            &Err(kind.into()),
        );
    }

    fn reply(attempt: Attempt, rcode: ResponseCode) {
        let now = Instant::now();
        let mut reply = Message::new();
        reply.set_response_code(rcode);
        attempt.finish(now, now + Duration::from_secs(1), &Ok(reply));
    }

    fn suspend(health: &Arc<Health>) {
        for _ in 0..2 {
            failure(
                health.begin(Some(RecordType::A)).unwrap(),
                io::ErrorKind::TimedOut,
                375,
            );
        }
        assert!(health.cooling_down());
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_is_per_configured_server_and_not_a_negative_dns_answer() {
        let endpoint = "https://dns.example.test/private-endpoint?access=redacted";
        let server = Server::parse(endpoint).unwrap();
        let clone = server.clone();
        suspend(&clone.health);
        assert!(server.cooling_down());
        assert!(!Server::parse(endpoint).unwrap().cooling_down());
        let question = question("absent.test", RecordType::A).unwrap();
        let error = exchange(std::slice::from_ref(&server), None, question, false)
            .await
            .unwrap_err();
        assert!(is_cooling_down(&error));
        assert!(is_transport_failure(&error));
        assert!(temporary_dns_error(&error));
        assert!(!is_cooling_down(&io::ErrorKind::WouldBlock.into()));
        assert!(!is_transport_failure(&io::ErrorKind::NotFound.into()));
        assert!(!is_transport_failure(&invalid("bad response")));
        let snapshot = server.health_snapshot();
        assert_eq!(snapshot["state"], "cooldown");
        assert_eq!(snapshot["skipped"], 1);
        assert_eq!(snapshot["timeouts"], 2);
        assert_eq!(snapshot["retryAfterMs"], 3000);
        let value = snapshot.to_string();
        for forbidden in [
            "example.test",
            "private-endpoint",
            "redacted",
            "absent.test",
        ] {
            assert!(!value.contains(forbidden));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_completed_exchange_timeouts_with_enough_budget_suspend() {
        use super::super::QUERY_DEADLINE;
        use crate::dns::{ChainDial, scope_chain};
        struct Silent;
        impl ChainDial for Silent {
            fn open(
                &self,
                _: &crate::socks::Target,
            ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<crate::BoxStream>> + Send>>
            {
                Box::pin(std::future::pending())
            }
        }
        let pool = [Server::parse("tls://192.0.2.1").unwrap()];
        let query = question("health.test", RecordType::AAAA).unwrap();
        let run = |ms| {
            let work = exchange(&pool, None, query.clone(), true);
            scope_chain(
                Some(Arc::new(Silent)),
                QUERY_DEADLINE.scope(Instant::now() + Duration::from_millis(ms), work),
            )
        };
        tokio::time::timeout(Duration::from_millis(50), run(375))
            .await
            .unwrap_err();
        tokio::task::yield_now().await;
        assert_eq!(pool[0].health_snapshot()["timeouts"], 0);
        for ms in [60, 375, 375] {
            assert_eq!(run(ms).await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
        let error = run(375).await.unwrap_err();
        assert!(is_cooling_down(&error));
        let result = pool[0].health_snapshot();
        assert_eq!(result["timeouts"], 2);
        assert_eq!(result["shortTimeouts"], 1);
        assert_eq!(result["skipped"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dual_stack_probe_is_bounded_and_cancellation_releases_it() {
        let health = Arc::new(Health::default());
        let a = Some(RecordType::A);
        let aaaa = Some(RecordType::AAAA);
        suspend(&health);
        advance(Duration::from_secs(3)).await;
        assert!(!health.cooling_down());
        let canceled = health.begin(a).unwrap();
        assert!(health.begin(a).is_none());
        let v6 = health.begin(aaaa).unwrap();
        assert!(health.begin(aaaa).is_none());
        drop(canceled);
        let v4 = health.begin(a).unwrap();
        assert_eq!(health.snapshot("udp")["state"], "probing");
        reply(v6, ResponseCode::NoError);
        failure(v4, io::ErrorKind::TimedOut, 375);
        let view = health.snapshot("udp");
        assert_eq!(view["state"], "healthy");
        assert_eq!(view["recoveries"], 1);
        assert_eq!(view["timeouts"], 3);
        assert_eq!(view["consecutiveFailures"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_data_short_budgets_and_superseded_lookups_do_not_suspend() {
        let health = Arc::new(Health::default());
        for _ in 0..3 {
            failure(health.begin(None).unwrap(), io::ErrorKind::TimedOut, 65);
            failure(health.begin(None).unwrap(), io::ErrorKind::InvalidData, 375);
            failure(
                health.begin(None).unwrap(),
                io::ErrorKind::PermissionDenied,
                375,
            );
            drop(health.begin(None).unwrap());
        }
        let s = health.snapshot("udp");
        assert_eq!(s["shortTimeouts"], 3);
        assert_eq!(s["otherErrors"], 6);
        assert_eq!(s["timeouts"], 0);
        assert_eq!(s["consecutiveFailures"], 0);
        failure(
            health.begin(None).unwrap(),
            io::ErrorKind::ConnectionRefused,
            375,
        );
        assert_eq!(health.snapshot("udp")["state"], "degraded");
        reply(health.begin(None).unwrap(), ResponseCode::NXDomain);
        failure(
            health.begin(None).unwrap(),
            io::ErrorKind::HostUnreachable,
            375,
        );
        assert!(!health.cooling_down());
        reply(health.begin(None).unwrap(), ResponseCode::NoError);
        assert_eq!(health.snapshot("udp")["state"], "healthy");
    }

    #[tokio::test(start_paused = true)]
    async fn bursts_do_not_multiply_backoff_and_probe_recovery_resets_it() {
        let health = Arc::new(Health::default());
        let outstanding = health.begin(None).unwrap();
        suspend(&health);
        failure(outstanding, io::ErrorKind::TimedOut, 375);
        for seconds in [3, 6, 12, 24, 30, 30] {
            assert_eq!(health.snapshot("udp")["retryAfterMs"], seconds * 1000);
            advance(Duration::from_secs(seconds)).await;
            failure(
                health.begin(None).unwrap(),
                io::ErrorKind::ConnectionRefused,
                375,
            );
        }
        advance(Duration::from_secs(30)).await;
        reply(health.begin(None).unwrap(), ResponseCode::NoError);
        suspend(&health);
        assert_eq!(health.snapshot("udp")["retryAfterMs"], 3000);
    }
}
