//! Short-lived rejection groups for the management status response.
//! Keep only an opaque per-client destination ID, never packet data or names.
use super::RejectReason;
use serde_json::{Value, json};
use std::{
    collections::{VecDeque, hash_map::RandomState},
    hash::BuildHasher,
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

const CAPACITY: usize = 64;
const MAX_IDLE: Duration = Duration::from_secs(300);
static DESTINATIONS: LazyLock<RandomState> = LazyLock::new(RandomState::new);
static HISTORY: LazyLock<Mutex<History>> = LazyLock::new(Default::default);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    source: IpAddr,
    destination_id: u64,
    ipv4: bool,
    port: u16,
    reason: RejectReason,
    initial: bool,
    recovery: &'static str,
    dns_failure: Option<crate::dns::verification::Failure>,
}

impl Key {
    fn new(
        source: IpAddr,
        destination: SocketAddr,
        reason: RejectReason,
        initial: bool,
        recovery: &'static str,
    ) -> Self {
        Self {
            source,
            destination_id: DESTINATIONS.hash_one((source, destination.ip())),
            ipv4: destination.is_ipv4(),
            port: destination.port(),
            reason,
            initial,
            dns_failure: None,
            recovery: match recovery {
                "not-attempted"
                | "busy"
                | "unavailable"
                | "timeout"
                | "lookup-failed"
                | "mismatch"
                | "attribution-changed"
                | "verified" => recovery,
                _ => "other",
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Group {
    key: Key,
    count: u64,
    first: Instant,
    last: Instant,
}

#[derive(Clone, Default)]
struct History {
    // Least recently updated first. A repeated key moves to the back.
    groups: VecDeque<Group>,
    unretained_count: u64,
}

impl History {
    fn remove_oldest(&mut self) {
        if let Some(group) = self.groups.pop_front() {
            self.unretained_count = self.unretained_count.wrapping_add(group.count);
        }
    }

    fn expire(&mut self, now: Instant) {
        while self
            .groups
            .front()
            .is_some_and(|group| now.duration_since(group.last) >= MAX_IDLE)
        {
            self.remove_oldest();
        }
    }

    fn record(&mut self, key: Key, now: Instant) {
        self.expire(now);
        let mut group = self
            .groups
            .iter()
            .position(|g| g.key == key)
            .and_then(|index| self.groups.remove(index))
            .unwrap_or(Group {
                key,
                count: 0,
                first: now,
                last: now,
            });
        if self.groups.len() == CAPACITY {
            self.remove_oldest();
        }
        group.count = group.count.wrapping_add(1);
        group.last = now;
        self.groups.push_back(group);
    }

    fn value(&self, now: Instant) -> Value {
        let groups: Vec<_> = self
            .groups
            .iter()
            .rev()
            .map(|group| {
                let key = group.key;
                json!({
                    "sourceIp": key.source,
                    "destinationId": format!("d{:016x}", key.destination_id),
                    "destinationFamily": if key.ipv4 { "ipv4" } else { "ipv6" },
                    "destinationPort": key.port,
                    "reason": key.reason.label(),
                    "quicInitial": key.initial,
                    "recovery": key.recovery,
                    "dnsFailure": key.dns_failure,
                    "count": group.count,
                    "firstAgeMs": now.duration_since(group.first).as_millis() as u64,
                    "lastAgeMs": now.duration_since(group.last).as_millis() as u64,
                })
            })
            .collect();
        json!({"groups": groups, "unretainedCount": self.unretained_count})
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn record_udp_rejection(
    client: IpAddr,
    destination: SocketAddr,
    reason: RejectReason,
    initial: bool,
    recovery: &'static str,
    dns_failure: Option<crate::dns::verification::Failure>,
) {
    super::Source::TransparentUdp.policy_reject(reason);
    let mut key = Key::new(client, destination, reason, initial, recovery);
    key.dns_failure = dns_failure;
    let mut history = HISTORY.lock().expect("UDP rejection history lock poisoned");
    history.record(key, Instant::now());
}

pub(super) fn snapshot() -> Value {
    let (snapshot, now) = {
        let mut history = HISTORY.lock().expect("UDP rejection history lock poisoned");
        let now = Instant::now();
        history.expire(now);
        (history.clone(), now)
    };
    // Serialization must not hold the writer lock.
    snapshot.value(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(port: u16) -> Key {
        Key::new(
            "192.0.2.5".parse().unwrap(),
            SocketAddr::new("203.0.113.7".parse().unwrap(), port),
            RejectReason::MissingDomain,
            true,
            "mismatch",
        )
    }

    #[test]
    fn grouping_retains_source_but_only_an_opaque_destination_and_fixed_labels() {
        let mut h = History::default();
        let now = Instant::now();
        let key = sample(443);
        h.record(key, now);
        h.record(sample(8443), now);
        h.record(
            Key {
                reason: RejectReason::Rule,
                ..key
            },
            now,
        );
        h.record(
            Key {
                initial: false,
                ..key
            },
            now,
        );
        h.record(
            Key {
                recovery: "timeout",
                ..key
            },
            now,
        );
        let other = Key::new(
            "192.0.2.6".parse().unwrap(),
            "203.0.113.7:443".parse().unwrap(),
            key.reason,
            true,
            "mismatch",
        );
        assert_ne!(key.destination_id, other.destination_id);
        h.record(other, now);
        let v6 = Key::new(
            "2001:db8::2".parse().unwrap(),
            "[2001:db8::7]:443".parse().unwrap(),
            key.reason,
            true,
            "private.example",
        );
        h.record(v6, now);
        h.record(sample(443), now + Duration::from_secs(1));
        let value = h.value(now + Duration::from_secs(2));
        let rows = value["groups"].as_array().unwrap();
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[0]["sourceIp"], "192.0.2.5");
        assert_eq!(
            rows[0]["destinationId"],
            rows.last().unwrap()["destinationId"]
        );
        assert_eq!(rows[0]["destinationPort"], 443);
        assert_eq!(rows[0]["destinationFamily"], "ipv4");
        assert_eq!(rows[0]["reason"], "missing-domain");
        assert_eq!(rows[0]["quicInitial"], true);
        assert_eq!(rows[0]["recovery"], "mismatch");
        assert_eq!(rows[0]["count"], 2);
        assert_eq!(rows[0]["firstAgeMs"], 2000);
        assert_eq!(rows[0]["lastAgeMs"], 1000);
        assert_eq!(rows[1]["sourceIp"], "2001:db8::2");
        assert_eq!(rows[1]["destinationFamily"], "ipv6");
        assert_eq!(rows[1]["recovery"], "other");
        let text = value.to_string();
        for raw in ["203.0.113.7", "2001:db8::7", "private.example"] {
            assert!(!text.contains(raw));
        }
    }

    #[test]
    fn split_timeout_and_transport_errors_without_disclosing_the_query() {
        use crate::dns::verification::Failure;
        let mut history = History::default();
        let now = Instant::now();
        for reason in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionRefused,
        ] {
            history.record(
                Key {
                    recovery: "lookup-failed",
                    dns_failure: Some(Failure::classify(&std::io::Error::new(
                        reason,
                        "sensitive.example",
                    ))),
                    ..sample(443)
                },
                now,
            );
        }
        let v = history.value(now);
        assert_eq!(v["groups"].as_array().unwrap().len(), 2);
        assert_eq!(v["groups"][0]["dnsFailure"]["reason"], "transport");
        assert_eq!(v["groups"][1]["dnsFailure"]["reason"], "query-timeout");
        assert!(!v.to_string().contains("sensitive.example"));
    }

    #[test]
    fn capacity_and_idle_expiration_preserve_decision_totals() {
        let mut h = History::default();
        let now = Instant::now();
        for port in 1..=CAPACITY as u16 {
            h.record(sample(port), now);
        }
        h.record(sample(1), now + Duration::from_secs(1));
        h.record(sample(443), now + Duration::from_secs(1));
        assert_eq!(h.groups.len(), CAPACITY);
        assert_eq!(h.groups.front().unwrap().key.port, 3);
        assert_eq!(h.unretained_count, 1);
        h.expire(now + MAX_IDLE);
        assert_eq!(h.groups.len(), 2);
        assert_eq!(h.groups.front().unwrap().count, 2);
        h.record(sample(1), now + MAX_IDLE + Duration::from_secs(1));
        assert_eq!(h.unretained_count, CAPACITY as u64 + 2);
        assert_eq!(h.groups.len(), 1);
        assert_eq!(h.groups.front().unwrap().count, 1);
    }
}
