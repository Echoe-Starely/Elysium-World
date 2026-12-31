//! Bounded history of transport faults. Route labels are opaque, process-local
//! references to configured nodes. No destination, peer address or account data.
use crate::{diagnostics::Source, profile::Route};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{VecDeque, hash_map::RandomState},
    hash::BuildHasher,
    io,
    sync::{LazyLock, Mutex},
    time::Instant,
};

static NODE_KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NodeId(u64);

impl Serialize for NodeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("n{:016x}", self.0))
    }
}

pub(crate) fn node_id(profile: &str, fingerprint: &[u8; 32], name: &str) -> NodeId {
    NodeId(NODE_KEY.hash_one((profile, fingerprint, name)))
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Hash)]
pub(crate) struct Path {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub landing: Option<NodeId>,
    #[serde(skip)]
    pub udp_disabled: Option<&'static str>,
}

impl Path {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn test_proxy(name: &str, landing: Option<&str>) -> Self {
        let id = |name| node_id("test", &[0; 32], name);
        Self {
            kind: if landing.is_some() { "chain" } else { "single" },
            front: Some(id(name)),
            landing: landing.map(id),
            udp_disabled: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn can_measure_quic(&self) -> bool {
        self.udp_disabled.is_none()
            && self.front.is_some()
            && (self.kind == "single" || (self.kind == "chain" && self.landing.is_some()))
    }

    pub fn from_route(route: Option<&Route>) -> Self {
        let kind = match route {
            None => "unselected",
            Some(Route::Proxy {
                landing: Some(_), ..
            }) => "chain",
            Some(Route::Proxy { .. }) => "single",
            Some(Route::Direct) => "direct",
            Some(Route::Dns) => "dns",
            Some(Route::Rematch { .. }) => "rematch",
            Some(Route::DesktopFront) => "desktop-direct",
            Some(Route::Reject) => "reject",
        };
        let udp_disabled =
            matches!(route, Some(Route::Proxy { udp: false, .. })).then_some("chain-udp-disabled");
        Self {
            kind,
            front: None,
            landing: None,
            udp_disabled,
        }
    }
}

#[derive(Clone, Copy)]
struct Event {
    id: u64,
    at: Instant,
    kind: &'static str,
    ingress: Source,
    phase: &'static str,
    reason: &'static str,
    path: Path,
    connection: Option<u64>,
}

#[derive(Default)]
struct History {
    next: u64,
    rows: VecDeque<Event>,
}
static EVENTS: LazyLock<Mutex<History>> = LazyLock::new(Default::default);

fn record(
    kind: &'static str,
    ingress: Source,
    phase: &'static str,
    reason: &'static str,
    path: &Path,
    connection: Option<u64>,
) {
    let mut history = EVENTS.lock().expect("path events lock poisoned");
    history.next += 1;
    let id = history.next;
    if history.rows.len() == 64 {
        history.rows.pop_front();
    }
    history.rows.push_back(Event {
        id,
        at: Instant::now(),
        kind,
        ingress,
        phase,
        reason,
        path: *path,
        connection,
    });
}

pub(crate) fn tcp(
    ingress: Source,
    phase: &'static str,
    error: io::ErrorKind,
    path: &Path,
    connection: Option<u64>,
) {
    if error == io::ErrorKind::ConnectionReset {
        record(
            "tcp-reset",
            ingress,
            phase,
            "connection-reset",
            path,
            connection,
        );
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn udp(phase: &'static str, error: &io::Error, path: &Path, connection: Option<u64>) {
    let reason = match (phase, error.kind()) {
        ("udp-route", io::ErrorKind::Unsupported) => {
            path.udp_disabled.unwrap_or("landing-protocol-unsupported")
        }
        ("udp-cache-record" | "udp-cache-hit", _) => "associate-rejected",
        ("socks-associate", _) if crate::socks::command_rejected(error) => "associate-rejected",
        (_, io::ErrorKind::TimedOut) => "timeout",
        (_, io::ErrorKind::Unsupported) => "unsupported",
        (_, io::ErrorKind::PermissionDenied) => "permission-denied",
        _ => "io-error",
    };
    record(
        "udp-error",
        Source::TransparentUdp,
        phase,
        reason,
        path,
        connection,
    );
}

pub(crate) fn recent() -> Value {
    let events = EVENTS.lock().expect("path events lock poisoned").rows.clone();
    let now = Instant::now();
    let rows = events.iter().rev().map(|e| {
        let ingress = match e.ingress {
            Source::Socks => "socks", Source::TransparentTcp => "transparentTcp",
            #[cfg(any(target_os = "linux", test))]
            Source::TransparentUdp => "transparentUdp",
        };
        let mut row = json!({"id":e.id.to_string(), "ageMs":now.saturating_duration_since(e.at).as_millis() as u64,
            "kind":e.kind, "ingress":ingress, "phase":e.phase, "reason":e.reason, "path":e.path});
        if let Some(id) = e.connection { row["connectionId"] = id.to_string().into(); }
        row
    }).collect();
    Value::Array(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_hide_input_and_bind_the_profile_revision() {
        let name = "socks5://user:secret@192.0.2.11:1080";
        let key = |profile, fingerprint: u8, node| json!(node_id(profile, &[fingerprint; 32], node));
        let first = key("home", 1, name);
        let raw = first.as_str().unwrap();
        assert_eq!(raw.len(), 17);
        assert!(raw.starts_with('n') && raw[1..].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(first, key("home", 1, name));
        assert_ne!(first, key("guest", 1, name));
        assert_ne!(first, key("home", 2, name));
        assert_ne!(first, key("home", 1, "other"));
    }
}
