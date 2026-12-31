//! Recovery failure labels are finite. Do not expose domains, upstream URLs,
//! query bodies, error text or client addresses in this snapshot.
use super::upstream;
use hickory_proto::rr::RecordType;
use serde::Serialize;
use std::{collections::BTreeMap, fmt, io, sync::Mutex, time::Duration};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub(crate) struct Failure {
    reason: &'static str,
    selection: &'static str,
    family: &'static str,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DNS {} ({}, {})",
            self.reason, self.selection, self.family
        )
    }
}

impl std::error::Error for Failure {}

impl Failure {
    pub(super) fn local(reason: &'static str) -> Self {
        Self {
            reason,
            selection: "local",
            family: "combined",
        }
    }

    pub(crate) fn classify(error: &io::Error) -> Self {
        if let Some(failure) = error.get_ref().and_then(|e| e.downcast_ref::<Self>()) {
            return *failure;
        }
        let reason = if upstream::is_cooling_down(error) {
            "cooldown"
        } else if error.kind() == io::ErrorKind::TimedOut {
            "query-timeout"
        } else if upstream::is_transport_failure(error) {
            "transport"
        } else {
            match error.kind() {
                io::ErrorKind::PermissionDenied => "permission-denied",
                io::ErrorKind::WouldBlock => "query-busy",
                io::ErrorKind::NotFound => "no-address",
                io::ErrorKind::InvalidData => "invalid-response",
                _ => "other",
            }
        };
        Self::local(reason)
    }

    pub(super) fn selected(
        error: io::Error,
        selection: &'static str,
        kind: RecordType,
    ) -> io::Error {
        let family = match kind {
            RecordType::A => "ipv4",
            RecordType::AAAA => "ipv6",
            _ => "other",
        };
        let mut result = Self::classify(&error);
        result.selection = selection;
        result.family = family;
        io::Error::new(error.kind(), result)
    }

    pub(crate) fn deadline() -> Self {
        Self::local("verification-timeout")
    }
}

#[derive(Default, Clone, Copy)]
struct Timing {
    count: u64,
    last_ms: u64,
    peak_ms: u64,
}

// Keys consist exclusively of the fixed enum-like labels above and the two
// transports. The lock never covers network I/O or serializing a status frame.
static FAILURES: Mutex<BTreeMap<(&'static str, Failure), Timing>> = Mutex::new(BTreeMap::new());

pub(crate) fn record(transport: &'static str, failure: Failure, elapsed: Duration) {
    let mut rows = FAILURES.lock().expect("DNS failure counters poisoned");
    let row = rows.entry((transport, failure)).or_default();
    row.count = row.count.saturating_add(1);
    row.last_ms = elapsed.as_millis() as u64;
    row.peak_ms = row.peak_ms.max(row.last_ms);
}

pub(crate) fn snapshot() -> serde_json::Value {
    let rows = FAILURES
        .lock()
        .expect("DNS failure counters poisoned")
        .clone();
    let rows = rows
        .iter()
        .map(|((transport, failure), t)| {
            serde_json::json!({
                "transport": transport, "reason": failure.reason,
                "selection": failure.selection, "family": failure.family,
                "count": t.count, "lastMs": t.last_ms, "peakMs": t.peak_ms
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({ "failures": rows })
}
