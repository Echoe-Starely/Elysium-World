use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// Store the values already owned by the dial. Rendering the API response
// (including address formatting) must not serialize new flows under the lock.
struct Row {
    network: &'static str,
    source: SocketAddr,
    destination: String,
    policy: String,
    chain: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Connections {
    next: AtomicU64,
    rows: Mutex<BTreeMap<u64, Arc<Row>>>,
}
pub(crate) struct Registration<'a>(&'a Connections, u64);
impl Registration<'_> {
    pub(crate) fn id(&self) -> u64 {
        self.1
    }
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.0
            .rows
            .lock()
            .expect("connection table poisoned")
            .remove(&self.1);
    }
}
impl Connections {
    pub fn start(
        &self,
        network: &'static str,
        source: SocketAddr,
        destination: String,
        policy: String,
        chain: Vec<String>,
    ) -> Registration<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let row = Arc::new(Row {
            network,
            source,
            destination,
            policy,
            chain,
        });
        self.rows
            .lock()
            .expect("connection table poisoned")
            .insert(id, row);
        Registration(self, id)
    }
    pub fn list(&self) -> Vec<Value> {
        let rows: Vec<_> = self
            .rows
            .lock()
            .expect("connection table poisoned")
            .iter()
            .map(|(&id, row)| (id, row.clone()))
            .collect();
        rows.into_iter()
            .map(|(id, row)| {
                json!({
                    "id": id.to_string(), "network": row.network, "source": row.source.to_string(),
                    "destination": row.destination, "policy": row.policy, "chain": row.chain
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_view_preserves_order_addresses_and_owned_fields() {
        let table = Connections::default();
        let a = table.start(
            "tcp",
            "[::1]:443".parse().unwrap(),
            "target.test:123".into(),
            "MATCH".into(),
            vec!["Exit".into()],
        );
        let _b = table.start(
            "udp",
            "192.0.2.2:53".parse().unwrap(),
            "192.0.2.1:53".into(),
            "DIRECT".into(),
            vec![],
        );
        let rows = table.list();
        assert_eq!(
            rows[0],
            json!({"id":"0", "network":"tcp", "source":"[::1]:443",
            "destination":"target.test:123", "policy":"MATCH", "chain":["Exit"]})
        );
        assert_eq!(rows[1]["source"], "192.0.2.2:53");
        drop(a);
        assert_eq!(table.list(), rows[1..]);
    }
}
