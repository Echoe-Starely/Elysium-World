use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(crate) struct Connections {
    next: AtomicU64,
    rows: Mutex<BTreeMap<u64, Value>>,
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
        network: &str,
        source: SocketAddr,
        destination: String,
        policy: String,
        chain: Vec<String>,
    ) -> Registration<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.rows.lock().expect("connection table poisoned").insert(id,json!({"id":id.to_string(),"network":network,"source":source.to_string(),"destination":destination,"policy":policy,"chain":chain}));
        Registration(self, id)
    }
    pub fn list(&self) -> Vec<Value> {
        self.rows
            .lock()
            .expect("connection table poisoned")
            .values()
            .cloned()
            .collect()
    }
}
