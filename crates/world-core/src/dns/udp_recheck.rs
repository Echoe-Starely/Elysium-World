//! A second, bounded proof for a transparent QUIC flow. Normal DNS callers
//! never enter this scope. A proof cannot add a reverse binding or change a dial.
use super::{
    Message, PRIMARY_PREFERENCE, Policy, Purpose, QUERY_DEADLINE, RecordType, Server, question,
};
use crate::{
    diagnostics::Counter,
    dns::{provider_hosts, recheck::address_proof},
};
use serde::Serialize;
use std::{
    cell::Cell,
    collections::VecDeque,
    io,
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Semaphore},
    time::{Instant, timeout_at},
};

const MAX_SLOTS: usize = 64;
const MAX_STARTS_PER_SECOND: usize = 24;
// Keep optional probes below the health breaker's minimum timeout sample.
const MAX_WAIT: Duration = Duration::from_millis(220);
const PROOF_LIFE: Duration = Duration::from_secs(2);
const BACKOFF: Duration = Duration::from_millis(750);
static PENDING: Semaphore = Semaphore::const_new(8);

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Counts {
    started: Counter,
    refresh: Counter,
    fallback: Counter,
    ready: Counter,
    matched: Counter,
    cached: Counter,
    different: Counter,
    failed: Counter,
    busy: Counter,
    suppressed: Counter,
}
pub(crate) static COUNTS: LazyLock<Counts> = LazyLock::new(Default::default);

// Only the wanted family can arm a recheck. The other family still participates
// in the ordinary DNS validation, including negative and unsafe-answer checks.
#[derive(Default)]
enum Plan {
    #[default]
    None,
    Refresh,
    Fallback(Option<Box<io::Result<Message>>>),
}
pub(super) struct Trace {
    pub(super) preference: (Instant, IpAddr),
    started: Instant,
    plan: Cell<Plan>,
}

impl Trace {
    pub(super) fn new(priority: Instant, expected: IpAddr) -> Self {
        Self {
            preference: (priority, expected),
            started: Instant::now(),
            plan: Cell::default(),
        }
    }

    fn missing(&self, kind: RecordType, answer: &Message) -> bool {
        let expected = self.preference.1;
        if kind != family(expected) {
            return false;
        }
        // No allocation or link enumeration for a normal hit.
        if answer
            .answers()
            .iter()
            .any(|r| r.data().ip_addr() == Some(expected))
        {
            return false;
        }
        !answer.answers().is_empty() && matches!(address_proof(answer, expected), Ok(None))
    }
}

fn family(ip: IpAddr) -> RecordType {
    if ip.is_ipv4() {
        RecordType::A
    } else {
        RecordType::AAAA
    }
}

pub(super) fn cache_hit(kind: RecordType, answer: &Message) {
    let _ = PRIMARY_PREFERENCE.try_with(|t| {
        if t.missing(kind, answer) {
            t.plan.set(Plan::Refresh);
        }
    });
}

fn trusted(pool: &[Server]) -> bool {
    !pool.is_empty()
        && pool
            .iter()
            .all(|s| s.plain_addr().is_none_or(|a| a.ip().is_loopback()))
}

// This hook only runs when the primary RRset has passed the configured filters.
// A forced pool, an explicit nameserver rule or a filtered primary never comes here.
pub(super) fn primary(
    policy: &Policy,
    kind: RecordType,
    answer: &Message,
    ready: Option<io::Result<Message>>,
) {
    if !policy.lazy_fallback && policy.can_use_backup() {
        PRIMARY_PREFERENCE.with(|t| {
            if t.missing(kind, answer) {
                t.plan.set(Plan::Fallback(ready.map(Box::new)));
            }
        });
    }
}

#[derive(Default)]
struct State {
    expires: Option<Instant>,
    matched: bool,
}
struct Slot {
    name: String,
    ip: IpAddr,
    state: Arc<AsyncMutex<State>>,
}
#[derive(Default)]
pub(super) struct Proofs {
    slots: Mutex<VecDeque<Slot>>,
    starts: Mutex<VecDeque<Instant>>,
}
impl Proofs {
    fn slot(&self, name: &str, ip: IpAddr) -> Option<Arc<AsyncMutex<State>>> {
        let mut slots = self.slots.lock().expect("UDP recheck slots poisoned");
        if let Some(slot) = slots.iter().find(|s| s.name == name && s.ip == ip) {
            return Some(slot.state.clone());
        }
        if slots.len() == MAX_SLOTS {
            let index = slots
                .iter()
                .position(|s| Arc::strong_count(&s.state) == 1)?;
            slots.remove(index);
        }
        let state = Arc::new(AsyncMutex::new(State::default()));
        slots.push_back(Slot {
            name: name.to_owned(),
            ip,
            state: state.clone(),
        });
        Some(state)
    }

    fn reserve(&self, now: Instant) -> bool {
        let mut starts = self.starts.lock().expect("UDP recheck limiter poisoned");
        while starts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
        {
            starts.pop_front();
        }
        if starts.len() >= MAX_STARTS_PER_SECOND {
            return false;
        }
        starts.push_back(now);
        true
    }
}

impl Policy {
    fn can_use_backup(&self) -> bool {
        // Never introduce a direct request when the operator requires a
        // proxied fallback. Only the DoT transport supports that chain.
        trusted(&self.fallback)
            && (!self.fallback_through_proxy
                || (crate::dns::chain().is_some()
                    && self
                        .fallback
                        .iter()
                        .all(|s| !s.is_https() && s.plain_addr().is_none())))
    }

    // Re-enter the configured resolver selection without reading or modifying
    // the ordinary cache. Never send a scoped name to an unrelated DNS pool.
    fn can_refresh(&self, name: &str) -> bool {
        if let Some((_, pool)) = self.rules.iter().find(|(r, _)| r.matches(name)) {
            return trusted(pool);
        }
        if !self.fallback.is_empty() && self.fallback_domain.iter().any(|r| r.matches(name)) {
            return self.can_use_backup();
        }
        trusted(&self.main) && (self.fallback.is_empty() || self.can_use_backup())
    }

    async fn prove(&self, name: &str, ip: IpAddr, mut plan: Plan) -> io::Result<Option<Duration>> {
        let q = question(name, family(ip))?;
        if matches!(plan, Plan::Refresh) {
            COUNTS.refresh.inc();
            let reply = self.lookup_remote(Purpose::Client, name, &q).await?;
            if let Some(ttl) = address_proof(&reply, ip)? {
                return Ok(Some(ttl));
            }
            plan = PRIMARY_PREFERENCE.with(|t| t.plan.take());
        }
        let Plan::Fallback(ready) = plan else {
            return Ok(None);
        };
        COUNTS.fallback.inc();
        let reply = if let Some(result) = ready {
            COUNTS.ready.inc();
            (*result)?
        } else {
            self.ask(&self.fallback, &q, self.fallback_through_proxy)
                .await?
        };
        address_proof(&reply, ip)
    }

    pub(super) async fn confirm_udp(
        &self,
        name: &str,
        ip: IpAddr,
        initial: &[IpAddr],
        end: Instant,
    ) -> bool {
        let plan = PRIMARY_PREFERENCE.with(|t| t.plan.take());
        if matches!(plan, Plan::None)
            || self.has_exact_host(name)
            || !crate::hello::routable_name(name)
            || !initial.iter().any(|a| a.is_ipv4() == ip.is_ipv4())
            || !initial.iter().copied().all(provider_hosts::public_address)
            || provider_hosts::check_public_peers(&[ip]).is_err()
            || (matches!(plan, Plan::Refresh) && !self.can_refresh(name))
        {
            return false;
        }
        let now = Instant::now();
        let end = end.min(now + MAX_WAIT);
        if now >= end {
            return false;
        }
        let Some(slot) = self.udp_proofs.slot(name, ip) else {
            COUNTS.busy.inc();
            return false;
        };
        let Ok(mut state) = timeout_at(end, slot.lock()).await else {
            COUNTS.busy.inc();
            return false;
        };
        let start = Instant::now();
        if start >= end {
            return false;
        }
        // A completed backup from this very lookup takes precedence over
        // any previous observation, including a cached failure.
        let ready = matches!(plan, Plan::Fallback(Some(_)));
        if !ready && state.expires.is_some_and(|t| start < t) {
            if !state.matched {
                COUNTS.suppressed.inc();
                return false;
            }
            if !self.fallback_through_proxy {
                COUNTS.cached.inc();
                return true;
            }
        }
        // Coalesce callers before acquiring any scarce upstream capacity.
        let Ok(_permit) = PENDING.try_acquire() else {
            COUNTS.busy.inc();
            return false;
        };
        if !self.udp_proofs.reserve(start) {
            COUNTS.busy.inc();
            return false;
        }
        COUNTS.started.inc();
        let work = QUERY_DEADLINE.scope(end, self.prove(name, ip, plan));
        let result = timeout_at(end, work).await;
        state.matched = false;
        state.expires = Some(Instant::now() + BACKOFF);
        match result {
            Ok(Ok(Some(ttl))) if Instant::now() < end => {
                state.matched = true;
                // A speculative backup may already have waited for the primary.
                let issued = if ready {
                    PRIMARY_PREFERENCE.with(|t| t.started)
                } else {
                    start
                };
                state.expires = Some(issued + ttl.min(PROOF_LIFE));
                COUNTS.matched.inc();
                true
            }
            Ok(Ok(None)) => {
                COUNTS.different.inc();
                false
            }
            _ => {
                COUNTS.failed.inc();
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_slots_never_evict_an_active_probe_or_share_across_profiles() {
        let proofs = Proofs::default();
        let addr = [93, 184, 216, 34].into();
        let mut held: Vec<_> = (0..MAX_SLOTS)
            .map(|n| proofs.slot(&format!("{n}.test"), addr).unwrap())
            .collect();
        assert!(Arc::ptr_eq(&held[0], &proofs.slot("0.test", addr).unwrap()));
        assert!(proofs.slot("overflow.test", addr).is_none());
        assert!(!Arc::ptr_eq(
            &held[0],
            &Proofs::default().slot("0.test", addr).unwrap()
        ));
        held.pop();
        assert!(proofs.slot("overflow.test", addr).is_some());
        assert_eq!(proofs.slots.lock().unwrap().len(), MAX_SLOTS);
    }

    #[test]
    fn a_burst_cannot_consume_the_next_window() {
        let proofs = Proofs::default();
        let t = Instant::now();
        for _ in 0..MAX_STARTS_PER_SECOND {
            assert!(proofs.reserve(t));
        }
        assert!(!proofs.reserve(t + Duration::from_millis(999)));
        assert!(proofs.reserve(t + Duration::from_secs(1)));
    }
}
