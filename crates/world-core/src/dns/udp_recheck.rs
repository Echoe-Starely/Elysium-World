//! A second, bounded proof for a transparent QUIC flow. Normal DNS callers
//! never enter this scope. A proof cannot add a reverse binding or change a dial.
use super::{
    Message, PRIMARY_PREFERENCE, Policy, Purpose, QUERY_DEADLINE, RecordType, Server, question,
};
use crate::{
    diagnostics::Counter,
    dns::{provider_hosts, recheck::address_proof},
};
use hickory_proto::op::ResponseCode;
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
    task::JoinSet,
    time::{Instant, timeout_at},
};

const MAX_SLOTS: usize = 64;
const MAX_STARTS_PER_SECOND: usize = 24;
// Keep optional probes below the health breaker's minimum timeout sample.
const MAX_WAIT: Duration = Duration::from_millis(220);
const SIBLING_WAIT: Duration = Duration::from_millis(75);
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
    filtered_match: Counter,
    address_miss: Counter,
    no_address: Counter,
    nx_domain: Counter,
    primary_filtered: Counter,
    primary_empty: Counter,
    primary_error: Counter,
    sibling_wait: Counter,
    sibling_matched: Counter,
    sibling_invalid: Counter,
    sibling_timeout: Counter,
    failed: Counter,
    busy: Counter,
    suppressed: Counter,
}
pub(crate) static COUNTS: LazyLock<Counts> = LazyLock::new(Default::default);

// Local to a single same-family recheck. Neither the discarded primary nor
// other addresses from the pool can become ordinary DNS or dial results.
pub(super) struct Evidence {
    pub(super) remaining: JoinSet<io::Result<Message>>,
    pub(super) selection: Selection,
}

pub(super) struct Selection {
    expected: IpAddr,
    filtered_match: bool,
}

impl Selection {
    pub(super) fn record(&mut self, primary: &io::Result<Message>) {
        match primary {
            Err(_) => COUNTS.primary_error.inc(),
            Ok(reply) if super::addresses(reply).is_empty() => COUNTS.primary_empty.inc(),
            Ok(reply) => {
                COUNTS.primary_filtered.inc();
                // Diagnostic only. An exact but filtered primary is never proof.
                self.filtered_match = matches!(address_proof(reply, self.expected), Ok(Some(_)));
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Matched { ttl: Duration, sibling: bool },
    Different(Miss),
}

#[derive(Debug, PartialEq)]
enum Miss {
    FilteredMatch,
    AddressMiss,
    NoAddress,
    NxDomain,
}

impl Evidence {
    fn new(expected: IpAddr) -> Self {
        Self {
            remaining: JoinSet::new(),
            selection: Selection {
                expected,
                filtered_match: false,
            },
        }
    }

    async fn evaluate(mut self, reply: &Message, end: Instant) -> io::Result<Verdict> {
        let ip = self.selection.expected;
        if let Some(ttl) = address_proof(reply, ip)? {
            return Ok(Verdict::Matched {
                ttl,
                sibling: false,
            });
        }
        // address_proof validated the complete chain and record types.
        let has_address = reply.answers().iter().any(|r| r.data().ip_addr().is_some());
        let miss = if self.selection.filtered_match {
            Miss::FilteredMatch
        } else if reply.response_code() == ResponseCode::NXDomain {
            Miss::NxDomain
        } else if !has_address {
            Miss::NoAddress
        } else {
            Miss::AddressMiss
        };
        // An explicit negative, empty, unsafe or malformed first reply cannot
        // be overridden. Only a valid, different public RRset allows a wait.
        if self.remaining.is_empty()
            || reply.response_code() != ResponseCode::NoError
            || !has_address
        {
            return Ok(Verdict::Different(miss));
        }
        let until = end.min(Instant::now() + SIBLING_WAIT);
        COUNTS.sibling_wait.inc();
        loop {
            let result = timeout_at(until, self.remaining.join_next()).await;
            if Instant::now() >= until || result.is_err() {
                COUNTS.sibling_timeout.inc();
                break;
            }
            match result {
                Ok(Some(Ok(Ok(other)))) => match address_proof(&other, ip) {
                    Ok(Some(ttl)) => return Ok(Verdict::Matched { ttl, sibling: true }),
                    Ok(None) => {}
                    Err(_) => COUNTS.sibling_invalid.inc(),
                },
                Ok(Some(_)) => COUNTS.sibling_invalid.inc(),
                _ => break,
            }
        }
        Ok(Verdict::Different(miss))
    }
}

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

    pub(super) async fn ask_backup(
        &self,
        q: &Message,
        remaining: Option<&mut JoinSet<io::Result<Message>>>,
    ) -> io::Result<Message> {
        crate::dns::upstream::exchange_with_preference(
            &self.fallback,
            Some(&self.http),
            q.clone(),
            self.fallback_through_proxy,
            None,
            remaining,
        )
        .await
    }

    async fn prove(
        &self,
        name: &str,
        ip: IpAddr,
        mut plan: Plan,
        end: Instant,
    ) -> io::Result<Verdict> {
        let q = question(name, family(ip))?;
        let mut evidence = Evidence::new(ip);
        if matches!(plan, Plan::Refresh) {
            COUNTS.refresh.inc();
            let reply = self
                .lookup_remote(Purpose::Client, name, &q, Some(&mut evidence))
                .await?;
            plan = PRIMARY_PREFERENCE.with(|t| t.plan.take());
            if matches!(plan, Plan::None) {
                return evidence.evaluate(&reply, end).await;
            }
            // Trace::missing has already validated this primary as a miss.
        }
        let Plan::Fallback(ready) = plan else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        COUNTS.fallback.inc();
        let reply = if let Some(result) = ready {
            COUNTS.ready.inc();
            (*result)?
        } else {
            self.ask_backup(&q, Some(&mut evidence.remaining)).await?
        };
        evidence.evaluate(&reply, end).await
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
        let work = QUERY_DEADLINE.scope(end, self.prove(name, ip, plan, end));
        let result = timeout_at(end, work).await;
        state.matched = false;
        state.expires = Some(Instant::now() + BACKOFF);
        match result {
            Ok(Ok(Verdict::Matched { ttl, sibling })) if Instant::now() < end => {
                state.matched = true;
                // A speculative backup may already have waited for the primary.
                let issued = if ready {
                    PRIMARY_PREFERENCE.with(|t| t.started)
                } else {
                    start
                };
                state.expires = Some(issued + ttl.min(PROOF_LIFE));
                if sibling {
                    COUNTS.sibling_matched.inc();
                }
                COUNTS.matched.inc();
                true
            }
            Ok(Ok(Verdict::Different(miss))) => {
                match miss {
                    Miss::FilteredMatch => COUNTS.filtered_match.inc(),
                    Miss::AddressMiss => COUNTS.address_miss.inc(),
                    Miss::NoAddress => COUNTS.no_address.inc(),
                    Miss::NxDomain => COUNTS.nx_domain.inc(),
                }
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
    use hickory_proto::{
        op::MessageType,
        rr::{RData, Record, rdata::A},
    };

    const OLD: [u8; 4] = [93, 184, 216, 34];
    const WANT: [u8; 4] = [93, 184, 216, 35];

    fn answer(ips: &[[u8; 4]]) -> Message {
        let mut reply = question("media.test", RecordType::A).unwrap();
        reply.set_message_type(MessageType::Response);
        let owner = reply.query().unwrap().name().clone();
        for ip in ips {
            reply.add_answer(Record::from_rdata(
                owner.clone(),
                1,
                RData::A(A((*ip).into())),
            ));
        }
        reply
    }

    fn race(ips: &[[u8; 4]], delay_ms: u64) -> Evidence {
        let mut evidence = Evidence::new(WANT.into());
        let reply = answer(ips);
        evidence.remaining.spawn(async move {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            Ok(reply)
        });
        evidence
    }

    #[tokio::test(start_paused = true)]
    async fn a_filtered_hit_only_explains_the_miss_and_never_authorizes_it() {
        for (primary, reason) in [(WANT, Miss::FilteredMatch), (OLD, Miss::AddressMiss)] {
            let mut e = Evidence::new(WANT.into());
            e.selection.record(&Ok(answer(&[primary])));
            let verdict = e
                .evaluate(&answer(&[OLD]), Instant::now() + MAX_WAIT)
                .await
                .unwrap();
            assert_eq!(verdict, Verdict::Different(reason));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_negatives_and_bad_rrsets_cannot_be_overridden() {
        let start = Instant::now();
        for (code, reason) in [
            (ResponseCode::NoError, Miss::NoAddress),
            (ResponseCode::NXDomain, Miss::NxDomain),
        ] {
            let mut negative = answer(&[]);
            negative.set_response_code(code);
            let v = race(&[WANT], 20)
                .evaluate(&negative, start + MAX_WAIT)
                .await
                .unwrap();
            assert_eq!(v, Verdict::Different(reason));
        }
        let unsafe_set = answer(&[WANT, [10, 0, 0, 1]]);
        assert!(
            race(&[WANT], 20)
                .evaluate(&unsafe_set, start + MAX_WAIT)
                .await
                .is_err()
        );
        let ok = race(&[OLD], 20)
            .evaluate(&answer(&[WANT]), start + MAX_WAIT)
            .await
            .unwrap();
        assert_eq!(
            ok,
            Verdict::Matched {
                ttl: Duration::from_secs(1),
                sibling: false
            }
        );
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(start_paused = true)]
    async fn same_pool_proof_requires_one_complete_safe_reply_before_both_deadlines() {
        for (addresses, delay, budget, matched) in [
            (vec![OLD, WANT], 45, 220, true),
            (vec![OLD], 20, 220, false),
            (vec![WANT, [10, 0, 0, 1]], 20, 220, false),
            (vec![WANT, [192, 0, 2, 1]], 20, 220, false),
            (vec![WANT], 100, 220, false),
            (vec![WANT], 40, 10, false),
        ] {
            let start = Instant::now();
            let budget = Duration::from_millis(budget);
            let v = race(&addresses, delay)
                .evaluate(&answer(&[OLD]), start + budget)
                .await
                .unwrap();
            if matched {
                assert_eq!(
                    v,
                    Verdict::Matched {
                        ttl: Duration::from_secs(1),
                        sibling: true
                    }
                );
            } else {
                assert_eq!(v, Verdict::Different(Miss::AddressMiss));
            }
            assert!(start.elapsed() <= SIBLING_WAIT.min(budget) + Duration::from_millis(1));
        }
    }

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
