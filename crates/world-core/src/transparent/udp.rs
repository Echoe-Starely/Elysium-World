use super::packet::{Endpoints, Ingress};
use crate::{
    diagnostics::{RejectReason, Source, UdpIngress},
    dns,
    domain_recovery::{self, UDP_COUNTS, VerificationError},
    hello::Inspection,
    profile::Route,
    runtime::{Runtime, Snapshot},
    socks::Target,
    udp_route,
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

mod initial;
use super::proxy_quic;

const UDP_IDLE: Duration = Duration::from_secs(120);
const RECEIVE_RETRY_DELAY: Duration = Duration::from_millis(25);
const FLOW_QUEUE_CAPACITY: usize = 128;
const BUFFER_BYTES: usize = 16 * 1024 * 1024;
// Drain only what is ready. Bound both small-packet work and jumbo-packet
// storage before returning to the policy/worker select.
const BATCH_PACKETS: usize = 32;
const BATCH_BYTES: usize = 128 * 1024;
// A slow policy resolver must leave workers and packet storage for established
// flows and for routes which can be selected from the domain alone.
const MAX_POLICY_LOOKUPS: usize = 64;
const LOOKUP_BUFFER_BYTES: usize = BUFFER_BYTES / 4;
// Leave policy slots available for ordinary DNS-based routing.
static RECOVERIES: Semaphore = Semaphore::const_new(16);
const RECOVERY_LIMIT: Duration = Duration::from_millis(750);
const FRAGMENT_WAIT: Duration = Duration::from_millis(50);
const MAX_INITIALS: usize = 4;

fn unselected_failure(stage: &'static str, error: &io::Error) {
    Source::TransparentUdp.failure(stage, error.kind());
    crate::path_events::udp(
        stage,
        error,
        &crate::path_events::Path::from_route(None),
        None,
    );
}

fn retry_receive(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Other
    )
}

fn retry_receive_error(error: &io::Error) -> bool {
    retry_receive(error.kind())
        || matches!(
            error.raw_os_error(),
            Some(libc::ENOBUFS | libc::ENETRESET | libc::EHOSTDOWN | libc::EPROTO)
        )
}

struct Queued {
    bytes: Vec<u8>,
    _budget: OwnedSemaphorePermit,
    lookup_budget: Option<OwnedSemaphorePermit>,
}

impl Queued {
    fn copy_from(data: &[u8], pool: &Arc<Semaphore>) -> Option<Self> {
        let reservation = pool
            .clone()
            .try_acquire_many_owned((data.len() + 64) as u32)
            .ok()?;
        Some(Self {
            bytes: data.to_vec(),
            _budget: reservation,
            lookup_budget: None,
        })
    }

    fn reserve_for_lookup(&mut self, pool: &Arc<Semaphore>) -> bool {
        self.lookup_budget = pool
            .clone()
            .try_acquire_many_owned((self.bytes.len() + 64) as u32)
            .ok();
        self.lookup_budget.is_some()
    }
}

type Datagram = (Endpoints, Queued);

struct ReceiveBatch {
    buf: Vec<u8>,
    pending: VecDeque<Datagram>,
    error: Option<io::Error>,
}

impl ReceiveBatch {
    fn new() -> Self {
        Self {
            buf: vec![0; 65535],
            pending: VecDeque::with_capacity(BATCH_PACKETS),
            error: None,
        }
    }

    fn discard_pending(&mut self, stats: &UdpIngress) {
        for _ in self.pending.drain(..) {
            stats.generation_drops.inc();
        }
    }

    async fn next(
        &mut self,
        ingress: &Ingress,
        pool: &Arc<Semaphore>,
    ) -> io::Result<Option<Datagram>> {
        if let Some(datagram) = self.pending.pop_front() {
            return Ok(Some(datagram));
        }
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        let first = ingress.receive(&mut self.buf).await?;
        self.drain_ready(first, pool, ingress.stats, |buf| ingress.try_receive(buf));
        Ok(self.pending.pop_front())
    }

    fn drain_ready(
        &mut self,
        mut current: (Endpoints, usize),
        pool: &Arc<Semaphore>,
        stats: &UdpIngress,
        mut receive: impl FnMut(&mut [u8]) -> io::Result<(Endpoints, usize)>,
    ) {
        let mut count = 0;
        let mut bytes = 0;
        loop {
            let (peers, n) = current;
            count += 1;
            bytes += n;
            // Charge each copy once, from receive through final transfer.
            if let Some(packet) = Queued::copy_from(&self.buf[..n], pool) {
                self.pending.push_back((peers, packet));
            } else {
                stats.budget_drops.inc();
            }
            if count == BATCH_PACKETS || bytes >= BATCH_BYTES {
                break;
            }
            match receive(&mut self.buf) {
                Ok(datagram) => current = datagram,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // Report the error after handing off earlier valid packets.
                    self.error = Some(e);
                    break;
                }
            }
        }
        stats.observe_batch(count, BUFFER_BYTES - pool.available_permits());
    }
}

fn enqueue(tx: &mpsc::Sender<Queued>, packet: Queued, stats: &UdpIngress) {
    // A slow or closing flow must never pause the shared reader.
    match tx.try_send(packet) {
        Ok(()) => (),
        Err(mpsc::error::TrySendError::Full(_)) => stats.queue_full.inc(),
        Err(mpsc::error::TrySendError::Closed(_)) => stats.queue_closed.inc(),
    }
}

struct PolicyPath {
    route: Route,
    addresses: Vec<IpAddr>,
    private_peer: Option<IpAddr>,
    recovered: Option<Target>,
}

enum RoutePlan {
    Ready(Route, String, Vec<String>, RejectReason),
    Resolve(OwnedSemaphorePermit),
    Recover(
        OwnedSemaphorePermit,
        tokio::sync::SemaphorePermit<'static>,
        Arc<initial::Identity>,
    ),
}

struct FirstDatagram {
    packet: Queued,
    measuring: bool,
    identity: Option<Arc<initial::Identity>>,
    fragments: Vec<Queued>,
    sent: oneshot::Sender<Instant>,
    answered: oneshot::Sender<()>,
    retry_initial: Option<Duration>,
}

struct ActiveFlow {
    id: u64,
    initial: Option<Arc<initial::Identity>>,
    packets: mpsc::Sender<Queued>,
    approved: watch::Sender<u64>,
    profile_id: String,
    fingerprint: [u8; 32],
    policy_target: Target,
    shared_candidates: Vec<Target>,
    address: Option<std::net::IpAddr>,
    path: Arc<OnceLock<PolicyPath>>,
}

impl ActiveFlow {
    fn identity_current(&self, runtime: &Runtime, peers: Endpoints, data: &[u8]) -> bool {
        if let Some(initial) = &self.initial {
            // Reuse of this five-tuple for another QUIC connection must not
            // inherit the SNI of the first connection, even during lookup.
            if initial_header(data) && !initial.matches(data) {
                return false;
            }
            if let Some(name) = self.path.get().and_then(|p| p.recovered.as_ref()) {
                let policy = runtime.snapshot().dns();
                return dns::real_target(
                    policy.as_deref(),
                    peers.client.ip(),
                    self.policy_target.clone(),
                )
                .is_ok_and(|current| current == self.policy_target || current == *name);
            }
        }
        if self.address.is_none()
            || !self.path.get().is_some_and(|path| {
                matches!(path.route, Route::DesktopFront) || path.private_peer.is_some()
            })
        {
            return true;
        }
        // Real-IP desktop and private literal grants depend on this client's
        // current DNS attribution, which can change before the five-tuple ends.
        let Ok(original) = super::original_target(peers.destination) else {
            return false;
        };
        let policy = runtime.snapshot().dns();
        dns::real_target(policy.as_deref(), peers.client.ip(), original)
            .is_ok_and(|current| current == self.policy_target)
    }

    fn revalidate(&self, snapshot: &Snapshot, peers: Endpoints) -> bool {
        let Snapshot::Managed {
            id,
            generation,
            profile,
            ..
        } = snapshot
        else {
            return false;
        };
        let previous = *self.approved.borrow();
        if previous == *generation {
            return true;
        }
        // Coalesced publications may include a revocation. Never bridge an unseen
        // generation or carry a connected socket across a change of configuration.
        let Some(path) = self.path.get() else {
            return false;
        };
        if previous.checked_add(1) != Some(*generation)
            || self.profile_id != *id
            || self.fingerprint != profile.fingerprint()
        {
            return false;
        }
        let client = peers.client.ip();
        let source = crate::profile::ProcessOrigin::transparent(client);
        let route = if let Some(name) = &path.recovered {
            // A recovered name is never an authorization for desktop/private access.
            Some(snapshot.policy_route(name, self.address, source))
        } else if !self.shared_candidates.is_empty() {
            snapshot
                .decide_or_resolve_shared(&self.shared_candidates, self.address, source)
                .map(|(route, _, _, _)| ("", route))
        } else if let Some((route, _, _, _)) =
            snapshot.desktop_front(client, &self.policy_target, self.address, true)
        {
            Some(("DIRECT", route))
        } else if path.addresses.is_empty() {
            Some(snapshot.policy_route(&self.policy_target, self.address, source))
        } else {
            snapshot.resolved_policy_route(&self.policy_target, &path.addresses, source)
        };
        if route.is_none_or(|(_, route)| !path.route.same(route)) {
            return false;
        }
        if let Some(peer) = path.private_peer
            && !super::original_target(peers.destination).is_ok_and(|target| {
                snapshot.private_direct_peer(&path.route, &target, &self.policy_target, source)
                    == Some(peer)
            })
        {
            return false;
        }
        self.approved.send_replace(*generation);
        true
    }
}

fn quic_initial(port: u16, packet: &[u8]) -> bool {
    port == 443 && packet.len() >= 1200 && packet[0] & 0x40 != 0 && initial_header(packet)
}

fn initial_header(packet: &[u8]) -> bool {
    if packet.len() < 5 || packet[0] & 0x80 == 0 {
        return false;
    }
    let kind = (packet[0] >> 4) & 3;
    matches!(
        (&packet[1..5], kind),
        ([0, 0, 0, 1], 0) | ([0x6b, 0x33, 0x43, 0xcf], 1)
    )
}

fn quic_varint(input: &mut &[u8]) -> Option<usize> {
    let (encoded, rest) = input.split_at_checked(1 << (input.first()? >> 6))?;
    *input = rest;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(encoded[0] & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    usize::try_from(value).ok()
}

fn quic_initial_ends_datagram(packet: &[u8]) -> Option<bool> {
    let mut rest = packet.get(5..)?;
    for _ in 0..2 {
        let (&len, id) = rest.split_first()?;
        if len > 20 {
            return None;
        }
        rest = id.get(usize::from(len)..)?;
    }
    let token_len = quic_varint(&mut rest)?;
    rest = rest.get(token_len..)?;
    let payload_len = quic_varint(&mut rest)?;
    Some(payload_len >= 17 && payload_len == rest.len())
}

// Only actual packets from the intercepted client can trigger an error. Bound the
// aggregate error rate and restrict delivery to the interface that received them.
struct ErrorRate {
    window: Instant,
    count: u16,
}
impl ErrorRate {
    fn allow(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= 128 {
            return false;
        }
        self.count += 1;
        true
    }
}

fn reject_initial(peers: Endpoints, packet: &[u8], errors: &Mutex<ErrorRate>) -> bool {
    quic_initial(peers.destination.port(), packet)
        && errors.lock().expect("UDP error limiter").allow()
        && peers
            .unreachable_quote(packet)
            .and_then(|quote| peers.unreachable(&quote))
            .is_ok()
}

fn reject(
    peers: Endpoints,
    packet: &[u8],
    errors: &Mutex<ErrorRate>,
    reason: RejectReason,
    recovery: &'static str,
    failure: Option<dns::verification::Failure>,
) {
    crate::diagnostics::record_udp_rejection(
        peers.client.ip(),
        peers.destination,
        reason,
        quic_initial(peers.destination.port(), packet),
        recovery,
        failure,
    );
    reject_initial(peers, packet, errors);
}

// Read from the per-flow queue, never the listener. Keep the untouched
// datagrams and their byte permits so the upstream sees the same flight.
async fn initial_name(
    first: &[u8],
    packets: &mut mpsc::Receiver<Queued>,
    fragments: &mut Vec<Queued>,
) -> Option<String> {
    let mut hello = initial::Initial::default();
    let mut result = hello.inspect(first);
    loop {
        match result {
            Inspection::Name(name) => return Some(name),
            Inspection::NeedMore if fragments.len() + 1 < MAX_INITIALS => {
                let packet = packets.recv().await?;
                result = hello.inspect(&packet.bytes);
                fragments.push(packet);
            }
            _ => return None,
        }
    }
}

async fn recover(
    snapshot: &Snapshot,
    peer: IpAddr,
    target: &Target,
    first: &[u8],
    packets: &mut mpsc::Receiver<Queued>,
    fragments: &mut Vec<Queued>,
    limit: Duration,
) -> Result<Target, (&'static str, Option<dns::verification::Failure>)> {
    let deadline = Instant::now() + limit.min(RECOVERY_LIMIT);
    let name = match timeout(
        FRAGMENT_WAIT.min(limit),
        initial_name(first, packets, fragments),
    )
    .await
    {
        Ok(Some(name)) => name,
        Ok(None) => {
            UDP_COUNTS.unavailable.inc();
            return Err(("unavailable", None));
        }
        Err(_) => {
            UDP_COUNTS.timeout.inc();
            return Err(("timeout", None));
        }
    };
    match domain_recovery::verify(snapshot, peer, target, &name, deadline, true).await {
        Ok(verified) => Ok(verified),
        Err(error) => {
            let failure = match &error {
                VerificationError::LookupFailed(detail) => Some(*detail),
                _ => None,
            };
            let (counter, label) = match error {
                VerificationError::Unavailable => (&UDP_COUNTS.unavailable, "unavailable"),
                VerificationError::LookupFailed(_) if Instant::now() >= deadline => {
                    (&UDP_COUNTS.timeout, "timeout")
                }
                VerificationError::LookupFailed(_) => (&UDP_COUNTS.lookup_failed, "lookup-failed"),
                VerificationError::Mismatch => (&UDP_COUNTS.mismatch, "mismatch"),
                VerificationError::AttributionChanged => {
                    (&UDP_COUNTS.attribution_changed, "attribution-changed")
                }
            };
            counter.inc();
            Err((label, failure))
        }
    }
}

// Called only for a selected UDP-capable proxy. A fragmented ClientHello may
// already have been queued during policy resolution. Preserve every datagram
// even when inspection fails or the bounded wait expires.
async fn http3_identity(
    first: &[u8],
    packets: &mut mpsc::Receiver<Queued>,
    fragments: &mut Vec<Queued>,
    recovered: Option<&Arc<initial::Identity>>,
) -> Option<Arc<initial::Identity>> {
    let id = match recovered {
        Some(id) => id.clone(),
        None => Arc::new(initial::Identity::parse(first)?),
    };
    let mut hello = initial::Initial::default();
    let mut result = hello.inspect(first);
    let mut index = 0;
    while result == Inspection::NeedMore && index + 1 < MAX_INITIALS {
        if index == fragments.len() {
            fragments.push(packets.recv().await?);
        }
        let data = &fragments[index].bytes;
        if !quic_initial(443, data) || !id.matches(data) {
            return None;
        }
        result = hello.inspect(data);
        index += 1;
    }
    hello.http3().then_some(id)
}

struct NewFlow {
    snapshot: Arc<Snapshot>,
    peers: Endpoints,
    target: Target,
    policy_target: Target,
    path: Arc<OnceLock<PolicyPath>>,
    generation: u64,
    approved: watch::Receiver<u64>,
    changes: watch::Receiver<u64>,
    errors: Arc<Mutex<ErrorRate>>,
    initial_budget: Duration,
}

impl NewFlow {
    async fn open(
        mut self,
        runtime: &Runtime,
        mut first: Queued,
        mut packets: mpsc::Receiver<Queued>,
        plan: RoutePlan,
    ) {
        let origin = crate::profile::ProcessOrigin::transparent(self.peers.client.ip());
        let dns_policy = self.snapshot.dns();
        let mut fragments = Vec::new();
        let mut identity = None;
        let mut recovery = "not-attempted";
        let (route, policy, chain, target, reject_reason) = match plan {
            RoutePlan::Ready(route, policy, chain, reason) => {
                (route, policy, chain, self.target, reason)
            }
            RoutePlan::Recover(slot, recovery_slot, connection) => {
                let result = tokio::select! {
                    biased;
                    _ = self.changes.wait_for(|epoch| *epoch != self.generation) => return,
                    _ = self.approved.changed() => return,
                    result = recover(
                        &self.snapshot, self.peers.client.ip(), &self.target, &first.bytes,
                        &mut packets, &mut fragments, runtime.budget.min(self.initial_budget),
                    ) => result,
                };
                drop(slot);
                drop(recovery_slot);
                if *self.changes.borrow() != self.generation || self.approved.has_changed().is_err()
                {
                    return;
                }
                if !Arc::ptr_eq(&self.snapshot, &runtime.snapshot()) {
                    return;
                }
                let verified = match result {
                    Ok(name) => name,
                    Err((label, failure)) => {
                        reject(
                            self.peers,
                            &first.bytes,
                            &self.errors,
                            RejectReason::MissingDomain,
                            label,
                            failure,
                        );
                        return;
                    }
                };
                UDP_COUNTS.verified.inc();
                identity = Some(connection);
                recovery = "verified";
                let (route, policy, chain, reason) =
                    self.snapshot.decision(&verified, self.target.ip(), origin);
                self.policy_target = verified;
                let _ = self.path.set(PolicyPath {
                    route: route.clone(),
                    addresses: Vec::new(),
                    private_peer: None,
                    recovered: Some(self.policy_target.clone()),
                });
                // Only policy sees the name. The socket still dials the original IP.
                (route.clone(), policy, chain, self.target, reason)
            }
            RoutePlan::Resolve(slot) => {
                let decision = dns::scope(
                    dns_policy.clone(),
                    dns::policy::with_dial_budget(
                        runtime.budget,
                        self.snapshot.resolve_route(&self.policy_target, origin),
                    ),
                );
                let result = tokio::select! {
                    biased;
                    _ = self.changes.wait_for(|epoch| *epoch != self.generation) => return,
                    resolution = timeout(runtime.budget, decision) => resolution.map_err(io::Error::from).and_then(|r| r),
                };
                drop(slot);
                match result {
                    Ok(r) => {
                        if *self.changes.borrow() != self.generation {
                            return;
                        }
                        let _ = self.path.set(PolicyPath {
                            route: r.route.clone(),
                            addresses: r.addresses,
                            private_peer: None,
                            recovered: None,
                        });
                        (r.route, r.policy, r.chain, r.pinned, r.reason)
                    }
                    Err(e) => {
                        unselected_failure("policy-dns", &e);
                        reject_initial(self.peers, &first.bytes, &self.errors);
                        return;
                    }
                }
            }
        };
        first.lookup_budget.take();
        if matches!(route, Route::Reject) {
            if *self.changes.borrow() == self.generation {
                reject(
                    self.peers,
                    &first.bytes,
                    &self.errors,
                    reject_reason,
                    recovery,
                    None,
                );
            }
            return;
        }
        if identity.is_some() {
            UDP_COUNTS.admitted.inc();
        }
        let event_path = self.snapshot.diagnostic_path(&route, &chain);
        let mut trial = None;
        if matches!(route, Route::Proxy { udp: true, .. })
            && event_path.can_measure_quic()
            && quic_initial(self.peers.destination.port(), &first.bytes)
            && let Snapshot::Managed { profile, .. } = self.snapshot.as_ref()
            && let Ok(Some(id)) = timeout(
                Duration::from_millis(8),
                http3_identity(
                    &first.bytes,
                    &mut packets,
                    &mut fragments,
                    identity.as_ref(),
                ),
            )
            .await
        {
            if *self.changes.borrow() != self.generation || self.approved.has_changed().is_err() {
                return;
            }
            let probe = profile
                .proxy_quic
                .begin(event_path, &self.policy_target, id.attempt());
            // Only the client can retry over TCP. Never send proxy traffic
            // directly, replay early data or count a hint as a policy reject.
            // If the existing ICMP limiter or socket refuses, forward normally.
            if probe.fallback && reject_initial(self.peers, &first.bytes, &self.errors) {
                probe.fell_back();
                return;
            }
            trial = Some(probe);
            identity = Some(id);
        }
        for packet in &mut fragments {
            packet.lookup_budget.take();
        }
        let cache = if crate::timing::udp_cache_enabled() {
            self.snapshot.udp_rejections().cloned()
        } else {
            None
        };
        drop(self.snapshot);
        let tracked = runtime.connections.start(
            "udp",
            self.peers.client,
            self.policy_target.to_string(),
            policy,
            chain,
        );
        let connection_id = tracked.id();
        let session = Session {
            identity,
            trial,
            event_path,
            connection_id,
            peers: self.peers,
            route: route.clone(),
            target,
            policy_target: self.policy_target,
            path: self.path,
            budget: runtime.budget,
            initial_budget: self.initial_budget,
            approved: self.approved,
            changes: self.changes,
            errors: self.errors,
            cache,
        };
        dns::scope(
            dns_policy,
            crate::timing::measure_udp(
                connection_id,
                &route,
                session.run(first, fragments, packets),
            ),
        )
        .await;
    }
}
struct Session {
    identity: Option<Arc<initial::Identity>>,
    trial: Option<proxy_quic::Trial>,
    event_path: crate::path_events::Path,
    connection_id: u64,
    peers: Endpoints,
    route: Route,
    target: Target,
    policy_target: Target,
    path: Arc<OnceLock<PolicyPath>>,
    budget: Duration,
    initial_budget: Duration,
    approved: watch::Receiver<u64>,
    changes: watch::Receiver<u64>,
    errors: Arc<Mutex<ErrorRate>>,
    cache: Option<Arc<udp_route::RejectCache>>,
}
impl Session {
    async fn run(mut self, first: Queued, fragments: Vec<Queued>, packets: mpsc::Receiver<Queued>) {
        let initial = quic_initial(self.peers.destination.port(), &first.bytes);
        // The datagram can be replayed only when it carries a single Initial.
        // A coalesced packet may carry 0-RTT application data.
        let retry_initial = initial && quic_initial_ends_datagram(&first.bytes) == Some(true);
        let quote = initial
            .then(|| self.peers.unreachable_quote(&first.bytes).ok())
            .flatten();
        let (sent, mut first_sent) = oneshot::channel();
        let (answered, mut first_reply) = oneshot::channel();
        let approved = self.path.get().and_then(|path| {
            path.private_peer
                .as_ref()
                .map(std::slice::from_ref)
                .or_else(|| (!path.addresses.is_empty()).then_some(path.addresses.as_slice()))
        });
        let open_budget = if initial {
            self.budget.min(
                self.initial_budget
                    .saturating_mul(3)
                    .max(Duration::from_secs(3)),
            )
        } else {
            self.budget
        };
        let data = transfer(
            self.peers,
            &self.route,
            &self.target,
            &self.policy_target,
            self.cache.as_deref(),
            approved,
            open_budget,
            self.budget,
            packets,
            FirstDatagram {
                packet: first,
                measuring: self.trial.is_some(),
                identity: self.identity.clone(),
                fragments,
                sent,
                answered,
                retry_initial: retry_initial.then_some(self.initial_budget),
            },
        );
        tokio::pin!(data);
        let mut waiting = initial;
        let mut sent = false;
        let mut deadline = Instant::now();
        let failure = loop {
            // Do not poll the transfer (including its queued packets and pending
            // dial) until ingress has checked this exact path after publication.
            let published = *self.changes.borrow_and_update();
            if self
                .approved
                .wait_for(|epoch| *epoch >= published)
                .await
                .is_err()
            {
                crate::timing::finish_connection(
                    "cancelled",
                    self.peers.client.ip(),
                    &self.policy_target,
                );
                return;
            }
            tokio::select! {
                biased;
                changed = self.changes.changed() => {
                    if changed.is_err() { return; }
                },
                approval = self.approved.changed() => {
                    if approval.is_err() {
                        // Ingress removed this flow. Do not drain datagrams
                        // queued under a superseded attribution or policy.
                        crate::timing::finish_connection("cancelled", self.peers.client.ip(), &self.policy_target);
                        return;
                    }
                }
                Ok(()) = &mut first_reply, if waiting => {
                    waiting = false;
                    if let Some(trial) = self.trial.take()
                        && self.identity.as_ref().is_some_and(|id| id.answered())
                    {
                        trial.replied();
                    }
                },
                Ok(when) = &mut first_sent, if waiting && !sent => {
                    // A healthy front may need several RTTs to establish the SOCKS
                    // control and relay paths. Only silence after transmission is loss.
                    deadline = when + self.initial_budget;
                    sent = true;
                }
                result = &mut data => {
                    if let Err(error) = &result {
                        let stage = crate::timing::current();
                        Source::TransparentUdp.failure(stage, error.kind());
                        crate::path_events::udp(stage, error, &self.event_path, Some(self.connection_id));
                    }
                    let status = match &result {
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            crate::log_timeout("udp",self.peers.client.ip(),&self.target);
                            "timeout"
                        }
                        Err(_) => "error",
                        Ok(()) => "closed",
                    };
                    crate::timing::finish_connection(status, self.peers.client.ip(), &self.policy_target);
                    break waiting && result.is_err();
                }
                _ = sleep_until(deadline), if waiting && sent => {
                    if let Some(trial) = self.trial.take() {
                        // transfer() may have received a response in this same
                        // poll, even if writing back to the LAN is still pending.
                        if self.identity.as_ref().is_some_and(|id| id.answered()) {
                            trial.replied();
                            waiting = false;
                            continue;
                        }
                        trial.timed_out();
                    }
                    Source::TransparentUdp.failure("udp-first-reply", io::ErrorKind::TimedOut);
                    crate::path_events::udp("udp-first-reply", &io::ErrorKind::TimedOut.into(), &self.event_path, Some(self.connection_id));
                    crate::log_timeout("udp",self.peers.client.ip(),&self.target);
                    crate::timing::finish_connection("timeout", self.peers.client.ip(), &self.policy_target);
                    break true;
                },
            }
        };
        if failure
            && let Some(quote) = quote
            && self.errors.lock().expect("UDP error limiter").allow()
        {
            let _ = self.peers.unreachable(&quote);
        }
    }
}

async fn transfer(
    peers: Endpoints,
    route: &Route,
    target: &Target,
    policy_target: &Target,
    cache: Option<&udp_route::RejectCache>,
    approved: Option<&[IpAddr]>,
    open_budget: Duration,
    budget: Duration,
    mut packets: mpsc::Receiver<Queued>,
    first_datagram: FirstDatagram,
) -> io::Result<()> {
    let FirstDatagram {
        packet,
        measuring,
        identity,
        fragments,
        sent,
        answered,
        retry_initial,
    } = first_datagram;
    let replies = peers.reply_socket()?;
    let (mut flow, candidates) = timeout(
        open_budget,
        dns::policy::with_dial_budget(
            open_budget,
            udp_route::open(route, target, cache, approved, &packet.bytes),
        ),
    )
    .await??;
    crate::timing::stage("udp-first-reply");
    let sent_at = Instant::now();
    // For measured, fragmented H3 start the reply clock only after the
    // complete client flight has been written. Keep direct timing unchanged.
    let deferred = if measuring && !fragments.is_empty() {
        Some(sent)
    } else {
        let _ = sent.send(sent_at);
        None
    };
    for fragment in fragments {
        timeout(budget, flow.send(&fragment.bytes)).await??;
    }
    if let Some(sent) = deferred {
        let _ = sent.send(Instant::now());
    }
    let mut got_reply = Some(answered);
    if let Some((candidates, window)) = candidates.zip(retry_initial) {
        // Do not poll queued client datagrams until the first QUIC reply selects a peer.
        let (winner, reply) = flow
            .first_direct_reply(candidates, &packet.bytes, sent_at + window)
            .await?;
        flow = winner;
        flow.direct_result(Ok(()));
        if let Some(id) = &identity {
            id.observe_reply(&reply);
        }
        replies.send_to(&reply, peers.client).await?;
        crate::timing::finish_connection("ok", peers.client.ip(), policy_target);
        crate::timing::stage("udp-transfer");
        let _ = got_reply
            .take()
            .expect("direct fallback reply signal")
            .send(());
    }
    drop(packet);
    loop {
        enum Event {
            Client(Option<Queued>),
            Remote(io::Result<Vec<u8>>),
        }
        let Ok(event) = timeout(UDP_IDLE, async {
            tokio::select! {
                packet = packets.recv() => Event::Client(packet),
                remote = flow.recv() => Event::Remote(remote),
            }
        })
        .await
        else {
            return Ok(());
        };
        match event {
            Event::Client(Some(packet)) => timeout(budget, flow.send(&packet.bytes)).await??,
            Event::Client(None) => return Ok(()),
            Event::Remote(reply) => {
                if got_reply.is_some() {
                    flow.direct_result(reply.as_ref().map(|_| ()).map_err(io::Error::kind));
                }
                let reply = reply?;
                if let Some(id) = &identity {
                    id.observe_reply(&reply);
                }
                replies.send_to(&reply, peers.client).await?;
                if let Some(signal) = got_reply.take() {
                    crate::timing::finish_connection("ok", peers.client.ip(), policy_target);
                    crate::timing::stage("udp-transfer");
                    let _ = signal.send(());
                }
            }
        }
    }
}

impl Ingress {
    pub(crate) async fn serve(
        self,
        runtime: Arc<Runtime>,
        map: Option<Arc<dns::FakeIp>>,
        initial_budget: Duration,
        shared_slots: Arc<crate::admission::FlowSlots>,
    ) -> io::Result<()> {
        let mut flows = HashMap::<Endpoints, ActiveFlow>::new();
        let mut workers = JoinSet::new();
        let flow_slots = crate::admission::FlowSlots::new(runtime.flow_capacity.udp_per_listener);
        let mut changes = runtime.generations();
        let slots = Arc::new(Semaphore::new(BUFFER_BYTES));
        let lookups = Arc::new(Semaphore::new(MAX_POLICY_LOOKUPS));
        let lookup_bytes = Arc::new(Semaphore::new(LOOKUP_BUFFER_BYTES));
        let errors = Arc::new(Mutex::new(ErrorRate {
            window: Instant::now(),
            count: 0,
        }));
        let mut seq = 0u64;
        let mut batch = ReceiveBatch::new();
        loop {
            tokio::select! {
                biased;
                changed = changes.changed() => {
                    if changed.is_err() { return Ok(()); }
                    // Unclassified packets may predate a policy revocation.
                    batch.discard_pending(self.stats);
                    let snapshot = runtime.snapshot();
                    flows.retain(|peers, flow| flow.revalidate(&snapshot, *peers));
                }
                Some(done) = workers.join_next(), if !workers.is_empty() => {
                    match done {
                        Ok((peers, id)) => {
                            if flows.get(&peers).is_some_and(|flow| flow.id == id) {
                                flows.remove(&peers);
                            }
                        }
                        Err(error) => {
                            eprintln!("world UDP flow worker failed: {error}");
                            flows.retain(|_, flow| !flow.packets.is_closed());
                        }
                    }
                }
                datagram = batch.next(&self, &slots) => {
                    let (peers, mut packet) = match datagram {
                        Ok(Some(data)) => data,
                        Ok(None) => continue,
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                            self.stats.invalid_datagrams.inc();
                            continue;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                            ) =>
                        {
                            continue;
                        }
                        Err(e) if retry_receive_error(&e) => {
                            self.stats.receive_retries.inc();
                            if errors.lock().expect("UDP error limiter").allow() {
                                eprintln!("world UDP ingress receive retry: {:?}", e.kind());
                            }
                            tokio::time::sleep(RECEIVE_RETRY_DELAY).await;
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    if changes.has_changed().unwrap_or(true) {
                        self.stats.generation_drops.inc();
                        continue;
                    }
                    if let Some(flow) = flows.get(&peers) {
                        if flow.identity_current(&runtime, peers, &packet.bytes) {
                            if flow.path.get().is_none() && !packet.reserve_for_lookup(&lookup_bytes) {
                                self.stats.lookup_budget_drops.inc();
                                continue;
                            }
                            enqueue(&flow.packets, packet, self.stats);
                            continue;
                        }
                        flows.remove(&peers);
                    }
                    let Some(flow_permit) = shared_slots.acquire_udp(&flow_slots, peers.client.ip()) else {continue;};
                    let Ok(target)=super::original_target(peers.destination).inspect_err(|e| unselected_failure("ingress", e)) else {continue;};
                    let target = match dns::restore(map.as_deref(), target) {
                        Ok(target) => target,
                        Err(error) => {
                            unselected_failure("fake-ip", &error);
                            reject_initial(peers, &packet.bytes, &errors);
                            continue;
                        }
                    };
                    let snapshot=runtime.snapshot();
                    let dns_policy=snapshot.dns();
                    let (policy_target, shared_candidates) =
                        match dns::real_candidates(dns_policy.as_deref(), peers.client.ip(), target.clone()) {
                            Ok(dns::RealLookup::Target(resolved)) => (resolved, Vec::new()),
                            Ok(dns::RealLookup::Ambiguous(candidates)) => (target.clone(), candidates),
                            Err(error) => {
                                unselected_failure("policy", &error);
                                reject_initial(peers, &packet.bytes, &errors);
                                continue;
                            }
                        };
                    let Snapshot::Managed { id: profile_id, generation, profile, .. } = snapshot.as_ref() else {
                        continue;
                    };
                    let address = target.ip();
                    let source = crate::profile::ProcessOrigin::transparent(peers.client.ip());
                    let path = Arc::new(OnceLock::new());
                    let desktop = if !shared_candidates.is_empty() {
                        None
                    } else {
                        snapshot.desktop_front(peers.client.ip(), &policy_target, address, true)
                    };
                    let decision = if !shared_candidates.is_empty() {
                        match snapshot.decide_or_resolve_shared(&shared_candidates, address, source) {
                            Some(decision) => Some(decision),
                            None => {
                                let error = io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ambiguous real DNS target",
                                );
                                unselected_failure("policy", &error);
                                reject_initial(peers, &packet.bytes, &errors);
                                continue;
                            }
                        }
                    } else {
                        desktop.or_else(|| snapshot.decide_or_resolve(&policy_target, address, source))
                    };
                    let mut initial = None;
                    let plan = match decision {
                        Some((Route::Reject, _, _, RejectReason::MissingDomain))
                            if shared_candidates.is_empty()
                                && policy_target == target
                                && address.is_some_and(dns::provider_hosts::public_address)
                                && dns_policy.is_some()
                                && quic_initial(peers.destination.port(), &packet.bytes) =>
                        {
                            UDP_COUNTS.attempted.inc();
                            let Some(identity) = initial::Identity::parse(&packet.bytes) else {
                                UDP_COUNTS.unavailable.inc();
                                reject(peers, &packet.bytes, &errors, RejectReason::MissingDomain, "unavailable", None);
                                continue;
                            };
                            let Some((slot, recovery_slot)) = RECOVERIES.try_acquire().ok()
                                .and_then(|limit| lookups.clone().try_acquire_owned().ok().map(|slot| (slot, limit)))
                                .filter(|_| packet.reserve_for_lookup(&lookup_bytes)) else {
                                UDP_COUNTS.busy.inc();
                                reject(peers, &packet.bytes, &errors, RejectReason::MissingDomain, "busy", None);
                                continue;
                            };
                            let connection = Arc::new(identity);
                            initial = Some(connection.clone());
                            RoutePlan::Recover(slot, recovery_slot, connection)
                        }
                        Some((route,policy,chain,reason)) => {
                            let private_peer = if shared_candidates.is_empty() {
                                snapshot.private_direct_peer(route, &target, &policy_target, source)
                            } else {
                                None
                            };
                            let _ = path.set(PolicyPath {route:route.clone(), addresses: Vec::new(), private_peer, recovered: None});
                            RoutePlan::Ready(route.clone(),policy,chain,reason)
                        }
                        None => {
                            let Ok(slot) = lookups.clone().try_acquire_owned() else {
                                self.stats.lookup_busy_drops.inc();
                                reject_initial(peers, &packet.bytes, &errors);
                                continue;
                            };
                            if !packet.reserve_for_lookup(&lookup_bytes) {
                                self.stats.lookup_budget_drops.inc();
                                continue;
                            }
                            RoutePlan::Resolve(slot)
                        }
                    };
                    let (approval, approved) = watch::channel(*generation);
                    seq = seq.wrapping_add(1);
                    let id = seq;
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAPACITY);
                    flows.insert(peers, ActiveFlow {
                        id, initial, packets: tx, approved: approval, profile_id: profile_id.clone(),
                        fingerprint: profile.fingerprint(), policy_target: policy_target.clone(), shared_candidates, address, path: path.clone(),
                    });
                    let new_flow = NewFlow { peers, target, policy_target, path, generation: *generation, snapshot, approved, changes: changes.clone(), errors: errors.clone(), initial_budget };
                    let runtime=runtime.clone();
                    workers.spawn(async move {
                        let _flow_permit = flow_permit;
                        new_flow.open(&runtime,packet,rx,plan).await;
                        (peers,id)
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ready_burst_preserves_datagrams_and_yields_at_the_packet_limit() {
        let stats = UdpIngress::default();
        let pool = Arc::new(Semaphore::new(BUFFER_BYTES));
        let mut batch = ReceiveBatch::new();
        let mut seq = 0;
        batch.drain_ready((Endpoints::sample(1000), 1), &pool, &stats, |buf| {
            seq += 1;
            buf[0] = seq;
            Ok((Endpoints::sample(1000 + u16::from(seq % 2)), 1))
        });
        assert_eq!(batch.pending.len(), BATCH_PACKETS);
        assert_eq!(json!(stats)["batchPeak"], BATCH_PACKETS);
        assert_eq!(pool.available_permits(), BUFFER_BYTES - BATCH_PACKETS * 65);
        for (i, (peer, packet)) in batch.pending.drain(..).enumerate() {
            assert_eq!(peer, Endpoints::sample(1000 + (i % 2) as u16));
            assert_eq!(packet.bytes, [i as u8]);
        }
        assert_eq!(pool.available_permits(), BUFFER_BYTES);
    }

    #[test]
    fn publication_discards_unassigned_packets_and_releases_their_budget() {
        let stats = UdpIngress::default();
        let pool = Arc::new(Semaphore::new(BUFFER_BYTES));
        let mut batch = ReceiveBatch::new();
        let peer = Endpoints::sample(5000);
        batch.drain_ready((peer, 65535), &pool, &stats, |_| Ok((peer, 65535)));
        assert_eq!(batch.pending.len(), BATCH_BYTES.div_ceil(65535));
        let assigned = batch.pending.pop_front().unwrap();
        batch.discard_pending(&stats);
        assert!(batch.pending.is_empty());
        assert_eq!(
            json!(stats)["generationDrops"],
            BATCH_BYTES.div_ceil(65535) - 1
        );
        assert_eq!(pool.available_permits(), BUFFER_BYTES - 65535 - 64);
        drop(assigned);
        assert_eq!(pool.available_permits(), BUFFER_BYTES);
    }

    #[test]
    fn drain_stops_on_would_block_and_preserves_errors_after_good_packets() {
        let stats = UdpIngress::default();
        let pool = Arc::new(Semaphore::new(BUFFER_BYTES));
        let mut batch = ReceiveBatch::new();
        let peer = Endpoints::sample(5000);
        batch.drain_ready((peer, 0), &pool, &stats, |_| {
            Err(io::ErrorKind::WouldBlock.into())
        });
        assert!(batch.pending.pop_front().unwrap().1.bytes.is_empty());
        assert!(batch.error.is_none());
        let limit = pool
            .clone()
            .try_acquire_many_owned((BUFFER_BYTES - 65) as u32)
            .unwrap();
        let mut i = 0;
        batch.drain_ready((peer, 1), &pool, &stats, |_| {
            i += 1;
            if i == 1 {
                Ok((peer, 1))
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        });
        assert_eq!(batch.pending.len(), 1);
        assert_eq!(json!(stats)["budgetDrops"], 1);
        assert_eq!(
            batch.error.take().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        drop(limit);
        drop(batch);
        assert_eq!(pool.available_permits(), BUFFER_BYTES);
    }

    #[test]
    fn saturated_or_closed_flow_does_not_hold_other_flows_or_leak_permits() {
        let stats = UdpIngress::default();
        let pool = Arc::new(Semaphore::new(BUFFER_BYTES));
        let lookups = Arc::new(Semaphore::new(65));
        let make = || Queued::copy_from(&[42], &pool).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let mut first = make();
        assert!(first.reserve_for_lookup(&lookups));
        enqueue(&tx, first, &stats);
        let mut next = make();
        assert!(!next.reserve_for_lookup(&lookups));
        enqueue(&tx, next, &stats);
        assert_eq!(json!(stats)["queueFull"], 1);
        assert_eq!(rx.try_recv().unwrap().bytes, [42]);
        assert_eq!(lookups.available_permits(), 65);
        drop(rx);
        enqueue(&tx, make(), &stats);
        assert_eq!(json!(stats)["queueClosed"], 1);
        assert_eq!(pool.available_permits(), BUFFER_BYTES);
    }

    #[test]
    fn transient_receive_errors_stay_inside_the_udp_listener() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::NetworkDown,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::TimedOut,
            io::ErrorKind::Other,
        ] {
            assert!(retry_receive(kind), "{kind:?} should be retried");
        }
        for code in [
            libc::ENOBUFS,
            libc::ENETRESET,
            libc::EHOSTDOWN,
            libc::EPROTO,
        ] {
            assert!(retry_receive_error(&io::Error::from_raw_os_error(code)));
        }
        assert!(!retry_receive(io::ErrorKind::PermissionDenied));
        assert!(!retry_receive(io::ErrorKind::NotConnected));
    }

    #[test]
    fn retry_rejects_coalesced_and_truncated_quic_initials() {
        let mut packet = vec![0xc0, 0, 0, 0, 1, 0, 0, 0, 0x44, 0xa6];
        packet.resize(1200, 0);
        assert!(quic_initial(443, &packet));
        assert_eq!(quic_initial_ends_datagram(&packet), Some(true));
        packet.push(0xd0);
        assert_eq!(quic_initial_ends_datagram(&packet), Some(false));
        packet.truncate(1199);
        assert_eq!(quic_initial_ends_datagram(&packet), Some(false));
    }
    #[test]
    fn feedback_is_limited_to_full_quic_initials_on_https() {
        let mut data = [0u8; 1200];
        data[0] = 0xcc;
        data[4] = 1;
        assert!(quic_initial(443, &data));
        assert!(!quic_initial(444, &data));
        assert!(!quic_initial(443, &data[..1199]));
        data[0] = 0xe0;
        assert!(!quic_initial(443, &data));
        data[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
        data[0] = 0xd1;
        assert!(quic_initial(443, &data));
        data[0] = 0x41;
        assert!(!quic_initial(443, &data));
    }
}
