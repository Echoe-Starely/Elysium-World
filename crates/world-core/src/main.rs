mod address_race;
mod admission;
mod anytls;
mod capacity;
mod carrier;
#[cfg(world_clients)]
mod clients;
mod config;
mod control;
mod diagnostics;
mod dns;
mod domain_recovery;
mod front_dial;
mod grpc;
mod hello;
mod http_landing;
mod path_events;
mod hy2;
mod obfs;
mod outer;
mod preconnect;
mod private_peer;
mod probe;
mod profile;
mod proxy;
mod quic_session;
mod relay;
mod runtime;
mod snell;
mod socks;
mod ssr;
mod timing;
mod tls;
mod transparent;
mod trojan;
mod tuic;
mod udp_route;
mod vless;
mod wireguard;

// Collect on the worker that served the burst, away from the socket hot
// path. In particular, a mostly idle router may not allocate again soon
// enough for mimalloc's deferred frees to run.
#[cfg(all(target_os = "linux", target_env = "musl"))]
mod allocator {
    use std::cell::Cell;

    #[global_allocator]
    static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

    thread_local! { static CLOSED: Cell<usize> = const { Cell::new(0) }; }

    pub fn closed() {
        CLOSED.set(CLOSED.get().saturating_add(1));
    }

    pub fn idle() {
        if CLOSED.get() >= 128 {
            CLOSED.set(0);
            unsafe extern "C" {
                fn mi_collect(force: bool);
            }
            // SAFETY: linked mimalloc's thread-local collection accepts a
            // C bool and takes no pointers to Rust-owned allocations.
            unsafe { mi_collect(true) };
        }
    }
}

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use config::{Boot, LandingProtocol};
use path_events::Reset;
use profile::Route;
use runtime::Runtime;
use socks::Target;

pub(crate) trait Transport: std::any::Any + AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: std::any::Any + AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
pub(crate) type BoxStream = Box<dyn Transport>;

fn log_timeout(network: &str, source: std::net::IpAddr, target: &Target) {
    let host = match target.ip() {
        Some(ip) => ip.to_string(),
        None => target
            .domain()
            .expect("non-IP target has a hostname")
            .to_owned(),
    };
    let key = format!("timeout|{network}|{source}|{host}|{}", target.port());
    let (count, emit_now) = crate::diagnostics::repeat_event(key);
    if !emit_now {
        return;
    }
    let mut value = serde_json::json!({
        "network": network, "source": source, "port": target.port(), "target": host
    });
    if count > 0 {
        value["repeatCount"] = count.into();
        value["windowMs"] = crate::diagnostics::REPEAT_WINDOW_MS.into();
    }
    eprintln!("world-timeout {value}");
}

struct DialFailure {
    stage: &'static str,
    kind: ErrorKind,
}

impl DialFailure {
    fn at(stage: &'static str, error: io::Error) -> Self {
        Self {
            stage,
            kind: error.kind(),
        }
    }

    fn reply_code(&self) -> u8 {
        match self.kind {
            ErrorKind::PermissionDenied => 0x02,
            ErrorKind::NetworkUnreachable => 0x03,
            ErrorKind::HostUnreachable | ErrorKind::NotFound => 0x04,
            ErrorKind::ConnectionRefused => 0x05,
            _ => 0x01,
        }
    }
}

async fn open_route(route: &Route, target: &Target) -> Result<BoxStream, DialFailure> {
    // Candidate validation does not consume or refill a live client's standby.
    dial(route, target, DirectDial::default(), None, &mut false).await
}

#[derive(Default)]
struct DirectDial {
    approved: Option<Vec<IpAddr>>,
    deadline: Option<tokio::time::Instant>,
}

#[derive(Clone, Copy)]
struct StandbyRequest<'a> {
    pool: &'a preconnect::Standby,
    client: std::net::IpAddr,
    greeting_limit: Duration,
}

async fn dial_until(
    route: &Route,
    target: &Target,
    approved_direct: Option<Vec<IpAddr>>,
    standby: Option<StandbyRequest<'_>>,
    deadline: tokio::time::Instant,
) -> Result<BoxStream, DialFailure> {
    // This flag survives cancellation of an in-progress SOCKS handshake by
    // the request's original deadline. Never replay a claimed transaction.
    let mut suspect_claim = false;
    let direct = DirectDial {
        approved: approved_direct,
        deadline: Some(deadline),
    };
    let attempt = dns::policy::with_dial_budget(
        deadline.saturating_duration_since(tokio::time::Instant::now()),
        dial(route, target, direct, standby, &mut suspect_claim),
    );
    let result = tokio::time::timeout_at(deadline, attempt).await;
    if suspect_claim
        && let Some(request) = standby
        && let Route::Proxy { front, landing: Some(landing), .. } = route
    {
        request.pool.counters.stale.inc();
        request.pool.short_window(front, landing, request.client);
    }
    result.unwrap_or_else(|_| {
        Err(DialFailure {
            stage: timing::current(),
            kind: ErrorKind::TimedOut,
        })
    })
}

async fn dial(
    route: &Route,
    target: &Target,
    direct: DirectDial,
    standby: Option<StandbyRequest<'_>>,
    suspect_claim: &mut bool,
) -> Result<BoxStream, DialFailure> {
    let (front, landing) = match route {
        Route::Proxy { front, landing, .. } => (front, landing),
        Route::Dns => return dns::outbound(false).map_err(|e| DialFailure {stage:"dns",kind:e.kind()}),
        Route::Reject | Route::Rematch { .. } => {
            timing::stage("policy");
            return Err(DialFailure {
                stage: "policy",
                kind: ErrorKind::PermissionDenied,
            });
        }
        Route::Direct | Route::DesktopFront => {
            let candidates = match (route, direct.approved) {
                (Route::Direct, Some(addresses)) => addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port()))
                    .collect(),
                _ => {
                    timing::stage("direct-dns");
                    let purpose = if matches!(route, Route::DesktopFront) {
                        dns::Purpose::Front
                    } else {
                        dns::Purpose::Direct
                    };
                    dns::resolve(purpose, target)
                        .await
                        .map_err(|e| DialFailure::at("direct-dns", e))?
                }
            };
            timing::stage("direct");
            let stream = if matches!(route, Route::Direct) {
                address_race::connect(
                    candidates,
                    address_race::Path::Direct(direct.deadline),
                    TcpStream::connect,
                )
                .await
            } else {
                TcpStream::connect(candidates.as_slice()).await
            };
            return stream
                .map(|s| Box::new(s) as BoxStream)
                .map_err(|e| DialFailure::at("direct", e));
        }
    };
    // The landing handshake is only given the stream returned by the selected front.
    timing::stage("front-open");
    let Some(landing) = landing else {
        return front
            .open(target)
            .await
            .map_err(|err| DialFailure::at("front", err));
    };
    let mut parked = standby.and_then(|request| {
        request
            .pool
            .take(front, landing, request.client)
            .map(|(stream, negotiated)| {
                let method = if negotiated {
                    socks::MethodGreeting::Negotiated
                } else {
                    socks::MethodGreeting::Standby(request.greeting_limit)
                };
                (stream, method)
            })
    });
    if let Some(request) = standby {
        if parked.is_none() {
            request.pool.counters.miss.inc();
        }
        // An acquired socket can fail its greeting or CONNECT. Mark a hit only
        // after the real request successfully builds its tunnel on that socket.
        timing::standby(if parked.is_some() { "claimed" } else { "miss" });
    }
    let credentials = landing
        .credentials
        .as_ref()
        .map(|(u, p)| (u.as_str(), p.as_str()));
    loop {
        let hit = parked.is_some();
        let overlap =
            timing::overlap_enabled() && matches!(landing.protocol, LandingProtocol::Socks5);
        let (mut stream, method) = match (parked.take(), front.as_ref()) {
            (Some(parked), _) => parked,
            (None, config::Front::Hysteria2(hy2)) if overlap => (
                hy2.open_socks(&landing.address, credentials.is_some())
                    .await
                    .map_err(|err| DialFailure::at("front", err))?,
                socks::MethodGreeting::AlreadySent,
            ),
            (None, _) => (
                front
                    .open(&landing.address)
                    .await
                    .map_err(|err| DialFailure::at("front", err))?,
                socks::MethodGreeting::Fresh,
            ),
        };
        match &landing.protocol {
            LandingProtocol::Socks5 => {
                let negotiated = matches!(method, socks::MethodGreeting::Negotiated);
                *suspect_claim = negotiated;
                if let Err(error) =
                    socks::connect_with_greeting(&mut stream, target, credentials, method).await
                {
                    *suspect_claim = negotiated && socks::transport_failure(&error);
                    // A parked socket may have been closed silently. Only a failed method
                    // greeting is safe to retry: no credentials or destination have been sent.
                    if hit && socks::stale_greeting(&error) {
                        if let Some(request) = standby {
                            request.pool.counters.stale.inc();
                            request.pool.counters.miss.inc();
                            request.pool.short_window(front, landing, request.client);
                        }
                        timing::standby("miss");
                        timing::standby_reason("stale");
                        timing::stage("stale-standby-redial");
                        continue;
                    }
                    return Err(DialFailure::at("landing-socks5", error));
                }
                *suspect_claim = false;
            }
            LandingProtocol::Http | LandingProtocol::Https(..) => {
                let tls = match &landing.protocol {
                    LandingProtocol::Https(connector, name) => Some((connector, name.clone())),
                    _ => None,
                };
                stream = http_landing::connect(stream, target, credentials, tls)
                    .await
                    .map_err(|err| DialFailure::at("landing-connect", err))?;
            }
        }
        if let Some(request) = standby {
            if hit {
                request.pool.counters.hit.inc();
                timing::standby("hit");
            }
            request.pool.offer(front, landing, request.client);
        }
        return Ok(stream);
    }
}

#[derive(Clone, Copy)]
enum Ingress {
    Socks,
    Transparent,
}

impl Ingress {
    fn source(self) -> diagnostics::Source {
        match self {
            Self::Socks => diagnostics::Source::Socks,
            Self::Transparent => diagnostics::Source::TransparentTcp,
        }
    }
}

enum TcpRelay {
    Standard(relay::ReadSizes),
    AnyTls,
}

struct TcpObservation<'a> {
    relay: TcpRelay,
    source: diagnostics::Source,
    path: path_events::Path,
    tracked: runtime::ConnectionRegistration<'a>,
    record: Option<timing::DialRecord>,
}

impl TcpObservation<'_> {
    fn failure(&self, kind: ErrorKind, phase: &'static str, reset: Reset) {
        path_events::tcp(self.source, phase, kind, &self.path, Some(self.tracked.id()), reset);
        if let Some(record) = &self.record {
            record.observe_error(kind, phase, reset);
        }
    }
}

async fn serve_client(
    runtime: &Runtime,
    client: (TcpStream, SocketAddr),
    ingress: Ingress,
    fake_ip: Option<&dns::FakeIp>,
) -> io::Result<()> {
    // The largest DNS/handshake future would otherwise remain allocated in
    // every established TCP task for the entire lifetime of the relay.
    let Some((mut client, mut upstream, observation)) =
        Box::pin(prepare_client(runtime, client, ingress, fake_ip)).await?
    else {
        return Ok(());
    };
    let idle = Duration::from_secs(30 * 60);
    match observation.relay {
        TcpRelay::AnyTls => anytls::relay_tcp(client, &mut upstream, idle).await,
        TcpRelay::Standard(sizes) => relay::run(&mut client, &mut upstream, idle, sizes).await,
    }
    .map_err(|failure| {
        observation.failure(failure.error.kind(), "relay", Reset::relay(&observation.path, &failure));
        failure.error
    })
}

async fn prepare_client<'a>(
    runtime: &'a Runtime,
    (mut client, peer): (TcpStream, SocketAddr),
    ingress: Ingress,
    fake_ip: Option<&dns::FakeIp>,
) -> io::Result<Option<(TcpStream, BoxStream, TcpObservation<'a>)>> {
    if !cfg!(target_os = "linux") || matches!(ingress, Ingress::Transparent) {
        client.set_nodelay(true)?;
    }
    let source_kind = ingress.source();
    let target = match ingress {
        Ingress::Socks => timeout(Duration::from_secs(10), socks::request(&mut client))
            .await
            .map_err(io::Error::from)
            .and_then(|reply| reply),
        Ingress::Transparent => transparent::destination(&client),
    }
    .inspect_err(|e| {
        source_kind.failure("ingress", e.kind());
        let reset = match ingress {
            Ingress::Socks => Reset::CLIENT,
            Ingress::Transparent => Reset::UNKNOWN,
        };
        path_events::tcp(source_kind, "ingress", e.kind(), &path_events::Path::from_route(None), None, reset);
    })?;
    let deadline = tokio::time::Instant::now() + runtime.budget;
    let target = match domain_recovery::restore(&client, ingress, fake_ip, target, deadline).await {
        Ok(target) => target,
        Err(error) => {
            source_kind.failure("fake-ip", error.kind());
            if let Ingress::Socks = ingress {
                socks::reply(&mut client, 2).await?;
            }
            return Err(error);
        }
    };
    // Retain the chosen transport for the life of this stream. An old subscription
    // with thousands of other nodes can be released as soon as a change commits.
    let snapshot = runtime.snapshot();
    let dns_policy = snapshot.dns();
    let (mut policy_target, shared_candidates) =
        match dns::real_candidates(dns_policy.as_deref(), peer.ip(), target.clone())
            .inspect_err(|e| source_kind.failure("policy", e.kind()))?
        {
            dns::RealLookup::Target(resolved) => (resolved, Vec::new()),
            dns::RealLookup::Ambiguous(candidates) => (target.clone(), candidates),
        };
    let origin = match ingress {
        Ingress::Transparent => profile::ProcessOrigin::transparent(peer.ip()),
        Ingress::Socks => profile::ProcessOrigin::Unattributed,
    };
    let desktop = if !shared_candidates.is_empty() {
        None
    } else {
        match ingress {
            Ingress::Transparent => {
                match snapshot.desktop_front(peer.ip(), &policy_target, target.ip(), false) {
                    Some(route) => Some(route),
                    None => {
                        let verified = tokio::time::timeout_at(
                            deadline.min(tokio::time::Instant::now() + Duration::from_secs(2)),
                            snapshot.verified_desktop_alias(peer.ip(), &target, &policy_target),
                        )
                        .await
                        .ok()
                        .flatten();
                        if verified.is_some() && !Arc::ptr_eq(&snapshot, &runtime.snapshot()) {
                            return Err(io::Error::new(
                                ErrorKind::Interrupted,
                                "route changed during desktop DNS check",
                            ));
                        }
                        verified
                    }
                }
            }
            Ingress::Socks => None,
        }
    };
    let mut decision = if !shared_candidates.is_empty() {
        match snapshot.decide_or_resolve_shared(&shared_candidates, target.ip(), origin) {
            Some(decision) => Some(decision),
            None => {
                let failure = DialFailure::at(
                    "policy",
                    io::Error::new(ErrorKind::InvalidData, "ambiguous real DNS target"),
                );
                source_kind.failure(failure.stage, failure.kind);
                if let Ingress::Socks = ingress {
                    let _ = socks::reply(&mut client, failure.reply_code()).await;
                }
                return Ok(None);
            }
        }
    } else {
        desktop.or_else(|| snapshot.decide_or_resolve(&policy_target, target.ip(), origin))
    };
    // Never replace an attribution, an explicit decision or a shared-IP conflict.
    // The verified name is for this route lookup only. Keep the original IP for
    // *both* direct and proxied dials, without granting a desktop exception.
    if matches!(ingress, Ingress::Transparent)
        && shared_candidates.is_empty()
        && policy_target.ip().is_some()
        && matches!(decision, Some((Route::Reject, _, _,
            diagnostics::RejectReason::MissingDomain | diagnostics::RejectReason::NoMatchingRule)))
        && let Some(verified) = domain_recovery::verified_name(
            &client, &snapshot, peer.ip(), &target, deadline,
        ).await
    {
        if !Arc::ptr_eq(&snapshot, &runtime.snapshot()) {
            source_kind.failure("policy", ErrorKind::Interrupted);
            return Err(io::Error::new(
                ErrorKind::Interrupted, "route changed during domain recovery",
            ));
        }
        policy_target = verified;
        decision = Some(snapshot.decision(&policy_target, target.ip(), origin));
    }
    let (route, policy, chain, dial_target, approved_direct, reject_reason) = match decision {
        Some((route, policy, chain, reason)) => {
            let approved = snapshot.private_direct_peer(route, &target, &policy_target, origin)
                .map(|ip| vec![ip]);
            (route.clone(), policy, chain, target, approved, reason)
        }
        None => {
            let resolution = dns::policy::with_dial_budget(
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                snapshot.resolve_route(&policy_target, origin),
            );
            let result = tokio::time::timeout_at(deadline, resolution)
                .await
                .map_err(io::Error::from)
                .and_then(|resolution| resolution);
            match result {
                Ok(resolved) if Arc::ptr_eq(&snapshot, &runtime.snapshot()) => {
                    // These exact answers already passed the same-policy check.
                    // Dialing a fresh DNS answer here would bypass that decision.
                    let approved = matches!(resolved.route, Route::Direct)
                        .then_some(resolved.addresses);
                    (resolved.route, resolved.policy, resolved.chain,
                     resolved.pinned, approved, resolved.reason)
                }
                status => {
                    let error = status.err().unwrap_or_else(|| {
                        io::Error::new(ErrorKind::Interrupted, "route changed during DNS lookup")
                    });
                    let stage = if matches!(error.kind(), ErrorKind::PermissionDenied | ErrorKind::Interrupted) {
                        "policy"
                    } else {
                        "policy-dns"
                    };
                    let failure = DialFailure::at(stage, error);
                    source_kind.failure(failure.stage, failure.kind);
                    if let Ingress::Socks = ingress {
                        socks::reply(&mut client, failure.reply_code()).await?;
                    }
                    return Ok(None);
                }
            }
        }
    };
    if matches!(route, Route::Reject) {
        source_kind.policy_reject(reject_reason);
        if let Ingress::Socks = ingress {
            // A client that has already closed cannot receive the denial.
            let _ = socks::reply(&mut client, 0x02).await;
        }
        return Ok(None);
    }
    let health = matches!(snapshot.as_ref(),runtime::Snapshot::Managed{profile,..} if !profile.automatic().is_empty())
        .then(||(Arc::downgrade(&snapshot),chain.clone()));
    let event_path = snapshot.diagnostic_path(&route, &chain);
    let tracked = runtime
        .connections
        .start("tcp", peer, policy_target.to_string(), policy, chain);
    let standby = snapshot.standby();
    drop(snapshot);
    let source = peer.ip();
    let (opened, dial_record) = dns::scope(
        dns_policy,
        timing::measure_connection(tracked.id(), &route, async {
            let mut result = dial_until(
                &route,
                &dial_target,
                approved_direct,
                standby.as_deref().map(|pool| StandbyRequest {
                    pool,
                    client: source,
                    greeting_limit: (runtime.budget / 2).min(Duration::from_secs(2)),
                }),
                deadline,
            )
            .await;
            if let Err(failure) = &mut result {
                failure.stage = timing::current();
            }
            let outcome = match &result {
                Ok(_) => "ok",
                Err(f) if f.kind == ErrorKind::TimedOut => "timeout",
                Err(_) => "error",
            };
            let record = timing::finish_connection(outcome, source, &policy_target);
            (result, record)
        }),
    )
    .await;
    let relay = match &route {
        Route::Proxy {
            front,
            landing: None,
            ..
        } => match front.as_ref() {
            config::Front::Proxy(proxy) => TcpRelay::Standard(
                proxy
                    .upload_limit()
                    .map(relay::ReadSizes::fixed_upload)
                    .unwrap_or_default(),
            ),
            config::Front::Anytls(_) => TcpRelay::AnyTls,
            _ => TcpRelay::Standard(Default::default()),
        },
        _ => TcpRelay::Standard(Default::default()),
    };
    let observation = TcpObservation {
        relay,
        source: source_kind,
        path: event_path,
        tracked,
        record: dial_record,
    };
    let upstream = match opened {
        Ok(stream) => stream,
        Err(failure) => {
            observation.failure(failure.kind, "dial", Reset::dial(&observation.path, failure.stage));
            source_kind.failure(failure.stage, failure.kind);
            if let Some((observed, chain)) = health
                && let Some(snap) = observed.upgrade()
                && let runtime::Snapshot::Managed { profile, .. } = snap.as_ref()
            {
                profile.notify_failure(&chain);
            }
            if failure.kind == ErrorKind::TimedOut {
                log_timeout("tcp", source, &policy_target);
            } else {
                eprintln!("route failed: {} ({:?})", failure.stage, failure.kind);
            }
            if let Ingress::Socks = ingress {
                socks::reply(&mut client, failure.reply_code()).await?;
            }
            return Ok(None);
        }
    };
    if let Ingress::Socks = ingress {
        socks::reply(&mut client, 0).await.inspect_err(|error| {
            observation.failure(error.kind(), "client-reply", Reset::CLIENT);
        })?;
    }
    Ok(Some((client, upstream, observation)))
}

#[cfg(test)]
#[test]
fn tcp_task_memory_budget() {
    fn size<F, A, B, C, D, R>(_: F) -> usize
    where
        F: FnOnce(A, B, C, D) -> R,
    {
        std::mem::size_of::<R>()
    }
    let retained = size(serve_client);
    println!("tcp task bytes {retained} setup bytes {}", size(prepare_client));
    assert!(retained < 4096, "TCP task retains {retained} bytes");
    let setup = size(prepare_client);
    assert!(setup < 24 * 1024, "TCP setup reserves {setup} bytes");
}

// The kernel clamps the listen queue to somaxconn. Active connections
// remain subject to the separate device and source admission limits.
const TCP_BACKLOG: u32 = 4096;

fn bind_socks(address: SocketAddr) -> io::Result<TcpListener> {
    use tokio::net::TcpSocket;
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    // Linux inherits TCP_NODELAY on accept. Transparent listeners use
    // their own socket setup and still set it on the accepted stream.
    #[cfg(target_os = "linux")]
    socket.set_nodelay(true)?;
    socket.bind(address)?;
    socket.listen(TCP_BACKLOG)
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn accepted_socks_inherits_nodelay() {
    let listener = bind_socks("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (accepted, source) = listener.accept().await.unwrap();
    assert!(accepted.nodelay().unwrap());
    assert_eq!(source, client.local_addr().unwrap());
}

fn main() -> io::Result<()> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    runtime.on_thread_park(allocator::idle);
    // Poll I/O regularly during bursts of ready handshake tasks.
    runtime
        .enable_all()
        .event_interval(16)
        .max_io_events_per_tick(64)
        .build()?
        .block_on(run())
}

async fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    if let [verb, rest @ ..] = args.as_slice() {
        if verb == "supports" && matches!(rest, [name] if name == "profile-v1") {
            println!("profile-v1");
            return Ok(());
        }
        if verb == "profile-v1" {
            return elysium_world::profile_input::run(rest);
        }
        if verb == "supports" && matches!(rest, [name] if name == "native-prepare-v1") {
            println!("native-prepare-v1");
            return Ok(());
        }
        if verb == "native-prepare-v1" {
            return elysium_world::native_prepare::run(rest);
        }
    }
    if args.first().is_some_and(|s| s == "ctl") {
        return control::cli(&args[1..]).await;
    }
    if let [verb, path] = args.as_slice()
        && (verb == "check" || verb == "refresh-offline" || verb == "refresh-providers-offline")
    {
        let path = PathBuf::from(path).canonicalize()?;
        let Boot::Managed(settings) = config::load(&path)? else {
            return Err(io::Error::other("managed settings required"));
        };
        if verb == "check" {
            Runtime::check(*settings, path.parent().unwrap()).await?;
            println!("{{\"valid\":true}}");
        } else {
            let result = Runtime::refresh_inactive(*settings, path.parent().unwrap()).await;
            let receipt = if verb == "refresh-providers-offline" {
                runtime::provider_refresh_result(result)?
            } else {
                result?
            };
            println!("{receipt}");
        }
        return Ok(());
    }
    let [path] = args.as_slice() else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "usage: world-core <config.json> | ctl <socket> <operation>",
        ));
    };
    let path = PathBuf::from(path).canonicalize()?;
    let mut listeners = Vec::new();
    let mut controller = None;
    let mut dns_listeners = Vec::new();
    let mut fake_ip = None;
    #[cfg(target_os = "linux")]
    let mut udp_listeners = Vec::new();
    let runtime = match config::load(&path)? {
        Boot::Static(config) => {
            listeners.push((bind_socks(config.listen)?, Ingress::Socks));
            Runtime::fixed(*config)
        }
        Boot::Managed(settings) => {
            controller = Some(control::Control::bind(&settings.control_socket)?);
            listeners.push((bind_socks(settings.listen)?, Ingress::Socks));
            for &address in &settings.transparent_listen {
                listeners.push((transparent::bind(address)?, Ingress::Transparent));
                #[cfg(target_os = "linux")]
                if settings.transparent_udp {
                    udp_listeners.push((
                        transparent::UdpIngress::bind(address)?,
                        Duration::from_millis(settings.quic_initial_timeout_ms.unwrap_or(1000)),
                    ));
                }
            }
            for &address in &settings.dns_listen {
                let lan = settings
                    .dns_ipv6_interface
                    .as_deref()
                    .filter(|_| address.is_ipv6());
                dns_listeners.push(dns::Listener::bind_protected(address, lan).await?);
            }
            if !dns_listeners.is_empty() {
                let state = settings.fake_ip_state.clone().unwrap_or_else(|| {
                    let mut name = settings.control_socket.as_os_str().to_owned();
                    name.push(".fakeip");
                    PathBuf::from(name)
                });
                fake_ip = Some(dns::FakeIp::open_for_migration(
                    &state,
                    settings.reserve_r1224_fakeip_range,
                )?);
            }
            #[cfg(world_clients)]
            if let Some(policy) = &settings.policy_state_file {
                clients::state_path(policy);
            }
            Runtime::managed(*settings, path.parent().unwrap().to_owned()).await?
        }
    };
    #[cfg(target_os = "linux")]
    if let Some((listener, _)) = listeners.first() {
        runtime.flow_capacity.prepare_tcp_table(listener);
    }
    let runtime = Arc::new(runtime);
    let slots = admission::FlowSlots::new(runtime.flow_capacity.tcp);
    #[cfg(world_clients)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut services = tokio::task::JoinSet::new();
    services.spawn(diagnostics::log_policy_rejects());
    if let Some(map) = &fake_ip {
        for listener in dns_listeners {
            services.spawn(listener.serve_managed(map.clone(), Some(runtime.clone())));
        }
    }
    #[cfg(target_os = "linux")]
    let udp_slots = admission::FlowSlots::new(runtime.flow_capacity.udp);
    #[cfg(target_os = "linux")]
    for (listener, budget) in udp_listeners {
        services.spawn(listener.serve(runtime.clone(), fake_ip.clone(), budget, udp_slots.clone()));
    }
    for (listener, ingress) in listeners {
        services.spawn(accept_clients(
            listener,
            ingress,
            runtime.clone(),
            slots.clone(),
            fake_ip.clone(),
        ));
    }
    if let Some(controller) = controller {
        services.spawn(runtime.clone().run_health());
        services.spawn(controller.serve(runtime.clone()));
    }
    #[cfg(world_clients)]
    tokio::select! {
        result = services.join_next() => result.expect("at least one listener")?,
        _ = terminate.recv() => {
            // A FIN from the last user can race SIGTERM. Keep the profile
            // and its tunnel stack alive while previously admitted streams
            // finish both directions. Never block a service restart on a
            // long-lived flow or an unresponsive peer.
            services.shutdown().await;
            let _ = timeout(Duration::from_millis(750), slots.wait_empty()).await;
            Ok(())
        }
    }
    #[cfg(not(world_clients))]
    {
        services.join_next().await.expect("at least one listener")?
    }
}

async fn accept_clients(
    listener: TcpListener,
    ingress: Ingress,
    runtime: Arc<Runtime>,
    slots: Arc<admission::FlowSlots>,
    fake_ip: Option<Arc<dns::FakeIp>>,
) -> io::Result<()> {
    println!("listening {}", listener.local_addr()?);
    let mut accepted = 0;
    loop {
        let (client, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error) => {
                eprintln!("listener accept failed: {:?}", error.kind());
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let Some(slot) = slots.acquire(peer.ip(), ingress.source()) else {
            continue;
        };
        let runtime = Arc::clone(&runtime);
        let fake_ip = fake_ip.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(error) = serve_client(&runtime, (client, peer), ingress, fake_ip.as_deref()).await {
                // Log the category only. Peer-controlled protocol messages may contain private data.
                eprintln!("client stream ended: {:?}", error.kind());
            }
            #[cfg(all(target_os = "linux", target_env = "musl"))]
            allocator::closed();
        });
        // Leave time for existing TLS, SOCKS and reply tasks during a burst.
        accepted += 1;
        if accepted >= 8 {
            accepted = 0;
            tokio::task::yield_now().await;
        }
    }
}
