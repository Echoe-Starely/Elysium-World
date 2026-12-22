//! A demand-driven spare stream to a fixed landing. The owner is one published profile.
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Waker},
    time::Duration,
};

use tokio::{
    io::ReadBuf,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

use crate::{
    BoxStream,
    config::{Front, Landing, LandingProtocol},
    diagnostics::{self, StandbyCounters},
};

// Preparation never blocks a real dial. Give a slow TCP + TLS handshake
// enough time to produce the spare while preserving the one-worker limit.
const DIAL_LIMIT: Duration = Duration::from_secs(5);
const METHOD_LIMIT: Duration = Duration::from_secs(2);
// A single idle transport can span a short reading pause. A failed offer
// backs off separately, so recovery does not have to wait for the idle lease.
const SOCKS_LIFETIME: Duration = Duration::from_secs(35);
const RENEWED_LIFETIME: Duration = Duration::from_secs(55);
// HTTP CONNECT may send credentials with the first request. Keep its original
// window until a longer lease has been validated without replaying that request.
const SHORT_LIFETIME: Duration = Duration::from_millis(2200);
const FAILURE_COOLDOWN: Duration = Duration::from_millis(2200);
const STALE_BACKOFF: Duration = Duration::from_secs(300);

pub(crate) struct Standby {
    state: Mutex<State>,
    pub(crate) counters: Arc<StandbyCounters>,
}

impl Default for Standby {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            counters: Arc::clone(&diagnostics::STANDBY),
        }
    }
}

#[derive(Default)]
struct State {
    retired: bool,
    slot: Option<Slot>,
    short: Option<ShortWindow>,
}

struct ShortWindow {
    front: Weak<Front>,
    landing: Weak<Landing>,
    client: IpAddr,
    until: Instant,
}

struct Slot {
    front: Arc<Front>,
    landing: Arc<Landing>,
    client: IpAddr,
    ready: Arc<Mutex<Offer>>,
    worker: JoinHandle<()>,
}

impl Slot {
    fn matches(&self, front: &Arc<Front>, landing: &Arc<Landing>, client: IpAddr) -> bool {
        self.client == client
            && Arc::ptr_eq(&self.front, front)
            && Arc::ptr_eq(&self.landing, landing)
    }
}

struct Ready {
    stream: BoxStream,
    method_negotiated: bool,
    owner_until: Instant,
    expires: Instant,
    renewed: bool,
}

struct Offer {
    stream: Option<Ready>,
    unavailable: &'static str,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Standby {
    pub fn available(&self) -> bool {
        let state = self.state.lock().expect("standby lock poisoned");
        state.slot.as_ref().is_some_and(|slot| {
            let ready = slot.ready.lock().expect("ready lock poisoned");
            ready
                .stream
                .as_ref()
                .is_some_and(|spare| Instant::now() < spare.expires)
        })
    }

    /// No dial, write, or wait on a miss. A spare is private to this LAN client
    /// and to the exact transport and landing (including their credentials).
    pub fn take(
        &self,
        front: &Arc<Front>,
        landing: &Arc<Landing>,
        client: IpAddr,
    ) -> Option<(BoxStream, bool)> {
        let mut ready = {
            let mut state = self.state.lock().expect("standby lock poisoned");
            let Some(slot) = state.slot.as_ref() else {
                crate::timing::standby_reason("empty");
                return None;
            };
            if !slot.matches(front, landing, client) {
                crate::timing::standby_reason("other-owner");
                return None;
            }
            let ready = {
                let mut offer = slot.ready.lock().expect("ready lock poisoned");
                let Some(ready) = offer.stream.take() else {
                    crate::timing::standby_reason(offer.unavailable);
                    return None;
                };
                ready
            };
            state.slot.take();
            ready
        };
        if Instant::now() >= ready.expires {
            crate::timing::standby_reason("expired");
            self.counters.expired.inc();
            return None;
        }
        // A parked proxy awaits our next protocol message. Unsolicited data,
        // EOF or an error means this connection cannot be claimed.
        let mut byte = [0];
        let mut buf = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        if Pin::new(&mut *ready.stream)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
        {
            self.counters.claimed.inc();
            if ready.renewed {
                crate::timing::standby_reason("renewed");
            }
            Some((ready.stream, ready.method_negotiated))
        } else {
            crate::timing::standby_reason("stale");
            self.counters.stale.inc();
            self.short_window(front, landing, client);
            None
        }
    }

    /// Some landing servers silently discard unused transports. Limit subsequent
    /// speculation after observing a stale one on this particular protected path.
    pub(crate) fn short_window(&self, front: &Arc<Front>, landing: &Arc<Landing>, client: IpAddr) {
        if !matches!(landing.protocol, LandingProtocol::Socks5) {
            return;
        }
        let mut state = self.state.lock().expect("standby lock poisoned");
        if state.retired {
            return;
        }
        if state
            .slot
            .as_ref()
            .is_some_and(|slot| slot.matches(front, landing, client))
        {
            state.slot.take();
        }
        state.short = Some(ShortWindow {
            front: Arc::downgrade(front),
            landing: Arc::downgrade(landing),
            client,
            until: Instant::now() + STALE_BACKOFF,
        });
    }

    pub fn offer(&self, front: &Arc<Front>, landing: &Arc<Landing>, client: IpAddr) {
        // Both preparations can dial only the original front and landing.
        // Neither receives the landing credentials or final target.
        let dial = || {
            let pinned = Arc::clone(front);
            let endpoint = landing.address.clone();
            crate::dns::scope(
                crate::dns::active(),
                async move { pinned.open(&endpoint).await },
            )
        };
        self.start(front, landing, client, dial(), Some(Box::pin(dial())));
    }

    fn start(
        &self,
        front: &Arc<Front>,
        landing: &Arc<Landing>,
        client: IpAddr,
        dial: impl Future<Output = std::io::Result<BoxStream>> + Send + 'static,
        renewal: Option<Pin<Box<dyn Future<Output = std::io::Result<BoxStream>> + Send>>>,
    ) {
        let mut state = self.state.lock().expect("standby lock poisoned");
        if state.retired {
            return;
        }
        if let Some(slot) = state
            .slot
            .as_ref()
            .filter(|slot| !slot.worker.is_finished())
        {
            if slot.matches(front, landing, client) {
                return;
            }
            let now = Instant::now();
            let mut ready = slot.ready.lock().expect("ready lock poisoned");
            if !ready
                .stream
                .as_ref()
                .is_some_and(|spare| spare.owner_until <= now && now < spare.expires)
            {
                return;
            }
            // Only an already successful real request can offer. Discard the old
            // stream; the next owner's transport is opened through its own front.
            ready.stream.take();
            self.counters.replaced.inc();
        }
        state.slot.take();
        let ready = Arc::new(Mutex::new(Offer {
            stream: None,
            unavailable: "preparing",
        }));
        let result = Arc::downgrade(&ready);
        let counters = self.counters.clone();
        state.short.take_if(|record| record.until <= Instant::now());
        let shortened = state.short.as_ref().is_some_and(|record| {
            record.client == client
                && record.front.as_ptr() == Arc::as_ptr(front)
                && record.landing.as_ptr() == Arc::as_ptr(landing)
        });
        let lifetime = match landing.protocol {
            LandingProtocol::Socks5 if !shortened => SOCKS_LIFETIME,
            _ => SHORT_LIFETIME,
        };
        // On paths with recent stale spares, keep the short raw lease and
        // verify liveness at claim before sending credentials or CONNECT.
        let socks_method = (matches!(landing.protocol, LandingProtocol::Socks5) && !shortened)
            .then_some(landing.credentials.is_some());
        counters.started.inc();
        let worker = tokio::spawn(async move {
            let unused = hold_spare(&result, &counters, dial, socks_method, lifetime, false).await;
            if unused
                && lifetime == SOCKS_LIFETIME
                && let Some(renewal) = renewal
                && let Some(offer) = result.upgrade()
            {
                offer.lock().expect("ready lock poisoned").unavailable = "renewing";
                drop(offer);
                counters.started.inc();
                counters.renewal_started.inc();
                hold_spare(
                    &result,
                    &counters,
                    renewal,
                    socks_method,
                    RENEWED_LIFETIME,
                    true,
                )
                .await;
            }
        });
        state.slot = Some(Slot {
            front: Arc::clone(front),
            landing: Arc::clone(landing),
            client,
            ready,
            worker,
        });
    }

    // Also prevents a late completion on the previous snapshot scheduling more work.
    pub fn retire(&self) {
        let mut state = self.state.lock().expect("standby lock poisoned");
        state.retired = true;
        state.slot.take();
        state.short = None;
    }
}

/// Return true only when an unused, successfully prepared stream aged out.
/// The first stream is dropped before its single replacement is opened.
async fn hold_spare(
    slot: &Weak<Mutex<Offer>>,
    counters: &StandbyCounters,
    dial: impl Future<Output = std::io::Result<BoxStream>>,
    socks_method: Option<bool>,
    lifetime: Duration,
    renewed: bool,
) -> bool {
    let attempt = timeout(DIAL_LIMIT, async {
        let mut stream = dial.await?;
        if let Some(password_method) = socks_method {
            timeout(
                METHOD_LIMIT,
                crate::socks::negotiate_method(&mut stream, password_method, false),
            )
            .await??;
        }
        Ok::<_, std::io::Error>(stream)
    })
    .await;
    let Some(offer) = slot.upgrade() else {
        return false;
    };
    match attempt {
        Ok(Ok(stream)) => {
            let now = Instant::now();
            offer.lock().expect("ready lock poisoned").stream = Some(Ready {
                stream,
                method_negotiated: socks_method.is_some(),
                owner_until: if renewed { now } else { now + SHORT_LIFETIME },
                expires: now + lifetime,
                renewed,
            });
            counters.ready.inc();
            if socks_method.is_some() {
                counters.method_ready.inc();
            }
            if renewed {
                counters.renewal_ready.inc();
            }
            if crate::timing::enabled() {
                eprintln!("standby-ready");
            }
        }
        failure => {
            let reason = if matches!(failure, Ok(Err(ref error)) if error.kind()!=std::io::ErrorKind::TimedOut)
            {
                counters.prepare_error.inc();
                "prepare-error"
            } else {
                counters.prepare_timeout.inc();
                "prepare-timeout"
            };
            offer.lock().expect("ready lock poisoned").unavailable = reason;
            drop(offer);
            sleep(FAILURE_COOLDOWN).await;
            return false;
        }
    }
    drop(offer);
    sleep(lifetime).await;
    let Some(offer) = slot.upgrade() else {
        return false;
    };
    let mut offer = offer.lock().expect("ready lock poisoned");
    offer.unavailable = "expired";
    let unused = offer.stream.take().is_some();
    if unused {
        counters.expired.inc();
    }
    unused
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{build_front, build_landing};
    use futures_util::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::advance;

    fn isolated_pool() -> Standby {
        Standby {
            state: Mutex::default(),
            counters: Arc::default(),
        }
    }

    fn endpoints() -> (Arc<Front>, Arc<Landing>, IpAddr) {
        let front = build_front(
            "trojan",
            "192.0.2.10:443".into(),
            "front.test".into(),
            "fixture".into(),
            None,
            None,
        )
        .unwrap();
        let landing = build_landing(
            "192.0.2.20".into(),
            1080,
            "socks5",
            Some(("fixture".into(), "fixture".into())),
            None,
            None,
        )
        .unwrap();
        (
            Arc::new(front),
            Arc::new(landing),
            "192.0.2.1".parse().unwrap(),
        )
    }

    async fn prepare(
        pool: &Standby,
        front: &Arc<Front>,
        landing: &Arc<Landing>,
        client: IpAddr,
    ) -> DuplexStream {
        let (spare, mut peer) = duplex(64);
        pool.start(
            front,
            landing,
            client,
            async move { Ok(Box::new(spare) as BoxStream) },
            None,
        );
        tokio::task::yield_now().await;
        if matches!(landing.protocol, LandingProtocol::Socks5) {
            // A shortened lease stays raw; an offer may also have been declined.
            let mut offered = [0; 3];
            if let Some(Ok(_)) = peer.read_exact(&mut offered).now_or_never() {
                assert_eq!(
                    offered,
                    crate::socks::greeting(landing.credentials.is_some())
                );
                peer.write_all(&[5, offered[2]]).await.unwrap();
                tokio::task::yield_now().await;
            }
        }
        peer
    }

    async fn accept_password_method(peer: &mut DuplexStream) {
        let mut greeting = [0; 3];
        peer.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        peer.write_all(&[5, 2]).await.unwrap();
        tokio::task::yield_now().await;
    }

    #[tokio::test(start_paused = true)]
    async fn unfinished_or_rejected_method_cannot_be_claimed_or_send_secrets() {
        for reply in [None, Some([5, 0]), Some([4, 2])] {
            let pool = isolated_pool();
            let (front, landing, client) = endpoints();
            let (spare, mut peer) = duplex(64);
            pool.start(
                &front,
                &landing,
                client,
                async move { Ok(Box::new(spare) as BoxStream) },
                None,
            );
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            assert!(!pool.available());
            assert!(pool.take(&front, &landing, client).is_none());
            match reply {
                Some(reply) => peer.write_all(&reply).await.unwrap(),
                None => advance(METHOD_LIMIT).await,
            }
            let mut extra = Vec::new();
            peer.read_to_end(&mut extra).await.unwrap();
            assert!(extra.is_empty());
            assert!(pool.take(&front, &landing, client).is_none());
            let counts = serde_json::json!(&*pool.counters);
            assert_eq!(counts["prepareTimeout"], u64::from(reply.is_none()));
            assert_eq!(counts["prepareError"], u64::from(reply.is_some()));
            assert_eq!(counts["ready"], 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_auth_standby_waits_for_claim_before_connect() {
        let pool = isolated_pool();
        let (front, _, client) = endpoints();
        let landing =
            Arc::new(build_landing("192.0.2.20".into(), 1080, "socks5", None, None, None).unwrap());
        let mut peer = prepare(&pool, &front, &landing, client).await;
        assert!(pool.available());
        assert!(peer.read_u8().now_or_never().is_none());
        let (mut stream, negotiated) = pool.take(&front, &landing, client).unwrap();
        assert!(negotiated);
        let target = "192.0.2.99:443".parse().unwrap();
        let (response, ()) = tokio::join!(
            crate::socks::connect_with_greeting(
                &mut stream,
                &target,
                None,
                crate::socks::MethodGreeting::Negotiated
            ),
            async {
                let mut req = [0; 10];
                peer.read_exact(&mut req).await.unwrap();
                assert_eq!(req, [5, 1, 0, 1, 192, 0, 2, 99, 1, 187]);
                peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        );
        response.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn parked_method_sends_no_credentials_or_target_and_requires_identical_owner() {
        let pool = Standby::default();
        let (front, landing, client) = endpoints();
        let (other_front, other_landing, _) = endpoints();
        let mut peer = prepare(&pool, &front, &landing, client).await;
        let mut extra = prepare(&pool, &other_front, &other_landing, client).await;
        assert_eq!(extra.read(&mut [0]).await.unwrap(), 0);
        advance(Duration::from_secs(30)).await;
        assert!(pool.take(&other_front, &landing, client).is_none());
        assert!(pool.take(&front, &other_landing, client).is_none());
        assert!(
            pool.take(&front, &landing, "192.0.2.2".parse().unwrap())
                .is_none()
        );
        assert!(
            timeout(Duration::from_millis(1), peer.read_u8())
                .await
                .is_err()
        );
        let (mut claimed, negotiated) = pool.take(&front, &landing, client).unwrap();
        assert!(negotiated);
        assert!(pool.take(&front, &landing, client).is_none());
        claimed.write_all(b"q").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'q');
    }

    #[tokio::test(start_paused = true)]
    async fn slow_spare_can_finish_and_request_explains_miss_after_expiry() {
        let pool = isolated_pool();
        let (front, landing, client) = endpoints();
        let route = crate::profile::Route::Proxy {
            front: front.clone(),
            landing: Some(landing.clone()),
            udp: false,
        };
        let (stream, mut remote) = duplex(32);
        pool.start(
            &front,
            &landing,
            client,
            async move {
                sleep(Duration::from_secs(3)).await;
                Ok(Box::new(stream) as BoxStream)
            },
            None,
        );
        tokio::task::yield_now().await;
        for (id, delay, reason) in [
            (u64::MAX - 1, Duration::from_secs(1), "preparing"),
            (u64::MAX, Duration::from_secs(37), "expired"),
        ] {
            if reason == "expired" {
                advance(Duration::from_secs(2)).await;
                tokio::task::yield_now().await;
                accept_password_method(&mut remote).await;
                assert!(pool.available());
            }
            advance(delay).await;
            tokio::task::yield_now().await;
            crate::timing::measure_connection(id, &route, async {
                assert!(pool.take(&front, &landing, client).is_none());
                crate::timing::standby("miss");
                crate::timing::stage("front-tcp");
                crate::timing::finish("timeout");
            })
            .await;
            let history = crate::timing::recent_dials();
            let record = history
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["connectionId"] == id.to_string())
                .unwrap();
            assert_eq!(record["standby"], "miss");
            assert_eq!(record["standbyReason"], reason);
            assert_eq!(record["lastStage"], "front-tcp");
            assert_eq!(record["result"], "timeout");
        }
        assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(serde_json::json!(&*pool.counters)["expired"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn one_renewal_serves_a_request_after_sixty_idle_seconds_without_preauthentication() {
        let pool = isolated_pool();
        let (front, landing, client) = endpoints();
        let (first, mut old_peer) = duplex(64);
        let (next, mut peer) = duplex(64);
        pool.start(
            &front,
            &landing,
            client,
            async move { Ok(Box::new(first) as BoxStream) },
            Some(Box::pin(async move { Ok(Box::new(next) as BoxStream) })),
        );
        tokio::task::yield_now().await;
        accept_password_method(&mut old_peer).await;
        advance(SOCKS_LIFETIME).await;
        tokio::task::yield_now().await;
        assert_eq!(old_peer.read(&mut [0]).await.unwrap(), 0);
        accept_password_method(&mut peer).await;
        advance(Duration::from_secs(25)).await;
        assert!(pool.available());
        assert!(
            timeout(Duration::from_millis(1), peer.read_u8())
                .await
                .is_err()
        );
        let route = crate::profile::Route::Proxy {
            front,
            landing: Some(landing),
            udp: false,
        };
        let id = u64::MAX - 9;
        let connect = crate::timing::measure_connection(id, &route, async {
            let target = "192.0.2.99:443".parse().unwrap();
            let request = crate::StandbyRequest {
                pool: &pool,
                client,
                greeting_limit: DIAL_LIMIT,
            };
            let tunnel =
                crate::dial_until(&route, &target, None, Some(request), Instant::now() + DIAL_LIMIT)
                    .await
                    .ok()
                    .unwrap();
            crate::timing::finish("ok");
            drop(tunnel);
        });
        let accept = async {
            assert_eq!(peer.read_u8().await.unwrap(), 1);
            for _ in 0..2 {
                let n = peer.read_u8().await.unwrap();
                peer.read_exact(&mut vec![0; n.into()]).await.unwrap();
            }
            peer.write_all(&[1, 0]).await.unwrap();
            let mut request = [0; 10];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 99, 1, 187]);
            pool.retire(); // The just-claimed stream can finish; suppress a new cold offer.
            peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        };
        tokio::join!(connect, accept);
        let counts = serde_json::json!(&*pool.counters);
        assert_eq!(counts["renewalStarted"], 1);
        assert_eq!(counts["renewalReady"], 1);
        assert_eq!(counts["hit"], 1);
        let history = crate::timing::recent_dials();
        let row = history
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["connectionId"] == id.to_string())
            .unwrap();
        assert_eq!(row["standby"], "hit");
        assert_eq!(row["standbyReason"], "renewed");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_renewal_stops_on_retire_failure_stale_backoff_or_second_expiry() {
        for scenario in ["retire", "failure", "stale", "expire"] {
            let pool = isolated_pool();
            let (front, landing, client) = endpoints();
            if scenario == "stale" {
                pool.short_window(&front, &landing, client);
            }
            let (first, mut old_peer) = duplex(64);
            let (next, mut peer) = duplex(64);
            pool.start(
                &front,
                &landing,
                client,
                async move { Ok(Box::new(first) as BoxStream) },
                Some(Box::pin(async move {
                    match scenario {
                        "retire" => std::future::pending::<()>().await,
                        "failure" => return Err(std::io::ErrorKind::ConnectionRefused.into()),
                        _ => {}
                    }
                    Ok(Box::new(next) as BoxStream)
                })),
            );
            tokio::task::yield_now().await;
            if scenario != "stale" {
                accept_password_method(&mut old_peer).await;
            }
            advance(SOCKS_LIFETIME).await;
            tokio::task::yield_now().await;
            assert_eq!(old_peer.read(&mut [0]).await.unwrap(), 0);
            if scenario == "retire" {
                pool.retire();
            }
            if scenario == "expire" {
                accept_password_method(&mut peer).await;
            }
            advance(Duration::from_secs(180)).await;
            tokio::task::yield_now().await;
            assert!(!pool.available());
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            let counts = serde_json::json!(&*pool.counters);
            assert_eq!(counts["renewalStarted"], u64::from(scenario != "stale"));
            assert_eq!(counts["renewalReady"], u64::from(scenario == "expire"));
            assert_eq!(counts["prepareError"], u64::from(scenario == "failure"));
            assert_eq!(counts["hit"], 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_spare_is_reserved_but_another_successful_owner_can_replace_an_aged_one() {
        let pool = isolated_pool();
        let (front, landing, a) = endpoints();
        let (other_front, other_landing, _) = endpoints();
        let b = "192.0.2.88".parse().unwrap();
        let mut original = prepare(&pool, &front, &landing, a).await;
        advance(SHORT_LIFETIME - Duration::from_millis(1)).await;
        let mut declined = prepare(&pool, &front, &landing, b).await;
        assert_eq!(declined.read(&mut [0]).await.unwrap(), 0);
        advance(Duration::from_millis(2)).await;
        let mut same_owner = prepare(&pool, &front, &landing, a).await;
        assert_eq!(same_owner.read(&mut [0]).await.unwrap(), 0);
        let mut replacement = prepare(&pool, &front, &landing, b).await;
        assert_eq!(original.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.take(&front, &landing, a).is_none());
        advance(SHORT_LIFETIME).await;
        let _route = prepare(&pool, &other_front, &other_landing, b).await;
        assert_eq!(replacement.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.take(&front, &landing, b).is_none());
        let counts = serde_json::json!(&*pool.counters);
        assert_eq!(counts["replaced"], 2);
        assert_eq!(counts["ready"], 3);
        assert_eq!(counts["claimed"], 0);
        assert_eq!(counts["hit"], 0);
        assert!(pool.take(&other_front, &other_landing, b).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_backoff_is_bounded_and_scoped_to_the_same_client_and_endpoints() {
        let pool = Standby::default();
        let (front, landing, client) = endpoints();
        let (other_front, other_landing, _) = endpoints();
        pool.short_window(&front, &landing, client);
        let mut shortened = prepare(&pool, &front, &landing, client).await;
        advance(Duration::from_secs(5)).await;
        assert_eq!(shortened.read(&mut [0]).await.unwrap(), 0);
        let other_client = "192.0.2.88".parse().unwrap();
        for (f, l, c) in [
            (&other_front, &landing, client),
            (&front, &other_landing, client),
            (&front, &landing, other_client),
        ] {
            let _peer = prepare(&pool, f, l, c).await;
            advance(Duration::from_secs(5)).await;
            assert!(pool.take(f, l, c).is_some());
        }
        advance(STALE_BACKOFF).await;
        let _peer = prepare(&pool, &front, &landing, client).await;
        advance(Duration::from_secs(30)).await;
        assert!(pool.take(&front, &landing, client).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn http_spare_keeps_the_short_window() {
        let pool = Standby::default();
        let (front, _, client) = endpoints();
        let landing =
            Arc::new(build_landing("192.0.2.20".into(), 8080, "http", None, None, None).unwrap());
        let mut peer = prepare(&pool, &front, &landing, client).await;
        advance(SHORT_LIFETIME + Duration::from_millis(1)).await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.take(&front, &landing, client).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn spare_expires_and_closed_or_talking_peers_are_discarded() {
        let pool = isolated_pool();
        let (front, landing, client) = endpoints();
        let mut peer = prepare(&pool, &front, &landing, client).await;
        advance(SOCKS_LIFETIME + Duration::from_millis(1)).await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.take(&front, &landing, client).is_none());
        drop(prepare(&pool, &front, &landing, client).await);
        assert!(pool.take(&front, &landing, client).is_none());
        let mut peer = prepare(&pool, &front, &landing, client).await;
        peer.write_all(b"!").await.unwrap();
        assert!(pool.take(&front, &landing, client).is_none());
        let counts = serde_json::json!(&*pool.counters);
        assert_eq!(counts["ready"], 3);
        assert_eq!(counts["expired"], 1);
        assert_eq!(counts["stale"], 2);
        assert_eq!(counts["claimed"], 0);
        assert_eq!(counts["hit"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn claimed_spare_only_counts_as_hit_after_successful_landing_connect() {
        use crate::{StandbyRequest, dial_until, profile::Route};
        let (front, landing, client) = endpoints();
        let route = Route::Proxy {
            front: front.clone(),
            landing: Some(landing.clone()),
            udp: false,
        };
        let target = "192.0.2.99:443".parse().unwrap();
        for accepted in [false, true] {
            let pool = isolated_pool();
            let mut server = prepare(&pool, &front, &landing, client).await;
            assert!(pool.available());
            let simulated_landing = async {
                assert_eq!(server.read_u8().await.unwrap(), 1);
                for _ in 0..2 {
                    let length = server.read_u8().await.unwrap();
                    server
                        .read_exact(&mut vec![0; length.into()])
                        .await
                        .unwrap();
                }
                server.write_all(&[1, 0]).await.unwrap();
                let mut request = [0; 10];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 1]);
                let counts = serde_json::json!(&*pool.counters);
                assert!(!pool.available());
                assert_eq!(counts["claimed"], 1);
                assert_eq!(counts["hit"], 0);
                server
                    .write_all(&[5, if accepted { 0 } else { 5 }, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            };
            let request = StandbyRequest {
                pool: &pool,
                client,
                greeting_limit: DIAL_LIMIT,
            };
            let (result, ()) = tokio::join!(
                dial_until(&route, &target, None, Some(request), Instant::now() + DIAL_LIMIT),
                simulated_landing
            );
            pool.retire();
            assert_eq!(result.is_ok(), accepted);
            let counts = serde_json::json!(&*pool.counters);
            assert_eq!(counts["hit"], u64::from(accepted));
            assert_eq!(counts["miss"], 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failure_after_method_does_not_replay_and_only_shortens_the_broken_path() {
        enum Fault {
            Eof,
            Silence,
            AuthReject,
            TargetTtlExpired,
        }
        let (front, landing, client) = endpoints();
        let route = crate::profile::Route::Proxy {
            front: front.clone(),
            landing: Some(landing.clone()),
            udp: false,
        };
        let target = "192.0.2.99:443".parse().unwrap();
        for fault in [
            Fault::Eof,
            Fault::Silence,
            Fault::AuthReject,
            Fault::TargetTtlExpired,
        ] {
            let pool = isolated_pool();
            let mut peer = prepare(&pool, &front, &landing, client).await;
            let transport_failure = matches!(fault, Fault::Eof | Fault::Silence);
            let server = async {
                let mut auth = [0; 17];
                peer.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth, b"\x01\x07fixture\x07fixture");
                match fault {
                    Fault::Eof => peer.shutdown().await.unwrap(),
                    Fault::Silence => (),
                    Fault::AuthReject => peer.write_all(&[1, 1]).await.unwrap(),
                    Fault::TargetTtlExpired => {
                        peer.write_all(&[1, 0]).await.unwrap();
                        let mut connect = [0; 10];
                        peer.read_exact(&mut connect).await.unwrap();
                        assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 99, 1, 187]);
                        // This explicit reply also maps to TimedOut.
                        peer.write_all(&[5, 6, 0, 1, 0, 0, 0, 0, 0, 0])
                            .await
                            .unwrap();
                    }
                }
                let mut extra = Vec::new();
                peer.read_to_end(&mut extra).await.unwrap();
                assert!(extra.is_empty());
            };
            let request = crate::StandbyRequest {
                pool: &pool,
                client,
                greeting_limit: DIAL_LIMIT,
            };
            let deadline = Instant::now() + DIAL_LIMIT;
            let (result, ()) = tokio::join!(
                crate::dial_until(&route, &target, None, Some(request), deadline),
                server
            );
            assert!(result.is_err());
            let counts = serde_json::json!(&*pool.counters);
            assert_eq!(counts["claimed"], 1);
            assert_eq!(counts["hit"], 0);
            assert_eq!(counts["miss"], 0);
            assert_eq!(counts["stale"], u64::from(transport_failure));
            let (other_front, other_landing, _) = endpoints();
            for (f, l, c, negotiated) in [
                (&front, &landing, client, !transport_failure),
                (&front, &landing, "192.0.2.2".parse().unwrap(), true),
                (&front, &other_landing, client, true),
                (&other_front, &landing, client, true),
            ] {
                let _peer = prepare(&pool, f, l, c).await;
                assert_eq!(pool.take(f, l, c).unwrap().1, negotiated);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_greeting_and_empty_pool_each_record_one_cold_attempt() {
        use crate::{StandbyRequest, dial_until, profile::Route};
        let (_, landing, client) = endpoints();
        // The reserved Fake-IP range fails before any cold front socket opens.
        let front = Arc::new(
            build_front(
                "trojan",
                "198.18.0.1:443".into(),
                "front.test".into(),
                "fixture".into(),
                None,
                None,
            )
            .unwrap(),
        );
        let route = Route::Proxy {
            front: front.clone(),
            landing: Some(landing.clone()),
            udp: false,
        };
        let target = "192.0.2.99:443".parse().unwrap();
        let pool = isolated_pool();
        let request = StandbyRequest {
            pool: &pool,
            client,
            greeting_limit: DIAL_LIMIT,
        };
        assert!(
            dial_until(&route, &target, None, Some(request), Instant::now() + DIAL_LIMIT)
                .await
                .is_err()
        );
        pool.short_window(&front, &landing, client);
        let mut peer = prepare(&pool, &front, &landing, client).await;
        let close_after_greeting = async move {
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
        };
        let (result, ()) = tokio::join!(
            dial_until(&route, &target, None, Some(request), Instant::now() + DIAL_LIMIT),
            close_after_greeting
        );
        assert!(result.is_err());
        let counts = serde_json::json!(&*pool.counters);
        assert_eq!(counts["miss"], 2);
        assert_eq!(counts["stale"], 1);
        assert_eq!(counts["claimed"], 1);
        assert_eq!(counts["hit"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn retiring_during_dial_cancels_spare_and_ignores_late_offers() {
        let pool = Standby::default();
        let (front, landing, client) = endpoints();
        let (spare, mut peer) = duplex(64);
        pool.start(
            &front,
            &landing,
            client,
            async move {
                std::future::pending::<()>().await;
                Ok(Box::new(spare) as BoxStream)
            },
            None,
        );
        pool.retire();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let mut late = prepare(&pool, &front, &landing, client).await;
        assert_eq!(late.read(&mut [0]).await.unwrap(), 0);
        assert!(pool.take(&front, &landing, client).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_or_pending_dial_bounds_repeated_offers() {
        let pool = isolated_pool();
        let (front, landing, client) = endpoints();
        let (spare, mut peer) = duplex(64);
        pool.start(
            &front,
            &landing,
            client,
            async move {
                std::future::pending::<()>().await;
                Ok(Box::new(spare) as BoxStream)
            },
            None,
        );
        let mut extra = prepare(&pool, &front, &landing, client).await;
        assert_eq!(extra.read(&mut [0]).await.unwrap(), 0);
        advance(DIAL_LIMIT).await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(serde_json::json!(&*pool.counters)["prepareTimeout"], 1);
        let mut suppressed = prepare(&pool, &front, &landing, client).await;
        assert_eq!(suppressed.read(&mut [0]).await.unwrap(), 0);
        advance(FAILURE_COOLDOWN + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        let _fresh = prepare(&pool, &front, &landing, client).await;
        assert!(pool.take(&front, &landing, client).is_some());
        pool.start(
            &front,
            &landing,
            client,
            async { Err(std::io::ErrorKind::ConnectionRefused.into()) },
            None,
        );
        tokio::task::yield_now().await;
        let counts = serde_json::json!(&*pool.counters);
        assert_eq!(counts["prepareError"], 1);
        assert_eq!(counts["prepareTimeout"], 1);
        assert_eq!(counts["expired"], 0);
    }
}
