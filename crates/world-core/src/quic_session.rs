//! Session reuse checks shared by the two Quinn clients.
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

pub(super) fn grace(rtt: Duration) -> Duration {
    rtt.saturating_mul(8).max(Duration::from_millis(1500))
}

// A restarted peer can come back between two widely spaced QUIC probes.
// Let a *new* caller wake one spare transport handshake. This runs before
// application authentication, so only the winner can open a target or send data.
pub(super) async fn reconnect<T, F: Future<Output = io::Result<T>>>(
    demand: &Notify,
    grace: Option<Duration>,
    start: impl Fn() -> F,
) -> io::Result<T> {
    let Some(delay) = grace else {
        return start().await;
    };
    let primary = start();
    tokio::pin!(primary);
    tokio::select! {
        biased;
        result = &mut primary => return result,
        _ = async {
            tokio::time::sleep(delay).await;
            demand.notified().await;
        } => {}
    }
    tokio::select! {
        biased;
        result = &mut primary => result,
        Ok(connection) = start() => Ok(connection),
    }
}

struct Sample {
    at: Instant,
    sent: u64,
    received: u64,
}

#[derive(Default)]
pub(super) struct Progress(Mutex<Option<Sample>>);

impl Progress {
    // Check on new work only. An idle connection, a slow target on an
    // acknowledging peer, or a single slow packet must not trigger a redial.
    pub(super) fn stale(&self, sent: u64, received: u64, rtt: Duration) -> bool {
        let mut slot = self.0.lock().expect("QUIC progress lock poisoned");
        let now = Instant::now();
        if let Some(previous) = slot.as_ref()
            && previous.received == received
        {
            if now.duration_since(previous.at) < grace(rtt) {
                return false;
            }
            if sent > previous.sent {
                return true;
            }
        }
        *slot = Some(Sample {
            at: now,
            sent,
            received,
        });
        false
    }
}

// Quinn serializes packet processing within one connection. Keep one warm
// connection for low concurrency and datagrams. Only independent TCP streams
// may use additional connections, never stripes of a single stream.
#[derive(Default)]
pub(super) struct Lane<T> {
    pub state: tokio::sync::Mutex<T>,
    pub demand: Notify,
}

const SPARE_IDLE: Duration = Duration::from_secs(15);
const SPARE_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Default)]
struct Spares<T> {
    lanes: Vec<(Arc<Lane<T>>, Instant)>,
    retry: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Pool<T> {
    pub primary: Arc<Lane<T>>,
    extra: Arc<Mutex<Spares<T>>>,
}

impl<T: Default + Send + 'static> Pool<T> {
    fn reserve(&self, workers: usize) -> Arc<Lane<T>> {
        let mut extra = self.extra.lock().expect("QUIC pool lock poisoned");
        // Exactly one long-lived reference per slot. The stream owns the
        // reservation, so cancellation and failed opens release it as well.
        let busy = Arc::strong_count(&self.primary) - 1;
        let now = Instant::now();
        if busy == 0 || workers == 1 || extra.retry.is_some_and(|until| now < until) {
            return self.primary.clone();
        }
        if extra.lanes.len() + 1 < workers.saturating_mul(2).min(8)
            && extra
                .lanes
                .iter()
                .all(|(lane, _)| Arc::strong_count(lane) > 1)
        {
            if extra.lanes.is_empty() {
                let weak = Arc::downgrade(&self.extra);
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(SPARE_IDLE).await;
                        let Some(pool) = weak.upgrade() else { break };
                        let mut extra = pool.lock().expect("QUIC pool lock poisoned");
                        extra.lanes.retain_mut(|(lane, last)| {
                            if Arc::strong_count(lane) > 1 {
                                *last = Instant::now();
                            }
                            last.elapsed() < SPARE_IDLE
                        });
                        if extra.lanes.is_empty() {
                            break;
                        }
                    }
                });
            }
            extra.lanes.push((Arc::default(), now));
        }
        if let Some((lane, last)) = extra
            .lanes
            .iter_mut()
            .min_by_key(|(lane, _)| Arc::strong_count(lane))
            && Arc::strong_count(lane) - 1 < busy
        {
            *last = now;
            return lane.clone();
        }
        self.primary.clone()
    }

    pub async fn tcp<S, F: Future<Output = io::Result<Arc<S>>>>(
        &self,
        spread: bool,
        primary: Arc<S>,
        session: impl Fn(Arc<Lane<T>>) -> F,
    ) -> (Arc<S>, Arc<Lane<T>>) {
        // The caller checks the primary before expanding. Avoid extra attempts
        // on dead fronts and fall back only before any CONNECT has been sent.
        if spread {
            let lane = self.reserve(tokio::runtime::Handle::current().metrics().num_workers());
            if !Arc::ptr_eq(&lane, &self.primary) {
                if let Ok(Ok(s)) = tokio::time::timeout(SPARE_TIMEOUT, session(lane.clone())).await
                {
                    return (s, lane);
                }
                self.extra.lock().expect("QUIC pool lock poisoned").retry =
                    Some(Instant::now() + SPARE_IDLE);
                return (primary, self.primary.clone());
            }
            return (primary, lane);
        }
        (primary, self.primary.clone())
    }
}

// A retired connection can still have useful streams. Keep its session,
// including the endpoint and control tasks, alive until those streams close.
pub(super) struct Stream<S, R, W> {
    pub _session: Arc<S>,
    pub _lane: Arc<dyn Send + Sync>,
    pub recv: R,
    pub send: W,
}

impl<S, R: AsyncRead + Unpin, W: Unpin> AsyncRead for Stream<S, R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl<S, R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for Stream<S, R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn reservations_are_bounded_balanced_and_retired_only_when_idle() {
        let pool = Pool::<()>::default();
        let first = pool.reserve(4);
        assert!(Arc::ptr_eq(&first, &pool.primary));
        assert!(Arc::ptr_eq(&pool.reserve(1), &first));
        let mut leases = vec![first];
        for _ in 1..16 {
            leases.push(pool.reserve(4));
        }
        assert_eq!(pool.extra.lock().unwrap().lanes.len(), 7);
        for lane in &leases {
            assert_eq!(Arc::strong_count(lane), 3);
        }
        let held = leases.swap_remove(1);
        drop(leases);
        tokio::task::yield_now().await;
        advance(SPARE_IDLE).await;
        tokio::task::yield_now().await;
        {
            let extra = pool.extra.lock().unwrap();
            assert_eq!(extra.lanes.len(), 1);
            assert!(Arc::ptr_eq(&held, &extra.lanes[0].0));
        }
        drop(held);
        advance(SPARE_IDLE).await;
        tokio::task::yield_now().await;
        assert!(pool.extra.lock().unwrap().lanes.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disabled_or_failed_expansion_uses_primary_and_backs_off() {
        let pool = Pool::<()>::default();
        let first = pool.reserve(2);
        let main = Arc::new(7);
        async fn never(_: Arc<Lane<()>>) -> io::Result<Arc<i32>> {
            panic!("unexpected handshake")
        }
        let (_, held) = pool.tcp(false, main.clone(), never).await;
        assert!(Arc::ptr_eq(&first, &held));
        let (s, lane) = pool
            .tcp(true, main.clone(), |_| async {
                Err(io::ErrorKind::ConnectionRefused.into())
            })
            .await;
        assert!(Arc::ptr_eq(&s, &main));
        assert!(Arc::ptr_eq(&first, &lane));
        assert!(pool.extra.lock().unwrap().retry.is_some());
        let (_, next) = pool.tcp(true, main, never).await;
        assert!(Arc::ptr_eq(&first, &next));
    }

    #[tokio::test(start_paused = true)]
    async fn only_fresh_demand_can_start_one_spare_handshake() {
        use std::cell::Cell;
        let attempts = Cell::new(0);
        let demand = Notify::new();
        let first = Notify::new();
        let grace = Duration::from_secs(2);
        let work = reconnect(&demand, Some(grace), || async {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                first.notified().await;
                Ok(1)
            } else {
                Err(io::ErrorKind::TimedOut.into())
            }
        });
        tokio::pin!(work);
        assert!(futures_util::poll!(&mut work).is_pending());
        demand.notify_waiters();
        tokio::time::advance(grace).await;
        assert!(futures_util::poll!(&mut work).is_pending());
        assert_eq!(attempts.get(), 1);
        for _ in 0..10 {
            demand.notify_waiters();
            assert!(futures_util::poll!(&mut work).is_pending());
        }
        assert_eq!(attempts.get(), 2);
        first.notify_one();
        assert_eq!(work.await.unwrap(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_transport_can_win_while_the_primary_is_backing_off() {
        let attempts = std::cell::Cell::new(0);
        let demand = Notify::new();
        let delay = grace(Duration::from_millis(5));
        let work = reconnect(&demand, Some(delay), || async {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                std::future::pending::<()>().await;
            }
            Ok(2)
        });
        tokio::pin!(work);
        assert!(futures_util::poll!(&mut work).is_pending());
        advance(delay).await;
        assert!(futures_util::poll!(&mut work).is_pending());
        demand.notify_waiters();
        assert_eq!(work.await.unwrap(), 2);
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_or_acknowledged_connections_stay_usable() {
        let p = Progress::default();
        let rtt = Duration::from_millis(60);
        assert!(!p.stale(4, 1, rtt));
        advance(Duration::from_secs(45)).await;
        assert!(!p.stale(4, 1, rtt));
        assert!(!p.stale(5, 1, rtt));
        advance(Duration::from_secs(2)).await;
        assert!(!p.stale(8, 2, rtt));
        advance(Duration::from_millis(1499)).await;
        assert!(!p.stale(11, 2, rtt));
        advance(Duration::from_millis(1)).await;
        assert!(p.stale(12, 2, rtt));
        assert!(!p.stale(12, 3, rtt));
    }

    #[tokio::test(start_paused = true)]
    async fn busy_openers_cannot_extend_the_grace_period() {
        let p = Progress::default();
        let rtt = Duration::from_millis(500);
        for sent in 0..40 {
            assert!(!p.stale(sent, 12, rtt));
            advance(Duration::from_millis(100)).await;
        }
        assert!(p.stale(40, 12, rtt));
    }
}
