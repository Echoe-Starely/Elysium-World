//! Connect only to the supplied endpoints. Callers send application data after a winner is chosen.
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::time::{Instant, sleep_until, timeout};

pub(super) const FALLBACK_DELAY: Duration = Duration::from_millis(300);
pub(super) const QUEUED_PEER_LIMIT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub(super) enum Path<'a> {
    Front(&'a AtomicBool),
    Direct(Option<Instant>),
}

impl Path<'_> {
    // Keep a chance for a backup even if DNS consumed most of a client's budget.
    fn wait(self, interval: Duration) -> Duration {
        match self {
            Self::Direct(Some(end)) => {
                interval.min(end.saturating_duration_since(Instant::now()) / 2)
            }
            _ => interval,
        }
    }

    fn start(
        self,
        index: usize,
        total: usize,
        addr: SocketAddr,
        trigger: &'static str,
        overlapping: bool,
    ) {
        match self {
            Self::Front(racing) => {
                if overlapping {
                    racing.store(true, Ordering::Relaxed);
                    crate::timing::stage("front-fallback");
                }
                crate::timing::front_attempt(total, (index > 1).then_some("alternate-address"));
            }
            Self::Direct(_) => crate::timing::direct_attempt(index, total, addr, trigger),
        }
    }

    fn finish<T>(self, index: usize, result: &io::Result<T>) {
        match self {
            Self::Front(_) if index > 1 && result.is_ok() => crate::timing::backup_won(),
            Self::Front(_) => {}
            Self::Direct(_) => crate::timing::direct_result(
                index,
                result.as_ref().map(|_| ()).map_err(io::Error::kind),
            ),
        }
    }
}

// Keep the preferred address first, alternating address families when both are available.
pub(super) fn ordered(peers: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if peers.len() < 2 {
        return peers;
    }
    let first_v4 = peers[0].is_ipv4();
    let (preferred, other): (Vec<_>, Vec<_>) = peers
        .into_iter()
        .partition(|addr| addr.is_ipv4() == first_v4);
    let mut preferred = preferred.into_iter();
    let mut other = other.into_iter();
    let mut ordered = Vec::with_capacity(preferred.len() + other.len());
    while let Some(addr) = preferred.next().or_else(|| other.next()) {
        ordered.push(addr);
        ordered.extend(other.next());
    }
    let mut seen = std::collections::HashSet::new();
    ordered.retain(|addr| seen.insert(*addr));
    ordered
}

pub(super) async fn connect<T, F: Future<Output = io::Result<T>>>(
    peers: Vec<SocketAddr>,
    path: Path<'_>,
    dial: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    let mut peers = ordered(peers).into_iter();
    let first = peers.next().ok_or(io::ErrorKind::NotFound)?;
    let total = 1 + peers.len();
    if total == 1 {
        path.start(1, total, first, "primary", false);
        let result = dial(first).await;
        path.finish(1, &result);
        return result;
    }

    let remaining = AtomicUsize::new(peers.len());
    let attempt = |index, addr, limit: bool, trigger, overlapping| {
        let dial = &dial;
        let remaining = &remaining;
        async move {
            // A previously started peer may win before a queued future is ever polled.
            path.start(index, total, addr, trigger, overlapping);
            let work = dial(addr);
            tokio::pin!(work);
            // Reserve a chance for later peers when both slots stall. The primary
            // and final candidate retain the caller's original overall deadline.
            let result = if limit {
                match timeout(path.wait(QUEUED_PEER_LIMIT), &mut work).await {
                    Ok(result) => result,
                    Err(_) if remaining.load(Ordering::Relaxed) > 0 => {
                        Err(io::ErrorKind::TimedOut.into())
                    }
                    Err(_) => work.await,
                }
            } else {
                work.await
            };
            (index, result)
        }
    };
    let mut pending = FuturesUnordered::new();
    pending.push(attempt(1, first, false, "primary", false));
    let mut next = Instant::now() + path.wait(FALLBACK_DELAY);
    let mut trigger = "staggered";
    loop {
        tokio::select! {
            biased;
            Some((index, result)) = pending.next() => {
                path.finish(index, &result);
                match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) if matches!(path, Path::Front(_))
                        && crate::front_dial::certificate_rejected(&error) => return Err(error),
                    Err(error) if pending.is_empty() && peers.len() == 0 => return Err(error),
                    Err(_) => {
                        next = Instant::now();
                        trigger = "after-error";
                    }
                }
            }
            _ = sleep_until(next), if peers.len() > 0 && pending.len() < 2 => {
                let addr = peers.next().expect("queued address");
                let index = total - peers.len();
                remaining.store(peers.len(), Ordering::Relaxed);
                pending.push(attempt(index, addr, peers.len() > 0, trigger, !pending.is_empty()));
                next = Instant::now() + path.wait(FALLBACK_DELAY);
                trigger = "staggered";
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[tokio::test(start_paused = true)]
    async fn direct_interleaves_families_and_reaches_a_third_peer_with_a_short_budget() {
        let primary: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let healthy: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let ipv6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let candidates = vec![primary, primary, healthy, ipv6];
        let attempts = RefCell::new(Vec::new());
        let started = Instant::now();
        let deadline = started + Duration::from_millis(100);
        let result = tokio::time::timeout_at(
            deadline,
            connect(candidates, Path::Direct(Some(deadline)), |addr| {
                attempts.borrow_mut().push((addr, started.elapsed()));
                async move {
                    if addr != healthy {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(result, healthy);
        let attempts = attempts.into_inner();
        assert_eq!(
            attempts.iter().map(|(addr, _)| *addr).collect::<Vec<_>>(),
            [primary, ipv6, healthy]
        );
        assert!(attempts[0].1 < attempts[1].1 && attempts[1].1 < attempts[2].1);
        assert!(Instant::now() < deadline);
    }
}
