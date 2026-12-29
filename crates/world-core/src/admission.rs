use crate::diagnostics::Source;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Occupancy {
    total: usize,
    by_source: HashMap<IpAddr, usize>,
}

pub(crate) struct FlowSlots {
    capacity: usize,
    occupancy: Mutex<Occupancy>,
    #[cfg(world_clients)]
    drained: tokio::sync::Notify,
}

pub(crate) struct FlowPermit {
    pool: Arc<FlowSlots>,
    source: IpAddr,
}

impl FlowSlots {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            occupancy: Mutex::default(),
            #[cfg(world_clients)]
            drained: tokio::sync::Notify::new(),
        })
    }

    // Called after all listeners have stopped accepting new connections.
    #[cfg(world_clients)]
    pub(crate) async fn wait_empty(&self) {
        loop {
            let empty = self.drained.notified();
            if self
                .occupancy
                .lock()
                .expect("flow admission lock poisoned")
                .total
                == 0
            {
                return;
            }
            empty.await;
        }
    }

    pub(crate) fn acquire(self: &Arc<Self>, source: IpAddr, ingress: Source) -> Option<FlowPermit> {
        let source = source.to_canonical();
        let mut busy = self.occupancy.lock().expect("flow admission lock poisoned");
        self.allows(&busy, source, ingress)
            .then(|| self.register(&mut busy, source))
    }

    // All listeners lock the process pool first. Check both before changing
    // either count, and emit at most one denial for a rejected UDP flow.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn acquire_udp(
        self: &Arc<Self>,
        listener: &Arc<Self>,
        source: IpAddr,
    ) -> Option<(FlowPermit, FlowPermit)> {
        let source = source.to_canonical();
        let mut total = self.occupancy.lock().expect("flow admission lock poisoned");
        let mut local = listener
            .occupancy
            .lock()
            .expect("flow admission lock poisoned");
        if !self.allows(&total, source, Source::TransparentUdp)
            || !listener.allows(&local, source, Source::TransparentUdp)
        {
            return None;
        }
        Some((
            self.register(&mut total, source),
            listener.register(&mut local, source),
        ))
    }

    fn allows(&self, busy: &Occupancy, source: IpAddr, ingress: Source) -> bool {
        if busy.total >= self.capacity {
            ingress.pool_full();
            return false;
        }
        // During the last eighth of the pool, new work can still arrive from
        // sources holding less than a quarter. Existing flows keep their permits.
        if busy.total >= self.capacity - self.capacity / 8
            && busy.by_source.get(&source).copied().unwrap_or(0) >= self.capacity / 4
        {
            ingress.source_reserve();
            return false;
        }
        true
    }

    fn register(self: &Arc<Self>, busy: &mut Occupancy, source: IpAddr) -> FlowPermit {
        busy.total += 1;
        *busy.by_source.entry(source).or_default() += 1;
        FlowPermit {
            pool: Arc::clone(self),
            source,
        }
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        let mut busy = self
            .pool
            .occupancy
            .lock()
            .expect("flow admission lock poisoned");
        busy.total -= 1;
        #[cfg(world_clients)]
        if busy.total == 0 {
            self.pool.drained.notify_waiters();
        }
        let count = busy
            .by_source
            .get_mut(&self.source)
            .expect("active flow source");
        *count -= 1;
        if *count == 0 {
            busy.by_source.remove(&self.source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(world_clients)]
    #[tokio::test]
    async fn drain_tracks_the_last_permit_and_an_already_empty_pool() {
        let pool = FlowSlots::new(16);
        let addr = IpAddr::from([192, 0, 2, 1]);
        let a = pool.acquire(addr, Source::Socks).unwrap();
        let b = pool.acquire(addr, Source::Socks).unwrap();
        let drain = pool.wait_empty();
        tokio::pin!(drain);
        assert!(futures_util::poll!(&mut drain).is_pending());
        drop(a);
        assert!(futures_util::poll!(&mut drain).is_pending());
        drop(b);
        assert!(futures_util::poll!(&mut drain).is_ready());
        pool.wait_empty().await;
    }

    #[tokio::test]
    async fn two_udp_listeners_share_one_pool_and_cancel_returns_both_permits() {
        let global = FlowSlots::new(16);
        let v4 = FlowSlots::new(8);
        let v6 = FlowSlots::new(32);
        let client = |n| IpAddr::from([192, 0, 2, n]);
        let mut held4: Vec<_> = (1..=7)
            .map(|n| global.acquire_udp(&v4, client(n)).unwrap())
            .collect();
        let extra = global.acquire_udp(&v4, client(7)).unwrap();
        // A full listener rejects without charging the global pool.
        assert!(global.acquire_udp(&v4, client(9)).is_none());
        let mut held6: Vec<_> = (1..=8)
            .map(|n| global.acquire_udp(&v6, client(n)).unwrap())
            .collect();
        assert!(global.acquire_udp(&v6, client(9)).is_none());
        assert_eq!(v6.occupancy.lock().unwrap().total, 8);
        let task = tokio::spawn(async move {
            let _permit = extra;
            std::future::pending::<()>().await;
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        held4.push(global.acquire_udp(&v4, client(9)).unwrap());
        held6.pop();
        assert!(global.acquire_udp(&v6, client(10)).is_some());
        drop((held4, held6));
        for pool in [&global, &v4, &v6] {
            let busy = pool.occupancy.lock().unwrap();
            assert_eq!(busy.total, 0);
            assert!(busy.by_source.is_empty());
        }
    }

    #[test]
    fn udp_source_reserve_applies_at_each_scope() {
        let global = FlowSlots::new(16);
        let a = FlowSlots::new(8);
        let b = FlowSlots::new(32);
        let heavy = IpAddr::from([192, 0, 2, 1]);
        let other = IpAddr::from([192, 0, 2, 2]);
        let mut held: Vec<_> = (0..7)
            .map(|_| global.acquire_udp(&a, heavy).unwrap())
            .collect();
        assert!(global.acquire_udp(&a, heavy).is_none());
        held.extend((0..7).map(|_| global.acquire_udp(&b, heavy).unwrap()));
        assert!(global.acquire_udp(&b, heavy).is_none());
        assert_eq!(global.occupancy.lock().unwrap().total, 14);
        held.push(global.acquire_udp(&a, other).unwrap());
        held.push(global.acquire_udp(&b, other).unwrap());
        assert_eq!(global.occupancy.lock().unwrap().total, 16);
    }

    #[test]
    fn busy_source_leaves_slots_for_new_sources_and_can_resume_after_release() {
        let pool = FlowSlots::new(16);
        let busy = IpAddr::from([192, 0, 2, 1]);
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        let other = IpAddr::from([192, 0, 2, 2]);
        let mut held: Vec<_> = (0..14)
            .map(|_| pool.acquire(busy, Source::Socks).unwrap())
            .collect();
        assert!(pool.acquire(mapped, Source::Socks).is_none());
        let first = pool.acquire(other, Source::Socks).unwrap();
        let second = pool.acquire(other, Source::Socks).unwrap();
        assert!(pool.acquire(other, Source::Socks).is_none());
        held.pop();
        assert!(pool.acquire(busy, Source::Socks).is_none());
        drop((first, second));
        assert!(pool.acquire(busy, Source::Socks).is_some());
        drop(held);
        let counts = pool.occupancy.lock().unwrap();
        assert_eq!(counts.total, 0);
        assert!(counts.by_source.is_empty());
    }

    #[test]
    fn independent_sources_can_use_the_entire_pool_and_separate_pools_are_independent() {
        let pool = FlowSlots::new(16);
        let held: Vec<_> = (0..16)
            .map(|i| {
                pool.acquire(IpAddr::from([192, 0, 2, 1 + i % 4]), Source::TransparentTcp)
                    .unwrap()
            })
            .collect();
        let newcomer = IpAddr::from([192, 0, 2, 8]);
        assert!(pool.acquire(newcomer, Source::TransparentTcp).is_none());
        let other_pool = FlowSlots::new(16);
        assert!(
            other_pool
                .acquire(newcomer, Source::TransparentTcp)
                .is_some()
        );
        drop(held);
        assert!(pool.acquire(newcomer, Source::TransparentTcp).is_some());
    }
}
