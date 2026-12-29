//! Negotiated Hysteria 2 Brutal controller. Each physical QUIC connection
//! owns its own controller and pacer, including when several IPs race.
use quinn_proto::{
    RttEstimator,
    congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics},
};
use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Rate {
    target: AtomicU64,
    mtu: AtomicU64,
    disable_loss_compensation: bool,
    paced: AtomicU64,
}
impl Rate {
    pub fn new(disable_loss_compensation: bool) -> Self {
        Self {
            disable_loss_compensation,
            ..Self::default()
        }
    }
    pub fn negotiated(&self, up: u64, header: Option<&http::HeaderValue>) {
        let limit = header.and_then(|h| h.to_str().ok()).unwrap_or("0");
        let rate = match (limit, limit.parse::<u64>()) {
            ("auto", _) => 0,
            (_, Ok(cap)) if cap > 0 => cap.min(up),
            _ => up,
        };
        self.paced.store(rate, Ordering::Relaxed);
        self.target.store(rate, Ordering::Release);
    }
    pub fn pacing(&self) -> u64 {
        self.paced.load(Ordering::Relaxed)
    }
    fn target(&self) -> u64 {
        self.target.load(Ordering::Acquire)
    }
}

// Debit each encrypted packet once, where QUIC schedules it. Pure ACKs may
// bypass a blocked data queue, but still count toward the next data budget.
#[derive(Default, Clone)]
struct Pacer {
    last: Option<Instant>,
    credit: u64,
}

impl Pacer {
    fn allowance(&self, now: Instant, bps: u64, mtu: u64) -> u64 {
        // Four 1 ms pacing intervals or ten full datagrams.
        let burst = (bps / 250).max(10 * mtu);
        let Some(last) = self.last else { return burst };
        let elapsed = now.saturating_duration_since(last).as_nanos();
        let refill = elapsed.saturating_mul(u128::from(bps)) / 1_000_000_000;
        self.credit
            .saturating_add(refill.min(u128::from(burst)) as u64)
            .min(burst)
    }
    pub fn deadline(&self, now: Instant, rate: &Rate) -> Option<Instant> {
        let last = self.last?;
        let bps = rate.pacing();
        let mtu = rate.mtu.load(Ordering::Relaxed);
        if bps == 0 || self.allowance(now, bps, mtu) >= mtu {
            return None;
        }
        let ns = ((mtu - self.credit) * 1_000_000_000).div_ceil(bps);
        Some(last + Duration::from_nanos(ns.max(1_000_000)))
    }
    pub fn sent(&mut self, now: Instant, bytes: usize, rate: &Rate) {
        let bps = rate.pacing();
        if bps != 0 {
            let mtu = rate.mtu.load(Ordering::Relaxed);
            self.credit = self.allowance(now, bps, mtu).saturating_sub(bytes as u64);
            self.last = Some(now);
        }
    }
}

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        self.mtu.store(mtu.into(), Ordering::Relaxed);
        Box::new(Brutal {
            #[cfg(debug_assertions)]
            trace: {
                static NEXT: AtomicU64 = AtomicU64::new(1);
                std::env::var_os("WORLD_TEST_BRUTAL_FEEDBACK")
                    .map(|_| NEXT.fetch_add(1, Ordering::Relaxed))
            },
            pacer: Pacer::default(),
            rate: self,
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            start: now,
            mtu,
            samples: [Sample::default(); 5],
            pending: Batch::default(),
            rtt: Duration::ZERO,
            delivery: 1.0,
        })
    }
}
#[derive(Clone, Copy, Default)]
struct Sample {
    second: u64,
    acked: u64,
    lost: u64,
}
#[derive(Clone, Copy, Default)]
struct Batch {
    acked: u64,
    lost: u64,
}
struct Brutal {
    #[cfg(debug_assertions)]
    trace: Option<u64>,
    pacer: Pacer,
    rate: Arc<Rate>,
    bbr: Box<dyn Controller>,
    start: Instant,
    mtu: u16,
    samples: [Sample; 5],
    pending: Batch,
    rtt: Duration,
    delivery: f64,
}
impl Brutal {
    fn debit(&mut self, now: Instant, bytes: u64) {
        self.pacer.sent(now, bytes as usize, &self.rate);
        #[cfg(debug_assertions)]
        self.trace_pacing(now, bytes, None);
    }

    #[cfg(debug_assertions)]
    fn trace_pacing(&self, now: Instant, sent: u64, deadline: Option<Instant>) {
        if let Some(id) = self.trace {
            let elapsed = now.saturating_duration_since(self.start).as_nanos();
            let wait = deadline.map_or(0, |t| t.saturating_duration_since(now).as_nanos());
            eprintln!(
                "brutal-pacing {id} {elapsed} {} {} {} {sent} {wait}",
                self.rate.target(),
                self.rate.pacing(),
                self.mtu
            );
        }
    }

    fn brutal_window(&self) -> u64 {
        if self.rtt.is_zero() {
            return 10_240;
        }
        let bytes =
            (self.rate.target() as f64 * self.rtt.as_secs_f64() * 2.0 / self.delivery) as u64;
        bytes.max(self.mtu.into())
    }
    fn observe(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.start).as_secs();
        let slot = &mut self.samples[second as usize % 5];
        if slot.second != second {
            *slot = Sample {
                second,
                ..Default::default()
            }
        }
        slot.acked += acked;
        slot.lost += lost;
        let (a, l) = self
            .samples
            .iter()
            .filter(|p| second.saturating_sub(p.second) < 5)
            .fold((0, 0), |(a, l), p| (a + p.acked, l + p.lost));
        // Ignore tiny samples. Compensate up to a maximum of 25% overhead.
        let delivery = if self.rate.disable_loss_compensation || a + l < 50 {
            1.0
        } else {
            (a as f64 / (a + l) as f64).max(0.8)
        };
        self.delivery = delivery;
        let paced = (self.rate.target() as f64 / delivery) as u64;
        self.rate.paced.store(paced, Ordering::Relaxed);
        #[cfg(debug_assertions)]
        if let Some(id) = self.trace {
            eprintln!(
                "brutal-feedback {id} {second} {acked} {lost} {a} {l} {} {paced} {} {} {}",
                self.rate.target(),
                self.rtt.as_nanos(),
                self.mtu,
                self.brutal_window()
            );
        }
    }
}
impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.rate.target() == 0 {
            self.bbr.on_sent(now, bytes, last)
        } else {
            self.debit(now, bytes)
        }
    }
    fn adaptive_reordering(&self) -> bool {
        self.rate.target() != 0
    }
    fn custom_pacing(&self) -> bool {
        self.rate.target() != 0
    }
    fn pacing_deadline(&self, now: Instant) -> Option<Instant> {
        let deadline = self.pacer.deadline(now, &self.rate);
        #[cfg(debug_assertions)]
        self.trace_pacing(now, 0, deadline);
        deadline
    }
    fn on_sent_not_ack_eliciting(&mut self, now: Instant, bytes: u64, pn: u64, flight: u64) {
        if self.rate.target() == 0 {
            self.bbr.on_sent_not_ack_eliciting(now, bytes, pn, flight)
        } else {
            self.debit(now, bytes)
        }
    }
    fn on_smoothed_rtt(&mut self, rtt: Duration) {
        self.rtt = rtt;
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        if self.rate.target() == 0 {
            self.bbr.on_ack(now, sent, bytes, limited, rtt)
        } else if bytes > 0 {
            self.pending.acked += 1
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, last: Option<u64>) {
        if self.rate.target() == 0 {
            self.bbr.on_end_acks(now, flight, limited, last)
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.rate.target() == 0 {
            self.bbr.on_congestion_event(now, sent, persistent, lost)
        }
    }
    // The token callback is emitted once per lost packet, independently
    // of the aggregate byte count, ECN notifications and packet size.
    fn on_packet_lost_with_token(&mut self, _: Instant, _: u64, _: u64) {
        if self.rate.target() != 0 {
            self.pending.lost += 1;
        }
    }
    fn on_congestion_event_end(&mut self, now: Instant, _: u64) {
        let batch = std::mem::take(&mut self.pending);
        if batch.acked + batch.lost != 0 && self.rate.target() != 0 {
            self.observe(now, batch.acked, batch.lost);
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.rate.mtu.store(mtu.into(), Ordering::Relaxed);
        self.mtu = mtu;
        self.bbr.on_mtu_update(mtu)
    }
    fn window(&self) -> u64 {
        if self.rate.target() == 0 {
            return self.bbr.window();
        }
        self.brutal_window()
    }
    fn can_send(&self, in_flight: u64, pending: u64, segment: u64) -> bool {
        if self.rate.target() == 0 {
            return self.bbr.can_send(in_flight, pending, segment);
        }
        // Brutal gates on bytes already in flight, before reserving the
        // next datagram. Equality is permitted even after an MTU change.
        let flight = in_flight.saturating_add(pending);
        let allowed = flight <= self.brutal_window();
        #[cfg(debug_assertions)]
        if let Some(id) = self.trace {
            eprintln!(
                "brutal-gate {id} {} {} {} {flight} {allowed}",
                self.rate.target(),
                self.rtt.as_nanos(),
                self.mtu
            );
        }
        allowed
    }
    fn metrics(&self) -> ControllerMetrics {
        if self.rate.target() == 0 {
            return self.bbr.metrics();
        }
        let mut result = ControllerMetrics::default();
        result.congestion_window = self.brutal_window();
        result.pacing_rate = Some(self.rate.pacing().saturating_mul(8));
        result
    }
    fn initial_window(&self) -> u64 {
        if self.rate.target() == 0 {
            self.bbr.initial_window()
        } else {
            10_240
        }
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            #[cfg(debug_assertions)]
            trace: self.trace,
            pacer: self.pacer.clone(),
            rate: self.rate.clone(),
            bbr: self.bbr.clone_box(),
            start: self.start,
            mtu: self.mtu,
            samples: self.samples,
            pending: self.pending,
            rtt: self.rtt,
            delivery: self.delivery,
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
#[test]
fn feedback_respects_peer_cap_sample_threshold_expiry_and_auto() {
    let now = Instant::now();
    let rate = Arc::new(Rate::default());
    let mut ctl = rate
        .clone()
        .build(now, 1200)
        .into_any()
        .downcast::<Brutal>()
        .ok()
        .unwrap();
    ctl.rtt = Duration::from_millis(50);
    rate.negotiated(2_000_000, Some(&"1000000".parse().unwrap()));
    assert_eq!(ctl.brutal_window(), 100_000);
    assert_eq!(ctl.window(), 100_000);
    assert!(ctl.can_send(100_000, 0, 1200));
    assert!(ctl.can_send(99_900, 100, 1460));
    assert!(!ctl.can_send(100_000, 1, 1200));
    assert!(!ctl.can_send(100_001, 0, 1000));
    ctl.observe(now, 39, 10);
    assert_eq!(rate.pacing(), 1_000_000);
    ctl.observe(now, 1, 0);
    assert_eq!(ctl.brutal_window(), 125_000);
    ctl.on_congestion_event(now, now, false, 120_000);
    assert_eq!(rate.pacing(), 1_250_000);
    ctl.observe(now + Duration::from_secs(5), 1, 0);
    assert_eq!(rate.pacing(), 1_000_000);
    rate.negotiated(3_000_000, Some(&"auto".parse().unwrap()));
    assert_eq!(rate.pacing(), 0);
    assert_eq!(ctl.window(), ctl.bbr.window());
    rate.negotiated(0, Some(&"1000".parse().unwrap()));
    assert_eq!(rate.pacing(), 0);
}

#[test]
fn loss_counts_packets_once_per_feedback_batch() {
    for size in [35, 1200] {
        let start = Instant::now();
        let r = Arc::new(Rate::default());
        let mut ctl = r
            .clone()
            .build(start, 1200)
            .into_any()
            .downcast::<Brutal>()
            .ok()
            .unwrap();
        ctl.on_packet_lost_with_token(start, size, 99);
        r.negotiated(960_000, None);
        ctl.pending.acked = 48;
        ctl.on_packet_lost_with_token(start, size, 1);
        ctl.on_congestion_event(start, start, false, 0);
        ctl.on_congestion_event(start, start, false, size * 2);
        ctl.on_congestion_event_end(start, 0);
        assert_eq!(r.pacing(), 960_000);
        ctl.on_packet_lost_with_token(start, size, 2);
        assert_eq!(r.pacing(), 960_000);
        ctl.on_congestion_event_end(start, 0);
        ctl.on_congestion_event_end(start, 0);
        assert_eq!(r.pacing(), 1_000_000);
        assert_eq!((ctl.samples[0].acked, ctl.samples[0].lost), (48, 2));
        ctl.on_packet_lost_with_token(start, size, 3);
        ctl.on_congestion_event_end(start + Duration::from_secs(5), 0);
        assert_eq!(r.pacing(), 960_000);
    }
}

#[test]
fn pacing_uses_full_mtu_budget_bounded_bursts_and_ceil() {
    let now = Instant::now();
    let mut pacer = Pacer::default();
    let rate = Rate::default();
    rate.mtu.store(1200, Ordering::Relaxed);
    rate.negotiated(300_001, None);
    for _ in 0..10 {
        assert!(pacer.deadline(now, &rate).is_none());
        pacer.sent(now, 1200, &rate);
    }
    let wait = Duration::from_nanos(3_999_987);
    assert_eq!(pacer.deadline(now, &rate), Some(now + wait));
    assert!(pacer.deadline(now + wait, &rate).is_none());
    assert_eq!(
        pacer.allowance(now + Duration::from_secs(30), 300_001, 1200),
        12000
    );
    rate.negotiated(10_000_000, None);
    assert_eq!(
        pacer.deadline(now, &rate),
        Some(now + Duration::from_millis(1))
    );
    assert_eq!(
        pacer.allowance(now + Duration::from_secs(1), rate.pacing(), 1450),
        40_000
    );
    rate.negotiated(0, None);
    assert_eq!(pacer.deadline(now, &rate), None);
}

#[test]
fn disabled_compensation_retains_stats_and_tracks_path_mtu() {
    let now = Instant::now();
    let r = Arc::new(Rate::new(true));
    let mut ctl = r
        .clone()
        .build(now, 1200)
        .into_any()
        .downcast::<Brutal>()
        .ok()
        .unwrap();
    r.negotiated(250_000, None);
    assert_eq!(ctl.brutal_window(), 10240);
    ctl.observe(now, 90, 10);
    assert_eq!(ctl.samples[0].lost, 10);
    assert_eq!(r.pacing(), 250_000);
    ctl.rtt = Duration::from_millis(1);
    ctl.on_mtu_update(1390);
    assert_eq!(ctl.brutal_window(), 1390);
    assert_eq!(ctl.window(), 1390);
    assert_eq!(r.mtu.load(Ordering::Relaxed), 1390);
}
