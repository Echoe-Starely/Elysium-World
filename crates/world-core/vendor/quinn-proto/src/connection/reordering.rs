//! Application packet loss history scoped to a single validated path.
//! Matches apernet/quic-go 2895f039137a's spurious-loss feedback. An ACK
//! for an already lost packet is not a second delivery to congestion control.
use crate::{Duration, Instant, TIMER_GRANULARITY};
use std::{collections::BTreeMap, ops::RangeInclusive};

const HISTORY: usize = 64;

pub(super) struct Reordering {
    lost: BTreeMap<u64, Instant>,
    pub(super) by_packet: bool,
    eighths: u32,
    min_packet: u64,
}

impl Default for Reordering {
    fn default() -> Self {
        Self {
            lost: BTreeMap::new(),
            by_packet: true,
            eighths: 1,
            min_packet: 0,
        }
    }
}

impl Reordering {
    pub(super) fn delay(&self, rtt: Duration) -> Duration {
        (rtt.saturating_mul(8 + self.eighths) / 8).max(TIMER_GRANULARITY)
    }

    /// Compare actual packets sent, even if a later skipped number has
    /// already been allocated beyond this ACK. Time loss stays inclusive
    /// after the packet threshold has been disabled by a late ACK.
    pub(super) fn is_lost(
        &self,
        age: Duration,
        delay: Duration,
        packet: u64,
        largest: u64,
        threshold: u64,
        skipped: &[u64],
    ) -> bool {
        if age >= delay {
            return true;
        }
        let distance = largest.saturating_sub(packet);
        if !self.by_packet || distance < threshold {
            return false;
        }
        // quic-go's sentPacketHistory retains the four most recent gaps.
        // Keep ACK validation independent of this loss accounting limit.
        let skipped = &skipped[skipped.len().saturating_sub(4)..];
        if distance >= threshold + skipped.len() as u64 {
            return true;
        }
        let gaps = skipped.partition_point(|&pn| pn < largest)
            - skipped.partition_point(|&pn| pn <= packet);
        distance - gaps as u64 >= threshold
    }

    pub(super) fn lost(&mut self, packet: u64, sent: Instant) {
        self.lost.insert(packet, sent);
        if self.lost.len() > HISTORY {
            self.lost.pop_first();
        }
    }

    pub(super) fn collect(&self, range: RangeInclusive<u64>, late: &mut Vec<u64>) {
        late.extend(self.lost.range(range).map(|(&pn, _)| pn));
    }

    /// Return true when the time threshold moved, including for a frame
    /// containing no fresh ACKs. Ages exclude the bounded peer ACK delay.
    pub(super) fn acknowledged(
        &mut self,
        late: &[u64],
        now: Instant,
        ack_delay: Duration,
        rtt: Duration,
        pto: Duration,
        next_packet: u64,
    ) -> bool {
        let mut max_age = Duration::ZERO;
        for &pn in late {
            if let Some(sent) = self.lost.remove(&pn) {
                self.by_packet = false;
                if pn >= self.min_packet {
                    max_age = max_age.max(
                        now.saturating_duration_since(sent)
                            .saturating_sub(ack_delay),
                    );
                }
            }
        }
        let expiry = pto.saturating_mul(3);
        while self
            .lost
            .first_key_value()
            .is_some_and(|(_, sent)| now.saturating_duration_since(*sent) > expiry)
        {
            self.lost.pop_first();
        }
        let grew = self.eighths < 8 && max_age > self.delay(rtt);
        if grew {
            self.eighths *= 2;
            // A burst of reordered ACKs for the same flight only grows it once.
            self.min_packet = next_packet;
        }
        #[cfg(debug_assertions)]
        if !late.is_empty() && std::env::var_os("WORLD_TEST_BRUTAL_FEEDBACK").is_some() {
            eprintln!(
                "brutal-reorder {} {} {}",
                late.len(),
                self.by_packet,
                self.eighths
            );
        }
        grew
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_ack_across_earlier_gaps_and_exact_deadline() {
        let mut r = Reordering::default();
        let wait = Duration::from_millis(9);
        let sent = Duration::ZERO;
        let gaps = [61, 64, 240];
        assert!(!r.is_lost(sent, wait, 60, 63, 3, &gaps));
        assert!(r.is_lost(sent, wait, 60, 65, 3, &gaps));
        assert!(!r.is_lost(sent, wait, 62, 65, 3, &gaps));
        assert!(r.is_lost(wait, wait, 62, 63, 3, &gaps));
        assert!(r.is_lost(sent, wait, 0, 6, 3, &[1, 2, 3, 4, 9]));
        r.by_packet = false;
        assert!(!r.is_lost(sent, wait, 60, 260, 3, &gaps));
        assert!(r.is_lost(wait, wait, 60, 260, 3, &gaps));
    }

    #[test]
    fn late_acks_disable_distance_and_only_relax_once_per_flight() {
        let mut r = Reordering::default();
        let now = Instant::now();
        let rtt = Duration::from_millis(8);
        assert_eq!(r.delay(rtt), Duration::from_millis(9));
        for n in 1..=3 {
            r.lost(n, now);
        }
        let mut late = Vec::new();
        r.collect(1..=1, &mut late);
        assert!(!r.acknowledged(&late, now + rtt * 2, rtt, rtt, rtt, 4));
        assert!(!r.by_packet);
        assert!(r.acknowledged(&[2], now + rtt * 2, Duration::ZERO, rtt, rtt, 4));
        assert!(!r.acknowledged(&[3], now + rtt * 2, Duration::ZERO, rtt, rtt, 4));
        assert_eq!(r.delay(rtt), Duration::from_millis(10));
        for n in 4..=10 {
            r.lost(n, now);
            r.acknowledged(&[n], now + rtt * 3, Duration::ZERO, rtt, rtt, n + 1);
        }
        assert_eq!(r.delay(rtt), rtt * 2);
        assert_eq!(r.delay(Duration::ZERO), TIMER_GRANULARITY);
    }

    #[test]
    fn no_history_leak_or_ack_range_expansion() {
        let mut r = Reordering::default();
        let now = Instant::now();
        for n in 0..500 {
            r.lost(n, now);
        }
        let mut late = Vec::new();
        r.collect(0..=u64::MAX, &mut late);
        assert_eq!(late.len(), HISTORY);
        assert_eq!(late[0], 500 - HISTORY as u64);
        let pto = Duration::from_millis(10);
        r.acknowledged(&[], now + pto * 4, Duration::ZERO, pto, pto, 501);
        assert!(r.lost.is_empty());
        assert!(r.by_packet);
    }
}
