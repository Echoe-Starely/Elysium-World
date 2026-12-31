//! Passive HTTP/3 reachability for one published profile. No DNS requests,
//! active probes or persistent history. A new profile owns a fresh detector.
use crate::{path_events::Path, socks::Target};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(60);
const COOLDOWN: Duration = Duration::from_secs(30);
const PATH_LIMIT: usize = 128;
const TARGET_LIMIT: usize = 32;
const DISTINCT_TARGETS: usize = 3;

#[derive(Default)]
pub(crate) struct Detector {
    key: RandomState,
    paths: Mutex<HashMap<Path, Health>>,
}

pub(super) struct Trial {
    detector: Arc<Detector>,
    path: Path,
    target: u64,
    attempt: u64,
    started: Instant,
    pub(super) fallback: bool,
}

struct Miss {
    target: u64,
    attempt: u64,
    at: Instant,
    blocked: bool,
}

#[derive(Default)]
struct Health {
    touched: Option<Instant>,
    last_reply: Option<Instant>,
    successes: Vec<(u64, Instant)>,
    cooldown: Option<Instant>,
    misses: Vec<Miss>,
    replies: u64,
    timeouts: u64,
    fast_fallbacks: u64,
}

impl Health {
    fn expire(&mut self, now: Instant) {
        self.successes
            .retain(|(_, at)| now.duration_since(*at) < WINDOW);
        self.misses
            .retain(|m| now.duration_since(m.at) < if m.blocked { COOLDOWN } else { WINDOW });
        if self.cooldown.is_some_and(|until| now >= until) {
            self.cooldown = None;
        }
    }

    fn blocked(&self, target: u64) -> bool {
        self.cooldown.is_some() || self.misses.iter().any(|m| m.target == target && m.blocked)
    }

    fn timeout(&mut self, trial: &Trial, now: Instant) {
        self.timeouts += 1;
        // Late completions, retransmissions and in-flight siblings must not
        // prolong a cooldown or overturn a newer success.
        if self.blocked(trial.target)
            || self
                .successes
                .iter()
                .any(|&(target, at)| target == trial.target && at >= trial.started)
            || self.misses.iter().any(|m| m.attempt == trial.attempt)
        {
            return;
        }
        if let Some(m) = self.misses.iter_mut().find(|m| m.target == trial.target) {
            m.blocked = true;
            m.at = now;
            return;
        }
        if self.misses.len() == TARGET_LIMIT {
            self.misses.remove(0);
        }
        self.misses.push(Miss {
            target: trial.target,
            attempt: trial.attempt,
            at: now,
            blocked: false,
        });
        // A recent working destination is evidence against a path-wide
        // outage. Still let individual failing destinations fall back.
        if self.misses.len() >= DISTINCT_TARGETS
            && self
                .last_reply
                .is_none_or(|t| now.duration_since(t) >= WINDOW)
        {
            self.cooldown = Some(now + COOLDOWN);
            self.misses.clear();
        }
    }
}

impl Detector {
    pub(super) fn begin(self: &Arc<Self>, path: Path, target: &Target, dcid: &[u8]) -> Trial {
        let started = Instant::now();
        // Hash the policy target, never an unverified SNI. No hosts, client
        // addresses or connection IDs are included in the diagnostic output.
        let target = self.key.hash_one((target.domain(), target.ip()));
        let attempt = self.key.hash_one(dcid);
        let mut paths = self.paths.lock().expect("QUIC health");
        if paths.len() >= PATH_LIMIT
            && !paths.contains_key(&path)
            && let Some(oldest) = paths
                .iter()
                .min_by_key(|(_, h)| h.touched)
                .map(|(key, _)| *key)
        {
            paths.remove(&oldest);
        }
        let health = paths.entry(path).or_default();
        health.expire(started);
        health.touched = Some(started);
        Trial {
            detector: self.clone(),
            path,
            target,
            attempt,
            started,
            fallback: health.blocked(target),
        }
    }

    pub(crate) fn status(&self) -> Value {
        let now = Instant::now();
        let mut paths = self.paths.lock().expect("QUIC health");
        let rows: Vec<_> = paths.iter_mut().map(|(path, h)| {
            h.expire(now);
            let blocked = h.misses.iter().filter(|m| m.blocked).count();
            let state = if h.cooldown.is_some() { "cooldown" }
                else if blocked > 0 { "partial" }
                else if !h.misses.is_empty() { "suspect" }
                else if h.last_reply.is_some_and(|at| now.duration_since(at) < WINDOW) { "reachable" }
                else { "unknown" };
            json!({"path":path, "state":state, "replies":h.replies, "timeouts":h.timeouts,
                "fastFallbacks":h.fast_fallbacks, "blockedTargets":blocked,
                "cooldownMs":h.cooldown.map_or(0, |t| t.saturating_duration_since(now).as_millis() as u64)})
        }).collect();
        json!({"paths":rows})
    }
}

impl Trial {
    pub(super) fn replied(&self) {
        let mut paths = self.detector.paths.lock().expect("QUIC health");
        if let Some(h) = paths.get_mut(&self.path) {
            h.replies += 1;
            let now = Instant::now();
            h.last_reply = Some(now);
            h.successes.retain(|&(target, _)| target != self.target);
            if h.successes.len() == TARGET_LIMIT {
                h.successes.remove(0);
            }
            h.successes.push((self.target, now));
            h.cooldown = None;
            h.misses.retain(|m| m.target != self.target);
        }
    }

    pub(super) fn timed_out(&self) {
        let mut paths = self.detector.paths.lock().expect("QUIC health");
        if let Some(h) = paths.get_mut(&self.path) {
            let now = Instant::now();
            h.expire(now);
            h.timeout(self, now);
        }
    }

    pub(super) fn fell_back(&self) {
        if let Some(h) = self
            .detector
            .paths
            .lock()
            .expect("QUIC health")
            .get_mut(&self.path)
        {
            h.fast_fallbacks += 1;
        }
    }
}

#[cfg(test)]
mod tests;
