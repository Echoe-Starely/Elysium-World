use super::policy::Purpose;
use hickory_proto::{op::Message, rr::RecordType};
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

type Key = (Purpose, String, RecordType);
const CAPACITY: usize = 512;
struct Entry {
    message: Message,
    at: Instant,
    ttl: u32,
}
pub(super) struct Cache {
    data: HashMap<Key, Entry>,
    recent: VecDeque<Key>,
    frequent: VecDeque<Key>,
    recent_ghost: VecDeque<Key>,
    frequent_ghost: VecDeque<Key>,
    target: usize,
    adaptive: bool,
}
fn remove(queue: &mut VecDeque<Key>, key: &Key) -> bool {
    if let Some(i) = queue.iter().position(|v| v == key) {
        queue.remove(i);
        true
    } else {
        false
    }
}
impl Cache {
    pub fn new(adaptive: bool) -> Self {
        Self {
            data: HashMap::new(),
            recent: VecDeque::new(),
            frequent: VecDeque::new(),
            recent_ghost: VecDeque::new(),
            frequent_ghost: VecDeque::new(),
            target: 0,
            adaptive,
        }
    }
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Message> {
        let entry = self.data.get(key)?;
        let age = now
            .saturating_duration_since(entry.at)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        if age >= entry.ttl {
            self.data.remove(key);
            remove(&mut self.recent, key);
            remove(&mut self.frequent, key);
            return None;
        }
        let mut m = entry.message.clone();
        for rows in [
            Message::answers_mut,
            Message::name_servers_mut,
            Message::additionals_mut,
        ] {
            for r in rows(&mut m) {
                r.set_ttl(r.ttl().saturating_sub(age));
            }
        }
        remove(&mut self.recent, key);
        remove(&mut self.frequent, key);
        if self.adaptive {
            self.frequent.push_back(key.clone());
        } else {
            self.recent.push_back(key.clone());
        }
        Some(m)
    }
    fn evict(&mut self, frequent_ghost_hit: bool) {
        let recent = !self.recent.is_empty()
            && (self.recent.len() > self.target
                || (frequent_ghost_hit && self.recent.len() == self.target)
                || self.frequent.is_empty());
        let (live, ghost) = if recent {
            (&mut self.recent, &mut self.recent_ghost)
        } else {
            (&mut self.frequent, &mut self.frequent_ghost)
        };
        if let Some(k) = live.pop_front() {
            self.data.remove(&k);
            if self.adaptive {
                ghost.push_back(k);
            }
        }
    }
    pub fn insert(&mut self, key: Key, message: Message, ttl: u32, now: Instant) {
        if ttl == 0 {
            return;
        }
        if self.data.contains_key(&key) {
            self.data.insert(
                key,
                Entry {
                    message,
                    at: now,
                    ttl,
                },
            );
            return;
        }
        let b1 = self.recent_ghost.len();
        let b2 = self.frequent_ghost.len();
        let recent_hit = remove(&mut self.recent_ghost, &key);
        let freq_hit = remove(&mut self.frequent_ghost, &key);
        if recent_hit {
            self.target = (self.target + (b2 / b1.max(1)).max(1)).min(CAPACITY)
        }
        if freq_hit {
            self.target = self.target.saturating_sub((b1 / b2.max(1)).max(1))
        }
        if self.data.len() == CAPACITY {
            self.evict(freq_hit)
        }
        if recent_hit || freq_hit {
            self.frequent.push_back(key.clone());
        } else {
            self.recent.push_back(key.clone());
        }
        while self.recent.len() + self.recent_ghost.len() > CAPACITY {
            self.recent_ghost.pop_front();
        }
        while self.recent_ghost.len() + self.frequent_ghost.len() > CAPACITY {
            self.frequent_ghost.pop_front();
        }
        self.data.insert(
            key,
            Entry {
                message,
                at: now,
                ttl,
            },
        );
    }
}
