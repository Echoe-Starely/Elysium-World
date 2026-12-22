use super::{Profile, invalid};
use crate::probe::Check;
use futures_util::{StreamExt, stream};
use serde_json::Value;
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, timeout};

pub(crate) struct Automatic {
    fallback: bool,
    check: Check,
    interval: Duration,
    timeout: Duration,
    tolerance: u64,
    lazy: bool,
    pub(super) disable_udp: bool,
    touched: AtomicBool,
    failed: AtomicBool,
    checked: Mutex<Option<Instant>>,
}

impl Automatic {
    pub(super) fn parse(def: &Value) -> io::Result<Self> {
        let number = |key: &str, default: u64, min: u64, max: u64| match def.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_u64()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| invalid("invalid automatic group timing")),
        };
        let flag = |key: &str, default: bool| match def.get(key) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| invalid("invalid automatic group flag")),
        };
        let url = def
            .get("url")
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| invalid("invalid health check URL"))
            })
            .transpose()?;
        let expected = match def.get("expected-status") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(n) if n.as_u64().is_some() => Some(n.to_string()),
            _ => return Err(invalid("invalid health check expected status")),
        };
        Ok(Self {
            fallback: def["type"] == "fallback",
            check: Check::new(url, expected.as_deref())?,
            interval: Duration::from_secs(number("interval", 300, 1, 7 * 86400)?),
            timeout: Duration::from_millis(number("timeout", 5000, 50, 60_000)?),
            tolerance: number("tolerance", 0, 0, 60_000)?,
            disable_udp: flag("disable-udp", false)?,
            lazy: flag("lazy", true)?,
            touched: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            checked: Mutex::default(),
        })
    }
    pub(crate) fn kind(&self) -> &'static str {
        if self.fallback { "Fallback" } else { "URLTest" }
    }
    pub(super) fn touch(&self, failed: bool) {
        self.touched.store(true, Ordering::Relaxed);
        if failed {
            self.failed.store(true, Ordering::Relaxed);
        }
    }
    pub(crate) fn due(&self, now: Instant) -> bool {
        if self.lazy && !self.touched.load(Ordering::Relaxed) {
            return false;
        }
        let mut checked = self.checked.lock().expect("health clock poisoned");
        let delay = if self.failed.load(Ordering::Relaxed) {
            self.interval.min(Duration::from_secs(5))
        } else {
            self.interval
        };
        if checked.is_some_and(|prior| now.saturating_duration_since(prior) < delay) {
            return false;
        }
        self.touched.store(false, Ordering::Relaxed);
        self.failed.store(false, Ordering::Relaxed);
        *checked = Some(now);
        true
    }

    pub(crate) async fn measure(&self, profile: &Profile, group: &str) -> String {
        // Ordered concurrency allows a fallback group to return as soon as the
        // earliest working member is known. Only explicit proxy routes qualify.
        let candidates = profile.groups()[group].clone();
        let measurements = stream::iter(candidates)
            .map(|name| async move {
                let route = profile.auto_member(group, &name).ok()?;
                let delay = timeout(
                    self.timeout,
                    crate::dns::scope(profile.dns(), self.check.run(&route)),
                )
                .await
                .ok()?
                .ok()?;
                Some((name, delay))
            })
            .buffered(4);
        tokio::pin!(measurements);
        let mut best = None;
        let current = profile.selections()[group].as_str();
        let mut current_delay = None;
        while let Some(observed) = measurements.next().await {
            let Some((name, delay)) = observed else {
                continue;
            };
            if self.fallback {
                return name;
            }
            if name == current {
                current_delay = Some(delay);
            }
            if best.as_ref().is_none_or(|(_, old)| delay < *old) {
                best = Some((name, delay));
            }
        }
        self.fastest(
            best.as_ref().map(|(n, d)| (n.as_str(), *d)),
            current,
            current_delay,
        )
        .to_owned()
    }
    fn fastest<'a>(
        &self,
        best: Option<(&'a str, u64)>,
        current: &'a str,
        current_delay: Option<u64>,
    ) -> &'a str {
        match best {
            Some((_, delay))
                if current_delay.is_some_and(|v| v <= delay.saturating_add(self.tolerance)) =>
            {
                current
            }
            Some((name, _)) => name,
            None => "REJECT",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn tolerance_lazy_and_failed_group_rechecks_are_bounded() {
        let group =
            Automatic::parse(&json!({"type":"url-test","tolerance":50,"interval":300,"lazy":true}))
                .unwrap();
        assert_eq!(group.fastest(Some(("b", 20)), "a", Some(70)), "a");
        assert_eq!(group.fastest(Some(("b", 20)), "a", Some(71)), "b");
        assert_eq!(group.fastest(None, "a", Some(100)), "REJECT");
        let now = Instant::now();
        assert!(!group.due(now));
        group.touch(false);
        assert!(group.due(now));
        group.touch(true);
        assert!(!group.due(now + Duration::from_secs(1)));
        assert!(group.due(now + Duration::from_secs(5)));
    }
}
