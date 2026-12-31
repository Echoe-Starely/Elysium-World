//! A second, authenticated answer may corroborate a CDN address only for
//! transparent HTTPS on the selected proxy. No new DNS or routing bindings.
use super::{COUNTS, Snapshot, Target, dns};
use crate::profile::{ProcessOrigin, Route};
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout_at};

const MAX_AGE: Duration = Duration::from_secs(10);
const LIMIT: usize = 16;
static PENDING: Semaphore = Semaphore::const_new(LIMIT);

// Keep proofs separate from DNS answers. Only identical lookups share a
// network wait, so a slow address cannot stall another CDN address.
struct Slot {
    domain: usize,
    ip: IpAddr,
    proof: Arc<Mutex<Option<Proof>>>,
}

#[derive(Default)]
pub(crate) struct ProofCache(std::sync::Mutex<VecDeque<Slot>>);

impl ProofCache {
    fn slot(&self, domain: usize, ip: IpAddr) -> Option<Arc<Mutex<Option<Proof>>>> {
        let mut slots = self.0.lock().ok()?;
        let now = Instant::now();
        slots.retain(|s| {
            Arc::strong_count(&s.proof) > 1
                || s.proof
                    .try_lock()
                    .is_ok_and(|p| p.as_ref().is_some_and(|hit| hit.expires > now))
        });
        if let Some(s) = slots.iter().find(|s| s.domain == domain && s.ip == ip) {
            return Some(s.proof.clone());
        }
        if slots.len() >= LIMIT {
            let idle = slots
                .iter()
                .position(|s| Arc::strong_count(&s.proof) == 1)?;
            slots.remove(idle);
        }
        let proof = Arc::new(Mutex::new(None));
        slots.push_back(Slot {
            domain,
            ip,
            proof: proof.clone(),
        });
        Some(proof)
    }
}

struct Proof {
    domain: usize,
    ip: IpAddr,
    front: Weak<crate::config::Front>,
    landing: Option<Weak<crate::config::Landing>>,
    expires: Instant,
}

impl Proof {
    fn applies(&self, domain: usize, ip: IpAddr, route: &Route) -> bool {
        let Route::Proxy { front, landing, .. } = route else {
            return false;
        };
        self.domain == domain
            && self.ip == ip
            && self.expires > Instant::now()
            && self.front.ptr_eq(&Arc::downgrade(front))
            && match (&self.landing, landing) {
                (Some(first), Some(second)) => first.ptr_eq(&Arc::downgrade(second)),
                (None, None) => true,
                _ => false,
            }
    }
}

pub(super) async fn confirm(
    snapshot: &Snapshot,
    policy: &Arc<dns::Policy>,
    peer: IpAddr,
    target: &Target,
    ip: IpAddr,
    end: Instant,
) -> bool {
    if target.port() != 443 || (!policy.ipv6 && ip.is_ipv6()) || Instant::now() >= end {
        return false;
    }
    let Some(name) = target.domain() else {
        return false;
    };
    let Some(domain) = policy.tcp_recheck_domain(name) else {
        return false;
    };
    let origin = ProcessOrigin::transparent(peer);
    let (route, ..) = snapshot.decision(target, Some(ip), origin);
    let Route::Proxy { front, landing, .. } = route else {
        return false;
    };
    let Ok(resolver) = Target::new("dns.google", 443) else {
        return false;
    };
    let Some((dns_route, ..)) = snapshot.decide_or_resolve(&resolver, None, origin) else {
        return false;
    };
    if !route.same(dns_route) {
        return false;
    }
    let Ok(_permit) = PENDING.try_acquire() else {
        COUNTS.tcp_recheck_busy.inc();
        return false;
    };
    // Waiting for an identical query is charged to the original lookup
    // deadline. Cancellation drops the lock and the HTTP connection driver.
    let result = timeout_at(end, async {
        let cell = policy
            .tcp_proof
            .slot(domain, ip)
            .ok_or(std::io::ErrorKind::WouldBlock)?;
        let mut slot = cell.lock().await;
        if slot
            .as_ref()
            .is_some_and(|proof| proof.applies(domain, ip, route))
        {
            COUNTS.tcp_recheck_cached.inc();
            return Ok(true);
        }
        let started = Instant::now();
        if started >= end {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        COUNTS.tcp_recheck_started.inc();
        let request = dns::recheck::google(route, &resolver, name, ip);
        let ttl = dns::scope(Some(policy.clone()), dns::scope_chain(None, request)).await?;
        let Some(ttl) = ttl else {
            COUNTS.tcp_recheck_different.inc();
            return Ok(false);
        };
        let expires = started + ttl.min(MAX_AGE);
        if expires > Instant::now() {
            *slot = Some(Proof {
                domain,
                ip,
                front: Arc::downgrade(front),
                landing: landing.as_ref().map(Arc::downgrade),
                expires,
            });
        }
        COUNTS.tcp_recheck_matched.inc();
        Ok::<_, std::io::Error>(true)
    })
    .await;
    match result {
        Ok(Ok(true)) => {
            Instant::now() < end && dns::provider_hosts::check_public_peers(&[ip]).is_ok()
        }
        Ok(Ok(false)) => false,
        _ => {
            COUNTS.tcp_recheck_failed.inc();
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::resources::Resources;
    use serde_json::{Value, json};

    fn parse(config: Value) -> std::io::Result<Arc<dns::Policy>> {
        let mut doc =
            json!({"dns":{"enable":true,"use-system-hosts":false,"nameserver":["9.9.9.9"]}});
        doc["dns"]
            .as_object_mut()
            .unwrap()
            .extend(config.as_object().unwrap().clone());
        let resources = Resources::load(&doc, std::path::Path::new("."))?;
        Ok(dns::Policy::parse(&doc, &resources)?.unwrap())
    }

    #[test]
    fn exact_scope_and_operator_exclusions() {
        let name = "i.pximg.net";
        let default = parse(json!({})).unwrap();
        assert_eq!(default.tcp_recheck_domain(name), Some(0));
        for host in [
            "a.i.pximg.net",
            "i.pximg.net.test",
            "www.pixiv.net",
            "a.bilivideo.com",
            "dns.google",
        ] {
            assert!(default.tcp_recheck_domain(host).is_none());
        }
        for settings in [
            json!({"tcp-google-doh-domains":[]}),
            json!({"fake-ip-filter":["+.pximg.net"]}),
            json!({"nameserver-policy":{"+.pximg.net":"9.9.9.9"}}),
        ] {
            assert!(parse(settings).unwrap().tcp_recheck_domain(name).is_none());
        }
        let custom = parse(json!({"tcp-google-doh-domains":["Cdn.Example.org"]})).unwrap();
        assert_eq!(custom.tcp_recheck_domain("cdn.example.org"), Some(0));
        assert!(custom.tcp_recheck_domain(name).is_none());
        for bad in [
            json!(null),
            json!(["*.test"]),
            json!(["dns.google"]),
            json!(["127.0.0.1"]),
            json!(["nas.local"]),
            json!(["host.example."]),
            json!(vec!["a.example"; 33]),
        ] {
            assert!(parse(json!({"tcp-google-doh-domains":bad})).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn same_address_waits_but_other_addresses_and_names_are_independent() {
        let cache = ProofCache::default();
        let ip: IpAddr = [93, 184, 216, 34].into();
        let cell = cache.slot(0, ip).unwrap();
        let pending = cell.lock().await;
        assert!(cache.slot(0, ip).unwrap().try_lock().is_err());
        assert!(cache.slot(1, ip).unwrap().try_lock().is_ok());
        assert!(
            cache
                .slot(0, [93, 184, 216, 35].into())
                .unwrap()
                .try_lock()
                .is_ok()
        );
        let busy: Vec<_> = (1..LIMIT).map(|i| cache.slot(i, ip).unwrap()).collect();
        assert!(cache.slot(LIMIT, ip).is_none());
        drop(busy);
        drop(pending);
        assert!(cache.slot(LIMIT, ip).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn proof_is_bound_to_address_name_selected_route_and_expiry() {
        let node = || {
            Arc::new(
                crate::config::build_front(
                    "trojan",
                    "192.0.2.1:443".into(),
                    "front.test".into(),
                    "example".into(),
                    None,
                    None,
                )
                .unwrap(),
            )
        };
        let route = |front| Route::Proxy {
            front,
            landing: None,
            udp: true,
        };
        let front = node();
        let ip: IpAddr = [93, 184, 216, 34].into();
        let proof = Proof {
            domain: 0,
            ip,
            front: Arc::downgrade(&front),
            landing: None,
            expires: Instant::now() + MAX_AGE,
        };
        let original = route(front);
        assert!(proof.applies(0, ip, &original));
        assert!(!proof.applies(1, ip, &original));
        assert!(!proof.applies(0, [93, 184, 216, 35].into(), &original));
        assert!(!proof.applies(0, ip, &Route::Direct));
        assert!(!proof.applies(0, ip, &route(node())));
        tokio::time::advance(MAX_AGE).await;
        assert!(!proof.applies(0, ip, &original));
    }
}
