//! Bounded last resort for transparent TCP and UDP. A ClientHello can suggest a name,
//! but never authorizes a new destination or a new synthetic address.
use crate::diagnostics::Counter;
use crate::hello::{self, Inspection};
use crate::runtime::Snapshot;
use crate::{Ingress, Target, dns};
use serde::Serialize;
use std::{io, net::IpAddr, sync::LazyLock, time::Duration};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout_at};

mod tcp;
#[cfg(test)]
mod tests;
pub(crate) use tcp::ProofCache;

const INSPECTION_BUDGET: Duration = Duration::from_secs(1);
const LOOKUP_BUDGET: Duration = Duration::from_secs(3);
static INSPECTIONS: Semaphore = Semaphore::const_new(256);

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Counts {
    busy: Counter,
    timeout: Counter,
    unavailable: Counter,
    fake_restored: Counter,
    fake_mismatch: Counter,
    real_verified: Counter,
    real_mismatch: Counter,
    tcp_recheck_started: Counter,
    tcp_recheck_matched: Counter,
    tcp_recheck_cached: Counter,
    tcp_recheck_different: Counter,
    tcp_recheck_failed: Counter,
    tcp_recheck_busy: Counter,
    lookup_failed: Counter,
    attribution_changed: Counter,
}
pub(crate) static COUNTS: LazyLock<Counts> = LazyLock::new(Default::default);

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UdpCounts {
    pub(crate) attempted: Counter,
    pub(crate) busy: Counter,
    pub(crate) unavailable: Counter,
    pub(crate) timeout: Counter,
    pub(crate) lookup_failed: Counter,
    pub(crate) mismatch: Counter,
    pub(crate) attribution_changed: Counter,
    pub(crate) verified: Counter,
    pub(crate) admitted: Counter,
}
pub(crate) static UDP_COUNTS: LazyLock<UdpCounts> = LazyLock::new(Default::default);

pub(crate) enum VerificationError {
    Unavailable,
    LookupFailed(dns::verification::Failure),
    Mismatch,
    AttributionChanged,
}

async fn peek(client: &TcpStream) -> Option<String> {
    // MSG_PEEK leaves every byte (including any following records) in the
    // receive queue. A partial record keeps the socket readable, so back off
    // between observations of the same prefix instead of spinning.
    let mut bytes = vec![0; 2048];
    let mut previous = 0;
    let mut pause = Duration::from_millis(2);
    loop {
        let n = client.peek(&mut bytes).await.ok()?;
        if n == 0 {
            return None;
        }
        if n > previous {
            match hello::inspect(&bytes[..n]) {
                Inspection::Name(name) => return Some(name),
                Inspection::Unavailable => return None,
                Inspection::NeedMore if n == hello::LIMIT => return None,
                Inspection::NeedMore => {}
            }
            previous = n;
            pause = Duration::from_millis(2);
            if n == bytes.len() {
                bytes.resize((n * 2).min(hello::LIMIT), 0);
                continue;
            }
        }
        sleep(pause).await;
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

async fn candidate(client: &TcpStream, deadline: Instant) -> Option<String> {
    let Ok(_slot) = INSPECTIONS.try_acquire() else {
        COUNTS.busy.inc();
        return None;
    };
    let now = Instant::now();
    if deadline > now {
        match timeout_at(deadline.min(now + INSPECTION_BUDGET), peek(client)).await {
            Ok(Some(name)) => return Some(name),
            Ok(None) => {
                COUNTS.unavailable.inc();
                return None;
            }
            Err(_) => {}
        }
    }
    COUNTS.timeout.inc();
    None
}

pub(super) async fn restore(
    client: &TcpStream,
    ingress: Ingress,
    map: Option<&dns::FakeIp>,
    target: Target,
    deadline: Instant,
) -> io::Result<Target> {
    let (ip, port) = (target.ip(), target.port());
    let error = match dns::restore(map, target) {
        Ok(target) => return Ok(target),
        Err(error) => error,
    };
    // SOCKS clients wait for a successful reply before sending a ClientHello.
    let (Ingress::Transparent, Some(map), Some(ip)) = (ingress, map, ip) else {
        return Err(error);
    };
    if !map.issued(ip) {
        return Err(error);
    }
    let Some(name) = candidate(client, deadline).await else {
        return Err(error);
    };
    let target = Target::new(&name, port)?;
    if map.recover(ip, &name).is_err() {
        COUNTS.fake_mismatch.inc();
        return Err(error);
    }
    COUNTS.fake_restored.inc();
    Ok(target)
}

pub(super) async fn verified_name(
    client: &TcpStream,
    snapshot: &Snapshot,
    peer: IpAddr,
    target: &Target,
    deadline: Instant,
) -> Option<Target> {
    let ip = target.ip()?;
    snapshot.dns()?;
    if !dns::provider_hosts::public_address(ip) {
        return None;
    }
    let name = candidate(client, deadline).await?;
    match verify(snapshot, peer, target, &name, deadline, false).await {
        Ok(verified) => {
            COUNTS.real_verified.inc();
            Some(verified)
        }
        Err(reason) => {
            match reason {
                VerificationError::Unavailable => COUNTS.unavailable.inc(),
                VerificationError::LookupFailed(_) => COUNTS.lookup_failed.inc(),
                VerificationError::Mismatch => COUNTS.real_mismatch.inc(),
                VerificationError::AttributionChanged => COUNTS.attribution_changed.inc(),
            }
            None
        }
    }
}

/// A verified name may select a policy for this flow, never the dial address.
pub(crate) async fn verify(
    snapshot: &Snapshot,
    peer: IpAddr,
    target: &Target,
    name: &str,
    deadline: Instant,
    udp: bool,
) -> Result<Target, VerificationError> {
    use VerificationError::*;
    let ip = target.ip().ok_or(Unavailable)?;
    let policy = snapshot.dns().ok_or(Unavailable)?;
    // An operator-defined hosts alias may be in a dnsmasq-only zone.
    if !dns::provider_hosts::public_address(ip)
        || !hello::routable_name(name)
        || !hello::routable_name(policy.canonical_host(name))
        || dns::provider_hosts::check_public_peers(&[ip]).is_err()
    {
        return Err(Unavailable);
    }
    let verified = Target::new(name, target.port()).map_err(|_| Unavailable)?;
    let now = Instant::now();
    let end = deadline.min(now + LOOKUP_BUDGET);
    let answers = dns::scope_chain(snapshot.proxy_chain(), async {
        if udp {
            policy.verify_addresses(name, ip, end).await
        } else {
            dns::policy::with_dial_budget(
                end.saturating_duration_since(now),
                policy.route_addresses(name),
            )
            .await
        }
    });
    let answers = match timeout_at(end, answers).await {
        Ok(Ok(answers)) => Ok(answers),
        Ok(Err(e)) => Err(dns::verification::Failure::classify(&e)),
        Err(_) => Err(dns::verification::Failure::deadline()),
    }
    .map_err(|failure| {
        dns::verification::record(if udp { "udp" } else { "tcp" }, failure, now.elapsed());
        LookupFailed(failure)
    })?;
    // route_addresses already checked every address against connected networks.
    if answers.is_empty()
        || !answers
            .iter()
            .copied()
            .all(dns::provider_hosts::public_address)
    {
        return Err(Mismatch);
    }
    if !answers.contains(&ip)
        && (udp || !tcp::confirm(snapshot, &policy, peer, &verified, ip, end).await)
    {
        return Err(Mismatch);
    }

    // A concurrent DNS reply may have established a different or ambiguous
    // binding while we waited. Do not cache a client's claim for future flows.
    match policy.real_candidates(peer, target.clone()) {
        Ok(dns::RealLookup::Target(current)) if current == *target || current == verified => {
            Ok(verified)
        }
        _ => Err(AttributionChanged),
    }
}
