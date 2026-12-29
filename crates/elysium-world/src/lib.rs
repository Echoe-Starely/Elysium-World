use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};

pub mod core;
pub mod geodata;
#[cfg(target_os = "linux")]
pub mod native_prepare;
#[cfg(target_os = "linux")]
pub mod profile_input;
pub mod rule_resources;
#[cfg(test)]
mod rule_resources_tests;
pub mod runtime;
#[cfg(test)]
mod runtime_tests;
mod share;
pub mod subscription;
pub mod subscription_headers;
pub mod transparent;

#[cfg(target_os = "linux")]
mod command;
#[cfg(target_os = "linux")]
pub mod routing;
#[cfg(target_os = "linux")]
pub mod supervisor;

/// A unique activation ID. A new proxy process must get a fresh lease.
pub type Lease = NonZeroU64;
pub type RuleId = NonZeroU32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnProxyFailure {
    Direct,
    Block,
}

/// Only World-owned objects. Base routing, DNS and management are outside this scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Overlay {
    Disabled,
    Active {
        lease: Lease,
        proxied: BTreeMap<RuleId, OnProxyFailure>,
    },
    Guarded {
        lease: Lease,
        blocked: BTreeSet<RuleId>,
    },
}

impl Overlay {
    fn lease(&self) -> Option<Lease> {
        match self {
            Self::Disabled => None,
            Self::Active { lease, .. } | Self::Guarded { lease, .. } => Some(*lease),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    Disable(Lease),
    ProxyExited(Lease),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseHealth {
    pub wired_management: bool,
    pub direct_dns: bool,
    pub direct_forwarding: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryStatus {
    Superseded,
    AwaitingBase {
        overlay: Overlay,
        health: BaseHealth,
    },
    Recovered {
        overlay: Overlay,
    },
}

pub trait Network {
    type Error;

    /// Scope the observation to World objects. Reject ambiguous ownership or drift.
    fn overlay(&mut self) -> Result<Overlay, Self::Error>;

    /// Replace exactly the observed scope. Remove World interception, DNS hooks and
    /// associated routes in the same effective change as installing any guard.
    /// Return false on a stale observation. Errors must leave the old policy or
    /// the new policy in effect, never an unguarded intermediate policy.
    /// An active proxy-only rule must already block direct egress if its proxy
    /// socket disappears before the exit event is handled.
    fn replace(&mut self, expected: &Overlay, next: &Overlay) -> Result<bool, Self::Error>;

    /// Check independent management, direct DNS and direct forwarding paths.
    fn probe_base(&mut self) -> Result<BaseHealth, Self::Error>;
}

/// Detach on explicit disable, or keep the declared blocks when the proxy exits.
/// Retries verify the base again. They cannot detach a newer activation.
pub fn recover<N: Network>(network: &mut N, action: Recovery) -> Result<RecoveryStatus, N::Error> {
    let current = network.overlay()?;
    let (lease, disable) = match action {
        Recovery::Disable(lease) => (lease, true),
        Recovery::ProxyExited(lease) => (lease, false),
    };
    if current.lease() != Some(lease) && !(disable && current == Overlay::Disabled) {
        return Ok(RecoveryStatus::Superseded);
    }

    let next = match (&current, disable) {
        (_, true) => Overlay::Disabled,
        (Overlay::Active { proxied, .. }, false) => Overlay::Guarded {
            lease,
            blocked: proxied
                .iter()
                .filter_map(|(&id, mode)| (*mode == OnProxyFailure::Block).then_some(id))
                .collect(),
        },
        _ => current.clone(),
    };
    if next != current && !network.replace(&current, &next)? {
        return Ok(RecoveryStatus::Superseded);
    }

    let health = network.probe_base()?;
    if next != network.overlay()? {
        return Ok(RecoveryStatus::Superseded);
    }
    if health.wired_management && health.direct_dns && health.direct_forwarding {
        Ok(RecoveryStatus::Recovered { overlay: next })
    } else {
        Ok(RecoveryStatus::AwaitingBase {
            overlay: next,
            health,
        })
    }
}

#[cfg(test)]
mod tests;
