use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use super::*;

const FIRST: Lease = NonZeroU64::MIN;
const NEXT: Lease = NonZeroU64::new(2).unwrap();
const FALLBACK: RuleId = NonZeroU32::MIN;
const PROXY_ONLY: RuleId = NonZeroU32::new(2).unwrap();
const READY: BaseHealth = BaseHealth {
    wired_management: true,
    direct_dns: true,
    direct_forwarding: true,
};

fn active(lease: Lease) -> Overlay {
    Overlay::Active {
        lease,
        proxied: [
            (FALLBACK, OnProxyFailure::Direct),
            (PROXY_ONLY, OnProxyFailure::Block),
        ]
        .into(),
    }
}

struct Fixture {
    overlay: Overlay,
    health: BaseHealth,
    replaces: usize,
    race_on_replace: bool,
    race_on_probe: bool,
    fail_replace: bool,
}

impl Fixture {
    fn new() -> Self {
        Self {
            overlay: active(FIRST),
            health: READY,
            replaces: 0,
            race_on_replace: false,
            race_on_probe: false,
            fail_replace: false,
        }
    }
}

impl Network for Fixture {
    type Error = &'static str;

    fn overlay(&mut self) -> Result<Overlay, Self::Error> {
        Ok(self.overlay.clone())
    }

    fn replace(&mut self, expected: &Overlay, next: &Overlay) -> Result<bool, Self::Error> {
        if self.race_on_replace {
            self.overlay = active(NEXT);
        }
        if expected != &self.overlay {
            return Ok(false);
        }
        if self.fail_replace {
            return Err("ownership could not be verified");
        }
        self.replaces += 1;
        self.overlay = next.clone();
        Ok(true)
    }

    fn probe_base(&mut self) -> Result<BaseHealth, Self::Error> {
        if self.race_on_probe {
            self.overlay = active(NEXT);
        }
        Ok(self.health)
    }
}

#[test]
fn retries_until_all_base_probes_are_healthy() {
    let mut fixture = Fixture::new();
    fixture.health.direct_dns = false;
    assert_eq!(
        recover(&mut fixture, Recovery::Disable(FIRST)),
        Ok(RecoveryStatus::AwaitingBase {
            overlay: Overlay::Disabled,
            health: fixture.health,
        })
    );
    fixture.health = READY;
    assert_eq!(
        recover(&mut fixture, Recovery::Disable(FIRST)),
        Ok(RecoveryStatus::Recovered {
            overlay: Overlay::Disabled,
        })
    );
    assert_eq!(fixture.replaces, 1);
}

#[test]
fn stale_events_leave_new_activation_alone() {
    let mut fixture = Fixture::new();
    fixture.overlay = active(NEXT);
    for action in [Recovery::Disable(FIRST), Recovery::ProxyExited(FIRST)] {
        assert_eq!(
            recover(&mut fixture, action),
            Ok(RecoveryStatus::Superseded)
        );
    }
    assert_eq!(fixture.overlay, active(NEXT));
    assert_eq!(fixture.replaces, 0);
}

#[test]
fn competing_activation_wins_during_write_or_probe() {
    let mut replace_race = Fixture::new();
    replace_race.race_on_replace = true;
    let mut probe_race = Fixture::new();
    probe_race.race_on_probe = true;
    for fixture in [&mut replace_race, &mut probe_race] {
        assert_eq!(
            recover(fixture, Recovery::ProxyExited(FIRST)),
            Ok(RecoveryStatus::Superseded)
        );
        assert_eq!(fixture.overlay, active(NEXT));
    }
}

#[test]
fn rejected_write_can_be_retried_without_dropping_blocks() {
    let mut fixture = Fixture::new();
    fixture.fail_replace = true;
    assert_eq!(
        recover(&mut fixture, Recovery::ProxyExited(FIRST)),
        Err("ownership could not be verified")
    );
    assert_eq!(fixture.overlay, active(FIRST));
    let guard = Overlay::Guarded {
        lease: FIRST,
        blocked: [PROXY_ONLY].into(),
    };
    fixture.fail_replace = false;
    for _ in 0..2 {
        assert_eq!(
            recover(&mut fixture, Recovery::ProxyExited(FIRST)),
            Ok(RecoveryStatus::Recovered {
                overlay: guard.clone(),
            })
        );
    }
    assert_eq!(fixture.replaces, 1);
    assert_eq!(fixture.overlay, guard);
}

// The fixture routes fresh loopback sockets by the installed policy. The base
// listener is independent, so losing the proxy listener models a real outage.
fn connect(overlay: &Overlay, rule: Option<RuleId>, base: SocketAddr, proxy: SocketAddr) -> bool {
    let target = match (overlay, rule) {
        (Overlay::Active { proxied, .. }, Some(id)) if proxied.contains_key(&id) => proxy,
        (Overlay::Guarded { blocked, .. }, Some(id)) if blocked.contains(&id) => return false,
        _ => base,
    };
    TcpStream::connect_timeout(&target, Duration::from_millis(500)).is_ok()
}

#[test]
fn closed_proxy_listener_recovers_direct_traffic_and_keeps_proxy_only_blocked() {
    let base = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_address = base.local_addr().unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let mut fixture = Fixture::new();
    assert!(connect(
        &fixture.overlay,
        Some(PROXY_ONLY),
        base_address,
        proxy_address
    ));
    drop(proxy);
    assert!(!connect(
        &fixture.overlay,
        Some(FALLBACK),
        base_address,
        proxy_address
    ));

    for action in [Recovery::ProxyExited(FIRST), Recovery::Disable(FIRST)] {
        assert!(matches!(
            recover(&mut fixture, action),
            Ok(RecoveryStatus::Recovered { .. })
        ));
        for rule in [None, Some(FALLBACK)] {
            assert!(connect(&fixture.overlay, rule, base_address, proxy_address));
        }
        assert_eq!(
            connect(
                &fixture.overlay,
                Some(PROXY_ONLY),
                base_address,
                proxy_address
            ),
            action == Recovery::Disable(FIRST)
        );
    }
}
