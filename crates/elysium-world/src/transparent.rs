//! World-owned nftables overlay. Base firewall, PPPoE and DNS are outside it.
use std::num::NonZeroU64;

use crate::OnProxyFailure;

pub const TABLE: &str = "elysium_world";
pub const ROUTE_TABLE: &str = "41111";
pub const RULE_PRIORITY: &str = "100";
pub const MARK: &str = "0x0e115ace";

pub struct TransparentPlan {
    lan: String,
    lease: NonZeroU64,
    failure: OnProxyFailure,
}

impl TransparentPlan {
    pub fn new(lan: &str, lease: NonZeroU64, failure: OnProxyFailure) -> Option<Self> {
        if lan.is_empty()
            || lan.len() > 15
            || !lan
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return None;
        }
        Some(Self {
            lan: lan.to_owned(),
            lease,
            failure,
        })
    }

    pub fn owner(&self) -> String {
        format!("elysium.world/{:016x}", self.lease)
    }

    pub fn rule_interface(&self) -> &str {
        &self.lan
    }

    pub fn activate(&self) -> String {
        format!(
            r#"table inet elysium_world {{
 comment "{owner}"
 set bypass4 {{ type ipv4_addr; flags interval; elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} }}
 set bypass6 {{ type ipv6_addr; flags interval; elements = {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} }}
 chain capture {{
  type filter hook prerouting priority -151; policy accept;
  iifname != "{lan}" return
  meta l4proto {{ tcp, udp }} th dport 53 tproxy to :17893 meta mark set {mark} accept
  fib daddr type local return
  ip daddr @bypass4 return
  ip6 daddr @bypass6 return
  meta l4proto tcp tproxy to :17893 meta mark set {mark} accept
  meta l4proto udp tproxy to :17893 meta mark set {mark} accept
 }}
 chain protect {{
  type filter hook input priority -1; policy accept;
  iifname != "lo" meta mark != {mark} meta l4proto {{ tcp, udp }} th dport {{ 17893, 17894 }} drop
 }}
 {guard}
}}
"#,
            owner = self.owner(),
            lan = self.lan,
            mark = MARK,
            guard = if self.failure == OnProxyFailure::Block {
                self.guard_chain()
            } else {
                String::new()
            }
        )
    }

    /// Explicit stop always removes the overlay. Unexpected exit may retain a
    /// forwarding guard while the independent base DNS and LAN remain available.
    pub fn after_exit(&self, explicit_stop: bool) -> Option<String> {
        if explicit_stop || self.failure == OnProxyFailure::Direct {
            return None;
        }
        Some(format!(
            r#"table inet elysium_world {{
 comment "{owner}"
 {guard}
}}
"#,
            owner = self.owner(),
            guard = self.guard_chain()
        ))
    }

    fn guard_chain(&self) -> String {
        format!(
            r#"chain guard {{
  type filter hook forward priority -1; policy accept;
  iifname != "{lan}" return
  fib daddr type local return
  ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} return
  ip6 daddr {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }} return
  meta l4proto {{ tcp, udp }} drop
 }}
"#,
            lan = self.lan
        )
    }

    pub fn replacement(&self, owned_table_exists: bool, next: Option<&str>) -> String {
        let mut batch = String::new();
        if owned_table_exists {
            batch.push_str("delete table inet elysium_world\n");
        }
        if let Some(next) = next {
            batch.push_str(next);
        }
        batch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names_cannot_change_the_generated_program() {
        for invalid in [
            "",
            "br-lan\"; flush ruleset",
            "a/b",
            "name\n",
            "1234567890123456",
        ] {
            assert!(
                TransparentPlan::new(invalid, NonZeroU64::MIN, OnProxyFailure::Direct).is_none()
            );
        }
    }

    #[test]
    fn explicit_stop_and_crash_follow_the_selected_policy() {
        for failure in [OnProxyFailure::Direct, OnProxyFailure::Block] {
            let plan = TransparentPlan::new("br-lan", NonZeroU64::MIN, failure).unwrap();
            assert!(plan.after_exit(true).is_none());
            assert_eq!(
                plan.after_exit(false).is_some(),
                failure == OnProxyFailure::Block
            );
            let activate = plan.activate();
            assert!(activate.contains("iifname != \"br-lan\" return"));
            assert!(activate.contains(&plan.owner()));
            assert!(!activate.contains("flush ruleset"));
            assert!(!activate.contains("table inet fw4"));
            assert!(!activate.contains("type nat"));
            assert!(!activate.contains("redirect"));
            if let Some(guard) = plan.after_exit(false) {
                assert!(!guard.contains("redirect"));
                assert!(!guard.contains("tproxy"));
            }
        }
    }
}
