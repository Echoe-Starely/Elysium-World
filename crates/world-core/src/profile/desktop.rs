//! Retired desktop proxy entry points.
//!
//! The desktop proxy node direct-connect feature was removed. The
//! `elysium-desktop-fronts` key is still accepted so previously saved
//! profiles keep loading, but no grant is ever produced and no traffic is
//! routed through a desktop front.
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;

use serde_json::Value;

use super::{invalid, nodes::Node};
use crate::socks::Target;

#[derive(Default)]
pub(super) struct DesktopFronts;

impl DesktopFronts {
    pub(super) fn compile(
        value: Option<&Value>,
        _local: bool,
        _catalog: &BTreeMap<String, Value>,
        _nodes: &BTreeMap<String, Node>,
    ) -> io::Result<Self> {
        // Keep the structural check so a malformed value still fails loudly
        // instead of silently changing meaning.
        if let Some(value) = value {
            if !value.as_array().is_some_and(|rows| rows.len() <= 256) {
                return Err(invalid("invalid desktop proxy client list"));
            }
        }
        Ok(Self)
    }

    pub(super) fn find(
        &self,
        _client: IpAddr,
        _requested: &Target,
        _known_ip: Option<IpAddr>,
        _udp: bool,
    ) -> Option<&str> {
        None
    }

    pub(super) fn alias_candidate(
        &self,
        _client: IpAddr,
        _requested: &Target,
    ) -> Option<(&str, &str)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retired_desktop_fronts_accept_the_saved_key_but_produce_no_grant() {
        let client: IpAddr = "10.23.1.12".parse().unwrap();
        let grant = json!({"node":"F","client":client,"server":"old.test","port":9443,"type":"trojan","alias":"node.test"});
        let active =
            DesktopFronts::compile(Some(&json!([grant])), true, &BTreeMap::new(), &BTreeMap::new())
                .unwrap();
        let requested = Target::new("old.test", 9443).unwrap();
        assert!(active.find(client, &requested, None, false).is_none());
        assert!(active.find(client, &requested, Some(client), true).is_none());
        assert!(active.alias_candidate(client, &requested).is_none());
    }

    #[test]
    fn retired_desktop_fronts_accept_remote_profiles_and_reject_malformed_lists() {
        let empty = json!([]);
        assert!(DesktopFronts::compile(Some(&empty), false, &BTreeMap::new(), &BTreeMap::new())
            .is_ok());
        assert!(DesktopFronts::compile(None, false, &BTreeMap::new(), &BTreeMap::new()).is_ok());
        assert!(DesktopFronts::compile(
            Some(&json!("not-a-list")),
            true,
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err());
    }
}
