//! Root-only World overlay transaction. A private journal precedes every change.
use crate::{
    OnProxyFailure,
    command::run,
    subscription::PersistentStore,
    transparent::{MARK, ROUTE_TABLE, RULE_PRIORITY, TABLE, TransparentPlan},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

const IP: &str = "/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
const PROTOCOL: &str = "242";

fn refused() -> io::Error {
    io::Error::other("World network ownership or platform is unavailable")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Journal {
    schema_version: u8,
    lease: NonZeroU64,
    interface: String,
    block: bool,
    previous: Option<NonZeroU64>,
}
impl Journal {
    fn plan(&self) -> io::Result<TransparentPlan> {
        if self.schema_version != 1 || self.interface != "br-lan" {
            return Err(refused());
        }
        TransparentPlan::new(
            &self.interface,
            self.lease,
            if self.block {
                OnProxyFailure::Block
            } else {
                OnProxyFailure::Direct
            },
        )
        .ok_or_else(refused)
    }
    fn owns(&self, owner: &str) -> bool {
        owner == format!("elysium.world/{:016x}", self.lease)
            || self
                .previous
                .is_some_and(|lease| owner == format!("elysium.world/{lease:016x}"))
    }
}

#[derive(Clone, Copy)]
struct Family {
    ipv6: bool,
    route: bool,
    rule: bool,
}
impl Family {
    fn flag(self) -> &'static str {
        if self.ipv6 { "-6" } else { "-4" }
    }
    fn prefix(self) -> &'static str {
        if self.ipv6 { "::/0" } else { "0.0.0.0/0" }
    }
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value.as_str().and_then(|s| {
            s.strip_prefix("0x")
                .map_or_else(|| s.parse().ok(), |hex| u64::from_str_radix(hex, 16).ok())
        })
    })
}
fn empty_flags(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
}
fn owned_rule(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.keys().all(|key| {
        [
            "priority", "src", "dst", "fwmark", "fwmask", "iif", "table", "protocol", "flags",
        ]
        .contains(&key.as_str())
    }) && number(&value["priority"]) == Some(100)
        && number(&value["table"]) == Some(41111)
        && number(&value["fwmark"]) == Some(0x0e115ace)
        && value
            .get("fwmask")
            .is_none_or(|v| number(v) == Some(u32::MAX as u64))
        && value["src"] == "all"
        && value.get("dst").is_none_or(|v| v == "all")
        && value["iif"] == "br-lan"
        && number(&value["protocol"]) == Some(242)
        && empty_flags(value.get("flags"))
}
fn owned_route(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.keys().all(|key| {
        [
            "type", "dst", "dev", "table", "protocol", "scope", "metric", "pref", "flags",
        ]
        .contains(&key.as_str())
    }) && value["type"] == "local"
        && value["dst"] == "default"
        && value["dev"] == "lo"
        && number(&value["table"]) == Some(41111)
        && number(&value["protocol"]) == Some(242)
        && value.get("scope").is_none_or(|v| v == "host")
        && empty_flags(value.get("flags"))
        && value.get("metric").is_none_or(|v| number(v) == Some(1024))
        && value.get("pref").is_none_or(|v| v == "medium")
}

fn family(ipv6: bool, journal: bool) -> io::Result<Family> {
    let mut state = Family {
        ipv6,
        route: false,
        rule: false,
    };
    let flag = state.flag();
    let rules: Vec<Value> = serde_json::from_slice(&run(IP, &["-j", flag, "rule", "show"])?)?;
    for rule in rules.iter().filter(|rule| {
        number(&rule["priority"]) == Some(100) || number(&rule["table"]) == Some(41111)
    }) {
        if !journal || !owned_rule(rule) || state.rule {
            return Err(refused());
        }
        state.rule = true;
    }
    let routes: Vec<Value> =
        serde_json::from_slice(&run(IP, &["-j", flag, "route", "show", "table", "all"])?)?;
    for route in routes
        .iter()
        .filter(|route| number(&route["table"]) == Some(41111))
    {
        if !journal || !owned_route(route) || state.route {
            return Err(refused());
        }
        state.route = true;
    }
    Ok(state)
}

fn table(journal: Option<&Journal>) -> io::Result<bool> {
    let tables: Value = serde_json::from_slice(&run(NFT, &["-j", "list", "tables"])?)?;
    let entries = tables["nftables"].as_array().ok_or_else(refused)?;
    if !entries
        .iter()
        .any(|value| value["table"]["family"] == "inet" && value["table"]["name"] == TABLE)
    {
        return Ok(false);
    }
    let journal = journal.ok_or_else(refused)?;
    let content: Value =
        serde_json::from_slice(&run(NFT, &["-j", "list", "table", "inet", TABLE])?)?;
    let entries = content["nftables"].as_array().ok_or_else(refused)?;
    let owned = entries
        .iter()
        .filter_map(|value| value.get("table"))
        .filter(|value| value["family"] == "inet" && value["name"] == TABLE)
        .collect::<Vec<_>>();
    if owned.len() != 1
        || !owned[0]["comment"]
            .as_str()
            .is_some_and(|owner| journal.owns(owner))
    {
        return Err(refused());
    }
    Ok(true)
}

pub(crate) fn overlay_active() -> io::Result<bool> {
    let content: Value =
        serde_json::from_slice(&run(NFT, &["-j", "list", "table", "inet", TABLE])?)?;
    let entries = content["nftables"].as_array().ok_or_else(refused)?;
    let owned = entries.iter().any(|entry| {
        let table = &entry["table"];
        table["family"] == "inet"
            && table["name"] == TABLE
            && table["comment"]
                .as_str()
                .is_some_and(|name| name.starts_with("elysium.world/"))
    });
    let capture = entries
        .iter()
        .any(|entry| entry["chain"]["name"] == "capture" && entry["chain"]["hook"] == "prerouting");
    if !owned || !capture {
        return Ok(false);
    }
    for ipv6 in [false, true] {
        let state = family(ipv6, true)?;
        if !state.rule || !state.route {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_image() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 || !Path::new("/etc/elysium/ab-layout.json").is_file() {
        return Err(refused());
    }
    let image: Value = serde_json::from_slice(&fs::read("/etc/elysium/image.json")?)?;
    if image["product"] != "Elysium OS" {
        return Err(refused());
    }
    Ok(())
}

pub fn check_platform() -> io::Result<()> {
    check_image()?;
    for key in ["iptables", "ip6tables"] {
        for path in [
            format!("/proc/sys/net/bridge/bridge-nf-call-{key}"),
            format!("/sys/class/net/br-lan/bridge/nf_call_{key}"),
        ] {
            if fs::read_to_string(path)?.trim() != "0" {
                return Err(refused());
            }
        }
    }
    Ok(())
}

pub struct NetworkSession {
    storage: PersistentStore,
    directory: PathBuf,
    journal: Option<Journal>,
}
impl NetworkSession {
    pub fn open(directory: &Path) -> io::Result<Self> {
        check_image()?;
        let storage = PersistentStore::open(directory).map_err(|_| refused())?;
        let journal = storage
            .read_network_journal()
            .map_err(|_| refused())?
            .map(|bytes| serde_json::from_slice::<Journal>(&bytes))
            .transpose()?;
        if let Some(journal) = &journal {
            journal.plan()?;
        }
        Ok(Self {
            storage,
            directory: directory.to_owned(),
            journal,
        })
    }
    fn persist(&self) -> io::Result<()> {
        match &self.journal {
            Some(journal) => self
                .storage
                .publish_network_journal(&serde_json::to_vec(journal)?)
                .map_err(|_| refused()),
            None => self.storage.clear_network_journal().map_err(|_| refused()),
        }
    }
    fn replace_table(&self, plan: &TransparentPlan, next: Option<&str>) -> io::Result<()> {
        let exists = table(self.journal.as_ref())?;
        let batch = plan.replacement(exists, next);
        if batch.is_empty() {
            return Ok(());
        }
        self.storage
            .publish_network_batch(batch.as_bytes())
            .map_err(|_| refused())?;
        let file = self.directory.join("network.nft");
        let file = file.to_str().ok_or_else(refused)?;
        run(NFT, &["-c", "-f", file])?;
        run(NFT, &["-f", file])?;
        Ok(())
    }
    pub fn prepare(&mut self, lease: NonZeroU64, failure: OnProxyFailure) -> io::Result<()> {
        check_platform()?;
        if self
            .journal
            .as_ref()
            .is_some_and(|journal| journal.previous.is_some())
        {
            self.recover(false)?;
        }
        table(self.journal.as_ref())?;
        let states = [
            family(false, self.journal.is_some())?,
            family(true, self.journal.is_some())?,
        ];
        let previous = self.journal.as_ref().map(|journal| journal.lease);
        self.journal = Some(Journal {
            schema_version: 1,
            lease,
            interface: "br-lan".into(),
            block: failure == OnProxyFailure::Block,
            previous,
        });
        self.persist()?;
        let plan = self.journal.as_ref().ok_or_else(refused)?.plan()?;
        self.replace_table(&plan, plan.after_exit(false).as_deref())?;
        self.journal.as_mut().ok_or_else(refused)?.previous = None;
        self.persist()?;
        for state in states {
            if !state.route {
                run(
                    IP,
                    &[
                        state.flag(),
                        "route",
                        "add",
                        "local",
                        state.prefix(),
                        "dev",
                        "lo",
                        "table",
                        ROUTE_TABLE,
                        "proto",
                        PROTOCOL,
                    ],
                )?;
            }
            if !state.rule {
                run(
                    IP,
                    &[
                        state.flag(),
                        "rule",
                        "add",
                        "pref",
                        RULE_PRIORITY,
                        "iif",
                        "br-lan",
                        "fwmark",
                        MARK,
                        "lookup",
                        ROUTE_TABLE,
                        "protocol",
                        PROTOCOL,
                    ],
                )?;
            }
        }
        Ok(())
    }

    /// Restore an approved block policy before LAN devices or the proxy exist.
    /// No global networking settings or base routes are changed.
    pub fn guard_before_network(&mut self, lease: NonZeroU64) -> io::Result<()> {
        check_image()?;
        if self
            .journal
            .as_ref()
            .is_some_and(|journal| journal.previous.is_some())
        {
            self.recover(false)?;
        }
        table(self.journal.as_ref())?;
        let states = [
            family(false, self.journal.is_some())?,
            family(true, self.journal.is_some())?,
        ];
        let previous = self.journal.as_ref().map(|journal| journal.lease);
        self.journal = Some(Journal {
            schema_version: 1,
            lease,
            interface: "br-lan".into(),
            block: true,
            previous,
        });
        self.persist()?;
        let plan = self.journal.as_ref().ok_or_else(refused)?.plan()?;
        self.replace_table(&plan, plan.after_exit(false).as_deref())?;
        self.journal.as_mut().ok_or_else(refused)?.previous = None;
        self.persist()?;
        for state in states {
            if state.rule {
                run(
                    IP,
                    &[
                        state.flag(),
                        "rule",
                        "del",
                        "pref",
                        RULE_PRIORITY,
                        "iif",
                        "br-lan",
                        "fwmark",
                        MARK,
                        "lookup",
                        ROUTE_TABLE,
                        "protocol",
                        PROTOCOL,
                    ],
                )?;
            }
            if state.route {
                run(
                    IP,
                    &[
                        state.flag(),
                        "route",
                        "del",
                        "local",
                        state.prefix(),
                        "dev",
                        "lo",
                        "table",
                        ROUTE_TABLE,
                        "proto",
                        PROTOCOL,
                    ],
                )?;
            }
        }
        Ok(())
    }
    /// Caller must verify that the owned core has opened all required listeners.
    pub fn activate(&mut self) -> io::Result<()> {
        check_platform()?;
        for ipv6 in [false, true] {
            let state = family(ipv6, true)?;
            if !state.rule || !state.route {
                return Err(refused());
            }
        }
        let plan = self.journal.as_ref().ok_or_else(refused)?.plan()?;
        self.replace_table(&plan, Some(&plan.activate()))
    }
    /// Cleanup deliberately works even when a conflicting global setting changed.
    pub fn recover(&mut self, explicit_stop: bool) -> io::Result<()> {
        let Some(journal) = self.journal.clone() else {
            table(None)?;
            family(false, false)?;
            family(true, false)?;
            return Ok(());
        };
        let states = [family(false, true)?, family(true, true)?];
        let plan = journal.plan()?;
        let next = plan.after_exit(explicit_stop);
        self.replace_table(&plan, next.as_deref())?;
        for state in states {
            if state.rule {
                run(
                    IP,
                    &[
                        state.flag(),
                        "rule",
                        "del",
                        "pref",
                        RULE_PRIORITY,
                        "iif",
                        "br-lan",
                        "fwmark",
                        MARK,
                        "lookup",
                        ROUTE_TABLE,
                        "protocol",
                        PROTOCOL,
                    ],
                )?;
            }
            if state.route {
                run(
                    IP,
                    &[
                        state.flag(),
                        "route",
                        "del",
                        "local",
                        state.prefix(),
                        "dev",
                        "lo",
                        "table",
                        ROUTE_TABLE,
                        "proto",
                        PROTOCOL,
                    ],
                )?;
            }
        }
        if next.is_none() {
            self.journal = None;
        } else {
            self.journal.as_mut().ok_or_else(refused)?.previous = None;
        }
        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn cleanup_refuses_foreign_or_expanded_routing_objects() {
        let rule = json!({"priority":100,"src":"all","fwmark":"0xe115ace","iif":"br-lan","table":41111,"protocol":242});
        assert!(owned_rule(&rule));
        for (key, value) in [
            ("iif", json!("eth0")),
            ("fwmark", json!("0x1")),
            ("protocol", json!("boot")),
            ("goto", json!(32766)),
            ("fwmask", json!("0xff")),
        ] {
            let mut changed = rule.clone();
            changed[key] = value;
            assert!(!owned_rule(&changed));
        }
        let route = json!({"type":"local","dst":"default","dev":"lo","table":41111,"protocol":242,"metric":1024,"pref":"medium","flags":[]});
        assert!(owned_route(&route));
        for (key, value) in [
            ("type", json!("unicast")),
            ("dst", json!("10.0.0.0/8")),
            ("gateway", json!("10.0.11.1")),
            ("protocol", json!("static")),
        ] {
            let mut changed = route.clone();
            changed[key] = value;
            assert!(!owned_route(&changed));
        }
    }
    #[test]
    fn journal_only_transfers_the_recorded_activation() {
        let journal = Journal {
            schema_version: 1,
            lease: NonZeroU64::new(2).unwrap(),
            interface: "br-lan".into(),
            block: true,
            previous: Some(NonZeroU64::MIN),
        };
        assert!(journal.owns("elysium.world/0000000000000001"));
        assert!(journal.owns("elysium.world/0000000000000002"));
        assert!(!journal.owns("elysium.world/0000000000000003"));
        assert!(!journal.owns("foreign"));
        assert!(journal.plan().unwrap().after_exit(false).is_some());
        let mut bad = journal;
        bad.interface = "lo".into();
        assert!(bad.plan().is_err());
    }
}
