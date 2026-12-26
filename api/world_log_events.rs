//! Project World syslog records to labels and validated timeout endpoints.
#[path = "world_direct_log.rs"]
mod direct_log;

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;

const MAX_ENTRIES: usize = 60;

// The private control socket has a full name-to-ID dictionary. Only expose
// aliases used by this snapshot's recent events and made of public route terms.
// Arbitrary user-defined names can contain endpoints, usernames or passwords.
pub(super) fn diagnostic_node_labels(status: &Value) -> Value {
    let mut labels = serde_json::Map::new();
    let Some(nodes) = status["diagnosticNodeIds"].as_object() else { return Value::Object(labels); };
    let Some(events) = status["diagnostics"]["recentPathEvents"].as_array() else { return Value::Object(labels); };
    let ids: std::collections::BTreeSet<&str> = events.iter().take(64)
        .flat_map(|event| ["front","landing"].into_iter().filter_map(move |role| event["path"][role].as_str()))
        .filter(|id| id.len() == 17 && id.starts_with('n') && id[1..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .collect();
    for (name, id) in nodes {
        if let Some(id) = id.as_str()
            && ids.contains(id) && public_alias(name)
        {
            labels.insert(id.into(), Value::String(name.clone()));
        }
    }
    Value::Object(labels)
}

fn public_alias(name: &str) -> bool {
    if name.len() > 128 || name.is_empty() { return false; }
    let mut has_region = false;
    let mut has_number = false;
    let mut words = 0;
    for word in name.split(|c: char| matches!(c,' '|'-'|'_'|'|'|'·') || ('🇦'..='🇿').contains(&c)).filter(|w| !w.is_empty()) {
        words += 1;
        match word.to_ascii_lowercase().as_str() {
            "hk"|"hong"|"kong"|"tw"|"taiwan"|"jp"|"japan"|"tokyo"|"sg"|"singapore"|
            "uk"|"gb"|"united"|"kingdom"|"us"|"states"|"ca"|"canada"|"de"|"germany"|
            "kr"|"korea"|"nl"|"netherlands"|"fr"|"france"|"au"|"australia"|"in"|"india"|
            "香港"|"台湾"|"台灣"|"日本"|"东京"|"東京"|"新加坡"|"美国"|"美國"|"英国"|"英國"|
            "东京静态ip"|"日本东京静态ip"|"東京靜態ip"|"日本東京靜態ip" => has_region = true,
            "wd"|"webshare"|"mitce"|"kuromis"|"static"|"ip"|"residential"|"住宅"|"节点"|"節點"|"n"|"u" => (),
            w if !has_number && w.len() <= 3 && w.bytes().all(|b| b.is_ascii_digit()) => has_number = true,
            _ => return false,
        }
    }
    has_region && words <= 8
}

struct TimeoutGroup<'a> {
    index: usize,
    source: IpAddr,
    port: u16,
    protocol: &'a str,
    first_seen: &'a str,
    last_seen: &'a str,
    count: usize,
    targets: BTreeMap<String, usize>,
}

pub(super) fn observed_logs(input: &str) -> Value {
    let mut world = Vec::new();
    let mut core = Vec::new();
    let mut groups: Vec<TimeoutGroup> = Vec::new();
    let mut rejects = BTreeMap::new();
    for line in input.lines().rev() {
        let Some((stamp, tag, message)) = syslog_record(line) else {
            continue;
        };
        if tag == "elysium-world"
            && world.len() < MAX_ENTRIES
            && let Some(event) = world_event(message)
        {
            world.push(format!("{stamp} · {event}"));
        }
        if !is_core_tag(tag) {
            continue;
        }
        if let Some((ingress, count)) = policy_reject(message) {
            let row = rejects.entry(ingress).or_insert((stamp, stamp, 0u64));
            row.0 = stamp;
            row.2 = row.2.saturating_add(count);
            continue;
        }
        if let Some((protocol, source, port, host)) = dial_timeout(message) {
            let group = groups.iter_mut().find(|group| {
                (group.protocol, group.source, group.port) == (protocol, source, port)
            });
            if let Some(group) = group {
                group.first_seen = stamp;
                group.count += 1;
                *group.targets.entry(host).or_default() += 1;
            } else if core.len() < MAX_ENTRIES {
                groups.push(TimeoutGroup {
                    index: core.len(),
                    protocol,
                    source,
                    port,
                    first_seen: stamp,
                    last_seen: stamp,
                    count: 1,
                    targets: BTreeMap::from([(host, 1)]),
                });
                // Reserve the position of the newest occurrence. Keep reading
                // older lines so a full display still counts all its retries.
                core.push(String::new());
            }
        } else if core.len() < MAX_ENTRIES
            && let Some(event) = direct_log::render(message).or_else(|| core_event(message).map(str::to_owned))
        {
            core.push(format!("{stamp} · {event}"));
        }
    }
    let mut timeouts = Vec::with_capacity(groups.len());
    for group in groups {
        let time = if group.first_seen == group.last_seen {
            group.last_seen.to_owned()
        } else {
            format!("{} – {}", group.first_seen, group.last_seen)
        };
        core[group.index] = format!(
            "{time} · {} → {} {} 连接超时 {} 次",
            group.source, group.protocol, group.port, group.count
        );
        let targets: Vec<_> = group
            .targets
            .into_iter()
            .map(|(host, count)| json!({"host": host, "count": count}))
            .collect();
        timeouts.push(json!({
            "index": group.index, "protocol": group.protocol, "source": group.source,
            "port": group.port, "firstSeen": group.first_seen, "lastSeen": group.last_seen,
            "count": group.count, "targets": targets,
        }));
    }
    let rejects: Vec<_> = rejects.into_iter().map(|(ingress,(first,last,count))|
        json!({"ingress":ingress,"firstSeen":first,"lastSeen":last,"count":count})).collect();
    json!({"schemaVersion":1,"world":world,"core":core,"coreTimeouts":timeouts,"policyRejects":rejects,"kernel":null})
}

fn policy_reject(message: &str) -> Option<(&'static str, u64)> {
    let raw = message.strip_prefix("world-policy-reject ")?;
    if raw.len() > 256 { return None; }
    let value: Value = serde_json::from_str(raw).ok()?;
    let ingress = match value["ingress"].as_str()? {
        "socks" => "socks", "transparentTcp" => "transparentTcp",
        "transparentUdp" => "transparentUdp", _ => return None,
    };
    let count = value["count"].as_u64()?;
    (count > 0 && count <= value["total"].as_u64()?).then_some((ingress, count))
}

fn syslog_record(line: &str) -> Option<(&str, &str, &str)> {
    let (header, message) = line.split_once(": ")?;
    let (prefix, tag) = header.rsplit_once(' ')?;
    let (stamp, facility) = prefix.rsplit_once(' ')?;
    if !matches!(
        facility,
        "daemon.debug"
            | "daemon.info"
            | "daemon.notice"
            | "daemon.warn"
            | "daemon.err"
            | "daemon.crit"
            | "user.notice"
            | "user.warn"
            | "user.err"
    ) || !valid_stamp(stamp)
    {
        return None;
    }
    Some((stamp, tag, message))
}

fn valid_stamp(stamp: &str) -> bool {
    if !(23..=24).contains(&stamp.len())
        || !stamp
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b' ' || byte == b':')
    {
        return false;
    }
    let fields: Vec<_> = stamp.split_whitespace().collect();
    let [day, month, date, time, year] = fields.as_slice() else {
        return false;
    };
    matches!(*day, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
        && matches!(
            *month,
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
        )
        && date.parse::<u8>().is_ok_and(|day| (1..=31).contains(&day))
        && time.len() == 8
        && time.bytes().enumerate().all(|(index, byte)| {
            if index == 2 || index == 5 {
                byte == b':'
            } else {
                byte.is_ascii_digit()
            }
        })
        && year.len() == 4
        && year.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_core_tag(tag: &str) -> bool {
    let name=tag.split_once('[').map_or(tag,|p|p.0);
    matches!(name,"world-core"|"elysium-world"|"elysium-world-runner")
}
fn world_event(message:&str)->Option<&'static str>{
    Some(match message {
        "runtime starting"=>"World 正在启动",
        "runtime stopped"=>"World 已停止",
        "runtime ready"=>"World 网络接管已就绪",
        "runtime networkPolicyFailed"=>"World 网络接管规则安装失败",
        "runtime readinessTimedOut"=>"World 内核启动等待超时",
        _ => return None,
    })
}
fn dial_timeout(message:&str)->Option<(&'static str,IpAddr,u16,String)> {
    let raw=message.strip_prefix("world-timeout ")?;
    if raw.len()>1024{return None}
    let v:Value=serde_json::from_str(raw).ok()?;
    let proto=match v["network"].as_str()? {"tcp"=>"TCP","udp"=>"UDP",_=>return None};
    let port=u16::try_from(v["port"].as_u64()?).ok()?;
    let source=v["source"].as_str()?.parse::<IpAddr>().ok()?.to_canonical();
    let host=v["target"].as_str()?.trim_end_matches('.');
    let target=if let Ok(ip)=host.parse::<IpAddr>() {ip.to_canonical().to_string()} else {
        if host.len()>253 || !host.split('.').all(|label|!label.is_empty() && label.len()<=63 &&
            !label.starts_with('-') && !label.ends_with('-') &&
            label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')){return None}
        host.to_ascii_lowercase()
    };
    (port>0).then_some((proto,source,port,target))
}
fn core_event(message:&str)->Option<&'static str>{
    Some(if message.starts_with("route failed: policy (") {"World 策略处理未完成，原因未细分"}
    else if message.starts_with("route failed: policy-dns (") {"World 分流地址解析失败"}
    else if message.starts_with("route failed: direct (") || message.starts_with("route failed: direct-dns (") {"World 直连出站失败"}
    else if message.starts_with("route failed: ") {"World 代理链路连接失败"}
    else if message.starts_with("listener accept failed: "){"World 入站监听出错"}
    else if message.starts_with("control listener: "){"World 控制通道出错"}
    else if message.starts_with("DNS TCP listener: ")||message.starts_with("DNS UDP listener: "){"World DNS 监听出错"}
    else if message=="policy state renamed; directory sync failed"{"World 策略状态同步失败"}
    else {return None})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn returns_only_recognised_public_aliases_used_in_recent_paths() {
        let labels=diagnostic_node_labels(&json!({
            "diagnosticNodeIds":{"🇯🇵 Japan | 07":"n0000000000000001","webshare-东京静态ip":"n0000000000000002","auth.example/private":"n0000000000000003","Japan | 08":"n0000000000000004"},
            "diagnostics":{"recentPathEvents":[{"path":{"front":"n0000000000000001","landing":"n0000000000000002"}},{"path":{"front":"n0000000000000003"}}]}
        }));
        assert_eq!(labels, json!({"n0000000000000001":"🇯🇵 Japan | 07","n0000000000000002":"webshare-东京静态ip"}));
        assert!(!public_alias("Japan | 123456"));
        assert!(!public_alias("Japan | privatepassword"));
    }
    #[test]
    fn separates_rejects_from_failures_and_merges_only_confirmed_deltas() {
        let record = |msg: &str| format!("Wed Nov 25 01:45:00 2026 daemon.err world-core[41]: {msg}\n");
        let input = [
            r#"world-policy-reject {"ingress":"transparentTcp","count":4,"total":15}"#,
            r#"world-policy-reject {"ingress":"transparentTcp","count":6,"total":21}"#,
            r#"world-policy-reject {"ingress":"socks","count":1,"total":3}"#,
            r#"world-policy-reject {"ingress":"private.test","count":1,"total":1}"#,
            r#"world-policy-reject {"ingress":"socks","count":9,"total":2}"#,
            "route failed: policy (PermissionDenied)", "route failed: front-tls (Other)",
        ].map(record).concat();
        let observed = observed_logs(&input);
        assert_eq!(observed["policyRejects"].as_array().unwrap().len(), 2);
        assert_eq!(observed["policyRejects"][0]["count"], 1);
        assert_eq!(observed["policyRejects"][1]["count"], 10);
        assert_eq!(observed["core"].as_array().unwrap().len(), 2);
        assert!(observed["core"][1].as_str().unwrap().contains("原因未细分"));
        assert!(!observed.to_string().contains("private.test"));
    }
    #[test]
    fn groups_only_same_device_protocol_and_port_and_rejects_private_paths() {
        let log=concat!(
            "Wed Nov 25 01:45:00 2026 daemon.err elysium-world[1]: world-timeout {\"network\":\"tcp\",\"source\":\"10.0.0.8\",\"target\":\"a.test\",\"port\":443}\n",
            "Wed Nov 25 01:45:01 2026 daemon.err elysium-world[1]: world-timeout {\"network\":\"tcp\",\"source\":\"10.0.0.8\",\"target\":\"b.test\",\"port\":443}\n",
            "Wed Nov 25 01:45:02 2026 daemon.err elysium-world[1]: world-timeout {\"network\":\"tcp\",\"source\":\"10.0.0.8\",\"target\":\"a.test/?private=yes\",\"port\":443}\n",
        );
        let receipt=observed_logs(log);let group=&receipt["coreTimeouts"][0];
        assert_eq!(group["count"],2);assert_eq!(group["targets"].as_array().unwrap().len(),2);
        assert!(!receipt.to_string().contains("private"));
    }
}
