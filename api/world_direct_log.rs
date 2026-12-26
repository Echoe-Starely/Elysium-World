use serde_json::Value;
use std::net::IpAddr;

/// Project the native core's exceptional DIRECT dial events into the World log.
pub(super) fn render(message: &str) -> Option<String> {
    let (tag, raw) = message.split_once(' ')?;
    if !matches!(tag, "world-direct-target" | "world-direct-dial") || raw.len() > 1024 {
        return None;
    }
    let v: Value = serde_json::from_str(raw).ok()?;
    let instance = v["instance"].as_str()?;
    if instance.len() != 16 || !instance.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let id = v["connectionId"].as_str()?.parse::<u64>().ok()?;
    let transport = match v.get("transport").map(Value::as_str) {
        None | Some(Some("tcp")) => "TCP",
        Some(Some("udp")) => "UDP",
        _ => return None,
    };
    let prefix = format!("直连 {transport} #{id} [{instance}]");
    if tag == "world-direct-target" {
        let source = v["source"].as_str()?.parse::<IpAddr>().ok()?.to_canonical();
        let host = v["target"].as_str()?.trim_end_matches('.');
        let host = if let Ok(ip) = host.parse::<IpAddr>() {
            match ip.to_canonical() {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            }
        } else {
            if host.len() > 253
                || !host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return None;
            }
            host.to_ascii_lowercase()
        };
        let port = u16::try_from(v["port"].as_u64()?).ok()?;
        let summary = match (v["result"].as_str()?, v["lastStage"].as_str()?) {
            ("failed", "direct-dns") => "解析失败",
            ("timeout", "direct-dns") => "解析超时",
            ("failed", _) => "连接失败",
            ("timeout", _) => "连接超时",
            ("primary", _) => "采用首选地址",
            ("backup", _) => "采用备用地址",
            _ => return None,
        };
        return (port > 0).then(|| format!("{prefix} · {source} → {host}:{port} · {summary}"));
    }
    let index = v["index"].as_u64()?;
    let count = v["candidateCount"].as_u64()?;
    let attempts = v["attemptCount"].as_u64()?;
    let start = v["startMs"].as_u64()?;
    let end = v["endMs"].as_u64()?;
    if index == 0 || index > count || attempts == 0 || attempts > count || start > end {
        return None;
    }
    let family = match v["family"].as_str()? {
        "ipv4" => "IPv4",
        "ipv6" => "IPv6",
        _ => return None,
    };
    let trigger = match v["trigger"].as_str()? {
        "primary" => "首选",
        "staggered" if transport == "UDP" => "前一候选未响应，启动备用",
        "staggered" => "前一候选仍在等待，启动备用",
        "after-error" => "前一候选失败，启动备用",
        _ => return None,
    };
    let outcome = match v["attemptResult"].as_str()? {
        "connected" if v["winner"].as_u64()? == index => "已采用",
        "failed" => match v["error"].as_str() {
            Some("connection-refused") => "连接被拒绝",
            Some("connection-reset") => "连接被重置",
            Some("network-unreachable") => "网络不可达",
            Some("host-unreachable") => "主机不可达",
            Some("address-unavailable") => "地址不可用",
            Some("permission-denied") => "连接权限不足",
            _ => "连接失败",
        },
        "timeout" => "超时",
        "cancelled" => "已取消",
        _ => return None,
    };
    Some(format!(
        "{prefix} · 候选 {index}/{count} {family} · +{start} ms {trigger} · +{end} ms {outcome}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_ordered_metadata_and_refuses_untrusted_text() {
        let mut event = json!({"instance":"aa000000000000bb","connectionId":"17","candidateCount":2,
            "attemptCount":2,"index":2,"winner":2,"family":"ipv4","trigger":"staggered",
            "attemptResult":"connected","startMs":300,"endMs":303,"error":"private text"});
        let line = |event: &Value| render(&format!("world-direct-dial {event}"));
        assert_eq!(
            line(&event).unwrap(),
            "直连 TCP #17 [aa000000000000bb] · 候选 2/2 IPv4 · +300 ms 前一候选仍在等待，启动备用 · +303 ms 已采用"
        );
        event["endMs"] = json!(299);
        assert!(line(&event).is_none());
        event["endMs"] = json!(304);
        event["instance"] = json!("internal host");
        assert!(line(&event).is_none());
    }

    #[test]
    fn prints_only_a_valid_client_and_destination() {
        let mut v = json!({"instance":"aa000000000000bb","connectionId":"17","source":"::ffff:192.0.2.3","target":"CDN.Example.","port":443,"result":"backup","lastStage":"direct"});
        let line = |v: &Value| render(&format!("world-direct-target {v}"));
        assert!(
            line(&v)
                .unwrap()
                .ends_with("192.0.2.3 → cdn.example:443 · 采用备用地址")
        );
        v["target"] = json!("2001:db8::1");
        v["result"] = json!("timeout");
        v["lastStage"] = json!("direct-dns");
        assert!(line(&v).unwrap().ends_with("[2001:db8::1]:443 · 解析超时"));
        v["target"] = json!("cdn.example/?token=secret");
        assert!(line(&v).is_none());
    }

    #[test]
    fn labels_udp_candidate_switches_without_accepting_unknown_transports() {
        let mut event = json!({"instance":"aa000000000000bb","connectionId":"17","transport":"udp",
            "candidateCount":2,"attemptCount":2,"index":2,"winner":2,"family":"ipv4",
            "trigger":"staggered","attemptResult":"connected","startMs":300,"endMs":303});
        assert_eq!(
            render(&format!("world-direct-dial {event}")).unwrap(),
            "直连 UDP #17 [aa000000000000bb] · 候选 2/2 IPv4 · +300 ms 前一候选未响应，启动备用 · +303 ms 已采用"
        );
        for invalid in [json!("quic"), json!(42), Value::Null] {
            event["transport"] = invalid;
            assert!(render(&format!("world-direct-dial {event}")).is_none());
        }
    }
}
