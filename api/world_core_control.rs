use super::*;

// Each operation owns one connection. The socket directory and server are root-owned.
pub(super) fn native_request_at(socket: &Path, operation: &Value) -> io::Result<Value> {
    use std::io::{BufRead, BufReader};
    let mut stream = UnixStream::connect(socket)?;
    let seconds = if matches!(operation["op"].as_str(), Some("refresh" | "refreshproviders")) { 45 } else { 9 };
    stream.set_read_timeout(Some(Duration::from_secs(seconds)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    serde_json::to_writer(&mut stream, operation)?;
    stream.write_all(b"\n")?;
    let mut frame = Vec::new();
    let limit = 4 * 1024 * 1024;
    BufReader::new(stream.take(limit + 1)).read_until(b'\n', &mut frame)?;
    if frame.len() as u64 > limit || frame.pop() != Some(b'\n') {
        return Err(io::Error::other("invalid native control frame"));
    }
    let receipt: Value = serde_json::from_slice(&frame)?;
    receipt.get("result").cloned().ok_or_else(|| {
        let message = receipt["error"].as_str().unwrap_or_default();
        if let Some(code) = global_outbound_code(message) {
            return io::Error::other(TransitionError(code));
        }
        let timed_out = message.contains("timed out") || message.contains("timeout");
        io::Error::new(
            if timed_out {
                io::ErrorKind::TimedOut
            } else {
                io::ErrorKind::ConnectionAborted
            },
            "World core rejected the operation",
        )
    })
}
pub(super) fn native_request(operation: &Value) -> io::Result<Value> {
    native_request_at(Path::new(SOCKET), operation)
}
pub(super) fn native_status() -> io::Result<Value> {
    native_request(&json!({"op":"status"}))
}

pub(super) fn node_catalog(status: &Value) -> (Value, Value) {
    let mut nodes = serde_json::Map::new();
    let mut providers = serde_json::Map::new();
    for (name, kind) in [("DIRECT", "Direct"), ("REJECT", "Reject")] {
        nodes.insert(
            name.into(),
            json!({"name":name,"type":kind,"supported":true}),
        );
    }
    for (name, record) in status["nodes"].as_object().into_iter().flatten() {
        if !record.is_object() {
            continue;
        }
        let mut item = record.clone();
        if item["dialer-proxy"].is_null() {
            if let Some(fields) = item.as_object_mut() {
                fields.remove("dialer-proxy");
            }
        }
        item["name"] = json!(name);
        item["type"] = match record["type"].as_str().unwrap_or("") {
            "hysteria" => json!("Hysteria"),
            "hysteria2" | "hy2" => json!("Hysteria2"),
            "vless" => json!("Vless"),
            "socks5" => json!("Socks5"),
            "anytls" => json!("AnyTLS"),
            "trojan" => json!("Trojan"),
            "http" | "https" => json!("Http"),
            "vmess" => json!("Vmess"),
            "ss" => json!("Shadowsocks"),
            "tuic" => json!("Tuic"),
            "wireguard" => json!("WireGuard"),
            "snell" => json!("Snell"),
            "ssr" => json!("ShadowsocksR"),
            "gost-relay" => json!("GostRelay"),
            "ssh" => json!("Ssh"),
            "mieru" => json!("Mieru"),
            "sudoku" => json!("Sudoku"),
            "masque" => json!("Masque"),
            "trusttunnel" => json!("TrustTunnel"),
            "shadowquic" => json!("ShadowQuic"),
            "naive" => json!("Naive"),
            "openvpn" => json!("OpenVPN"),
            "tailscale" => json!("Tailscale"),
            "zerotier" => json!("ZeroTier"),
            "easytier" => json!("EasyTier"),
            "direct" => json!("Direct"),
            "reject" => json!("Reject"),
            "dns" => json!("Dns"),
            "rematch" => json!("Rematch"),
            other => json!(other),
        };
        if let Some(source) = record["provider"].as_str() {
            let data = providers
                .entry(source)
                .or_insert_with(|| json!({"vehicleType":"HTTP","proxies":[]}));
            data["proxies"].as_array_mut().unwrap().push(item.clone());
        }
        nodes.insert(name.clone(), item);
    }
    for (name, members) in status["groups"].as_object().into_iter().flatten() {
        let current = status["selections"].get(name).or_else(|| members.get(0));
        let kind = status["groupTypes"]
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("Selector");
        nodes.insert(
            name.clone(),
            json!({"name":name, "type":kind,"all":members,"now":current}),
        );
    }
    (json!({"proxies":nodes}), json!({"providers":providers}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_outbound_types_preserve_selected_hops() {
        let summary = json!({"groups":[{"name":"Front","members":["Node"]},
            {"name":"Sites","members":["Exit"]}]});
        for kind in [
            "anytls", "gost-relay", "hysteria", "hysteria2", "http", "mieru",
            "naive", "openvpn", "shadowquic", "snell", "socks5", "ss", "ssr",
            "ssh", "sudoku", "masque", "trusttunnel", "trojan", "tuic", "vless",
            "vmess", "wireguard", "easytier", "tailscale", "zerotier",
        ] {
            let status = json!({"groups":{"Front":["Node"],"Sites":["Exit"]},
                "selections":{"Front":"Node","Sites":"Exit"},
                "nodes":{"Node":{"type":kind,"supported":true},
                         "Exit":{"type":"socks5","supported":true,"dialer-proxy":"Front"}}});
            let (nodes, providers) = node_catalog(&status);
            let groups = native_nodes::Catalog::new(&nodes, &providers, &summary)
                .groups(Some("Sites"), 0, 5);
            assert_eq!(groups["groups"][0]["selectedHops"], json!(["Node", "Exit"]), "{kind}");
        }
    }
    #[test]
    fn native_socket_forwards_known_global_errors_without_leaking_other_errors() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        let socket = std::env::temp_dir().join(format!("world-control-mode-errors-{}.sock", std::process::id()));
        let endpoint = UnixListener::bind(&socket).unwrap();
        let allowed = [
            "world_global_outbound_required",
            "world_global_outbound_ambiguous",
            "world_global_outbound_unusable",
        ];
        let server = std::thread::spawn(move || {
            for message in allowed.into_iter().chain(["world_global_outbound_required: private provider details"]) {
                let (mut peer, _) = endpoint.accept().unwrap();
                let mut line = String::new();
                BufReader::new(peer.try_clone().unwrap()).read_line(&mut line).unwrap();
                assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), json!({"op":"mode","mode":"global"}));
                writeln!(peer, "{}", json!({"error":message})).unwrap();
            }
        });
        let request = json!({"op":"mode","mode":"global"});
        for code in allowed {
            let error = native_request_at(&socket, &request).unwrap_err();
            assert_eq!(world_transition_error(&error), Some(code));
        }
        let private = native_request_at(&socket, &request).unwrap_err();
        assert_eq!(world_transition_error(&private), None);
        assert_eq!(private.to_string(), "World core rejected the operation");
        server.join().unwrap();
        fs::remove_file(socket).unwrap();
    }

    #[test]
    fn native_socket_preserves_group_member_and_metadata_without_credentials() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        let socket = std::env::temp_dir().join(format!(
            "world-control-platform-{}.sock",
            std::process::id()
        ));
        let endpoint = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = endpoint.accept().unwrap();
            let mut line = String::new();
            BufReader::new(s.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap(),
                json!({"op":"status"})
            );
            let reply = json!({"result":{"active":"home","groups":{"Front":["JP"],"Sites":["Exit"]},"selections":{"Front":"JP","Sites":"Exit"},"nodes":{"JP":{"type":"hysteria2","provider":"airport","dialer-proxy":null,"udp":true,"supported":true},"Exit":{"type":"socks5","dialer-proxy":"Front","supported":true}}}});
            writeln!(s, "{reply}").unwrap();
        });
        let status = native_request_at(&socket, &json!({"op":"status"})).unwrap();
        let (nodes, providers) = node_catalog(&status);
        assert_eq!(nodes["proxies"]["DIRECT"]["type"], "Direct");
        assert_eq!(nodes["proxies"]["REJECT"]["supported"], true);
        let summary = json!({"groups":[{"name":"Front","providers":["airport"],"members":[]},{"name":"Sites","members":["Exit"]}]});
        let groups =
            native_nodes::Catalog::new(&nodes, &providers, &summary).groups(Some("Sites"), 0, 5);
        assert_eq!(groups["groups"][0]["selectedHops"], json!(["JP", "Exit"]));
        assert_eq!(
            providers["providers"]["airport"]["proxies"][0]["type"],
            "Hysteria2"
        );
        server.join().unwrap();
        fs::remove_file(socket).unwrap();
    }
}
