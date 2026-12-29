//! Node-only inputs. Never resolve a link, load a file or install policy from it.
use crate::subscription::{MAX_INPUT_BYTES, MAX_NODE_ENTRIES};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use url::Url;

fn decode(s: &str) -> Option<String> {
    for codec in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(raw) = codec.decode(s) {
            return String::from_utf8(raw).ok();
        }
    }
    None
}
fn unescape(s: &str) -> Option<String> {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .ok()
        .map(|v| v.into_owned())
}
fn boolean(s: &str) -> Option<bool> {
    match s {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}
fn kind(s: &str) -> Option<&'static str> {
    match s.split_once("://")?.0.to_ascii_lowercase().as_str() {
        "hy2" | "hysteria2" => Some("hysteria2"),
        "ss" => Some("ss"),
        "ssr" => Some("ssr"),
        "vmess" => Some("vmess"),
        "vless" => Some("vless"),
        "trojan" => Some("trojan"),
        "tuic" => Some("tuic"),
        "anytls" => Some("anytls"),
        _ => None,
    }
}
fn transport(n: &mut Value, network: &str, host: &str, path: &str, service: &str) -> Option<()> {
    match network {
        "tcp" | "" if host.is_empty() && path.is_empty() && service.is_empty() => {}
        "ws" if service.is_empty() => {
            n["network"] = "ws".into();
            n["ws-opts"] = json!({"path":if path.is_empty(){"/"}else{path}});
            if !host.is_empty() {
                n["ws-opts"]["headers"] = json!({"Host":host})
            }
        }
        "grpc" => {
            n["network"] = "grpc".into();
            let name = if !service.is_empty() { service } else { path };
            if !name.is_empty() {
                n["grpc-opts"] = json!({"grpc-service-name":name})
            }
            if !host.is_empty() {
                n["grpc-opts"]["grpc-authority"] = host.into()
            }
        }
        _ => return None,
    }
    Some(())
}

fn vmess(text: &str) -> Option<Value> {
    let json = decode(text)?;
    let v: Value = serde_json::from_str(&json).ok()?;
    if !v.is_object()
        || [
            "type",
            "tls",
            "net",
            "sni",
            "alpn",
            "fp",
            "scy",
            "serviceName",
            "path",
            "host",
        ]
        .iter()
        .any(|field| v.get(*field).is_some_and(|f| !f.is_string()))
        || v.get("security").is_some()
        || v.get("reality-opts").is_some()
        || v.get("pbk").is_some()
        || v.get("flow").is_some_and(|f| f != "")
        || v["id"].as_str()?.is_empty()
        || v["add"].as_str()?.is_empty()
    {
        return None;
    }
    let opt = |field: &str| v[field].as_str().unwrap_or("");
    let number = |field: &str| v[field].as_u64().or_else(|| opt(field).parse().ok());
    if !matches!(number("port")?, 1..=65535)
        || !matches!(opt("type"), "" | "none")
        || !matches!(opt("tls"), "" | "none" | "tls")
    {
        return None;
    }
    let mut n = json!({"type":"vmess","server":v["add"].as_str()?,"port":number("port")?,"uuid":v["id"].as_str()?,
        "cipher":opt("scy"),"alterId":if v.get("aid").is_none(){0}else{number("aid")?},
        "name":opt("ps"),"udp":true,"tls":opt("tls")=="tls"});
    for (from, to) in [
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("fp", "client-fingerprint"),
    ] {
        if !opt(from).is_empty() {
            n[to] = opt(from).into()
        }
    }
    if let Some(b) = v.get("allowInsecure") {
        n["skip-cert-verify"] = b.as_bool().or_else(|| boolean(b.as_str()?))?.into()
    }
    transport(
        &mut n,
        opt("net"),
        opt("host"),
        opt("path"),
        opt("serviceName"),
    )?;
    Some(n)
}

fn ssr(body: &str, fragment: &str) -> Option<Value> {
    let decoded = decode(body)?;
    let (main, query) = decoded
        .split_once("/?")
        .unwrap_or((decoded.trim_end_matches('/'), ""));
    let mut parts = main.rsplitn(6, ':');
    let password = decode(parts.next()?)?;
    let obfs = parts.next()?;
    let cipher = parts.next()?;
    let protocol = parts.next()?;
    let port = parts.next()?.parse::<u16>().ok()?;
    let server = parts.next()?.trim_matches(['[', ']']);
    if [server, obfs, cipher, protocol, &password]
        .iter()
        .any(|s| s.is_empty() || s.chars().any(char::is_control))
        || port == 0
    {
        return None;
    }
    let mut node = json!({"type":"ssr","server":server,"port":port,"cipher":cipher,"password":password,"protocol":protocol,"obfs":obfs,"name":unescape(fragment)?,"udp":true});
    let mut seen = BTreeSet::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if !seen.insert(key.clone()) {
            return None;
        }
        let field = match key.as_ref() {
            "obfsparam" => "obfs-param",
            "protoparam" => "protocol-param",
            "remarks" => "name",
            "group" => continue,
            "udpport" | "uot" if value == "0" => continue,
            _ => return None,
        };
        node[field] = decode(&value)?.into();
    }
    Some(node)
}

fn plugin(node: &mut Value, value: &str) -> Option<()> {
    let mut entries = value.split(';');
    let kind = match entries.next()? {
        "simple-obfs" | "obfs-local" | "obfs" => "obfs",
        name @ ("v2ray-plugin" | "gost-plugin" | "kcptun") => name,
        name @ ("shadow-tls" | "restls" | "jls") => name,
        _ => return None,
    };
    let mut opts = json!({});
    for pair in entries.filter(|p| !p.is_empty()) {
        let (name, arg) = pair.split_once('=').unwrap_or((pair, ""));
        let (field, setting) = match (kind, name) {
            ("obfs", "obfs" | "mode") if matches!(arg, "http" | "tls") => ("mode", arg.into()),
            ("obfs", "obfs-host" | "host") => ("host", arg.into()),
            (
                "v2ray-plugin" | "gost-plugin",
                "host" | "path" | "mode" | "fingerprint" | "name-cert-verify" | "certificate"
                | "private-key",
            )
            | ("shadow-tls", "certificate" | "private-key")
            | ("kcptun", "key" | "crypt" | "mode") => (name, arg.into()),
            ("v2ray-plugin" | "gost-plugin", "headers" | "ech-opts") => {
                let map: Value = serde_json::from_str(arg).ok()?;
                if !map.is_object() {
                    return None;
                }
                (name, map)
            }
            (
                "kcptun",
                "conn" | "autoexpire" | "scavengettl" | "mtu" | "ratelimit" | "sndwnd" | "rcvwnd"
                | "datashard" | "parityshard" | "dscp" | "nodelay" | "interval" | "resend" | "nc"
                | "sockbuf" | "smuxver" | "smuxbuf" | "framesize" | "streambuf" | "keepalive",
            ) => (name, arg.parse::<u32>().ok()?.into()),
            ("shadow-tls" | "restls" | "jls", "host" | "password" | "ca-str")
            | ("shadow-tls" | "restls", "name-cert-verify" | "fingerprint")
            | ("restls", "version-hint" | "restls-script")
            | ("jls", "username")
            | ("shadow-tls", "client-fingerprint") => (name, arg.into()),
            ("shadow-tls", "version") => (name, arg.parse::<u8>().ok()?.into()),
            ("shadow-tls" | "jls", "alpn") => (name, json!(arg.split(',').collect::<Vec<_>>())),
            ("shadow-tls" | "restls", "skip-cert-verify")
            | ("shadow-tls", "strict-mode")
            | ("restls", "force-tls12")
            | ("kcptun", "nocomp" | "acknodelay")
            | ("v2ray-plugin", "v2ray-http-upgrade" | "v2ray-http-upgrade-fast-open")
            | ("v2ray-plugin" | "gost-plugin", "tls" | "mux" | "skip-cert-verify") => {
                let flag = if !pair.contains('=') {
                    true
                } else if name == "mux" {
                    arg.parse::<u16>()
                        .map(|n| n > 0)
                        .ok()
                        .or_else(|| boolean(arg))?
                } else {
                    boolean(arg)?
                };
                (name, flag.into())
            }
            _ => return None,
        };
        if opts.get(field).is_some() {
            return None;
        }
        opts[field] = setting;
    }
    if kind == "obfs" && opts.get("mode").is_none() {
        return None;
    }
    node["plugin"] = kind.into();
    node["plugin-opts"] = opts;
    Some(())
}

fn parse_link(text: &str) -> Option<Value> {
    if text.len() > 32768 || text.chars().any(char::is_control) {
        return None;
    }
    let proto = kind(text)?;
    let (main, fragment) = text.split_once('#').unwrap_or((text, ""));
    let mut body = main.split_once("://")?.1.to_owned();
    if proto == "ssr" {
        return ssr(&body, fragment);
    }
    if proto == "vmess" && !body.contains('@') {
        return vmess(&body);
    }
    if proto == "ss" && !body.contains('@') {
        // Legacy Shadowsocks encodes the whole authority in standard Base64.
        if body.contains('?') {
            return None;
        }
        let full = decode(&body)?;
        let (user, addr) = full.rsplit_once('@')?;
        body = format!("{}@{}", URL_SAFE_NO_PAD.encode(user), addr);
    }
    let mut ports = None;
    if proto == "hysteria2" {
        let (authority, query) = body.split_once('?').unwrap_or((&body, ""));
        let authority = authority.trim_end_matches('/');
        let (credentials, address) = authority.rsplit_once('@')?;
        if let Some((server, port)) = address.rsplit_once(':')
            && !port.contains(']')
            && port.contains([',', '-'])
        {
            let first = port.split([',', '-']).next()?;
            ports = Some(port.to_owned());
            body = format!("{credentials}@{server}:{first}?{query}");
        }
    }
    let uri = Url::parse(&format!("{proto}://{body}")).ok()?;
    if !matches!(uri.path(), "" | "/") {
        return None;
    }
    let user = unescape(uri.username())?;
    let pass = uri
        .password()
        .map(unescape)
        .unwrap_or_else(|| Some(String::new()))?;
    let port = uri
        .port()
        .or_else(|| (proto == "hysteria2").then_some(443))?;
    let mut n = json!({"type":proto,"name":unescape(fragment)?,"server":uri.host_str()?.trim_matches(['[',']']),"port":port,"udp":true});
    if let Some(p) = ports {
        n["ports"] = p.into()
    }
    match proto {
        "ss" => {
            let value = if uri.password().is_some() {
                format!("{user}:{pass}")
            } else {
                decode(&user)?
            };
            let (method, key) = value.split_once(':')?;
            n["cipher"] = method.into();
            n["password"] = key.into();
        }
        "vless" | "vmess" if pass.is_empty() => n["uuid"] = user.into(),
        "tuic"
            if uri.password().is_none()
                && uri.query_pairs().any(|(k, v)| k == "version" && v == "4") =>
        {
            n["token"] = user.into();
        }
        "tuic" => {
            n["uuid"] = user.into();
            n["password"] = pass.into()
        }
        "hysteria2" | "trojan" | "anytls" => {
            n["password"] = if uri.password().is_some() {
                format!("{user}:{pass}")
            } else {
                user
            }
            .into()
        }
        _ => return None,
    }
    let (mut network, mut host, mut path, mut service) =
        (String::new(), String::new(), String::new(), String::new());
    let mut seen = BTreeSet::new();
    let mut reality = false;
    for (k, v) in uri.query_pairs() {
        let val = v.as_ref();
        let key = match k.as_ref() {
            "sni" | "peer" | "serverName" => "sni",
            "insecure" | "allowInsecure" | "skip-cert-verify" | "allow_insecure" => {
                "skip-cert-verify"
            }
            "mport" => "ports",
            "obfsParam" | "obfs-password" | "obfs_password" => "obfs-password",
            "hopInterval" | "hop-interval" => "hop-interval",
            "fp" => "client-fingerprint",
            "pinSHA256" => "fingerprint",
            "congestion_control" => "congestion-controller",
            "udp_relay_mode" => "udp-relay-mode",
            "packetEncoding" => "packet-encoding",
            "serviceName" | "service-name" => "serviceName",
            other => other,
        };
        if !seen.insert(key.to_owned()) {
            return None;
        }
        match key {
            "plugin" if proto == "ss" => plugin(&mut n, val)?,
            "udp-over-tcp" if proto == "ss" => n[key] = boolean(val)?.into(),
            "udp-over-tcp-version" if proto == "ss" && matches!(val, "1" | "2") => {
                n[key] = val.parse::<u8>().ok()?.into()
            }
            "dialer-proxy" if !val.trim().is_empty() && !val.chars().any(char::is_control) => {
                n[key] = val.into()
            }
            "version"
                if proto == "tuic"
                    && ((val == "4" && n.get("token").is_some())
                        || (val == "5" && n.get("uuid").is_some())) =>
            {
                n["version"] = val.parse::<u8>().ok()?.into()
            }
            "security" if matches!(proto, "vless" | "vmess" | "trojan") => {
                n["tls"] = match val {
                    "tls" | "reality" => true,
                    "none" => false,
                    _ => return None,
                }
                .into();
                reality = val == "reality";
                if reality && n.get("reality-opts").is_none() {
                    n["reality-opts"] = json!({})
                }
            }
            "type" => network = val.to_owned(),
            "path" => path = val.to_owned(),
            "host" => host = val.to_owned(),
            "serviceName" => service = val.to_owned(),
            "mode" if val == "gun" => {}
            "pbk" | "sid" if proto == "vless" => {
                n["reality-opts"][if key == "pbk" {
                    "public-key"
                } else {
                    "short-id"
                }] = val.into()
            }
            "skip-cert-verify" | "udp" | "disable-sni" | "disable-loss-compensation" => {
                n[key] = boolean(val)?.into()
            }
            "ports" if n.get("ports").is_some() => return None,
            "alpn"
            | "sni"
            | "ports"
            | "flow"
            | "encryption"
            | "up"
            | "down"
            | "obfs"
            | "obfs-password"
            | "hop-interval"
            | "fingerprint"
            | "client-fingerprint"
            | "packet-encoding"
            | "congestion-controller"
            | "udp-relay-mode" => n[key] = val.into(),
            "headerType" if val == "none" => {}
            _ => return None,
        }
    }
    if n.get("reality-opts").is_some() && (!reality || proto != "vless" || !seen.contains("pbk")) {
        return None;
    }
    if uri.username().is_empty() || port == 0 || n.get("password").is_some_and(|v| v == "") {
        return None;
    }
    transport(&mut n, &network, &host, &path, &service)?;
    Some(n)
}

/// None means this is not a share document. Some(None) is a rejected list.
pub(crate) fn parse(text: &str) -> Option<Option<Value>> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_INPUT_BYTES {
        return None;
    }
    let decoded;
    let first = text
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && !s.starts_with('#'))?;
    let raw = if first.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    }) {
        text
    } else {
        if !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_=\r\n".contains(&b))
        {
            return None;
        }
        decoded = decode(&text.replace(['\n', '\r'], ""))?;
        decoded.trim()
    };
    if !raw
        .lines()
        .take(MAX_NODE_ENTRIES + 1)
        .any(|s| kind(s.trim()).is_some())
    {
        return None;
    }
    let mut nodes = Vec::new();
    let mut names = BTreeSet::new();
    for (i, line) in raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if i >= MAX_NODE_ENTRIES {
            return Some(None);
        }
        let Some(mut node) = parse_link(line) else {
            continue;
        };
        let mut label = node["name"].as_str().unwrap_or("").trim().to_owned();
        if label.is_empty() {
            label = format!("{}-{}", node["type"].as_str()?, i + 1)
        }
        if matches!(
            label.as_str(),
            "DIRECT"
                | "REJECT"
                | "REJECT-DROP"
                | "PASS"
                | "GLOBAL"
                | "COMPATIBLE"
                | "World"
                | "Proxies"
        ) {
            label.push_str(" (node)");
        }
        if label.len() > 215 || label.chars().any(char::is_control) {
            continue;
        }
        if !names.insert(label.clone()) {
            label = format!("{label} ({})", i + 1);
            if !names.insert(label.clone()) {
                continue;
            }
        }
        node["name"] = label.into();
        nodes.push(node);
    }
    Some((!nodes.is_empty()).then(|| json!({"proxies":nodes})))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        profile_input::{inspect_document, render_document, validate_yaml},
        subscription::Catalog,
    };
    use std::collections::BTreeMap;

    #[test]
    fn share_document_is_data_and_inspection_never_includes_credentials() {
        let uuid = "96c321dc-e025-408b-8f5e-f98e9f9ec65a";
        let auth = URL_SAFE_NO_PAD.encode("aes-128-gcm:fixture-key");
        let legacy = STANDARD.encode("aes-256-gcm:key@localhost:5000");
        let vm=STANDARD.encode(json!({"v":"2","ps":"Name","add":"a.invalid","port":"443","id":uuid,"aid":"0","net":"ws","tls":"tls","path":"/abc","host":"web.invalid"}).to_string());
        let raw = format!(
            "invalid://unknown\nhy2://a%40b%3Ac@[::1]:430-432,450?sni=a.invalid&obfs=salamander&obfs-password=fixture-key#Name\nss://{auth}@a.invalid:1234#Name\nss://{legacy}#old\nvmess://{vm}\nvless://{uuid}@a.invalid:443?security=tls&type=grpc&serviceName=wire\ntuic://{uuid}:fixture-key@a.invalid:443?congestion_control=bbr&udp_relay_mode=native\ntrojan://fixture-key@a.invalid:443?type=ws&path=%2Ftest\nanytls://fixture-key@a.invalid:443"
        );
        for s in [
            raw.clone(),
            STANDARD.encode(&raw),
            URL_SAFE_NO_PAD.encode(&raw),
        ] {
            let bytes = s.as_bytes();
            assert_eq!(validate_yaml(bytes)["valid"], true);
            let summary = inspect_document(bytes).unwrap();
            assert_eq!(summary["nodes"].as_array().unwrap().len(), 8);
            for key in ["fixture-key", "a@b:c", uuid, "a.invalid"] {
                assert!(!summary.to_string().contains(key));
            }
            let doc = render_document(bytes, "rule").unwrap();
            assert_eq!(doc["rules"], json!(["MATCH,World"]));
            let n = &doc["proxies"];
            assert_eq!(n[0]["server"], "::1");
            assert_eq!(n[0]["password"], "a@b:c");
            assert_eq!(n[0]["ports"], "430-432,450");
            assert_eq!(n[1]["password"], "fixture-key");
            assert_ne!(n[1]["name"], n[0]["name"]);
            assert_eq!(n[2]["port"], 5000);
            assert_eq!(n[3]["ws-opts"]["path"], "/abc");
            assert_eq!(n[4]["grpc-opts"]["grpc-service-name"], "wire");
            assert_eq!(n[5]["congestion-controller"], "bbr");
            assert_eq!(n[6]["ws-opts"]["path"], "/test");
            let catalog = Catalog::parse_for_routing(bytes, &BTreeMap::new()).unwrap();
            assert_eq!(catalog.nodes().len(), 8);
            assert!(Catalog::validate_provider_payload(bytes).is_ok());
        }
    }

    #[test]
    fn ssr_sip002_and_tuic_token_survive_subscription_import() {
        let ssr=URL_SAFE_NO_PAD.encode(format!("[2001:db8::1]:8388:auth_aes128_sha1:aes-256-cfb:http_simple:{}/?remarks={}&obfsparam={}&protoparam={}",URL_SAFE_NO_PAD.encode("ssr-pw"),URL_SAFE_NO_PAD.encode("测试"),URL_SAFE_NO_PAD.encode("host.invalid"),URL_SAFE_NO_PAD.encode("55:token")));
        let links = format!(
            "ssr://{ssr}\nss://aes-128-gcm:pw@a.invalid:80/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dhost.invalid\nss://aes-128-gcm:pw@a.invalid:443?plugin=v2ray-plugin%3Bhost%3Dhost.invalid%3Bpath%3D%2Fwire%3Btls%3Bmux%3D0\ntuic://auth@peer.invalid:443?version=4"
        );
        let doc = render_document(STANDARD.encode(&links).as_bytes(), "rule").unwrap();
        let nodes = &doc["proxies"];
        assert_eq!(nodes[0]["name"], "测试");
        assert_eq!(nodes[0]["server"], "2001:db8::1");
        assert_eq!(nodes[0]["protocol-param"], "55:token");
        assert_eq!(nodes[0]["password"], "ssr-pw");
        assert_eq!(nodes[1]["plugin-opts"]["mode"], "http");
        assert_eq!(nodes[2]["plugin-opts"]["tls"], true);
        assert_eq!(nodes[2]["plugin-opts"]["mux"], false);
        let mut item = json!({});
        plugin(
            &mut item,
            "shadow-tls;host=test.invalid;password=p=1;version=3;strict-mode;alpn=h2,http/1.1",
        )
        .unwrap();
        assert_eq!(item["plugin-opts"]["version"], 3);
        assert_eq!(item["plugin-opts"]["strict-mode"], true);
        assert_eq!(item["plugin-opts"]["password"], "p=1");
        assert!(plugin(&mut item, "restls;host=a;host=b").is_none());
        assert_eq!(nodes[2]["plugin-opts"]["path"], "/wire");
        assert_eq!(nodes[3]["token"], "auth");
        assert!(
            parse_link("ss://a:p@host:9?plugin=obfs-local%3Bobfs%3Dtls%3Bcommand%3Dno").is_none()
        );
        assert!(parse_link("tuic://id:pw@host:9?version=4").is_none());
        assert!(parse_link("ssr://bad-input").is_none());
    }

    #[test]
    fn encoded_plugins_keep_their_types_and_predecessor() {
        let kcp=parse_link("ss://aes-128-gcm:pw@a.invalid:443/?plugin=kcptun%3Bkey%3Dtest%3Bmtu%3D1200%3Bnocomp%3Bsmuxver%3D2&udp-over-tcp=1&udp-over-tcp-version=2&dialer-proxy=Via").unwrap();
        assert_eq!(kcp["plugin-opts"]["mtu"], 1200);
        assert_eq!(kcp["plugin-opts"]["nocomp"], true);
        assert_eq!(kcp["udp-over-tcp-version"], 2);
        assert_eq!(kcp["dialer-proxy"], "Via");
        let ws=parse_link("ss://aes-128-gcm:pw@b.invalid:443/?plugin=gost-plugin%3Bmode%3Dwebsocket%3Btls%3Bmux%3D0%3Bpath%3D%2Fx").unwrap();
        assert_eq!(ws["plugin-opts"]["mux"], false);
        assert_eq!(ws["plugin-opts"]["path"], "/x");
        for value in [
            "kcptun;mtu=-1",
            "kcptun;mtu=1;mtu=2",
            "gost-plugin;command=x",
            "gost-plugin;headers=[]",
        ] {
            assert!(plugin(&mut json!({}), value).is_none());
        }
    }

    #[test]
    fn reject_invalid_links_and_never_strip_required_options() {
        for s in [
            "ss://invalid",
            "hy2://pass@example.invalid:0",
            "hy2://a.invalid:443",
            "hy2://a@b.invalid:443?insecure=1&allowInsecure=0",
            "hy2://a@b.invalid:443?obfs=foo&unknown=123",
            "vless://a@b.invalid:443?security=tls&pbk=test",
            "vless://a@b.invalid:443?type=unknown",
            "vless://a@b.invalid:443?security=reality",
            "tuic://id@b.invalid:443",
            "ss://user:pw@a:443?plugin=external",
        ] {
            assert!(matches!(parse(s), Some(None)), "{s}");
            assert!(render_document(s.as_bytes(), "rule").is_err());
        }
        let doc = parse("hy2://pass@x.invalid#DIRECT").unwrap().unwrap();
        assert_eq!(doc["proxies"][0]["port"], 443);
        let pair = parse("# list\nhy2://user:pass@node-one.invalid")
            .unwrap()
            .unwrap();
        assert_eq!(pair["proxies"][0]["password"], "user:pass");
        assert_eq!(pair["proxies"][0]["port"], 443);
        assert_ne!(doc["proxies"][0]["name"], "DIRECT");
        assert!(parse("proxies:\n  - name: 'hy2://not-a-link'").is_none());
    }
}
