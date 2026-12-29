use super::*;
use serde_json::{Value, json};
mod provider_hosts;
mod route_dns;

/// Exercise the materialized Elysium-01 rule order and the shipped China datasets.
/// world_core_tcp_policy_dns.py hosts the echo service in a separate namespace.
/// Managed resolution rejects loopback and local links even for explicit hosts.
#[tokio::test]
#[ignore = "requires WORLD_DOMESTIC_BOOT and world_core_tcp_policy_dns.py --domestic-tests"]
async fn domestic_site_uses_direct_while_overseas_destinations_keep_the_landing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = std::path::PathBuf::from(std::env::var_os("WORLD_DOMESTIC_BOOT").unwrap());
    let boot: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let source = boot["profiles"][boot["active"].as_str().unwrap()]
        .as_str()
        .unwrap();
    let seeds = serde_json::from_value(boot["initial_provider_paths"].clone()).unwrap();
    let choices = serde_json::from_value(boot["initial_selections"].clone()).unwrap();
    let base = path.parent().unwrap();
    let inputs = Profile::read_inputs(source, base, true, &seeds)
        .await
        .unwrap();
    let (_, profile) = Profile::compile(inputs, &choices, source, base, None)
        .await
        .unwrap();
    let origin: std::net::SocketAddr = std::env::var("WORLD_DOMESTIC_ORIGIN")
        .unwrap()
        .parse()
        .unwrap();
    for domain in [
        "www.bilibili.com",
        "api.bilibili.com",
        "passport.bilibili.com",
        "s1.hdslb.com",
        "i0.hdslb.com",
        "upos-sz-mirrorali.bilivideo.com",
        "upos-sz-mirrorcos.bilivideo.cn",
        "api.biliapi.net",
        "b23.tv",
    ] {
        let target = Target::new(domain, origin.port()).unwrap();
        let (policy, route) = profile.decision(&target);
        assert_eq!(policy, "DIRECT", "{domain}");
        assert!(matches!(route, Route::Direct));
        let first = profile
            .graph
            .rules
            .iter()
            .position(|rule| {
                matches!(
                    rule.matcher.test(&target, None, ProcessOrigin::LanClient),
                    Match::Yes
                )
            })
            .unwrap();
        println!("{domain} -> {}", profile.rules()[first]);
        let local_dns = profile.dns().unwrap();
        let addresses = local_dns
            .resolve(crate::dns::Purpose::Direct, &target)
            .await
            .unwrap();
        assert_eq!(addresses, [origin]);
        let exchange = async {
            let mut stream = crate::open_route(route, &target)
                .await
                .map_err(|e| e.kind)
                .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
        };
        crate::dns::scope(
            Some(local_dns),
            tokio::time::timeout(Duration::from_secs(3), exchange),
        )
        .await
        .unwrap();
    }
    for name in ["github.com", "www.youtube.com"] {
        let target = Target::new(name, 443).unwrap();
        let (policy, route) = profile.decision(&target);
        assert!(
            matches!(
                route,
                Route::Proxy {
                    landing: Some(_),
                    ..
                }
            ),
            "{name}: {policy}"
        );
        println!("{name} -> {policy}/landing");
    }
}

fn sample() -> Value {
    json!({
        "proxies":[
            {"name":"落地","type":"socks5","server":"exit.invalid","port":1080,"dialer-proxy":"Proxies"}
        ],
        "proxy-providers":{"airport":{"type":"inline","payload":[
            {"name":"A","type":"trojan","server":"a.invalid","port":443,"password":"fixture"},
            {"name":"B","type":"anytls","server":"b.invalid","port":443,"password":"fixture"}
        ]}},
        "proxy-groups":[
            {"name":"机场","type":"select","use":["airport"]},
            {"name":"Proxies","type":"select","proxies":["机场","DIRECT","REJECT","落地"]},
            {"name":"落地ip","type":"select","proxies":["落地"]},
            {"name":"全部","type":"select","proxies":["落地ip","Proxies","DIRECT"]}
        ],
        "rules":["MATCH,全部"]
    })
}

fn compile(value: &Value, choices: &BTreeMap<String, String>) -> io::Result<Profile> {
    let catalog = Catalog::parse(&serde_json::to_vec(value)?).map_err(io::Error::other)?;
    Profile::from_graph(Arc::new(Graph::compile(catalog)?), choices, None)
}

#[test]
fn rematch_cycles_fail_closed_and_unknown_tables_fail_at_compile_time() {
    let mut doc = json!({
        "proxies": [{"name":"loop", "type":"rematch", "target-rematch-name":"again"}],
        "rules":["DOMAIN,example.test,loop", "MATCH,DIRECT"]
    });
    let choices = BTreeMap::new();
    let profile = compile(&doc, &choices).unwrap();
    let target = Target::new("example.test", 80).unwrap();
    assert!(matches!(profile.decision(&target).1, Route::Reject));
    doc["proxies"][0]["target-sub-rule"] = json!("absent");
    assert!(compile(&doc, &choices).is_err());
}

#[cfg(world_clients)]
#[test]
fn vmess_http_allows_multiple_header_values_without_control_characters() {
    use crate::clients::Settings;
    let mut node = json!({"type":"vmess","name":"test","server":"peer.test","port":443,
        "uuid":"2dbe67b1-44e8-40a9-b45c-c3415954e91b","alterId":0,"cipher":"auto",
        "network":"http","http-opts":{"headers":{"Host":["a.test", "b.test"]}}});
    assert!(Settings::parse(&node, false).is_some());
    node["http-opts"]["headers"]["Host"][1] = json!("b.test\r\n");
    assert!(Settings::parse(&node, false).is_none());
}

#[cfg(world_clients)]
#[test]
fn library_clients_require_inline_credentials_and_local_mesh_configuration() {
    use crate::clients::Settings;
    let mut ssh = json!({"type":"ssh", "name":"node", "server":"peer.test",
        "port":22, "username":"admin", "password":"test"});
    assert!(Settings::parse(&ssh, true).is_none());
    ssh["host-key"] = json!(["test-key"]);
    ssh["private-key"] = json!("/tmp/from-subscription");
    assert!(Settings::parse(&ssh, true).is_none());
    assert!(Settings::parse(&ssh, false).is_none());
    let mesh = json!({"type":"tailscale", "name":"test", "state-dir":"mesh"});
    assert!(Settings::parse(&mesh, false).is_none());
    let mut node = json!({"type":"gost-relay", "name":"node", "server":"peer.test",
        "port":443, "username":"user", "password":"test", "udp":true});
    assert!(Settings::parse(&node, false).is_some());
    node["ip-version"] = json!("ipv4-prefer");
    assert!(Settings::parse(&node, false).is_some());
    node["ip-version"] = json!("invalid");
    assert!(Settings::parse(&node, false).is_none());
    node["ip-version"] = json!("dual");
    node["routing-mark"] = json!(1);
    assert!(Settings::parse(&node, false).is_none());
    node["udp"] = json!("true");
    assert!(Settings::parse(&node, true).is_none());
}

#[test]
fn private_direct_requires_the_winning_local_private_cidr() {
    let compile_rules = |rules: Value, local| {
        let doc = json!({"proxies": [{"name":"unused", "type":"trojan",
            "server":"192.0.2.20", "port":443, "password":"fixture"}], "rules": rules});
        let catalog = Catalog::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
        let graph = Graph::compile_at(catalog, Path::new("."), local).unwrap();
        Profile::from_graph(Arc::new(graph), &BTreeMap::new(), None).unwrap()
    };
    let rules = json!([
        "IP-CIDR,10.73.2.15/32,DIRECT,no-resolve",
        "IP-CIDR6,fd73:2::15/128,DIRECT",
        "MATCH,DIRECT"
    ]);
    let local = compile_rules(rules.clone(), true);
    let remote = compile_rules(rules, false);
    let allows = |profile: &Profile, target: &str| {
        profile.explicitly_routes_private_ip(&target.parse().unwrap(), ProcessOrigin::LanClient)
    };
    for target in ["10.73.2.15:443", "[fd73:2::15]:443"] {
        assert!(allows(&local, target));
        assert!(!allows(&remote, target));
    }
    for target in [
        "10.73.2.16:443",
        "a.example:443",
        "127.0.0.1:443",
        "[fdfe:dcba:9876::2]:443",
    ] {
        assert!(!allows(&local, target));
    }
    let denied = compile_rules(
        json!([
            "IP-CIDR,10.73.2.15/32,REJECT,no-resolve",
            "IP-CIDR,10.73.2.15/32,DIRECT,no-resolve"
        ]),
        true,
    );
    let broad = compile_rules(json!(["IP-CIDR,0.0.0.0/0,DIRECT"]), true);
    assert!(!allows(&denied, "10.73.2.15:443"));
    assert!(!allows(&broad, "10.73.2.15:443"));
}

#[test]
fn retired_desktop_front_key_loads_but_never_routes() {
    let mut doc = sample();
    doc["elysium-desktop-fronts"] = json!([{
        "client":"10.23.1.12", "node":"A", "server":"A.INVALID.", "port":443, "type":"trojan"
    }]);
    let client = "10.23.1.12".parse().unwrap();
    let front = Target::new("a.invalid", 443).unwrap();
    let literal_ip = "203.0.113.4".parse().unwrap();
    let local = {
        let catalog = Catalog::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
        let graph = Graph::compile_at(catalog, Path::new("."), true).unwrap();
        Profile::from_graph(Arc::new(graph), &BTreeMap::new(), None).unwrap()
    };
    // The retired key keeps remote and local profiles loading.
    assert!(
        compile(&doc, &BTreeMap::new()).is_ok(),
        "remote profile with the retired key loads"
    );
    assert!(local.desktop_front(client, &front, None, false).is_none());
    assert!(
        local
            .desktop_front(client, &front, Some(literal_ip), false)
            .is_none()
    );
    assert!(local.desktop_front(client, &front, None, true).is_none());
    let literal: Target = "203.0.113.4:443".parse().unwrap();
    assert!(
        local
            .desktop_front(client, &literal, literal.ip(), false)
            .is_none()
    );
    assert!(local.desktop_alias(client, &front).is_none());
}

#[test]
fn original_landing_preconnect_switch_is_opt_in_and_version_scoped() {
    let mut value = sample();
    assert!(
        compile(&value, &BTreeMap::new())
            .unwrap()
            .standby()
            .is_none()
    );
    value["elysium-anytls-preconnect"] = true.into();
    assert!(
        compile(&value, &BTreeMap::new())
            .unwrap()
            .standby()
            .is_none()
    );
    value["elysium-socks5-preconnect"] = false.into();
    assert!(
        compile(&value, &BTreeMap::new())
            .unwrap()
            .standby()
            .is_none()
    );
    value["elysium-socks5-preconnect"] = true.into();
    value["elysium-anytls-preconnect"] = false.into();
    let current = compile(&value, &BTreeMap::new()).unwrap();
    let next = current.select("机场", "B").unwrap();
    assert!(!Arc::ptr_eq(
        &current.standby().unwrap(),
        &next.standby().unwrap()
    ));
    value["elysium-socks5-preconnect"] = "true".into();
    assert!(compile(&value, &BTreeMap::new()).is_err());
    value["elysium-socks5-preconnect"] = true.into();
    value["elysium-anytls-preconnect"] = "yes".into();
    assert!(compile(&value, &BTreeMap::new()).is_err());
}

#[cfg(world_clients)]
#[test]
fn chained_nodes_follow_selection_without_ever_falling_back_to_direct() {
    let target: Target = "example.invalid:443".parse().unwrap();
    let mut config = json!({"proxies":[
        {"name":"First","type":"http","server":"a.invalid","port":80},
        {"name":"Other","type":"socks5","server":"b.invalid","port":1080,"udp":true},
        {"name":"Relay","type":"ss","cipher":"aes-128-gcm","password":"test","server":"c.invalid","port":6443,"udp":true,"dialer-proxy":"Ingress"},
        {"name":"Exit","type":"ss","cipher":"aes-128-gcm","password":"test","server":"d.invalid","port":443,"udp":true,"dialer-proxy":"Relay"}
    ],"proxy-groups":[{"name":"Ingress","type":"select","proxies":["First","Other","DIRECT","Exit"]}],"rules":["MATCH,Exit"]});
    let first = compile(&config, &BTreeMap::new()).unwrap();
    assert_eq!(first.chain("Exit"), ["Exit", "Relay", "Ingress", "First"]);
    assert!(matches!(
        first.route(&target),
        Route::Proxy { udp: false, .. }
    ));
    assert!(first.nodes()["Exit"].get("desktopFront").is_none());
    assert!(first.select("Ingress", "DIRECT").is_err());
    assert!(first.select("Ingress", "Exit").is_err());
    let other = first.select("Ingress", "Other").unwrap();
    assert!(matches!(
        other.route(&target),
        Route::Proxy { udp: true, .. }
    ));
    assert!(!first.route(&target).same(other.route(&target)));
    assert_eq!(first.chain("Exit")[3], "First");

    let ss = config["proxies"][3].clone();
    config["proxies"][3] = json!({"name":"Exit","type":"hysteria2","server":"d.invalid","port":443,"password":"test","dialer-proxy":"Relay"});
    assert!(compile(&config, &BTreeMap::new()).is_err());
    assert!(
        compile(
            &config,
            &BTreeMap::from([("Ingress".into(), "Other".into())])
        )
        .is_ok()
    );
    config["proxies"][3] = ss;
    config["rules"] = json!(["MATCH,DIRECT"]);
    for via in ["missing", "DIRECT", "REJECT", "Exit", "Relay"] {
        config["proxies"][2]["dialer-proxy"] = json!(via);
        assert!(compile(&config, &BTreeMap::new()).is_err(), "{via}");
    }
}

#[cfg(world_clients)]
#[test]
fn chaining_depth_limit_includes_already_resolved_predecessors() {
    let mut nodes = vec![];
    for n in 0..33 {
        let mut node = json!({"name":format!("n{n:02}"),"type":"ss","server":"a.invalid",
            "port":443,"cipher":"aes-128-gcm","password":"test"});
        if n > 0 {
            node["dialer-proxy"] = json!(format!("n{:02}", n - 1));
        }
        nodes.push(node);
    }
    let mut config = json!({"proxies":nodes,"rules":["MATCH,n31"]});
    assert!(compile(&config, &BTreeMap::new()).is_err());
    config["proxies"].as_array_mut().unwrap().pop();
    assert_eq!(
        compile(&config, &BTreeMap::new())
            .unwrap()
            .chain("n31")
            .len(),
        32
    );
}

#[test]
fn udp_requires_both_selected_hops_and_a_datagram_capable_landing() {
    let target: Target = "site.invalid:443".parse().unwrap();
    let mut value = sample();
    let enabled =
        |profile: &Profile| matches!(profile.route(&target), Route::Proxy { udp: true, .. });
    for (protocol, first_udp, exit_udp, allowed) in [
        ("socks5", false, false, false),
        ("socks5", true, false, false),
        ("socks5", false, true, false),
        ("socks5", true, true, true),
        ("http", true, true, false),
        ("https", true, true, false),
    ] {
        value["proxy-providers"]["airport"]["payload"][0]["udp"] = first_udp.into();
        value["proxies"][0]["type"] = protocol.into();
        value["proxies"][0]["udp"] = exit_udp.into();
        let p = compile(&value, &BTreeMap::new()).unwrap();
        assert_eq!(enabled(&p), allowed);
        assert!(!enabled(&p.select("机场", "B").unwrap()));
        assert_eq!(enabled(&p.select("全部", "Proxies").unwrap()), first_udp);
    }
}

#[test]
fn nested_select_routes_preserve_old_snapshots_and_enforce_front_type() {
    let original = compile(&sample(), &BTreeMap::new()).unwrap();
    let target: Target = "site.invalid:443".parse().unwrap();
    let route_a = original.route(&target);
    assert!(matches!(
        route_a,
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    assert_eq!(original.groups()["机场"], ["A", "B"]);
    let switched = original.select("机场", "B").unwrap();
    assert!(!switched.route(&target).same(route_a));
    assert_eq!(original.selections()["机场"], "A");
    assert_eq!(original.fingerprint(), switched.fingerprint());
    for invalid in ["DIRECT", "REJECT", "落地", "missing"] {
        assert!(switched.select("Proxies", invalid).is_err());
    }
    assert!(matches!(
        original.select("全部", "Proxies").unwrap().route(&target),
        Route::Proxy { landing: None, .. }
    ));
    assert!(matches!(
        original.select("全部", "DIRECT").unwrap().route(&target),
        Route::Direct
    ));
}

#[test]
fn refresh_refuses_removed_selection_and_unsupported_protection() {
    let original = compile(&sample(), &BTreeMap::new())
        .unwrap()
        .select("机场", "B")
        .unwrap();
    let mut replacement = sample();
    replacement["proxy-providers"]["airport"]["payload"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(compile(&replacement, original.selections()).is_err());
    let mut insecure = sample();
    insecure["proxy-providers"]["airport"]["payload"][0]["type"] = "anytls".into();
    insecure["proxy-providers"]["airport"]["payload"][0]["skip-cert-verify"] = true.into();
    let initial = compile(&insecure, &BTreeMap::new()).unwrap();
    assert_eq!(initial.selections()["机场"], "B");
    assert!(initial.select("机场", "A").is_err());
    assert!(compile(&insecure, &BTreeMap::from([("机场".into(), "A".into())])).is_err());
    for via in ["missing", "", "DIRECT", "REJECT", "落地ip"] {
        let mut value = sample();
        value["proxies"][0]["dialer-proxy"] = via.into();
        assert!(compile(&value, &BTreeMap::new()).is_err());
    }
}

#[test]
fn ambiguous_domain_or_ip_rules_cannot_fall_through_to_a_different_path() {
    let mut value = sample();
    value["rules"] = json!(["DOMAIN-SUFFIX,red.invalid,落地ip", "MATCH,DIRECT"]);
    let profile = compile(&value, &BTreeMap::new()).unwrap();
    let route = |t: &str| profile.route(&t.parse().unwrap());
    assert!(matches!(
        route("sub.RED.invalid.:80"),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    assert!(matches!(route("notred.invalid:80"), Route::Direct));
    assert!(matches!(route("192.0.2.3:80"), Route::Reject));
    let (_, _, reason) = profile.decision_details(
        &"192.0.2.3:80".parse().unwrap(),
        Some("192.0.2.3".parse().unwrap()),
        ProcessOrigin::Unattributed,
    );
    assert_eq!(reason, RejectReason::MissingDomain);
    value["rules"] = json!(["DOMAIN,red.invalid,落地ip", "MATCH,全部"]);
    let same = compile(&value, &BTreeMap::new()).unwrap();
    assert!(matches!(
        same.route(&"192.0.2.3:80".parse().unwrap()),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    value["rules"] = json!([
        "IP-CIDR,192.0.2.0/24,Proxies",
        "IP-CIDR6,2001:db8::/32,Proxies",
        "MATCH,DIRECT"
    ]);
    let ip = compile(&value, &BTreeMap::new()).unwrap();
    assert!(matches!(
        ip.route(&"x.test:80".parse().unwrap()),
        Route::Reject
    ));
    assert!(matches!(
        ip.route(&"[2001:db8::a]:80".parse().unwrap()),
        Route::Proxy { landing: None, .. }
    ));
    assert!(matches!(
        ip.route(&"10.0.0.3:80".parse().unwrap()),
        Route::Direct
    ));
}

#[test]
fn unsupported_rules_group_name_collisions_and_duplicate_node_names_fail() {
    for rules in [
        json!(["GEOIP,CN,DIRECT", "MATCH,全部"]),
        json!(["MATCH,全部", "MATCH,DIRECT"]),
        json!(["MATCH,missing"]),
    ] {
        let mut value = sample();
        value["rules"] = rules;
        assert!(compile(&value, &BTreeMap::new()).is_err());
    }
    for name in ["落地", "Proxies", "DIRECT"] {
        let mut value = sample();
        value["proxy-providers"]["airport"]["payload"][0]["name"] = name.into();
        assert!(compile(&value, &BTreeMap::new()).is_err());
    }
}

#[test]
fn explicit_ip_match_works_after_unobservable_domain_rules_and_keeps_match_direct_guard() {
    let mut doc = sample();
    doc["rules"] = json!([
        "DOMAIN,protected.invalid,落地ip",
        "DOMAIN,blocked.invalid,REJECT",
        "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
        "IP-CIDR6,2001:db8::/32,Proxies,no-resolve",
        "MATCH,DIRECT"
    ]);
    let p = compile(&doc, &BTreeMap::new()).unwrap();
    assert!(matches!(
        p.route(&"192.0.2.7:443".parse().unwrap()),
        Route::Direct
    ));
    assert!(matches!(
        p.route(&"[2001:db8::1]:443".parse().unwrap()),
        Route::Proxy { landing: None, .. }
    ));
    assert!(matches!(
        p.route(&"198.51.100.1:443".parse().unwrap()),
        Route::Reject
    ));
    let ip = Some("192.0.2.7".parse().unwrap());
    assert_eq!(
        p.decision_with_address(&"protected.invalid:443".parse().unwrap(), ip)
            .0,
        "落地ip"
    );
    assert_eq!(
        p.decision_with_address(&"blocked.invalid:443".parse().unwrap(), ip)
            .0,
        "REJECT"
    );
    assert_eq!(
        p.decision_with_address(&"other.invalid:443".parse().unwrap(), ip)
            .0,
        "DIRECT"
    );
}

#[test]
fn telegram_rule_fragment_routes_official_addresses_without_widening_other_rules() {
    let fragment = include_str!(
        "../../../../Documentation/Development/World/20261127-ip-routing/telegram-rules.yaml"
    );
    let ranges: Vec<_> = fragment
        .lines()
        .filter_map(|line| line.strip_prefix("- "))
        .collect();
    assert_eq!(ranges.len(), 14);
    let mut doc = sample();
    let mut rules = vec!["DOMAIN,blocked.example,REJECT"];
    rules.extend(ranges.iter().copied());
    rules.push("MATCH,DIRECT");
    doc["rules"] = json!(rules);
    let profile = compile(&doc, &BTreeMap::new()).unwrap();
    for rule in ranges {
        let net: ipnet::IpNet = rule.split(',').nth(1).unwrap().parse().unwrap();
        let target = Target::new(&net.network().to_string(), 443).unwrap();
        assert!(
            matches!(profile.decision(&target), ("全部", Route::Proxy { .. })),
            "{rule}"
        );
    }
    let denied = Target::new("blocked.example", 443).unwrap();
    let telegram_ip = "149.154.167.51".parse().unwrap();
    assert!(matches!(
        profile.decision_with_address(&denied, Some(telegram_ip)),
        ("REJECT", Route::Reject)
    ));
    for host in ["1.1.1.1", "2606:4700:4700::1111"] {
        let unrelated = Target::new(host, 443).unwrap();
        assert!(matches!(profile.route(&unrelated), Route::Reject));
    }
}

#[test]
fn process_rules_keep_fallback_order_for_lan_and_guard_unattributed_local_requests() {
    let mut doc = sample();
    doc["rules"] = json!([
        "DOMAIN,first.example,DIRECT",
        "PROCESS-NAME,com.client.app,REJECT",
        "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
        "DOMAIN,after.example,Proxies",
        "MATCH,DIRECT"
    ]);
    let profile = compile(&doc, &BTreeMap::new()).unwrap();
    let first = "first.example:443".parse().unwrap();
    let after = "after.example:443".parse().unwrap();
    let ip = "192.0.2.45:443".parse::<Target>().unwrap();
    for source in [ProcessOrigin::LanClient, ProcessOrigin::Unattributed] {
        assert_eq!(profile.decision_from(&first, None, source).0, "DIRECT");
    }
    assert_eq!(
        profile
            .decision_from(
                &after,
                Some("1.1.1.1".parse().unwrap()),
                ProcessOrigin::LanClient
            )
            .0,
        "Proxies"
    );
    assert_eq!(
        profile
            .decision_from(&ip, ip.ip(), ProcessOrigin::LanClient)
            .0,
        "DIRECT"
    );
    assert_eq!(
        profile
            .decision_from(&after, None, ProcessOrigin::Unattributed)
            .0,
        "REJECT"
    );
    assert_eq!(
        profile
            .decision_from(&ip, ip.ip(), ProcessOrigin::Unattributed)
            .0,
        "REJECT"
    );
    doc["rules"] = json!(["PROCESS-NAME,com.client.app,DIRECT", "MATCH,DIRECT"]);
    let same = compile(&doc, &BTreeMap::new()).unwrap();
    assert_eq!(
        same.decision_from(&after, None, ProcessOrigin::Unattributed)
            .0,
        "DIRECT"
    );
}

#[test]
fn mixed_node_list_retains_provider_order_and_cannot_select_unsupported_transport() {
    let mut unsupported = sample()["proxy-providers"]["airport"]["payload"][0].clone();
    unsupported["name"] = "pending".into();
    unsupported["type"] = "vless".into();
    let nodes =
        json!({"proxies":[sample()["proxy-providers"]["airport"]["payload"][1],unsupported]});
    let profile = compile(&nodes, &BTreeMap::new()).unwrap();
    assert_eq!(profile.groups()["Proxies"], ["B", "pending"]);
    assert!(profile.select("Proxies", "pending").is_err());
    assert!(matches!(
        profile.route(&"203.0.113.2:443".parse().unwrap()),
        Route::Proxy { landing: None, .. }
    ));
}

#[test]
fn rejects_insecure_certificate_policy_with_a_displayable_reason() {
    let mut input = sample();
    let node = &mut input["proxy-providers"]["airport"]["payload"][0];
    node["type"] = json!("anytls");
    node["skip-cert-verify"] = json!(true);
    let name = node["name"].as_str().unwrap().to_owned();
    let profile = compile(&input, &BTreeMap::from([("机场".into(), "B".into())])).unwrap();
    assert_eq!(
        profile.nodes()[&name]["unsupportedReason"],
        "tls_skip_verify"
    );
    assert!(profile.select("机场", &name).is_err());

    let node = &mut input["proxy-providers"]["airport"]["payload"][0];
    node["type"] = json!("trojan");
    for invalid in [json!("00:ff"), json!(""), json!(123)] {
        input["proxy-providers"]["airport"]["payload"][0]["fingerprint"] = invalid;
        let profile = compile(&input, &BTreeMap::from([("机场".into(), "B".into())])).unwrap();
        assert_eq!(
            profile.nodes()[&name]["unsupportedReason"],
            "tls_certificate_fingerprint"
        );
        assert!(profile.select("机场", &name).is_err());
    }
}

#[tokio::test]
async fn trojan_subscription_checks_cert_and_sni_before_sending_credentials() {
    use base64::Engine;
    use sha2::{Digest, Sha224};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let identity = rcgen::generate_simple_self_signed(vec!["wd.fixture".into()]).unwrap();
    let cert = identity.cert.der();
    let encoded = base64::engine::general_purpose::STANDARD.encode(cert);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----");
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let good_pin = format!("{:x}", sha2::Sha256::digest(cert));
    let wrong_pin = "42".repeat(32);
    for (skip, trusted, fingerprint, server_name, should_connect) in [
        (None, false, None, "wd.fixture", false),
        (Some(false), false, None, "wd.fixture", false),
        (Some(true), false, None, "wd.fixture", true),
        (Some(true), true, None, "wrong.fixture", false),
        (Some(true), true, None, "wd.fixture", true),
        (Some(true), false, Some(&wrong_pin), "wd.fixture", false),
        (Some(true), false, Some(&good_pin), "wd.fixture", true),
        (Some(true), true, Some(&good_pin), "wrong.fixture", false),
        (Some(true), true, Some(&wrong_pin), "wd.fixture", false),
    ] {
        let mut node = json!({"name":"WD","type":"trojan","server":"127.0.0.1","port":port,
            "sni":server_name,"password":"fixture","udp":true});
        if let Some(skip) = skip {
            node["skip-cert-verify"] = skip.into();
        }
        if let Some(fp) = fingerprint {
            node["fingerprint"] = fp.as_str().into();
        }
        if trusted {
            node["ca-str"] = pem.clone().into();
        }
        let profile = compile(&json!({"proxies":[node]}), &BTreeMap::new()).unwrap();
        assert_eq!(profile.nodes()["WD"]["supported"], true);
        let target = Target::new("target.fixture", 443).unwrap();
        let selected = profile.select("Proxies", "WD").unwrap();
        let route = selected.route(&target);
        assert!(matches!(route, Route::Proxy { landing: None, .. }));
        let client = crate::timing::measure("test", route, async {
            let result = crate::open_route(route, &target).await;
            assert_eq!(result.is_ok(), should_connect);
            if let Ok(mut socket) = result {
                socket.write_all(b"PING").await.unwrap();
                let mut reply = [0; 4];
                socket.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"PONG");
            } else {
                assert_eq!(crate::timing::current(), "front-certificate");
            }
        });
        let server = async {
            let (socket, _) = peer.accept().await.unwrap();
            let session = acceptor.accept(socket).await;
            if should_connect {
                let mut stream = session.unwrap();
                let mut auth = [0; 56];
                stream.read_exact(&mut auth).await.unwrap();
                assert_eq!(
                    auth.as_slice(),
                    format!("{:x}", Sha224::digest(b"fixture")).as_bytes()
                );
                let mut header = vec![0; 2 + 1 + 1 + 1 + "target.fixture".len() + 2 + 2];
                stream.read_exact(&mut header).await.unwrap();
                let mut expected = b"\r\n\x01".to_vec();
                target.append_address(&mut expected);
                expected.extend_from_slice(b"\r\n");
                assert_eq!(header, expected);
                let mut body = [0; 4];
                stream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"PING");
                stream.write_all(b"PONG").await.unwrap();
            } else {
                assert!(
                    session.is_err(),
                    "rejected identity received an authenticated session"
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}

#[test]
fn anytls_subscription_preserves_required_client_fingerprint_in_capability_status() {
    let mut profile = sample();
    let node = &mut profile["proxy-providers"]["airport"]["payload"][1];
    node["alpn"] = json!(["h2"]);
    node["idle-session-check-interval"] = json!(30);
    node["idle-session-timeout"] = json!(30);
    node["min-idle-session"] = json!(0);
    node["client-fingerprint"] = json!("chrome");
    let parsed = compile(&profile, &BTreeMap::new()).unwrap();
    #[cfg(world_clients)]
    {
        assert_eq!(parsed.nodes()["B"]["supported"], true);
        assert!(parsed.select("机场", "B").is_ok());
    }
    #[cfg(not(world_clients))]
    {
        assert_eq!(
            parsed.nodes()["B"]["unsupportedReason"],
            "tls_client_fingerprint"
        );
        assert!(parsed.select("机场", "B").is_err());
    }
    profile["proxy-providers"]["airport"]["payload"][1]["client-fingerprint"] = json!("none");
    let parsed = compile(&profile, &BTreeMap::new()).unwrap();
    assert_eq!(parsed.nodes()["B"]["supported"], true);
    assert!(parsed.select("机场", "B").is_ok());
}

#[test]
fn provider_and_include_all_expansion_share_one_budget_across_groups() {
    let mut doc = sample();
    let seed = doc["proxy-providers"]["airport"]["payload"][0].clone();
    let payload = (0..80)
        .map(|i| {
            let mut node = seed.clone();
            node["name"] = format!("member-{i}").into();
            node
        })
        .collect::<Vec<_>>();
    doc["proxy-providers"]["airport"]["payload"] = json!(payload);
    doc["proxies"] = json!([]);
    doc["rules"] = json!(["MATCH,G0"]);
    doc["proxy-groups"] = json!(
        (0..128)
            .map(|i| if i % 2 == 0 {
                json!({"name":format!("G{i}"),"type":"select","include-all":true})
            } else {
                json!({"name":format!("G{i}"),"type":"select","use":["airport"]})
            })
            .collect::<Vec<_>>()
    );
    let bytes = serde_json::to_vec(&doc).unwrap();
    // All names alias one transport, so the legacy ID index fits. Its distinct
    // short names still consume 80 entries each time a policy includes them.
    let catalog = Catalog::parse_for_routing(&bytes, &BTreeMap::new()).unwrap();
    assert_eq!(
        Graph::compile(catalog).err().unwrap().to_string(),
        "too many expanded group members"
    );

    for (i, node) in doc["proxy-providers"]["airport"]["payload"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        node["port"] = json!(1000 + i);
    }
    let bytes = serde_json::to_vec(&doc).unwrap();
    assert!(Catalog::parse_for_routing(&bytes, &BTreeMap::new()).is_err());
}

#[test]
fn status_budget_counts_json_escaping_and_delimiters() {
    let member = "quote-\"-and-backslash-\\";
    let encoded = serde_json::to_vec(member).unwrap().len() + 1;
    let mut budget = MemberBudget {
        count: 2,
        json_bytes: encoded,
    };
    budget.take(member).unwrap();
    assert_eq!(budget.json_bytes, 0);
    assert_eq!(
        budget.take("x").unwrap_err().to_string(),
        "expanded group labels exceed status budget"
    );
}

#[test]
fn removed_probe_winner_is_replaced_without_changing_manual_selections() {
    let mut doc = sample();
    doc["proxy-groups"][0]["type"] = "url-test".into();
    doc["proxy-groups"][0]["disable-udp"] = true.into();
    let prior = compile(&doc, &BTreeMap::new())
        .unwrap()
        .apply_health("机场", "B")
        .unwrap();
    doc["proxy-providers"]["airport"]["payload"]
        .as_array_mut()
        .unwrap()
        .pop();
    let changed = compile(&doc, prior.selections()).unwrap();
    assert_eq!(changed.selections()["机场"], "A");
    assert_eq!(changed.selections()["全部"], "落地ip");
    assert!(matches!(
        changed.named("机场").unwrap(),
        Route::Proxy { udp: false, .. }
    ));
}

#[test]
fn unusable_subscription_cannot_hide_behind_an_automatic_group_but_direct_rules_remain_valid() {
    let nodes = json!([{"type":"anytls","name":"needs-browser","server":"front.invalid","port":443,
        "password":"fixture","client-fingerprint":"unknown-browser","alpn":["h2"]}]);
    let mut doc = json!({"proxies":nodes,
        "proxy-groups":[{"name":"Auto","type":"fallback","proxies":["needs-browser"]},
        {"name":"All","type":"select","proxies":["Auto","DIRECT"]}],"rules":["MATCH,All"]});
    assert_eq!(
        compile(&doc, &BTreeMap::new()).err().unwrap().to_string(),
        "tls_client_fingerprint"
    );
    doc["rules"] = json!(["MATCH,DIRECT"]);
    assert!(compile(&doc, &BTreeMap::new()).is_ok());
}

#[test]
fn routing_isolates_malformed_nodes_and_keeps_explicit_choices() {
    let compile = |doc: &Value, choices: &BTreeMap<String, String>| -> io::Result<Profile> {
        let catalog = Catalog::parse_for_routing(&serde_json::to_vec(doc)?, &BTreeMap::new())
            .map_err(io::Error::other)?;
        Profile::from_graph(Arc::new(Graph::compile(catalog)?), choices, None)
    };
    let mut doc = json!({
        "proxies":[null, {},{"name":"Bad","type":"hy2","server":"example.invalid","port":"oops"},
            {"name":"Conflict","type":"HY2","server":"example.invalid","port":443,"auth":"a","password":"b"},
            {"name":"Good","type":"Hy2","server":"example.invalid","mport":"24443-24444","hopInterval":"1-3",
             "auth":"a","alpn":"h3","obfs":"salamander","obfs_password":"test","up":"20 Mbps","down":10}],
        "proxy-groups":[{"name":"Entry","type":"select","proxies":["Bad","DIRECT","REJECT","Servers"]},
                        {"name":"Servers","type":"select","proxies":["Conflict","Good"]}],
        "rules":["MATCH,Entry"]
    });
    let profile = compile(&doc, &BTreeMap::new()).unwrap();
    assert_eq!(profile.selections()["Entry"], "Servers");
    assert_eq!(profile.selections()["Servers"], "Good");
    assert_eq!(profile.nodes()["Good"]["type"], "hysteria2");
    assert_eq!(profile.nodes()["Good"]["udp"], true);
    for (group, name) in [("Entry", "Bad"), ("Servers", "Conflict")] {
        assert_eq!(profile.nodes()[name]["supported"], false);
        assert!(profile.select(group, name).is_err());
        assert!(compile(&doc, &BTreeMap::from([(group.into(), name.into())])).is_err());
    }
    // A fixed exit must never lose its dialer or silently fall back to a front.
    doc["proxies"][2]["dialer-proxy"] = json!("Servers");
    assert!(compile(&doc, &BTreeMap::new()).is_err());
    doc["proxy-groups"][0]["proxies"] = json!(["Conflict", "DIRECT", "REJECT"]);
    assert!(compile(&doc, &BTreeMap::new()).is_err());
}

#[test]
fn routing_accepts_provider_share_lists_and_rejects_unsupported_options_locally() {
    let root = json!({"proxy-providers":{"Remote":{"type":"http","url":"https://example.invalid/list"}},
        "proxy-groups":[{"name":"Entry","type":"select","use":["Remote"]}],"rules":["MATCH,Entry"]});
    let doc = json!({"proxies":[null,{"name":"Broken","type":"ss","server":"ss.invalid","port":"0"},
        {"name":"Legacy","type":"vmess","server":"vm.invalid","port":80,"alterId":64,"uuid":"96c321dc-e025-408b-8f5e-f98e9f9ec65a"},
        {"name":"Plugin","type":"ss","server":"ss.invalid","port":443,"password":"k","cipher":"aes-128-gcm","plugin":"external"},
        {"name":"Good","type":"Shadowsocks","server":"ss.invalid","port":"24443","password":"fixture","cipher":"aes-128-gcm"}]});
    for body in [
        doc.to_string(),
        "hy2://fixture@h.invalid:443?sni=h.invalid#Good".to_string(),
    ] {
        let catalog = Catalog::parse_for_routing(
            &serde_json::to_vec(&root).unwrap(),
            &BTreeMap::from([("Remote".to_string(), body)]),
        )
        .unwrap();
        let profile = Profile::from_graph(
            Arc::new(Graph::compile(catalog).unwrap()),
            &BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(profile.selections()["Entry"], "Good");
        assert_eq!(profile.nodes()["Good"]["provider"], "Remote");
        for member in profile.groups()["Entry"]
            .iter()
            .filter(|name| *name != "Good")
        {
            assert_eq!(profile.nodes()[member]["supported"], false);
            assert!(profile.select("Entry", member).is_err());
        }
    }
}

#[test]
fn extended_subscription_keeps_protocol_options_and_rejects_conflicts() {
    let nodes = json!([
       {"type":"ssr","name":"BadSSR","cipher":"none","protocol":"origin","password":"no-plaintext"},
       {"type":"snell","name":"BadSnell","version":6,"mode":"unsafe-raw","psk":"not-in-summary"},
       {"type":"tuic","name":"WrongVersion","version":5,"token":"not-in-summary"},
       {"type":"tuic","name":"MixedAuth","token":"not-in-summary","uuid":"99770790-d773-4f17-99da-1c199746794e","password":"not-in-summary"},
       {"type":"ss","name":"BadPlugin","cipher":"aes-128-gcm","password":"not-in-summary","plugin":"obfs","plugin-opts":{"mode":"http","host":"x\r\nInjected: yes"}},
       {"type":"ss","name":"BadTLS","cipher":"aes-128-gcm","password":"not-in-summary","plugin":"v2ray-plugin","tls":true,"plugin-opts":{"tls":false}},
       {"type":"ShadowsocksR","name":"R","cipher":"aes-256-cfb","protocol":"auth_aes128_md5","obfs":"http_post","obfsparam":"a.invalid","protocolparam":"23:private","password":"not-in-summary","udp":true},
       {"type":"tuic","name":"Token","token":"not-in-summary","version":"4"},
       {"type":"snell","name":"V2","version":"2","psk":"not-in-summary","udp":true},
       {"type":"snell","name":"V6","version":6,"psk":"not-in-summary","udp":true},
       {"type":"ss","name":"WS","cipher":"aes-128-gcm","password":"not-in-summary","plugin":"v2ray-plugin","plugin-opts":{"mode":"websocket","mux":true,"path":"/wire"},"udp":true}
    ]);
    let mut doc = json!({"proxies":nodes,"rules":["MATCH,All"]});
    let mut labels = Vec::new();
    for p in doc["proxies"].as_array_mut().unwrap() {
        p["server"] = "node.invalid".into();
        p["port"] = "443".into();
        labels.push(p["name"].clone());
    }
    doc["proxy-groups"] = json!([{"name":"All","type":"select","proxies":labels}]);
    let catalog =
        Catalog::parse_for_routing(&serde_json::to_vec(&doc).unwrap(), &BTreeMap::new()).unwrap();
    let graph = Profile::from_graph(
        Arc::new(Graph::compile(catalog).unwrap()),
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    assert_eq!(graph.selections()["All"], "R");
    for name in [
        "BadSSR",
        "BadSnell",
        "WrongVersion",
        "MixedAuth",
        "BadPlugin",
        "BadTLS",
    ] {
        assert_eq!(graph.nodes()[name]["supported"], false, "{name}");
        assert!(graph.select("All", name).is_err());
    }
    for name in ["R", "Token", "V2", "V6", "WS"] {
        assert_eq!(graph.nodes()[name]["supported"], true, "{name}");
        assert_eq!(graph.nodes()[name]["udp"], name != "V2", "{name}");
    }
    let summary = serde_json::to_string(graph.nodes()).unwrap();
    for secret in ["not-in-summary", "23:private", "no-plaintext"] {
        assert!(!summary.contains(secret))
    }
}
