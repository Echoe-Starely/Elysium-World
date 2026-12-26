use super::*;

#[test]
fn unsupported_reasons_survive_provider_resolution_without_disclosing_raw_options() {
    let status = json!({"groups":{"Front":["WD","unknown"],"Out":["Exit"]},
        "selections":{"Front":"WD"},"nodes":{
            "WD":{"type":"trojan","provider":"airport","supported":false,"unsupportedReason":"tls_skip_verify"},
            "unknown":{"type":"vless","provider":"airport","supported":false,"unsupportedReason":"private-options"},
            "Exit":{"type":"socks5","supported":true,"dialer-proxy":"Front"}}});
    let (nodes, providers) = node_catalog(&status);
    let summary = json!({"groups":[{"name":"Front","providers":["airport"]}]});
    let catalog = Catalog::new(&nodes, &providers, &summary);
    assert_eq!(catalog.details("Front","WD")["unsupportedReason"], "tls_skip_verify");
    assert_eq!(catalog.details("Front","unknown")["unsupportedReason"], "unsupported_node_options");
    assert_eq!(catalog.details("Out","Exit")["unsupportedReason"], "required_front_unavailable");
    assert!(!catalog.can_probe(Some("Out"), "Exit"));
    assert!(!catalog.groups(None,0,10).to_string().contains("private-options"));
}
#[test]
fn selected_hops_follow_nested_selectors_and_provider_nodes_to_the_exit() {
    let runtime = json!({"proxies":{
        "Pixiv":{"type":"Selector","all":["All","DIRECT"],"now":"All"},
        "All":{"type":"Selector","all":["Landing"],"now":"Landing"},
        "Landing":{"type":"Selector","all":["Tokyo SOCKS5"],"now":"Tokyo SOCKS5"},
        "Tokyo SOCKS5":{"type":"Socks5","dialer-proxy":"Proxies","server":"secret-host","password":"secret-pass"},
        "Proxies":{"type":"Selector","all":["WD"],"now":"WD"},
        "WD":{"type":"Selector","all":["Japan | 02"],"now":"Japan | 02"},
        "Japan | 02":{"type":"Reject"},
        "Entry":{"type":"Vless"},
        "DIRECT":{"type":"Direct"}
    }});
    let providers = json!({"providers":{
        "Airport":{"vehicleType":"HTTP","proxies":[{"name":"Japan | 02","type":"Trojan","dialer-proxy":"Entry"}]},
        "Other":{"vehicleType":"HTTP","proxies":[{"name":"Japan | 02","type":"Trojan","dialer-proxy":"DIRECT"}]}
    }});
    let summary = json!({"groups":[{"name":"WD","members":[],"providers":["Airport"]}]});
    let catalog = Catalog::new(&runtime, &providers, &summary);
    let group = &catalog.groups(Some("Pixiv"), 0, 1)["groups"][0];
    assert_eq!(group["selectedHops"], json!(["Entry", "Japan | 02", "Tokyo SOCKS5"]));
    assert_eq!(group["selected"], "All");
    assert!(!group.to_string().contains("secret"));
    assert_eq!(catalog.selected_hops("WD").unwrap(), ["Entry", "Japan | 02"]);
    assert!(catalog.groups(Some("All"), 1, 1)["groups"].as_array().unwrap().is_empty());
}

#[test]
fn uncertain_paths_and_single_hops_omit_the_optional_field() {
    let mut runtime = json!({"proxies":{
        "Sites":{"type":"Selector","all":["Exit"],"now":"Exit"},
        "Exit":{"type":"Socks5","dialer-proxy":"Front"},
        "Front":{},
        "Leaf":{"type":"Trojan"},
        "DIRECT":{"type":"Direct"}
    }});
    let empty = Value::Null;
    for front in [
        json!({"type":"LoadBalance","now":"Leaf","all":["Leaf"]}),
        json!({"type":"URLTest","now":"Leaf","all":["Leaf"]}),
        json!({"type":"Selector","now":"Leaf","all":[]}),
        json!({"type":"Selector","now":"Missing","all":["Missing"]}),
        json!({"type":"Selector","now":"Leaf","all":["Leaf"],"emptyFallback":"Leaf"}),
        json!({"type":"Selector","now":"Sites","all":["Sites"]}),
        json!({"type":"Socks5","dialer-proxy":"Exit"}),
        json!({"type":"Direct"}),
        json!({"type":"Compatible"}),
    ] {
        runtime["proxies"]["Front"] = front;
        let groups = Catalog::new(&runtime, &empty, &empty).groups(Some("Sites"), 0, 1);
        assert!(groups["groups"][0].get("selectedHops").is_none(), "{groups}");
    }
    runtime["proxies"]["Front"] = json!({"type":"Selector","now":"Leaf","all":["Leaf"]});
    let summary = json!({"groups":[{"name":"Front","members":[],"providers":["A","B"]}]});
    let providers = json!({"providers":{
        "A":{"vehicleType":"HTTP","proxies":[{"name":"Leaf","type":"Trojan"}]},
        "B":{"vehicleType":"HTTP","proxies":[{"name":"Leaf","type":"Socks5"}]}
    }});
    assert!(Catalog::new(&runtime, &providers, &summary).selected_hops("Sites").is_none());
    assert!(Catalog::new(&runtime, &empty, &summary).selected_hops("Sites").is_none());
    runtime["proxies"]["Exit"]["dialer-proxy"] = json!("");
    assert!(Catalog::new(&runtime, &empty, &empty).selected_hops("Sites").is_none());
}

#[test]
fn group_provider_order_resolves_collisions_and_redacts_runtime_metadata() {
    let runtime = json!({"proxies":{
        "inline":{"type":"Direct"},
        "shared":{"type":"Reject"},
        "Second":{"type":"Selector","now":"shared","all":["shared","missing"]},
        "First":{"type":"Selector","now":"inline","all":["inline","shared"]}
    }});
    let providers = json!({"providers":{
        "Alpha":{"vehicleType":"HTTP","proxies":[{"name":"shared","type":"Socks5"}]},
        "Zulu":{"vehicleType":"File","proxies":[{"name":"shared","type":"Vmess","udp":true,"alive":false,
            "server":"private","extra":{"secret":"private"},"history":[{"time":"first","delay":8},{"time":"last","delay":0}]}]},
        "Second":{"vehicleType":"Compatible","proxies":[{"name":"inline","type":"Direct"}]}
    }});
    let summary = json!({"groups":[
        {"name":"First","members":["inline","shared"],"providers":["Alpha","Zulu"]},
        {"name":"Second","members":[],"providers":["Zulu","Alpha"]}
    ]});
    let catalog = Catalog::new(&runtime, &providers, &summary);
    let groups = catalog.groups(None, 0, 20);
    assert_eq!(groups["groups"][0]["name"], "First");
    assert_eq!(groups["groups"][0]["all"][1]["type"], "Reject");
    let provider = &groups["groups"][1]["all"][0];
    assert_eq!(provider["type"], "Vmess");
    assert_eq!(provider["provider"], "Zulu");
    assert_eq!(provider["status"], "failed");
    assert_eq!(provider["history"][0]["delay"], 8);
    assert_eq!(provider["delay"], Value::Null);
    assert_eq!(provider["udp"], true);
    assert!(!groups.to_string().contains("private"));
    assert_eq!(groups["groups"][1]["all"][1]["status"], "unavailable");
    assert!(catalog.can_probe(Some("Second"),"shared")); assert!(catalog.can_probe(Some("First"),"shared")); assert!(!catalog.can_probe(Some("Second"),"inline"));
}

#[test]
fn chained_delay_rejects_direct_front_groups_but_allows_literal_direct() {
    let runtime = json!({"proxies":{
        "DIRECT":{"type":"Direct"},
        "COMPATIBLE":{"type":"Compatible"},
        "Broken":{"type":"Socks5","alive":false},
        "Provider front":{"type":"LoadBalance","all":["COMPATIBLE"],"emptyFallback":"COMPATIBLE"},
        "Empty direct":{"type":"Selector","now":"DIRECT","all":["DIRECT"],"emptyFallback":"DIRECT"},
        "Explicit direct":{"type":"Selector","now":"DIRECT","all":["DIRECT"],"emptyFallback":"DIRECT"},
        "Offline front":{"type":"Selector","now":"Broken","all":["Broken"],"emptyFallback":"COMPATIBLE"},
        "Empty provider landing":{"type":"Socks5","dialer-proxy":"Provider front","history":[{"time":"old","delay":42}]},
        "Empty direct landing":{"type":"Socks5","dialer-proxy":"Empty direct"},
        "Explicit direct landing":{"type":"Socks5","dialer-proxy":"Explicit direct"},
        "Literal direct landing":{"type":"Socks5","dialer-proxy":"DIRECT"},
        "Missing front landing":{"type":"Socks5","dialer-proxy":"deleted front"},
        "Offline landing":{"type":"Socks5","dialer-proxy":"Offline front"},
        "Independent landing":{"type":"Socks5"},
        "Landing":{"type":"Selector","now":"Empty provider landing","all":["Empty provider landing","Empty direct landing",
            "Explicit direct landing","Literal direct landing","Missing front landing","Offline landing","Independent landing"]},
        "Sites":{"type":"Selector","now":"Landing","all":["Landing"]}
    }});
    let providers = Value::Null;
    let summary = json!({"groups":[
        {"name":"Empty direct","members":[],"providers":["Unavailable"]},
        {"name":"Explicit direct","members":["DIRECT"],"providers":[]}
    ]});
    let catalog = Catalog::new(&runtime, &providers, &summary);

    for name in ["Empty provider landing", "Empty direct landing", "Explicit direct landing", "Missing front landing"] {
        assert!(!catalog.can_probe(Some("Landing"), name));
        let details = catalog.details("Landing", name);
        assert_eq!(details["status"], "unavailable");
        assert_eq!(details["delay"], Value::Null);
        assert_eq!(details["history"], json!([]));
    }
    assert!(!catalog.can_probe(Some("Sites"), "Landing"));
    for name in ["Literal direct landing", "Offline landing", "Independent landing"] {
        assert!(catalog.can_probe(Some("Landing"), name));
    }
}

#[test]
fn delay_admission_allows_two_requests_and_recovers_slots_after_release() {
    let active = AtomicUsize::new(0);
    let first = MeasurePermit::acquire(&active).unwrap();
    let _second = MeasurePermit::acquire(&active).unwrap();
    assert!(matches!(
        MeasurePermit::acquire(&active),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
    drop(first);
    assert!(MeasurePermit::acquire(&active).is_ok());
}

#[test]
fn invalid_batches_or_expired_authorization_are_rejected_before_controller_io() {
    for targets in [
        vec![],
        vec!["X".to_owned(); 17],
        vec!["..".to_owned()],
        vec!["duplicate".to_owned(); 2],
    ] {
        assert_eq!(
            world_measure_targets(Some("Group"), &targets, || true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        world_measure_targets(None, &["node".into()], || false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
