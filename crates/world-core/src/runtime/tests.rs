use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::Semaphore,
    task::JoinHandle,
};

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("world-core-policy-{:016x}", rand::random::<u64>()));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
    fn settings(&self, url: &str) -> Settings {
        Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            flow_capacity: Default::default(),
            transparent_listen: Vec::new(),
            transparent_udp: false,
            dns_listen: Vec::new(),
            dns_ipv6_interface: None,
            fake_ip_state: None,
            reserve_r1224_fakeip_range: false,
            policy_state_file: None,
            landing_preconnect: None,
            initial_provider_paths: BTreeMap::new(),
            initial_selections: BTreeMap::new(),
            initial_mode: Mode::Rule,
            global_policy: None,
            quic_initial_timeout_ms: None,
            control_socket: self.0.join("control"),
            profiles: BTreeMap::from([
                ("remote".into(), url.into()),
                ("local".into(), "local.yaml".into()),
            ]),
            active: "remote".into(),
            connect_timeout_ms: None,
            switch_probe: None,
        }
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        for entry in fs::read_dir(&self.0).unwrap().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::remove_file(entry.path());
            }
        }
        for name in ["local.yaml", "control.state.json", "control.state.json.new"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(self.0.join("control.state.json.new"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[tokio::test]
async fn flow_capacity_is_checked_at_both_boot_entrypoints_and_reported_by_runtime() {
    use crate::config::{Boot, load};
    let dir = TestDir::new();
    let active = dir.0.join("active.json");
    let fixed = json!({"mode":"front","listen":"127.0.0.1:0",
        "front":{"server":"127.0.0.1:4443","server_name":"localhost","password":"fixture"}});
    let managed = json!({"listen":"127.0.0.1:0","control_socket":dir.0.join("control"),
        "profiles":{"local":"local.yaml"},"active":"local"});
    for mut cfg in [fixed.clone(), managed.clone()] {
        for invalid in [json!(null),json!([]),json!([8,9]),json!({"tcps":32}),json!({"tcp":"8"}),
            json!({"tcp":7}),json!({"tcp":65537}),json!({"udp_per_listener":-1}),
            json!({"udp_per_listener":8.5}),json!({"udp":7}),json!({"udp":65537}),json!({"tcp":null})] {
            cfg["flow_capacity"] = invalid;
            fs::write(&active, cfg.to_string()).unwrap();
            assert!(load(&active).is_err());
        }
        let duplicate = cfg.to_string().replace(r#"{"tcp":null}"#, r#"{"tcp":8,"tcp":9}"#);
        fs::write(&active, duplicate).unwrap();
        assert!(load(&active).is_err());
    }
    let mut cfg = fixed;
    cfg["flow_capacity"] = json!({"tcp":8,"udp":42,"udp_per_listener":65536});
    fs::write(&active, cfg.to_string()).unwrap();
    let Boot::Static(parsed) = load(&active).unwrap() else { panic!("expected static") };
    let cap = Runtime::fixed(*parsed).flow_capacity;
    assert_eq!((cap.tcp, cap.udp, cap.udp_per_listener), (8, 42, 65536));

    let mut cfg = managed;
    cfg["flow_capacity"] = json!({"udp_per_listener":71});
    fs::write(&active, cfg.to_string()).unwrap();
    let doc = document(json!({"type":"inline","payload":[front("A",2001)]}));
    fs::write(dir.0.join("local.yaml"), doc.to_string()).unwrap();
    let Boot::Managed(parsed) = load(&active).unwrap() else { panic!("expected managed") };
    Runtime::check(*parsed, &dir.0).await.unwrap();
    let Boot::Managed(parsed) = load(&active).unwrap() else { panic!("expected managed") };
    let runtime = Runtime::managed(*parsed, dir.0.clone()).await.unwrap();
    let status = runtime.change(Operation::Status).await.unwrap();
    let capacity = &status["diagnostics"]["flowCapacity"];
    assert_eq!(capacity, &json!(runtime.flow_capacity));
    assert_eq!(capacity["udpPerListener"], 71);
    assert_eq!(capacity["udpPerListenerSource"], "configured");
    assert_eq!(capacity["udpSource"], "automatic");
    assert_eq!(capacity["tcpSource"], "automatic");
}

#[tokio::test]
async fn socks_rule_reject_keeps_the_denial_reply_out_of_transport_failures() {
    use tokio::io::AsyncReadExt;

    let dir = TestDir::new();
    let mut doc = document(json!({"type":"inline","payload":[front("A",2001)]}));
    doc["rules"] = json!(["DOMAIN,blocked.example,REJECT", "MATCH,Out"]);
    fs::write(dir.0.join("local.yaml"), doc.to_string()).unwrap();
    let run = Runtime::managed(dir.settings("local.yaml"), dir.0.clone()).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let counts = |state: &Value| {
        let diagnostics = &state["diagnostics"];
        let rejects = diagnostics["policyRejects"].as_array().unwrap().iter()
            .find(|row| row["ingress"] == "socks").unwrap()["count"].as_u64().unwrap();
        let faults = diagnostics["failures"].as_array().unwrap().iter()
            .find(|row| row["ingress"] == "socks" && row["stage"] == "policy")
            .map_or(0, |row| row["errors"].as_u64().unwrap());
        let by_reason = |reason| diagnostics["policyRejectDetails"].as_array().unwrap().iter()
            .find(|row| row["ingress"] == "socks" && row["reason"] == reason)
            .map_or(0, |row| row["count"].as_u64().unwrap());
        (rejects, faults, by_reason("rule"), by_reason("missing-domain"))
    };
    let before = counts(&run.change(Operation::Status).await.unwrap());
    for host in ["blocked.example", "blocked.example", "192.0.2.8", "2001:db8::9"] {
        let target = Target::new(host, 443).unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let (served, ()) = tokio::join!(crate::serve_client(&run, accepted, crate::Ingress::Socks, None), async {
            let mut command = vec![5, 1, 0, 5, 1, 0];
            target.append_address(&mut command);
            client.write_all(&command).await.unwrap();
            let mut replies = Vec::new();
            client.read_to_end(&mut replies).await.unwrap();
            assert_eq!(replies, [5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        });
        served.unwrap();
    }
    let after = counts(&run.change(Operation::Status).await.unwrap());
    assert_eq!(after, (before.0 + 4, before.1, before.2 + 2, before.3 + 2));
}

#[tokio::test]
async fn hot_preconnect_keeps_routes_and_generation_and_survives_further_selections() {
    let dir = TestDir::new();
    let mut source = document(json!({"type":"inline","payload":[front("A",2001),front("B",2002)]}));
    source["elysium-socks5-preconnect"] = true.into();
    fs::write(dir.0.join("local.yaml"), source.to_string()).unwrap();
    let run = Runtime::managed(dir.settings("local.yaml"), dir.0.clone()).await.unwrap();
    let original = run.snapshot();
    let old_pool = original.standby().unwrap();
    let id = run.change(Operation::Status).await.unwrap()["active"].as_str().unwrap().to_owned();
    let change = |enabled, instance: &str| Operation::Preconnect {
        profile: id.clone(), instance: instance.to_owned(), enabled,
    };
    assert!(run.change(change(false, "other-process")).await.is_err());
    let instance = crate::diagnostics::instance();
    let on = run.change(change(true, instance)).await.unwrap();
    assert_eq!(on["changed"], false);
    assert!(Arc::ptr_eq(&old_pool, &run.snapshot().standby().unwrap()));
    let off = run.change(change(false, instance)).await.unwrap();
    assert_eq!(off["generation"], on["generation"]);
    assert_eq!(off["changed"], true);
    assert!(Arc::ptr_eq(&original, &run.snapshot()));
    assert!(run.snapshot().standby().is_none());
    run.change(select("Front", "B")).await.unwrap();
    assert!(run.snapshot().standby().is_none());
    run.change(Operation::Refresh).await.unwrap();
    assert!(run.snapshot().standby().is_none());
    run.change(change(true, instance)).await.unwrap();
    assert!(!Arc::ptr_eq(&old_pool, &run.snapshot().standby().unwrap()));
    let state = run.change(Operation::Status).await.unwrap();
    assert_eq!(state["selections"]["Front"], "B");
    assert_eq!(state["diagnostics"]["instance"], instance);
}

#[tokio::test]
async fn migrates_seeded_providers_and_choices_then_boots_with_no_sources_online() {
    let dir = TestDir::new();
    let document = document(json!({"type":"http","url":"http://127.0.0.1:1/expired"}));
    fs::write(dir.0.join("import.json"), document.to_string()).unwrap();
    let seed = dir.0.join("nodes.yaml");
    fs::write(
        &seed,
        json!({"proxies":[front("A",3001),front("B",3002)]}).to_string(),
    )
    .unwrap();
    let make = || {
        let mut cfg = dir.settings("import.json");
        cfg.initial_provider_paths
            .insert("airport".into(), seed.clone());
        cfg.initial_selections.insert("Front".into(), "B".into());
        cfg.policy_state_file = Some(dir.0.join("native.state"));
        cfg.global_policy = Some("Out".into());
        cfg
    };
    Runtime::check(make(), &dir.0).await.unwrap();
    assert!(!dir.0.join("native.state").exists());
    let run = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    let status = run.change(Operation::Status).await.unwrap();
    assert_eq!(status["selections"]["Front"], "B");
    assert_eq!(status["nodes"]["Exit"]["dialer-proxy"], "Front");
    assert_eq!(status["nodes"]["B"]["provider"], "airport");
    assert!(Runtime::managed(make(), dir.0.clone()).await.is_err());
    assert!(run.change(select("Front", "DIRECT")).await.is_err());
    run.change(Operation::Mode { mode: Mode::Global })
        .await
        .unwrap();
    assert!(run.change(Operation::Refresh).await.is_err());
    drop(run);
    fs::remove_file(seed.clone()).unwrap();
    fs::remove_file(dir.0.join("import.json")).unwrap();
    let saved = fs::read(dir.0.join("native.state")).unwrap();
    Runtime::check(make(), &dir.0).await.unwrap();
    assert_eq!(saved, fs::read(dir.0.join("native.state")).unwrap());
    let restarted = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    let status = restarted.change(Operation::Status).await.unwrap();
    assert_eq!(status["mode"], "global");
    assert_eq!(status["selections"]["Front"], "B");
    let target = "www.example.invalid:443".parse().unwrap();
    assert!(matches!(
        restarted.snapshot().route(&target),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    restarted
        .change(Operation::Mode { mode: Mode::Direct })
        .await
        .unwrap();
    assert!(matches!(restarted.snapshot().route(&target), Route::Direct));
    restarted
        .change(Operation::Mode { mode: Mode::Rule })
        .await
        .unwrap();
    assert!(matches!(
        restarted.snapshot().route(&target),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
}

#[tokio::test]
async fn global_uses_saved_outbound_and_dns_chain_without_consulting_rules() {
    let dir = TestDir::new();
    let mut doc = document(json!({"type":"inline","payload":[front("A",3001), front("B",3002)]}));
    doc["proxies"].as_array_mut().unwrap().push(json!({
        "name":"Second exit","type":"socks5","server":"127.0.0.1","port":3004,
        "dialer-proxy":"Front"
    }));
    doc["proxy-groups"].as_array_mut().unwrap().extend([
        json!({"name":"Landing","type":"select","proxies":["Exit","Second exit"]}),
        json!({"name":"全部","type":"select","proxies":["DIRECT","Landing"]}),
        json!({"name":"GLOBAL","type":"select","proxies":["DIRECT","Out"]}),
    ]);
    doc["rules"] = json!(["DOMAIN,foreign.invalid,Out", "MATCH,DIRECT"]);
    fs::write(dir.0.join("import.json"), doc.to_string()).unwrap();

    let make = || {
        let mut settings = dir.settings("import.json");
        settings.global_policy = Some("GLOBAL".into());
        settings.initial_selections = BTreeMap::from([
            ("Front".into(), "B".into()),
            ("全部".into(), "Landing".into()),
            ("GLOBAL".into(), "DIRECT".into()),
        ]);
        settings
    };
    let run = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    let domestic = "domestic.invalid:443".parse().unwrap();
    let foreign = "foreign.invalid:443".parse().unwrap();
    let decide = |snapshot: &Snapshot, target: &Target| {
        snapshot.decision(target, None, crate::profile::ProcessOrigin::LanClient).2
    };
    assert_eq!(decide(&run.snapshot(), &domestic), ["DIRECT"]);
    assert_eq!(decide(&run.snapshot(), &foreign), ["Out", "Exit", "Front", "B"]);
    assert!(run.snapshot().proxy_chain().is_none());

    run.change(Operation::Mode { mode: Mode::Global }).await.unwrap();
    for target in [&domestic, &foreign] {
        assert_eq!(decide(&run.snapshot(), target), ["全部", "Landing", "Exit", "Front", "B"]);
    }
    assert!(run.snapshot().proxy_chain().is_some());
    run.change(select("Landing", "Second exit")).await.unwrap();
    assert_eq!(decide(&run.snapshot(), &foreign), ["全部", "Landing", "Second exit", "Front", "B"]);
    drop(run);

    let restarted = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    assert_eq!(decide(&restarted.snapshot(), &foreign), ["全部", "Landing", "Second exit", "Front", "B"]);
    restarted.change(Operation::Mode { mode: Mode::Direct }).await.unwrap();
    assert_eq!(decide(&restarted.snapshot(), &domestic), ["DIRECT"]);
    assert_eq!(decide(&restarted.snapshot(), &foreign), ["DIRECT"]);
    assert!(restarted.snapshot().proxy_chain().is_none());
}

#[tokio::test]
async fn rejected_global_change_retains_running_and_saved_mode_even_with_a_legacy_choice() {
    let dir = TestDir::new();
    let mut doc = document(json!({"type":"inline", "payload":[front("A",3001)]}));
    doc["proxies"].as_array_mut().unwrap().push(json!({
        "name":"Second", "type":"socks5", "server":"second.invalid", "port":1080,
        "dialer-proxy":"Front",
    }));
    doc["proxy-groups"].as_array_mut().unwrap().extend([
        json!({"name":"Second group", "type":"select", "proxies":["Second","Exit"]}),
        json!({"name":"GLOBAL", "type":"select", "proxies":["DIRECT","Out"]}),
    ]);
    fs::write(dir.0.join("import.json"), doc.to_string()).unwrap();
    let run = Runtime::managed(dir.settings("import.json"), dir.0.clone()).await.unwrap();
    let policy = policy_path(&dir.settings("import.json"));

    for (mode, expected) in [(Mode::Rule, "rule"), (Mode::Direct, "direct")] {
        run.change(Operation::Mode { mode }).await.unwrap();
        let before = run.snapshot();
        let receipt = fs::read(&policy).unwrap();
        let error = run.change(Operation::Mode { mode: Mode::Global }).await.unwrap_err();
        assert_eq!(error.to_string(), "world_global_outbound_ambiguous");
        assert!(Arc::ptr_eq(&before, &run.snapshot()));
        assert_eq!(fs::read(&policy).unwrap(), receipt);
        assert_eq!(run.change(Operation::Status).await.unwrap()["mode"], expected);
        run.change(select("GLOBAL", "Out")).await.unwrap();
    }
    // Two manual groups selecting the very same chain are not ambiguous.
    run.change(select("Second group", "Exit")).await.unwrap();
    run.change(Operation::Mode { mode: Mode::Global }).await.unwrap();
    let target = "route.invalid:443".parse().unwrap();
    assert!(matches!(run.snapshot().route(&target), Route::Proxy { landing: Some(_), .. }));
}

#[tokio::test]
async fn unavailable_primary_does_not_switch_to_a_different_existing_proxy() {
    let dir = TestDir::new();
    let mut doc = document(json!({"type":"inline", "payload":[front("A",3001)]}));
    doc["proxy-groups"].as_array_mut().unwrap().push(
        json!({"name":"全部", "type":"select", "proxies":["DIRECT","REJECT","Out"]}),
    );
    fs::write(dir.0.join("import.json"), doc.to_string()).unwrap();
    let make = || dir.settings("import.json");
    let run = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    let failure = run.change(Operation::Mode { mode: Mode::Global }).await.unwrap_err();
    assert_eq!(failure.to_string(), "world_global_outbound_unusable");

    run.change(select("全部", "Out")).await.unwrap();
    run.change(Operation::Mode { mode: Mode::Global }).await.unwrap();
    let before = run.snapshot();
    for invalid_member in ["DIRECT", "REJECT"] {
        let failure = run.change(select("全部", invalid_member)).await.unwrap_err();
        assert_eq!(failure.to_string(), "world_global_outbound_unusable");
        assert!(Arc::ptr_eq(&before, &run.snapshot()));
    }
}

#[tokio::test]
async fn legacy_global_direct_boots_with_rule_and_reports_the_missing_outbound() {
    let dir = TestDir::new();
    let mut doc = document(json!({"type":"inline", "payload":[front("A",3001)]}));
    doc["proxy-groups"] = json!([
        {"name":"Front","type":"select","use":["airport"]},
        {"name":"Out","type":"select","proxies":["DIRECT","Exit"]},
        {"name":"GLOBAL","type":"select","proxies":["DIRECT"]},
    ]);
    fs::write(dir.0.join("import.json"), doc.to_string()).unwrap();
    let make = || dir.settings("import.json");
    let run = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    drop(run);
    let policy = policy_path(&make());
    let mut old: Value = serde_json::from_slice(&fs::read(&policy).unwrap()).unwrap();
    old["mode"] = json!("global");
    fs::write(&policy, old.to_string()).unwrap();

    Runtime::check(make(), &dir.0).await.unwrap();
    let restarted = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    let status = restarted.change(Operation::Status).await.unwrap();
    assert_eq!(status["mode"], "rule");
    assert_eq!(status["globalModeIssue"], "world_global_outbound_required");
    let saved: Saved = serde_json::from_slice(&fs::read(policy).unwrap()).unwrap();
    assert!(saved.mode == Mode::Rule);
    restarted.change(select("Out", "Exit")).await.unwrap();
    restarted.change(Operation::Mode { mode: Mode::Global }).await.unwrap();
    assert!(restarted.change(Operation::Status).await.unwrap()["globalModeIssue"].is_null());
}

#[tokio::test]
async fn inactive_refresh_downloads_main_and_provider_once_and_dry_run_uses_the_snapshot() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let config = || {
        let mut cfg = dir.settings(&remote.url);
        cfg.policy_state_file = Some(dir.0.join("inactive.state"));
        cfg
    };
    let initial = Runtime::refresh_inactive(config(), &dir.0).await.unwrap();
    assert_eq!(initial["changed"], true);
    assert_eq!(remote.counts(), (1, 1));
    Runtime::check(config(), &dir.0).await.unwrap();
    assert_eq!(remote.counts(), (1, 1));
    let again = Runtime::refresh_inactive(config(), &dir.0).await.unwrap();
    assert_eq!(again["changed"], false);
    assert_eq!(initial["generation"], again["generation"]);
    assert_eq!(remote.counts(), (2, 2));
    remote.set_nodes(vec![front("C", 9003)]);
    assert!(Runtime::refresh_inactive(config(), &dir.0).await.is_err());
    Runtime::check(config(), &dir.0).await.unwrap();
    let active = Runtime::managed(config(), dir.0.clone()).await.unwrap();
    assert!(Runtime::refresh_inactive(config(), &dir.0).await.is_err());
    assert_eq!(remote.counts(), (3, 3));
    assert_eq!(
        active.change(Operation::Status).await.unwrap()["selections"]["Front"],
        "A"
    );
}

fn front(name: &str, port: u16) -> Value {
    json!({"name":name,"type":"trojan","server":"127.0.0.1","port":port,"password":"mock-only"})
}

#[tokio::test]
async fn provider_host_rotation_survives_failed_refresh_and_offline_restart() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let parent = document(json!({"type":"http","url":remote.url.replace("/main","/nodes")}));
    fs::write(dir.0.join("local.yaml"), parent.to_string()).unwrap();
    let prepare = |address: &str| {
        let mut node = front("A", 2443);
        node["server"] = json!("front.invalid");
        *remote.state.provider_body.write().unwrap() = json!({
            "proxies":[node],"hosts":{"front.invalid":"alias.invalid","alias.invalid":address}
        }).to_string();
    };
    let settings = || {
        let mut cfg = dir.settings("local.yaml");
        cfg.policy_state_file = Some(dir.0.join("test.state"));
        cfg
    };
    prepare("8.8.8.8");
    let live = Runtime::managed(settings(), dir.0.clone()).await.unwrap();
    let check = async |r: &Runtime, expected: &str| {
        let status = r.change(Operation::Status).await.unwrap();
        assert_eq!(status["nodes"]["A"]["desktopFront"]["address"],expected);
        assert_eq!(status["nodes"]["A"]["desktopFront"]["port"],2443);
    };
    check(&live,"8.8.8.8").await;
    prepare("1.1.1.1");
    let changed = live.change(Operation::RefreshProviders).await.unwrap();
    assert_eq!(changed["changed"],true);
    check(&live,"1.1.1.1").await;
    prepare("127.0.0.1");
    let bad = live.change(Operation::RefreshProviders).await.unwrap();
    assert_eq!(bad["providerErrors"]["airport"],"invalid_content");
    assert_eq!(bad["changed"],false);
    check(&live,"1.1.1.1").await;
    drop(live);
    drop(remote);
    let offline = Runtime::managed(settings(), dir.0.clone()).await.unwrap();
    check(&offline,"1.1.1.1").await;
}

#[tokio::test]
async fn toggling_standby_after_provider_rotation_keeps_each_selected_front_and_landing() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let mut doc = document(json!({"type":"http","url":remote.url.replace("/main", "/nodes")}));
    doc["elysium-socks5-preconnect"] = true.into(); // r1230's committed, immutable document.
    fs::write(dir.0.join("projected.json"), doc.to_string()).unwrap();
    let settings = |standby| {
        let mut cfg = dir.settings("projected.json");
        cfg.policy_state_file = Some(dir.0.join("published.state"));
        cfg.landing_preconnect = standby;
        cfg
    };
    let installed = Runtime::managed(settings(None), dir.0.clone()).await.unwrap();
    installed.change(select("Front", "B")).await.unwrap();
    remote.set_nodes(vec![front("A", 3001), front("B", 3002)]);
    let update = installed.change(Operation::RefreshProviders).await.unwrap();
    assert_eq!(update["changed"], true);
    assert_eq!(remote.counts(), (0, 2));
    drop(installed);
    for enabled in [false, true, false] {
        Runtime::check(settings(Some(enabled)), &dir.0).await.unwrap();
        let live = Runtime::managed(settings(Some(enabled)), dir.0.clone()).await.unwrap();
        let snapshot = live.snapshot();
        let Snapshot::Managed { profile, mode, .. } = snapshot.as_ref() else { unreachable!() };
        assert!(*mode == Mode::Rule);
        assert_eq!(profile.standby().is_some(), enabled);
        assert_eq!(profile.selections()["Front"], "B");
        assert_eq!(profile.selections()["Out"], "Exit");
        for (outbound, chained) in [("Front", false), ("Out", true)] {
            let Route::Proxy { front, landing, .. } = profile.named(outbound).unwrap() else {
                panic!("selected policy has no proxy")
            };
            let crate::config::Front::Trojan(trojan) = &*front else { unreachable!() };
            assert_eq!(trojan.peer.resolve().await.unwrap()[0].port(), 3002);
            assert_eq!(landing.is_some(), chained);
            if let Some(landing) = landing { assert_eq!(landing.address.to_string(), "exit.invalid:1080"); }
        }
        assert_eq!(remote.counts(), (0, 2));
    }
    drop(remote);
    let rebooted = Runtime::managed(settings(Some(false)), dir.0.clone()).await.unwrap();
    assert_eq!(rebooted.change(Operation::Status).await.unwrap()["selections"]["Front"], "B");
}

#[tokio::test]
async fn provider_refresh_reports_only_the_failed_source_and_reuses_its_validated_nodes() {
    let dir = TestDir::new();
    let wd = Remote::start().await;
    let expired = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let expired_url = format!("http://{}/expired", expired.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut agents = Vec::new();
        let forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let activation_page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 17\r\nConnection: close\r\n\r\n<html>open</html>";
        for response in [forbidden, activation_page, forbidden] {
            let (mut socket, _) = expired.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut header = String::new();
            while reader.read_line(&mut header).await.unwrap() > 0 && !header.ends_with("\r\n\r\n")
            {
            }
            agents.push(
                header
                    .to_ascii_lowercase()
                    .contains("user-agent: clash.meta/1.19.34\r\n"),
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
        agents
    });
    let mut doc =
        document(json!({"type":"http","url":wd.url.replace("/main","/nodes"),"proxy":"DIRECT"}));
    doc["proxy-providers"]["mitce"] = json!({"type":"http","url":expired_url});
    doc["proxy-groups"][0]["use"] = json!(["airport", "mitce"]);
    let path = dir.0.join("local.yaml");
    fs::write(&path, doc.to_string()).unwrap();
    for (name, body) in [
        ("airport", vec![front("A", 9001)]),
        ("mitce", vec![front("Cached", 9003)]),
    ] {
        fs::write(dir.0.join(name), json!({"proxies":body}).to_string()).unwrap();
    }
    let settings = || {
        let mut settings = dir.settings("local.yaml");
        settings.policy_state_file = Some(dir.0.join("provider.state"));
        for name in ["airport", "mitce"] {
            settings
                .initial_provider_paths
                .insert(name.into(), dir.0.join(name));
        }
        settings
    };
    let active = Runtime::managed(settings(), dir.0.clone()).await.unwrap();
    let report = active.change(Operation::RefreshProviders).await.unwrap();
    assert_eq!(report["providerErrors"], json!({"mitce":"http_403"}));
    assert_eq!(report["changed"], true);
    let nodes = active.change(Operation::Status).await.unwrap()["nodes"].clone();
    assert!(nodes.get("B").is_some() && nodes.get("Cached").is_some());
    let stable = active.snapshot();
    let again = active.change(Operation::RefreshProviders).await.unwrap();
    assert_eq!(again["changed"], false);
    assert_eq!(again["providerErrors"], json!({"mitce":"invalid_content"}));
    assert!(Arc::ptr_eq(&stable, &active.snapshot()));
    drop(active);
    doc["proxy-providers"]["mitce"]["url"] = json!(format!("{expired_url}?new=fixture"));
    fs::write(&path, doc.to_string()).unwrap();
    let result =
        provider_refresh_result(Runtime::refresh_inactive(settings(), &dir.0).await).unwrap();
    assert_eq!(result["refreshError"], "snapshot_unavailable");
    assert_eq!(result["providerErrors"], report["providerErrors"]);
    assert!(!result.to_string().contains("fixture"));
    assert_eq!(wd.counts().1, 3);
    assert_eq!(server.await.unwrap(), [true; 3]);
}

#[tokio::test]
async fn automatic_fallback_uses_protected_health_checks_then_blocks_a_failed_landing_after_restart()
 {
    use base64::Engine;
    use tokio::io::AsyncReadExt;
    let dir = TestDir::new();
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = trap.local_addr().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let active_port = listener.local_addr().unwrap().port();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let identity = rcgen::generate_simple_self_signed(vec!["node.fixture".into()]).unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(identity.cert.der());
    let pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n");
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![identity.cert.der().clone()], key.into())
    .unwrap();
    let serve = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(client)
            .await
            .unwrap();
        let mut prefix = [0u8; 68];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix[56..60], &[13, 10, 1, 1]);
        assert_eq!(&prefix[60..64], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([prefix[64], prefix[65]]), target.port());
        let mut headers = BufReader::new(&mut stream);
        let mut request = String::new();
        headers.read_line(&mut request).await.unwrap();
        assert_eq!(request, "HEAD /health?via=proxy HTTP/1.1\r\n");
        loop {
            let mut line = String::new();
            headers.read_line(&mut line).await.unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut healthy = front("healthy", active_port);
    healthy["sni"] = "node.fixture".into();
    healthy["ca-str"] = pem.into();
    let mut doc = document(json!({"type":"inline","payload":[front("down",closed_port),healthy]}));
    doc["proxy-groups"][0] = json!({"name":"Front","type":"fallback","proxies":["DIRECT","down","healthy"],"lazy":false,
        "interval":1,"timeout":2000,"url":format!("http://{target}/health?via=proxy"),"expected-status":"204"});
    fs::write(dir.0.join("local.yaml"), doc.to_string()).unwrap();
    let make = || dir.settings("local.yaml");
    Runtime::check(make(), &dir.0).await.unwrap();
    assert!(!serve.is_finished());
    let runtime = Arc::new(Runtime::managed(make(), dir.0.clone()).await.unwrap());
    let status = runtime.change(Operation::Status).await.unwrap();
    assert_eq!(status["groupTypes"]["Front"], "Fallback");
    assert_eq!(status["selections"]["Front"], "down");
    assert!(runtime.change(select("Front", "DIRECT")).await.is_err());
    let worker = tokio::spawn(runtime.clone().run_health());
    let wait = |expected: &'static str| {
        let runtime = runtime.clone();
        async move {
            timeout(Duration::from_secs(12), async move {
                loop {
                    let status = runtime.change(Operation::Status).await.unwrap();
                    if status["selections"]["Front"] == expected {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
        }
    };
    wait("healthy").await;
    serve.await.unwrap();
    wait("REJECT").await;
    assert!(matches!(
        runtime
            .snapshot()
            .route(&"site.invalid:443".parse().unwrap()),
        Route::Reject
    ));
    worker.abort();
    let _ = worker.await;
    drop(runtime);
    Runtime::check(make(), &dir.0).await.unwrap();
    let restored = Runtime::managed(make(), dir.0.clone()).await.unwrap();
    assert!(matches!(
        restored
            .snapshot()
            .route(&"site.invalid:443".parse().unwrap()),
        Route::Reject
    ));
    assert!(
        timeout(Duration::from_millis(30), trap.accept())
            .await
            .is_err()
    );
}
fn document(provider: Value) -> Value {
    json!({
        "proxies":[{"name":"Exit","type":"socks5","server":"exit.invalid","port":1080,"dialer-proxy":"Front"}],
        "proxy-providers":{"airport":provider},
        "proxy-groups":[{"name":"Front","type":"select","use":["airport"]},{"name":"Out","type":"select","proxies":["Exit","Front"]}],
        "rules":["MATCH,Out"]
    })
}
struct State {
    main_calls: AtomicUsize,
    provider_calls: AtomicUsize,
    provider_body: RwLock<String>,
    pause_next: AtomicBool,
    entered: Semaphore,
    release: Semaphore,
}

#[test]
fn dns_and_udp_listener_settings_are_unambiguous() {
    let dir = TestDir::new();
    let mut config = dir.settings("local.yaml");
    config.transparent_udp = true;
    assert!(config.validate().is_err());
    config.transparent_listen = vec![
        "127.0.0.1:18101".parse().unwrap(),
        "[::1]:18101".parse().unwrap(),
    ];
    config.dns_listen = vec![
        "192.0.2.1:1853".parse().unwrap(),
        "[2001:db8::1]:1853".parse().unwrap(),
    ];
    assert!(config.validate().is_ok());
    for invalid in [
        "192.0.2.1:53",
        "192.0.2.1:18101",
        "0.0.0.0:1853",
        "[::]:1853",
        "198.18.0.4:1853",
        "224.0.0.1:1853",
    ] {
        config.dns_listen = vec![invalid.parse().unwrap()];
        assert!(config.validate().is_err(), "{invalid}");
    }
    config.dns_listen = vec!["192.0.2.1:1853".parse().unwrap(); 2];
    assert!(config.validate().is_err());
    config.dns_listen = vec!["[::]:1853".parse().unwrap()];
    for invalid in ["", "lo", "-device", "br/lan"] {
        config.dns_ipv6_interface = Some(invalid.into());
        assert!(config.validate().is_err());
    }
    config.dns_ipv6_interface = Some("br-lan".into());
    assert!(config.validate().is_ok());
}
struct Remote {
    url: String,
    state: Arc<State>,
    server: JoinHandle<()>,
}
impl Remote {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/main");
        let main =
            document(json!({"type":"http","url":format!("http://{addr}/nodes")})).to_string();
        let state = Arc::new(State {
            main_calls: 0.into(),
            provider_calls: 0.into(),
            provider_body: RwLock::new(
                json!({"proxies":[front("A",9001),front("B",9002)]}).to_string(),
            ),
            pause_next: false.into(),
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        });
        let inner = state.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(&mut stream);
                reader.read_line(&mut line).await.unwrap();
                let path = line.split_whitespace().nth(1).unwrap().to_owned();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let body = match path.as_str() {
                    "/main" => {
                        inner.main_calls.fetch_add(1, Ordering::SeqCst);
                        main.clone()
                    }
                    "/nodes" => {
                        inner.provider_calls.fetch_add(1, Ordering::SeqCst);
                        if inner.pause_next.swap(false, Ordering::SeqCst) {
                            inner.entered.add_permits(1);
                            inner.release.acquire().await.unwrap().forget();
                        }
                        inner.provider_body.read().unwrap().clone()
                    }
                    _ => panic!("unexpected test request"),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self { url, state, server }
    }
    fn set_nodes(&self, nodes: Vec<Value>) {
        *self.state.provider_body.write().unwrap() = json!({"proxies":nodes}).to_string();
    }
    fn counts(&self) -> (usize, usize) {
        (
            self.state.main_calls.load(Ordering::SeqCst),
            self.state.provider_calls.load(Ordering::SeqCst),
        )
    }
}
impl Drop for Remote {
    fn drop(&mut self) {
        self.server.abort();
    }
}
fn select(group: &str, member: &str) -> Operation {
    Operation::Select {
        group: group.into(),
        member: member.into(),
    }
}

#[tokio::test]
async fn policy_change_cancels_inflight_spare_and_prevents_old_snapshot_refill() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = TestDir::new();
    let mut profile =
        document(json!({"type":"inline","payload":[front("A",port),front("B",port)]}));
    profile["elysium-socks5-preconnect"] = true.into();
    fs::write(dir.0.join("local.yaml"), profile.to_string()).unwrap();
    let runtime = Runtime::managed(dir.settings("local.yaml"), dir.0.clone())
        .await
        .unwrap();
    let old = runtime.snapshot();
    let pool = old.standby().unwrap();
    let target = "site.invalid:443".parse().unwrap();
    let client = "192.0.2.8".parse().unwrap();
    let Route::Proxy {
        front,
        landing: Some(landing),
        ..
    } = old.route(&target)
    else {
        panic!("fixture lost its fixed exit");
    };
    assert_eq!(
        runtime.change(Operation::Refresh).await.unwrap()["changed"],
        false
    );
    assert!(Arc::ptr_eq(&pool, &runtime.snapshot().standby().unwrap()));

    pool.offer(front, landing, client);
    let (mut pending, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    runtime.change(select("Front", "B")).await.unwrap();
    // The first front sees the speculative TLS dial close despite the old
    // snapshot remaining referenced by this request.
    let finished = timeout(Duration::from_secs(1), pending.read_to_end(&mut Vec::new()))
        .await
        .unwrap();
    assert!(
        finished.is_ok()
            || matches!(
                finished.unwrap_err().kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            )
    );
    pool.offer(front, landing, client);
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn each_refresh_fetches_both_resources_and_publishes_only_valid_changes() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let run = Runtime::managed(dir.settings(&remote.url), dir.0.clone())
        .await
        .unwrap();
    let first = run.snapshot();
    assert_eq!(remote.counts(), (1, 1));
    let same = run.change(Operation::Refresh).await.unwrap();
    assert_eq!(same["changed"], false);
    assert_eq!(same["generation"], 1);
    assert_eq!(remote.counts(), (2, 2));
    assert!(Arc::ptr_eq(&first, &run.snapshot()));
    remote.set_nodes(vec![front("A", 3001), front("B", 3002), front("C", 3003)]);
    let changed = run.change(Operation::Refresh).await.unwrap();
    assert_eq!(changed["generation"], 2);
    assert_eq!(changed["changed"], true);
    assert_eq!(remote.counts(), (3, 3));
    let current = run.snapshot();
    assert!(!Arc::ptr_eq(&first, &current));
    let state = fs::read(dir.0.join("control.state.json")).unwrap();
    remote.set_nodes(vec![front("C", 3003)]);
    assert!(run.change(Operation::Refresh).await.is_err());
    assert_eq!(remote.counts(), (4, 4));
    assert!(Arc::ptr_eq(&current, &run.snapshot()));
    assert_eq!(state, fs::read(dir.0.join("control.state.json")).unwrap());
}

#[tokio::test]
async fn slow_failed_refresh_and_queued_select_leave_each_new_connection_on_a_valid_snapshot() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let run = Arc::new(
        Runtime::managed(dir.settings(&remote.url), dir.0.clone())
            .await
            .unwrap(),
    );
    let before = run.snapshot();
    remote.state.pause_next.store(true, Ordering::SeqCst);
    *remote.state.provider_body.write().unwrap() = "provider is temporarily unavailable".into();
    let r = run.clone();
    let refresh = tokio::spawn(async move { r.change(Operation::Refresh).await });
    timeout(Duration::from_secs(3), remote.state.entered.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let r = run.clone();
    let change = tokio::spawn(async move { r.change(select("Front", "B")).await });
    assert!(Arc::ptr_eq(&before, &run.snapshot()));
    let target: Target = "site.invalid:443".parse().unwrap();
    assert!(matches!(
        run.snapshot().route(&target),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    // Status also remains readable while the first transaction is fetching.
    assert_eq!(
        run.change(Operation::Status).await.unwrap()["selections"]["Front"],
        "A"
    );
    remote.state.release.add_permits(1);
    assert!(refresh.await.unwrap().is_err());
    assert_eq!(change.await.unwrap().unwrap()["generation"], 2);
    assert_eq!(
        run.change(Operation::Status).await.unwrap()["selections"]["Front"],
        "B"
    );
    assert!(matches!(
        before.route(&target),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
    assert!(matches!(
        run.snapshot().route(&target),
        Route::Proxy {
            landing: Some(_),
            ..
        }
    ));
}

#[tokio::test]
async fn switches_restore_profile_specific_choices_after_restart_and_write_errors_keep_old_state() {
    let dir = TestDir::new();
    let remote = Remote::start().await;
    let local = document(json!({"type":"inline","payload":[front("X",3101),front("Y",3102)]}));
    fs::write(dir.0.join("local.yaml"), local.to_string()).unwrap();
    let run = Runtime::managed(dir.settings(&remote.url), dir.0.clone())
        .await
        .unwrap();
    run.change(select("Front", "B")).await.unwrap();
    run.change(Operation::Apply { id: "local".into() })
        .await
        .unwrap();
    run.change(select("Front", "Y")).await.unwrap();
    let state = fs::read(dir.0.join("control.state.json")).unwrap();
    let original = run.snapshot();
    let tmp = dir.0.join("control.state.json.new");
    fs::create_dir(&tmp).unwrap();
    assert!(run.change(select("Front", "X")).await.is_err());
    assert!(Arc::ptr_eq(&original, &run.snapshot()));
    assert_eq!(state, fs::read(dir.0.join("control.state.json")).unwrap());
    fs::remove_dir(tmp).unwrap();
    drop(run);
    let restored = Runtime::managed(dir.settings(&remote.url), dir.0.clone())
        .await
        .unwrap();
    let local = restored.change(Operation::Status).await.unwrap();
    assert_eq!(local["active"], "local");
    assert_eq!(local["selections"]["Front"], "Y");
    restored
        .change(Operation::Apply {
            id: "remote".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        restored.change(Operation::Status).await.unwrap()["selections"]["Front"],
        "B"
    );
}
