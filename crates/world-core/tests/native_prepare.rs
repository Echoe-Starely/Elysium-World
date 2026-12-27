#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{fs, process::Command};

const CORE: &str = env!("CARGO_BIN_EXE_world-core");
const PROTOCOL: &str = "native-prepare-v1";

#[test]
fn inactive_refresh_stages_missing_rules_but_leaves_nodes_to_the_refresh_worker() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(&stream).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "GET /rules HTTP/1.1");
        for line in lines {
            if line.unwrap().is_empty() {
                break;
            }
        }
        let body = "fixture.invalid\n";
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let root = std::env::temp_dir().join(format!("world-refresh-{}", std::process::id()));
    let profile = root.join("profiles/Elysium");
    fs::create_dir_all(&profile).unwrap();
    let config = profile.join("native-runtime.json");
    let source = json!({
        "proxy-providers":{"sample":{"type":"http","url":format!("http://{addr}/nodes")}},
        "proxy-groups":[{"name":"Route","type":"select","use":["sample"]}],
        "rule-providers":{"test":{"type":"http","behavior":"domain","format":"text","url":format!("http://{addr}/rules")}},
        "rules":["RULE-SET,test,DIRECT","MATCH,Route"]
    });
    fs::write(&config, serde_json::to_vec(&source).unwrap()).unwrap();
    let prepare = || {
        Command::new(CORE)
            .args([PROTOCOL, "prepare-refresh"])
            .args([&profile, &config, &root])
            .status()
            .unwrap()
    };
    assert!(prepare().success());
    server.join().unwrap();
    let boot: Value = serde_json::from_slice(&fs::read(root.join("boot.json")).unwrap()).unwrap();
    assert_eq!(boot["initial_provider_paths"], json!({}));
    let pending = || -> Vec<String> {
        serde_json::from_slice(&fs::read(root.join("pending-seeds.json")).unwrap()).unwrap()
    };
    assert_eq!(pending().len(), 1);
    let rule = profile.join(".native-assets").join(&pending()[0]);
    assert!(!rule.exists());
    assert!(
        Command::new(CORE)
            .args([PROTOCOL, "commit-seeds"])
            .args([&profile, &root])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read_to_string(rule).unwrap(), "fixture.invalid\n");
    assert!(prepare().success());
    assert!(pending().is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn app_core_implements_the_full_os_preparation_contract() {
    let query = Command::new(CORE)
        .args(["supports", PROTOCOL])
        .output()
        .unwrap();
    assert!(query.status.success());
    assert_eq!(query.stdout, b"native-prepare-v1\n");
    assert!(
        !Command::new(CORE)
            .args(["supports", "unknown"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let root = std::env::temp_dir().join(format!("world-prepare-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let profile = root.join("profiles/Elysium");
    fs::create_dir_all(&profile).unwrap();
    let config = profile.join("native-runtime.json");
    let source = json!({
        "proxies": [{"name": "Example", "type": "trojan", "server": "proxy.invalid", "port": 443, "password": "fixture"}],
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["Example", "REJECT"]}],
        "rules": ["MATCH,Route"]
    });
    fs::write(&config, serde_json::to_vec(&source).unwrap()).unwrap();
    for verb in ["prepare-check", "prepare-candidate", "prepare"] {
        let output = root.join(verb);
        fs::create_dir(&output).unwrap();
        assert!(
            Command::new(CORE)
                .args([PROTOCOL, verb])
                .args([&profile, &config, &output])
                .status()
                .unwrap()
                .success()
        );
        let boot = output.join("boot.json");
        let settings: Value = serde_json::from_slice(&fs::read(&boot).unwrap()).unwrap();
        assert_eq!(settings["active"], "Elysium");
        assert!(
            Command::new(CORE)
                .arg("check")
                .arg(boot)
                .status()
                .unwrap()
                .success()
        );
        if verb == "prepare-candidate" {
            assert!(
                Command::new(CORE)
                    .args([PROTOCOL, "commit-seeds"])
                    .args([&profile, &output])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    let rejected = root.join("invalid");
    fs::create_dir(&rejected).unwrap();
    fs::write(&config, b"{}").unwrap();
    let invalid = Command::new(CORE)
        .args([PROTOCOL, "prepare-candidate"])
        .args([&profile, &config, &rejected])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(!rejected.join("boot.json").exists());
    fs::remove_dir_all(root).unwrap();
}
