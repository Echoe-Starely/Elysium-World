#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{fs, process::Command};

const CORE: &str = env!("CARGO_BIN_EXE_world-core");
const PROTOCOL: &str = "native-prepare-v1";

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
