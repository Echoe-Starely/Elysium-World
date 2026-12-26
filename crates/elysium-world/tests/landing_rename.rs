#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn project(dir: &Path, config: &Path, out: &Path, action: &str) -> Value {
    fs::create_dir(out).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_elysium-world-native"))
        .arg(action)
        .args([dir, config, out])
        .status()
        .unwrap();
    assert!(status.success());
    serde_json::from_slice(&fs::read(out.join("boot.json")).unwrap()).unwrap()
}

#[test]
fn rename_migrates_candidate_and_boot_without_rewriting_the_published_choice() {
    let root = std::env::temp_dir().join(format!("world-rename-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let dir = root.join("profiles/Elysium");
    fs::create_dir_all(&dir).unwrap();
    let render = |file: &str, name: &str| {
        let doc = json!({
            "proxies":[
                {"type":"http","name":"A","server":"a.invalid","port":8080,"dialer-proxy":"Proxies"},
                {"type":"socks5","name":name,"server":"b.invalid","port":1080,"dialer-proxy":"Proxies"}
            ],
            "proxy-groups":[
                {"name":"Proxies","type":"select","proxies":["DIRECT"]},
                {"name":"落地ip","type":"select","proxies":["A",name]},
                {"name":"全部","type":"select","proxies":["Proxies","落地ip","DIRECT"]}
            ],
            "rules":["MATCH,全部"]
        });
        let file = dir.join(file);
        fs::write(&file, serde_json::to_vec(&doc).unwrap()).unwrap();
        file
    };
    let current = render("native-runtime.json", "B");
    let next = render("native-runtime.next.json", "新出口");
    let boot = project(&dir, &current, &root.join("boot"), "prepare");
    let path = Path::new(boot["policy_state_file"].as_str().unwrap());
    let saved = json!({"active":"Elysium","choices":{"Elysium":{
        "落地ip":"B","GLOBAL":"B","全部":"落地ip","Proxies":"DIRECT"
    }}});
    let bytes = serde_json::to_vec(&saved).unwrap();
    fs::write(path, &bytes).unwrap();
    let index = json!({"profiles":[{"id":"Elysium","configFile":current}]});
    fs::write(root.join("state.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    for action in ["prepare-candidate", "prepare"] {
        let trial = project(&dir, &next, &root.join(action), action);
        assert_eq!(
            trial["initial_selections"],
            json!({
                "落地ip":"新出口","GLOBAL":"新出口","全部":"落地ip","Proxies":"DIRECT"
            })
        );
        assert_ne!(trial["policy_state_file"], boot["policy_state_file"]);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    fs::remove_dir_all(root).unwrap();
}
