//! Translate a saved r1224 profile into a private, local boot document.
mod landing;
mod policy;
mod resource_cache;
mod selection_db;
use md5::Md5;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(bad("expected a regular input file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(bad("input exceeds native migration limit"));
    }
    Ok(bytes)
}
fn private_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let tmp = path.with_extension(format!("incoming-{}-{nonce}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        File::open(path.parent().ok_or_else(|| bad("missing parent"))?)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
fn cache_path(dir: &Path, provider: &Value, prefix: &str) -> io::Result<PathBuf> {
    let path = if let Some(s) = provider["path"].as_str() {
        let p = Path::new(s);
        if p.is_absolute() {
            p.strip_prefix(dir)
                .map_err(|_| bad("provider path outside profile"))?
                .to_owned()
        } else {
            p.to_owned()
        }
    } else {
        let url = provider["url"]
            .as_str()
            .ok_or_else(|| bad("missing provider path or URL"))?;
        Path::new(prefix).join(format!("{:x}", Md5::digest(url.as_bytes())))
    };
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::CurDir | Component::Normal(_)))
    {
        return Err(bad("invalid provider path"));
    }
    let resolved = dir.join(path);
    let mut parent = Some(resolved.as_path());
    while let Some(p) = parent {
        if p == dir {
            break;
        }
        match p.symlink_metadata() {
            Ok(m) if m.is_symlink() => return Err(bad("symbolic links not allowed in cache")),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        parent = p.parent();
    }
    Ok(resolved)
}
fn snapshot_file(base: &Path, source: &Path) -> io::Result<PathBuf> {
    let bytes = read(source, 32 * 1024 * 1024)?;
    snapshot_bytes(base, &bytes)
}
fn snapshot_bytes(base: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let name = format!("resource-{:x}", Sha256::digest(bytes));
    write_blob(&base.join(&name), bytes)?;
    Ok(PathBuf::from(name))
}
fn yaml_classical_rows(payload: &[String]) -> io::Result<Vec<u8>> {
    if payload.len() > 500_000 {
        return Err(bad("classical rule count exceeds limit"));
    }
    let mut output = Vec::new();
    for row in payload {
        if row.len() > 2048
            || row.contains(['\r', '\n', '\0'])
            || output.len() + row.len() + 1 > 32 << 20
        {
            return Err(bad("invalid classical rule payload"));
        }
        output.extend_from_slice(row.as_bytes());
        output.push(b'\n');
    }
    Ok(output)
}
fn snapshot_rule(base: &Path, source: &Path, provider: &Value) -> io::Result<Value> {
    let format = provider["format"].as_str().unwrap_or("yaml");
    let (name, format) = if format == "yaml" && provider["behavior"] == "classical" {
        #[derive(serde::Deserialize)]
        struct Rules {
            payload: Vec<String>,
        }
        let raw = read(source, 32 << 20)?;
        let rules: Rules = serde_saphyr::from_str(
            std::str::from_utf8(&raw).map_err(|_| bad("invalid YAML rule encoding"))?,
        )
        .map_err(|_| bad("invalid YAML rule provider payload"))?;
        (
            snapshot_bytes(base, &yaml_classical_rows(&rules.payload)?)?,
            "text",
        )
    } else {
        (snapshot_file(base, source)?, format)
    };
    Ok(json!({"type":"file","path":name,"format":format,"behavior":provider["behavior"]}))
}
fn write_blob(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match read(path, bytes.len() as u64) {
        Ok(old) if old == bytes => Ok(()),
        Ok(_) => Err(bad("snapshot digest mismatch")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => private_write(path, bytes),
        Err(e) => Err(e),
    }
}
// Legacy cache filenames may be reused by an edited subscription. Bind the
// cache to its original declaration before seeding a different revision.
fn original_document(dir: &Path) -> io::Result<Option<Value>> {
    let Some(profiles) = dir
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "profiles"))
    else {
        return Ok(None);
    };
    let Some(version) = profiles
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "native-v1"))
    else {
        return Ok(None);
    };
    let base = version
        .parent()
        .ok_or_else(|| bad("invalid migration root"))?;
    let bytes = match read(&base.join("state.json"), 4 << 20) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let index: Value = serde_json::from_slice(&bytes)?;
    let Some(id) = dir.file_name().and_then(|v| v.to_str()) else {
        return Err(bad("invalid migration identifier"));
    };
    let Some(prior) = index["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["id"] == id)
    else {
        return Ok(None);
    };
    let allowed = base.join("profiles").join(id);
    for k in ["configFile", "sourceFile"] {
        if let Some(p) = prior[k].as_str() {
            let path = Path::new(p);
            if path.parent() != Some(allowed.as_path()) {
                return Err(bad("invalid migration source path"));
            }
            let text = read(path, 16 << 20)?;
            let document = serde_saphyr::from_str::<Value>(
                std::str::from_utf8(&text).map_err(|_| bad("invalid profile encoding"))?,
            )
            .map_err(|_| bad("invalid original profile"))?;
            return Ok(Some(document));
        }
    }
    Ok(None)
}
fn source_key(mut input: Value) -> io::Result<String> {
    input
        .as_object_mut()
        .ok_or_else(|| bad("invalid profile document"))?
        .remove("mode");
    Ok(format!(
        "source-{:x}.ref",
        Sha256::digest(serde_json::to_vec(&input)?)
    ))
}
fn create_private_directory(path: &Path) -> io::Result<()> {
    let mut opt = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        opt.mode(0o700);
    }
    if let Err(e) = opt.create(path)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    if !path.symlink_metadata()?.is_dir() {
        return Err(bad("invalid native assets directory"));
    }
    Ok(())
}
#[derive(Clone, Copy, PartialEq)]
enum Preparation {
    Cached,
    Candidate,
    Refresh,
}

fn prepare(directory: &Path, config: &Path, out: &Path, step: Preparation) -> io::Result<()> {
    let dir = directory.canonicalize()?;
    let out = out.canonicalize()?;
    if config.canonicalize()?.parent() != Some(dir.as_path()) {
        return Err(bad("configuration outside selected profile"));
    }
    let assets = dir.join(".native-assets");
    create_private_directory(&assets)?;
    let previous = original_document(&dir)?;
    let mut seeds = resource_cache::Seeds {
        assets: &assets,
        out: &out,
        candidate: step != Preparation::Cached,
        pending: Vec::new(),
    };
    let mut source: Value = serde_json::from_slice(&read(config, 16 * 1024 * 1024)?)
        .map_err(|_| bad("invalid rendered profile"))?;
    let alias_key = source_key(source.clone())?;
    if let Some(filename) = source
        .get("elysium-native-source-file")
        .and_then(Value::as_str)
    {
        let filename = Path::new(filename);
        if filename
            .file_name()
            .is_none_or(|f| filename != Path::new(f))
        {
            return Err(bad("invalid migrated source filename"));
        }
        let original = read(&dir.join(filename), 16 << 20)?;
        let original: Value = serde_saphyr::from_str(
            std::str::from_utf8(&original).map_err(|_| bad("invalid original profile encoding"))?,
        )
        .map_err(|_| bad("invalid original profile YAML"))?;
        let object = source
            .as_object_mut()
            .ok_or_else(|| bad("invalid saved document"))?;
        // r1224 materialized a host DNS listener even when the user's source did not declare one.
        for key in ["dns", "ipv6", "hosts"] {
            match original.get(key) {
                Some(v) => {
                    object.insert(key.into(), v.clone());
                }
                None => {
                    object.remove(key);
                }
            }
        }
    }
    let id = dir
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| bad("invalid profile identifier"))?;
    let mode = source["mode"].as_str().unwrap_or("rule");
    let mut doc = Map::new();
    for key in [
        "proxies",
        "proxy-providers",
        "proxy-groups",
        "rules",
        "dns",
        "hosts",
        "ipv6",
        "elysium-socks5-preconnect",
        "elysium-anytls-preconnect",
    ] {
        if let Some(v) = source.get(key) {
            doc.insert(key.into(), v.clone());
        }
    }
    doc.entry("proxies").or_insert_with(|| json!([]));
    if let Some(reference) = source.get("elysium-native-local-desktop-ref") {
        let key = reference.as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| bad("invalid desktop authorization reference"))?;
        let record = dir.join(format!(".desktop-fronts-{key}.json"));
        let bytes = read(&record, 256 << 10)?;
        if format!("{:x}", Sha256::digest(&bytes)) != key {
            return Err(bad("desktop authorization digest mismatch"));
        }
        doc.insert("elysium-desktop-fronts".into(), serde_json::from_slice(&bytes)?);
    }
    // Keep preparation consistent with the native route compiler. Scalar
    // provider rows and nameless records cannot be referenced by a selector.
    if let Some(nodes) = doc.get_mut("proxies").and_then(Value::as_array_mut) {
        if nodes.len() > crate::subscription::MAX_NODE_ENTRIES {
            return Err(bad("too many node records"));
        }
        nodes.retain(crate::subscription::named);
    }
    // r1224 projected the profile-wide switch onto the chained landing nodes.
    let mut parked = false;
    let mut parked_anytls = false;
    for node in doc
        .get_mut("proxies")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let fields = node
            .as_object_mut()
            .ok_or_else(|| bad("invalid node record"))?;
        parked |= fields.remove("elysium-preconnect") == Some(json!(true));
        if fields.remove("elysium-anytls-preconnect") == Some(json!(true)) {
            parked_anytls = true;
        }
    }
    if parked {
        doc.insert("elysium-socks5-preconnect".into(), json!(true));
    }
    if parked_anytls {
        doc.insert("elysium-anytls-preconnect".into(), json!(true));
    }
    let mut rules = Map::new();
    for (name, p) in source["rule-providers"].as_object().into_iter().flatten() {
        if p["type"] == "inline" {
            rules.insert(name.clone(), p.clone());
            continue;
        }
        if !matches!(p["type"].as_str(), Some("file" | "http")) {
            return Err(bad("unsupported rule source"));
        }
        let path = seeds.resource(
            &dir,
            p,
            "rules",
            32 << 20,
            previous
                .as_ref()
                .is_some_and(|v| v["rule-providers"].get(name) == Some(p))
                || source["external-controller-unix"].is_string(),
        )?;
        rules.insert(name.clone(), snapshot_rule(&assets, &path, p)?);
    }
    if !rules.is_empty() {
        doc.insert("rule-providers".into(), Value::Object(rules));
    }
    let dns_spec = source["dns"].to_string().to_ascii_uppercase();
    for (kind, file, key) in [
        ("GEOSITE,", "GeoSite.dat", "elysium-geosite-file"),
        ("GEOIP,", "GeoIP.dat", "elysium-geoip-file"),
    ] {
        if source["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|r| r.starts_with(kind))
            || dns_spec.contains(kind.trim_end_matches(','))
        {
            let local = cache_path(&dir, &json!({"path":file}), "")?;
            let path = if local.is_file() {
                snapshot_file(&assets, &local)?
            } else {
                Path::new("/usr/lib/elysium/world").join(file)
            };
            doc.insert(key.into(), json!(path));
        }
    }
    let mut choices = match read(&dir.join("cache.db"), 128 * 1024 * 1024) {
        Ok(b) => selection_db::selections(&b)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(e),
    };
    let published = policy::published(&dir, &assets, id)?;
    if let Some(policy) = &published {
        choices.extend(policy.choices(id)?);
        policy.reconcile_landings(id, &doc, &mut choices);
    }
    let mut members = vec![json!("DIRECT"), json!("REJECT")];
    for node in doc
        .get("proxies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = node["name"].as_str() {
            members.push(json!(name));
        }
    }
    let groups = doc
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| bad("missing proxy selectors"))?;
    let explicit_global = groups.iter().any(|g| g["name"] == "GLOBAL");
    if !explicit_global {
        members.extend(
            groups
                .iter()
                .filter_map(|g| g["name"].as_str())
                .map(|s| json!(s)),
        );
        groups.push(json!({"name":"GLOBAL","type":"select","proxies":members}));
        // Profiles with no usable selected outbound keep a fail-closed compatibility route.
        choices
            .entry("GLOBAL".into())
            .or_insert_with(|| "REJECT".into());
    }
    choices.retain(|name, _| groups.iter().any(|g| g["name"].as_str() == Some(name)));
    let (hash, preconnect) = policy::bind(&assets, id, doc, published.as_ref())?;
    let profile = assets.join(format!("profile-{hash}.json"));
    let slot = policy::prepare_slot(
        &assets, config, &hash, &source["proxy-providers"], published.as_ref(),
    )?;
    let state_path = slot.state_path(&assets);
    let alias = assets.join(alias_key);
    if !alias.try_exists()? {
        write_blob(&alias, hash.as_bytes())?;
    }
    // A verified runtime snapshot owns its provider inputs, including refreshed credentials.
    // Do not bootstrap from the network just to preflight a standby setting.
    let saved = policy::read_policy(&state_path, id)?;
    let cached = policy::has_cached_inputs(saved.as_ref(), &profile);
    let mut caches = BTreeMap::new();
    for (name, p) in source["proxy-providers"].as_object().into_iter().flatten() {
        // An inactive refresh needs the static rules to validate its profile.
        // The refresh worker itself fetches the nodes and records per-list
        // failures. Do not also fetch them here as bootstrap inputs.
        if p["type"] == "http" && !cached && step != Preparation::Refresh {
            let path = match slot.seed(&assets, name)? {
                Some(path) => path,
                None => {
                    let legacy = published.is_none()
                        && (previous.as_ref().is_some_and(|v| v["proxy-providers"].get(name) == Some(p))
                            || source["external-controller-unix"].is_string());
                    seeds.resource(&dir, p, "proxies", 8 << 20, legacy)?
                }
            };
            caches.insert(name.clone(), path);
        }
    }
    let settings = json!({"listen":"127.0.0.1:17890","control_socket":"/tmp/elysium-world-control/world.sock","active":id,
        "reserve_r1224_fakeip_range":true,"profiles":{(id):profile},"policy_state_file":state_path,"initial_mode":mode,"initial_selections":choices,
        "global_policy":"GLOBAL","landing_preconnect":preconnect,"initial_provider_paths":caches});
    if step != Preparation::Cached {
        private_write(
            &out.join("pending-seeds.json"),
            &serde_json::to_vec(&seeds.pending)?,
        )?;
    }
    private_write(&out.join("boot.json"), &serde_json::to_vec(&settings)?)?;
    Ok(())
}
/// The same preparation contract is used by the signed app and the legacy OS helper.
pub fn run(args: &[std::ffi::OsString]) -> io::Result<()> {
    match args {
        [cmd, dir, config, out] => {
            let step = match cmd.to_str() {
                Some("prepare" | "prepare-check") => Preparation::Cached,
                Some("prepare-candidate") => Preparation::Candidate,
                Some("prepare-refresh") => Preparation::Refresh,
                _ => return Err(bad("invalid preparation command")),
            };
            prepare(Path::new(dir), Path::new(config), Path::new(out), step)
        }
        [cmd, dir, out] if cmd == "commit-seeds" => {
            resource_cache::commit(Path::new(dir), Path::new(out))
        }
        _ => Err(bad(
            "usage: elysium-world-native prepare|prepare-check DIRECTORY CONFIG OUTPUT",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classical_yaml_preserves_quoted_rows_and_rejects_embedded_rules() {
        let rows = vec![
            "DOMAIN-SUFFIX,example.org".into(),
            "IP-CIDR,192.0.2.0/24,no-resolve".into(),
        ];
        assert_eq!(
            yaml_classical_rows(&rows).unwrap(),
            b"DOMAIN-SUFFIX,example.org\nIP-CIDR,192.0.2.0/24,no-resolve\n"
        );
        assert!(yaml_classical_rows(&["DOMAIN,example.org\nMATCH,DIRECT".into()]).is_err());
    }

    #[test]
    fn both_legacy_standby_slots_converge_on_the_published_provider_snapshot() {
        for initially_on in [true, false] {
            let temp = std::env::temp_dir().join(format!(
                "world-standby-migration-{}-{initially_on}", std::process::id()
            ));
            let dir = temp.join("profiles/home");
            let assets = dir.join(".native-assets");
            fs::create_dir_all(&assets).unwrap();
            let dir = dir.canonicalize().unwrap();
            let assets = dir.join(".native-assets");
            let current = dir.join("published.json");
            let other = dir.join("other.json");
            let config = |enabled| json!({
                "proxies":[],
                "proxy-providers":{"WD":{"type":"http","url":"http://127.0.0.1:1/closed","path":"nodes.yaml"}},
                "proxy-groups":[{"name":"Front","type":"select","use":["WD"]},
                                {"name":"GLOBAL","type":"select","proxies":["Front","REJECT"]}],
                "rules":["MATCH,Front"],
                "elysium-socks5-preconnect":enabled,
                "elysium-anytls-preconnect":false
            });
            let install_legacy = |file: &Path, enabled: bool, choice: &str| {
                let doc = config(enabled);
                let bytes = serde_json::to_vec(&doc).unwrap();
                fs::write(file, &bytes).unwrap();
                let hash = format!("{:x}", Sha256::digest(&bytes));
                let immutable = assets.join(format!("profile-{hash}.json"));
                fs::write(&immutable, bytes).unwrap();
                fs::write(assets.join(source_key(doc).unwrap()), &hash).unwrap();
                let state = assets.join(format!("policy-{hash}.json"));
                let source = Sha256::digest(immutable.as_os_str().as_encoded_bytes());
                fs::write(&state, serde_json::to_vec(&json!({
                    "active":"home","choices":{"home":{"Front":choice}},
                    "cached":{"source":source[..],"contents":[0]}
                })).unwrap()).unwrap();
                (state, immutable)
            };
            let (state, immutable) = install_legacy(&current, initially_on, "Japan 02");
            let (old, _) = install_legacy(&other, !initially_on, "Japan 07");
            let publish = |file: &Path| fs::write(temp.join("state.json"), serde_json::to_vec(
                &json!({"profiles":[{"id":"home","configFile":file}]})
            ).unwrap()).unwrap();
            publish(&current);
            for (i, file, enabled) in [(1, &other, !initially_on), (2, &current, initially_on), (3, &current, initially_on)] {
                let out = temp.join(format!("run-{i}"));
                fs::create_dir(&out).unwrap();
                let step = if i < 3 { Preparation::Candidate } else { Preparation::Cached };
                prepare(&dir, file, &out, step).unwrap();
                let boot: Value = serde_json::from_slice(&fs::read(out.join("boot.json")).unwrap()).unwrap();
                assert_eq!(boot["initial_selections"]["Front"], "Japan 02");
                assert_eq!(boot["policy_state_file"], json!(state));
                assert_eq!(boot["profiles"]["home"], json!(immutable));
                assert_eq!(boot["landing_preconnect"], enabled);
                assert_eq!(boot["initial_provider_paths"], json!({}));
                publish(file);
            }
            assert_ne!(state, old);
            let mut changed = config(initially_on);
            changed["proxy-providers"]["WD"]["header"] = json!({"User-Agent":["different"]});
            fs::write(&other, serde_json::to_vec(&changed).unwrap()).unwrap();
            let out = temp.join("changed-provider");
            fs::create_dir(&out).unwrap();
            prepare(&dir, &other, &out, Preparation::Cached).unwrap();
            let boot: Value = serde_json::from_slice(&fs::read(out.join("boot.json")).unwrap()).unwrap();
            assert_ne!(boot["policy_state_file"], json!(state));
            assert!(boot["initial_provider_paths"]["WD"].is_string());
            fs::remove_dir_all(temp).unwrap();
        }
    }

    #[test]
    fn candidate_uses_a_separate_policy_file_and_inherits_only_published_choices() {
        let temp =
            std::env::temp_dir().join(format!("world-policy-migration-{}", std::process::id()));
        let dir = temp.join("profiles/home");
        fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let a = dir.join("runtime-a.json");
        let b = dir.join("runtime-b.json");
        let mut document = json!({
            "proxies":[{"type":"trojan","name":"first"},{"type":"trojan","name":"second"}],
            "proxy-groups":[{"name":"Front","type":"select","proxies":["first","second"]}],
            "rules":["MATCH,Front"]
        });
        fs::write(&a, serde_json::to_vec(&document).unwrap()).unwrap();
        document["rules"] = json!(["DOMAIN,local.example,DIRECT", "MATCH,Front"]);
        fs::write(&b, serde_json::to_vec(&document).unwrap()).unwrap();
        let project = |file: &Path, number: u8| {
            let out = temp.join(format!("test-{number}"));
            fs::create_dir(&out).unwrap();
            prepare(&dir, file, &out, Preparation::Cached).unwrap();
            serde_json::from_slice::<Value>(&fs::read(out.join("boot.json")).unwrap()).unwrap()
        };
        let prior = project(&a, 1);
        let previous = Path::new(prior["policy_state_file"].as_str().unwrap());
        let saved = serde_json::to_vec(
            &json!({"active":"home","choices":{"home":{"Front":"second","GLOBAL":"Front"}}}),
        )
        .unwrap();
        fs::write(previous, &saved).unwrap();
        fs::write(
            temp.join("state.json"),
            serde_json::to_vec(&json!({"profiles":[{"id":"home","configFile":a}]})).unwrap(),
        )
        .unwrap();
        let trial = project(&b, 2);
        assert_eq!(trial["initial_selections"]["Front"], "second");
        assert_ne!(trial["policy_state_file"], prior["policy_state_file"]);
        fs::write(
            trial["policy_state_file"].as_str().unwrap(),
            b"abandoned trial",
        )
        .unwrap();
        let restored = project(&a, 3);
        assert_eq!(restored["policy_state_file"], prior["policy_state_file"]);
        assert_eq!(fs::read(previous).unwrap(), saved);
        fs::remove_dir_all(temp).unwrap();
    }
}
