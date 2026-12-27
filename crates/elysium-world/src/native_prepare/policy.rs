//! Bind the standby setting to the published subscription and its saved selections.
use super::*;

const DOCUMENT_LIMIT: u64 = 16 << 20;

pub(super) struct Published {
    family: String,
    anchor: String,
    slot: Slot,
    providers: Value,
    landings: Value,
    state: Value,
}

impl Published {
    pub(super) fn reconcile_landings(
        &self,
        id: &str,
        doc: &Map<String, Value>,
        choices: &mut BTreeMap<String, String>,
    ) {
        if let Some(old) = self.landings.as_array()
            && let Some(next) = landing::preset(id, doc)
        {
            landing::migrate(old, next, choices);
        }
    }

    pub(super) fn choices(&self, id: &str) -> io::Result<BTreeMap<String, String>> {
        serde_json::from_value(self.state["choices"][id].clone())
            .map_err(|_| bad("invalid committed choices"))
    }
}

fn reference(path: &Path) -> io::Result<Option<String>> {
    match read(path, 64) {
        Ok(bytes) if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) => {
            Ok(Some(String::from_utf8(bytes).unwrap()))
        }
        Ok(_) => Err(bad("invalid committed state reference")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn strip_preconnect(doc: &mut Map<String, Value>) -> io::Result<bool> {
    let mut enabled = false;
    for key in ["elysium-socks5-preconnect", "elysium-anytls-preconnect"] {
        if let Some(value) = doc.remove(key) {
            let flag = value
                .as_bool()
                .ok_or_else(|| bad("invalid preconnect switch"))?;
            if key == "elysium-socks5-preconnect" {
                enabled = flag;
            }
        }
    }
    Ok(enabled)
}

fn anchor_ref(assets: &Path, family: &str) -> PathBuf {
    assets.join(format!("standby-family-{family}.ref"))
}

pub(super) fn read_policy(path: &Path, id: &str) -> io::Result<Option<Value>> {
    let bytes = match read(path, 4 << 20) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let saved: Value = serde_json::from_slice(&bytes)?;
    if saved["active"] != id {
        return Err(bad("committed state profile mismatch"));
    }
    Ok(Some(saved))
}

// At the first restart the host can add sniffing defaults and IP rules to
// both rendered files between candidate validation and service startup. The
// committed source still names the old, running profile until trial commit.
fn committed_projection(
    dir: &Path,
    assets: &Path,
    config: &Path,
    active_source: Option<&str>,
) -> io::Result<Option<String>> {
    let runtime = read(config, DOCUMENT_LIMIT)?;
    let raw = source_key(serde_json::from_slice(&runtime)?)?;
    let exact = reference(&assets.join(raw))?;
    if exact.is_some() {
        return Ok(exact);
    }
    let Some(source) = active_source.map(Path::new) else {
        return Ok(None);
    };
    if source != dir.join("source.yaml") && source != dir.join("source.next.yaml") {
        return Ok(None);
    }
    let bytes = match read(source, crate::profile_input::MAX_INPUT_BYTES as u64) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let Ok(original) = crate::profile_input::render_document(&bytes, "rule") else {
        return Ok(None);
    };
    // The host may amend routing defaults, never the selector graph or
    // provider credentials. Never scan old policies for a similar name.
    let current: Value = serde_json::from_slice(&runtime)?;
    for key in ["proxies", "proxy-groups", "proxy-providers"] {
        if original.get(key) != current.get(key) {
            return Ok(None);
        }
    }
    reference(&assets.join(source_key(original)?))
}

pub(super) fn published(dir: &Path, assets: &Path, id: &str) -> io::Result<Option<Published>> {
    let Some(base) = dir.parent().and_then(Path::parent) else {
        return Ok(None);
    };
    let state = match read(&base.join("state.json"), 4 << 20) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let index: Value = serde_json::from_slice(&state)?;
    let Some(profile) = index["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["id"] == id)
    else {
        return Ok(None);
    };
    let Some(config) = profile["configFile"].as_str().map(Path::new) else {
        return Ok(None);
    };
    if config.parent() != Some(dir) {
        return Err(bad("committed config outside profile"));
    }
    // An inactive profile can have edits that have never been activated.
    let source = profile["sourceFile"]
        .as_str()
        .filter(|_| index["active"] == id);
    let Some(projected) = committed_projection(dir, assets, config, source)? else {
        return Ok(None);
    };
    let bytes = read(
        &assets.join(format!("profile-{projected}.json")),
        DOCUMENT_LIMIT,
    )?;
    if format!("{:x}", Sha256::digest(&bytes)) != projected {
        return Err(bad("committed profile digest mismatch"));
    }
    let mut doc = serde_json::from_slice(&bytes)?;
    strip_preconnect(&mut doc)?;
    let family = format!("{:x}", Sha256::digest(serde_json::to_vec(&doc)?));
    let anchor = reference(&anchor_ref(assets, &family))?.unwrap_or(projected);
    let slot = Slot::load(assets, config, &anchor)?;
    let saved = read_policy(&slot.state_path(assets), id)?;
    Ok(saved.map(|state| Published {
        family,
        anchor,
        slot,
        landings: if landing::preset(id, &doc).is_some() {
            doc.remove("proxies").unwrap()
        } else {
            Value::Null
        },
        providers: doc.remove("proxy-providers").unwrap_or(Value::Null),
        state,
    }))
}

// The daemon publishes by alternating two rendered config files. Bind the
// candidate slot independently so returning to an older YAML cannot resurrect
// its old policy, and abandoning a trial leaves the published slot intact.
#[derive(Clone, PartialEq, serde::Deserialize, serde::Serialize)]
pub(super) struct Slot {
    profile: String,
    policy: String,
    providers: BTreeMap<String, String>,
}

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

impl Slot {
    fn record(assets: &Path, config: &Path) -> io::Result<PathBuf> {
        let name = config
            .file_name()
            .ok_or_else(|| bad("missing config filename"))?;
        Ok(assets.join(format!(
            "config-slot-{:x}.json",
            Sha256::digest(name.as_encoded_bytes())
        )))
    }

    fn read_record(path: &Path) -> io::Result<Option<Self>> {
        match read(path, 64 << 10) {
            Ok(bytes) => {
                let saved: Self = serde_json::from_slice(&bytes)?;
                if !digest(&saved.profile)
                    || !digest(&saved.policy)
                    || !saved.providers.values().all(|v| digest(v))
                {
                    return Err(bad("invalid native config slot"));
                }
                Ok(Some(saved))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn legacy(profile: &str) -> Self {
        Self {
            profile: profile.into(),
            policy: profile.into(),
            providers: BTreeMap::new(),
        }
    }

    fn load(assets: &Path, config: &Path, profile: &str) -> io::Result<Self> {
        Ok(Self::read_record(&Self::record(assets, config)?)?
            .filter(|s| s.profile == profile)
            .unwrap_or_else(|| Self::legacy(profile)))
    }

    fn private_dir(&self, assets: &Path) -> PathBuf {
        assets.join(format!("policy-edit-{}", self.policy))
    }

    pub(super) fn state_path(&self, assets: &Path) -> PathBuf {
        if self.policy == self.profile {
            assets.join(format!("policy-{}.json", self.policy))
        } else {
            self.private_dir(assets).join("policy.json")
        }
    }

    pub(super) fn seed(&self, assets: &Path, name: &str) -> io::Result<Option<PathBuf>> {
        let Some(key) = self.providers.get(name) else {
            return Ok(None);
        };
        let path = self.private_dir(assets).join(format!("resource-{key}"));
        let bytes = read(&path, crate::subscription::MAX_INPUT_BYTES as u64)?;
        if format!("{:x}", Sha256::digest(&bytes)) != *key {
            return Err(bad("damaged carried provider resource"));
        }
        Ok(Some(path))
    }
}

fn same_request(previous: &Value, next: &Value) -> bool {
    previous["type"] == "http"
        && next["type"] == "http"
        && ["url", "header", "proxy"]
            .iter()
            .all(|key| previous[*key] == next[*key])
}

impl Published {
    pub(super) fn matches_provider(&self, name: &str, spec: &Value) -> bool {
        same_request(&self.providers[name], spec)
    }

    fn carry_providers(
        &self,
        assets: &Path,
        next: &Value,
        destination: &Path,
    ) -> io::Result<BTreeMap<String, String>> {
        let mut carried = BTreeMap::new();
        let matches: Vec<_> = next
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, spec)| self.matches_provider(name, spec))
            .collect();
        if matches.is_empty() || self.state["cached"].is_null() {
            return Ok(carried);
        }
        let profile = assets.join(format!("profile-{}.json", self.anchor));
        if !has_cached_inputs(Some(&self.state), &profile) {
            return Err(bad("published subscription source mismatch"));
        }
        let contents: [u8; 32] = serde_json::from_value(self.state["cached"]["contents"].clone())?;
        let suffix: String = contents.iter().map(|b| format!("{b:02x}")).collect();
        let mut path = self.slot.state_path(assets).into_os_string();
        path.push(format!(".{suffix}.snapshot"));
        let bytes = read(
            Path::new(&path),
            (crate::subscription::MAX_INPUT_BYTES * 6 + 64 * 1024) as u64,
        )?;
        if Sha256::digest(&bytes)[..] != contents {
            return Err(bad("damaged published subscription snapshot"));
        }
        #[derive(serde::Deserialize)]
        struct Inputs {
            document: String,
            providers: BTreeMap<String, String>,
        }
        let inputs: Inputs = serde_json::from_slice(&bytes)?;
        if format!("{:x}", Sha256::digest(inputs.document.as_bytes())) != self.anchor {
            return Err(bad("published subscription document mismatch"));
        }
        for (name, _) in matches {
            if let Some(payload) = inputs.providers.get(name) {
                let key = format!("{:x}", Sha256::digest(payload.as_bytes()));
                write_blob(
                    &destination.join(format!("resource-{key}")),
                    payload.as_bytes(),
                )?;
                carried.insert(name.clone(), key);
            }
        }
        Ok(carried)
    }
}

// A replaced candidate can only be retired after its new slot record is durable.
// Keep legacy policies and any directory referenced by another rendered slot or
// still locked by a running core.
fn retire_unreferenced(assets: &Path, published: &Slot) -> io::Result<()> {
    let mut keep = std::collections::BTreeSet::from([published.policy.clone()]);
    let mut candidates = Vec::new();
    for entry in fs::read_dir(assets)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("config-slot-") && name.ends_with(".json") {
            if let Some(slot) = Slot::read_record(&entry.path())? {
                keep.insert(slot.policy);
            }
        } else if let Some(key) = name.strip_prefix("policy-edit-").filter(|key| digest(key))
            && entry.file_type()?.is_dir()
        {
            candidates.push((key.to_owned(), entry.path()));
        }
    }
    for (key, dir) in candidates {
        if !keep.contains(&key) {
            let lock = private_lock(&dir.join("policy.json.lock"))?;
            if lock.try_lock().is_ok() {
                fs::remove_dir_all(dir)?;
            }
        }
    }
    Ok(())
}

pub(super) fn prepare_slot(
    assets: &Path,
    config: &Path,
    profile: &str,
    providers: &Value,
    published: Option<&Published>,
) -> io::Result<Slot> {
    let Some(old) = published else {
        return Slot::load(assets, config, profile);
    };
    let lock = private_lock(&assets.join("config-slot.lock"))?;
    lock.lock()?;
    let record = Slot::record(assets, config)?;
    let previous = Slot::read_record(&record)?;
    // Recover directories left behind by interrupted staging or a busy core.
    retire_unreferenced(assets, &old.slot)?;
    let slot = if old.anchor == profile {
        old.slot.clone()
    } else {
        let ancestry =
            serde_json::to_vec(&("profile-edit-v1", profile, &old.slot.policy, &old.state))?;
        let mut slot = Slot {
            profile: profile.into(),
            policy: format!("{:x}", Sha256::digest(ancestry)),
            providers: BTreeMap::new(),
        };
        let destination = slot.private_dir(assets);
        create_private_directory(&destination)?;
        slot.providers = old.carry_providers(assets, providers, &destination)?;
        slot
    };
    if previous.as_ref() != Some(&slot) {
        private_write(&record, &serde_json::to_vec(&slot)?)?;
        if previous.is_some() {
            retire_unreferenced(assets, &old.slot)?;
        }
    }
    Ok(slot)
}

// An inactive r1230 profile may have been refreshed before its first activation.
// Such a configuration has provider data but no configFile in the daemon index.
fn inactive_anchor(
    assets: &Path,
    id: &str,
    doc: &mut Map<String, Value>,
    exact: &str,
) -> io::Result<Option<String>> {
    let mut policies = std::collections::BTreeSet::new();
    for entry in fs::read_dir(assets)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(hash) = name
            .to_str()
            .and_then(|name| name.strip_prefix("policy-"))
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            policies.insert(hash.to_owned());
        }
    }
    if policies.is_empty() {
        return Ok(None);
    }
    if policies.contains(exact)
        && read_policy(&assets.join(format!("policy-{exact}.json")), id)?.is_some()
    {
        return Ok(Some(exact.to_owned()));
    }
    // When the requested setting has never been used, exactly one sibling may
    // supply the old cache. Ambiguous historical slots carry no update ordering.
    let mut found = None;
    let flags = [None, Some(false), Some(true)];
    for parked in flags {
        for legacy in flags {
            for (key, value) in [
                ("elysium-socks5-preconnect", parked),
                ("elysium-anytls-preconnect", legacy),
            ] {
                match value {
                    Some(flag) => {
                        doc.insert(key.into(), json!(flag));
                    }
                    None => {
                        doc.remove(key);
                    }
                }
            }
            let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&*doc)?));
            if policies.contains(&hash)
                && read_policy(&assets.join(format!("policy-{hash}.json")), id)?.is_some()
            {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(hash);
            }
        }
    }
    Ok(found)
}

// Keep the immutable profile pathname as well as the policy pathname stable. Older
// cores key their saved snapshot to that exact source pathname. Import only the
// committed r1230 slot, even when a previously used on/off slot is still present.
pub(super) fn bind(
    assets: &Path,
    id: &str,
    mut doc: Map<String, Value>,
    published: Option<&Published>,
) -> io::Result<(String, bool)> {
    let exact = format!("{:x}", Sha256::digest(serde_json::to_vec(&doc)?));
    let preconnect = strip_preconnect(&mut doc)?;
    let bytes = serde_json::to_vec(&doc)?;
    let family = format!("{:x}", Sha256::digest(&bytes));
    let entry = anchor_ref(assets, &family);
    if let Some(anchor) = reference(&entry)? {
        return Ok((anchor, preconnect));
    }
    // Serialize first use across prepare-check, prepare-candidate and service startup.
    // A later opener must observe the winner even if its legacy switch was different.
    let lock = private_lock(&assets.join("standby-migration.lock"))?;
    lock.lock()?;
    if let Some(anchor) = reference(&entry)? {
        return Ok((anchor, preconnect));
    }
    let anchor = if let Some(old) = published.filter(|p| p.family == family) {
        old.anchor.clone()
    } else {
        inactive_anchor(assets, id, &mut doc, &exact)?.unwrap_or_else(|| family.clone())
    };
    if anchor == family {
        write_blob(&assets.join(format!("profile-{family}.json")), &bytes)?;
    }
    write_blob(&entry, anchor.as_bytes())?;
    Ok((anchor, preconnect))
}

fn private_lock(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

pub(super) fn has_cached_inputs(saved: Option<&Value>, profile: &Path) -> bool {
    let Some(saved) = saved else { return false };
    let source = Sha256::digest(profile.as_os_str().as_encoded_bytes());
    saved
        .get("cached")
        .is_some_and(|key| key["source"] == json!(source[..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_restart_recovers_manual_choices_after_host_rewrites_both_configs() {
        let root = std::env::temp_dir().join(format!("world-first-save-{}", std::process::id()));
        let dir = root.join("profiles/Elysium");
        fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let assets = dir.join(".native-assets");
        let source = dir.join("source.yaml");
        let current = dir.join("native-runtime.json");
        let next = dir.join("native-runtime.next.json");
        let preset = |exit: &str| {
            json!({
                "mode":"rule",
                "proxies":[{"type":"socks5","server":"example.invalid","name":exit,"dialer-proxy":"Proxies"}],
                "proxy-groups":[
                    {"name":"Front","type":"select","proxies":["REJECT","DIRECT"]},
                    {"name":"Proxies","type":"select","proxies":["Front"]},
                    {"name":"落地ip","type":"select","proxies":[exit]},
                    {"name":"全部","type":"select","proxies":["Proxies","落地ip","DIRECT"]}
                ],
                "rules":["MATCH,全部"]
            })
        };
        let write =
            |path: &Path, doc: &Value| fs::write(path, serde_json::to_vec(doc).unwrap()).unwrap();
        let boot = |path: &Path, step| -> Value {
            prepare(&dir, path, &root, step).unwrap();
            serde_json::from_slice(&fs::read(root.join("boot.json")).unwrap()).unwrap()
        };
        write(&source, &preset("Old"));
        write(&current, &preset("Old"));
        let initial = boot(&current, Preparation::Cached);
        let old_policy = Path::new(initial["policy_state_file"].as_str().unwrap());
        let choices = json!({"Front":"DIRECT","全部":"DIRECT","GLOBAL":"DIRECT","落地ip":"Old"});
        write(
            old_policy,
            &json!({"active":"Elysium","choices":{"Elysium":choices}}),
        );
        let original = fs::read(old_policy).unwrap();
        let index = root.join("state.json");
        let profile = json!({"id":"Elysium","configFile":current,"sourceFile":source});
        write(&index, &json!({"active":"Elysium","profiles":[profile]}));
        write(&next, &preset("New"));
        let trial = boot(&next, Preparation::Candidate);
        assert_eq!(trial["initial_selections"]["Front"], "DIRECT");

        // At service start the host adjusts both runtime files. The original
        // YAML and committed index are untouched until the new core is ready.
        for (path, exit) in [(&current, "Old"), (&next, "New")] {
            let mut runtime = preset(exit);
            runtime["find-process-mode"] = json!("off");
            runtime["profile"] = json!({"store-selected":true});
            runtime["sniffer"] = json!({"enable":true});
            runtime["rules"] = json!(["IP-CIDR,192.0.2.0/24,全部,no-resolve", "MATCH,全部"]);
            write(path, &runtime);
        }
        let actual = boot(&next, Preparation::Cached);
        assert_eq!(actual["initial_selections"], trial["initial_selections"]);
        assert_eq!(actual["initial_selections"]["落地ip"], "New");
        assert_eq!(fs::read(old_policy).unwrap(), original);
        assert_ne!(actual["policy_state_file"], initial["policy_state_file"]);

        // An unrelated or inactive source must not supply a policy by name.
        write(&index, &json!({"active":"other","profiles":[profile]}));
        assert!(published(&dir, &assets, "Elysium").unwrap().is_none());
        write(&index, &json!({"active":"Elysium","profiles":[profile]}));
        write(&current, &preset("Unrelated"));
        assert!(published(&dir, &assets, "Elysium").unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_use_of_inactive_r1230_profile_keeps_exact_or_unique_matching_snapshot() {
        for (label, exact, multiple) in [("exact", true, true), ("sibling", false, false)] {
            let tmp = std::env::temp_dir()
                .join(format!("standby-inactive-{}-{label}", std::process::id()));
            fs::create_dir(&tmp).unwrap();
            let sources = |flag| {
                json!({
                    "proxy-providers":{"wd":{"type":"http","url":"https://www.example.invalid/WD"}},
                    "elysium-socks5-preconnect":flag
                })
            };
            let install = |flag| {
                let bytes = serde_json::to_vec(&sources(flag)).unwrap();
                let hash = format!("{:x}", Sha256::digest(&bytes));
                fs::write(tmp.join(format!("profile-{hash}.json")), bytes).unwrap();
                fs::write(
                    tmp.join(format!("policy-{hash}.json")),
                    br#"{"active":"WD","choices":{"WD":{}}}"#,
                )
                .unwrap();
                hash
            };
            let expected = install(exact);
            if multiple {
                install(!exact);
            }
            let bound =
                |flag| bind(&tmp, "WD", sources(flag).as_object().unwrap().clone(), None).unwrap();
            assert_eq!(bound(true), (expected.clone(), true));
            std::thread::scope(|scope| {
                let a = scope.spawn(|| bound(false));
                let b = scope.spawn(|| bound(true));
                assert_eq!(a.join().unwrap().0, expected);
                assert_eq!(b.join().unwrap().0, expected);
            });
            fs::remove_dir_all(tmp).unwrap();
        }
    }
}
