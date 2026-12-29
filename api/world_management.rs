//! World profile management backed directly by NativeCore.
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const APPLICATION: &str = "elysium.world";
const CLI: &str = "/usr/lib/elysium/world/world-core";
const RUNNER: &str = "/usr/sbin/elysium-world-runner";
const SOCKET: &str = "/tmp/elysium-world-control/world.sock";
const SERVICE: &str = "/etc/init.d/elysium-world";
const NETWORK_GUARD: &str = "/etc/init.d/elysium-world-guard";
const READY: &str = "/tmp/elysium-world-control/ready";
static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[path = "world_profile_summary.rs"]
mod profile_summary;
#[path = "world_native_nodes.rs"]
mod native_nodes;
#[path = "world_log_events.rs"]
mod log_events;
#[path = "world_subscription.rs"]
mod subscription;
#[path="world_upgrade_data.rs"]
mod upgrade_data;
#[path = "world_trial.rs"]
mod trial;
pub use native_nodes::world_measure_targets;
pub(super) struct WriteGuard {
    _process: std::sync::MutexGuard<'static, ()>,
    #[cfg(not(test))]
    _system: fs::File,
}
pub(super) fn write_guard() -> io::Result<WriteGuard> {
    let _process = WRITER
        .try_lock()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "World is busy"))?;
    // OS activation and the World API now run in different processes.
    #[cfg(not(test))]
    let _system = super::app_services::lock(Path::new("/var/run/elysium-world-write.lock"), true)
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "World is busy"))?;
    Ok(WriteGuard { _process, #[cfg(not(test))] _system })
}
const MAX_IMPORT: usize = 8 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    id: String,
    name: String,
    revision: u64,
    mode: String,
    enabled: bool,
    source_file: String,
    config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subscription_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subscription_info: Option<subscription::SubscriptionInfo>,
}

impl Profile {
    fn subscription_url(&self, source: Option<&str>) -> Option<String> {
        self.subscription_url.clone().or_else(|| {
            if let Some(source) = source {
                subscription::legacy_url(source)
            } else {
                if fs::metadata(&self.source_file).ok()?.len()
                    > subscription::MAX_LEGACY_WRAPPER as u64
                {
                    return None;
                }
                let content = fs::read_to_string(&self.source_file).ok()?;
                subscription::legacy_url(&content)
            }
        })
    }
}
#[derive(Clone, Serialize, Deserialize, Default)]
struct State {
    profiles: Vec<Profile>,
    active: Option<String>,
}

fn refused(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[derive(Debug)]
struct TransitionError(&'static str);

impl std::fmt::Display for TransitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TransitionError {}

pub fn world_transition_error(error: &io::Error) -> Option<&'static str> {
    Some(error.get_ref()?.downcast_ref::<TransitionError>()?.0)
}

fn global_outbound_code(value: &str) -> Option<&'static str> {
    match value {
        "world_global_outbound_required" => Some("world_global_outbound_required"),
        "world_global_outbound_ambiguous" => Some("world_global_outbound_ambiguous"),
        "world_global_outbound_unusable" => Some("world_global_outbound_unusable"),
        _ => None,
    }
}

fn core_mode(status: &Value) -> Option<&str> {
    status["mode"]
        .as_str()
        .filter(|mode| matches!(*mode, "rule" | "global" | "direct"))
}

fn restore_failed(_: io::Error) -> io::Error {
    io::Error::other(TransitionError("world_restore_failed"))
}
fn root() -> io::Result<PathBuf> {
    upgrade_data::prepare(&application_data_directory(APPLICATION)?)
}
fn state_path() -> io::Result<PathBuf> {
    Ok(root()?.join("state.json"))
}
fn read_state() -> io::Result<State> {
    read_state_at(&state_path()?)
}
fn read_state_at(path: &Path) -> io::Result<State> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| refused("invalid World state")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e),
    }
}
fn write_atomic(p: &Path, b: &[u8]) -> io::Result<()> {
    let t = p.with_extension("incoming");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&t)?;
        f.write_all(b)?;
        f.sync_all()?;
    }
    fs::rename(t, p)
}
fn write_state(s: &State) -> io::Result<()> {
    write_atomic(&state_path()?, &serde_json::to_vec(s)?)
}
fn source_id(id: &str) -> io::Result<()> {
    if matches!(id, "." | "..")
        || id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(refused("invalid World profile name"));
    }
    Ok(())
}
fn profile_dir(id: &str) -> io::Result<PathBuf> {
    source_id(id)?;
    Ok(root()?.join("profiles").join(id))
}
fn run_cli(args: &[&str]) -> io::Result<Vec<u8>> {
    let o = Command::new(CLI)
        .arg("profile-v1")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()?;
    if o.status.success() {
        Ok(o.stdout)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            String::from_utf8_lossy(&o.stderr).trim().to_owned(),
        ))
    }
}
fn service(action: &str) -> io::Result<()> {
    let o = Command::new(SERVICE)
        .arg(action)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()?;
    if o.status.success() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "World service failed",
        ))
    }
}
fn clear_network_policy() -> io::Result<()> {
    let o = Command::new(NETWORK_GUARD)
        .arg("release")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()?;
    if o.status.success() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "World network cleanup failed",
        ))
    }
}
fn wait_ready(expected_config: &str) -> io::Result<()> {
    for _ in 0..95 {
        if fs::read_to_string(READY).ok().is_some_and(|s| s.trim_end() == expected_config)
            && native_status().is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "World controller did not become ready",
    ))
}
fn inspect(p: &Path) -> io::Result<Value> {
    let out = run_cli(&[
        "inspect",
        p.to_str().ok_or_else(|| refused("invalid World path"))?,
    ])?;
    serde_json::from_slice(&out).map_err(|_| refused("World profile was rejected"))
}
fn profile_value(p: &Profile, active: bool) -> Value {
    let result = profile_summary::read(Path::new(&p.source_file));
    let summary = result.as_deref().unwrap_or(&Value::Null);
    let kind = if p.subscription_url(None).is_some() { "subscription" } else { "yaml" };
    json!({"name":p.name,"revision":p.revision.to_string(),"active":active,"kind":kind,
        "nodes":summary["nodes"].as_array().map_or(0,|v|v.len()),
        "groups":summary["groups"].as_array().map_or(0,|v|v.len()),
        "status":if result.is_ok() { "ready" } else { "error" }})
}
pub fn world_download_error(error: &io::Error) -> Option<&'static str> {
    subscription::error_code(error)
}
pub fn world_rule_resources_error(_: &io::Error) -> Option<&'static str> {
    None
}
pub fn world_runtime_configuration() -> io::Result<Value> {
    let root = root()?;
    let Some(selected) = trial::effective(&root.join("state.json"), &NativeCore.trial_file())? else {
        return Ok(json!({"status":"DISABLED"}));
    };
    let id = selected.id;
    source_id(&id)?;
    let d = root.join("profiles").join(&id);
    let c = selected.config;
    Ok(
        json!({"status":"READY","profile":id,"source":id,"config":c,"directory":d,"stateDirectory":d,"failurePolicy":"closed","resolvers":"127.0.0.1"}),
    )
}

pub fn world_recover_interrupted_trial() -> io::Result<()> {
    let marker = NativeCore.trial_file();
    if !marker.try_exists()? {
        return Ok(());
    }
    let _guard = write_guard()?;
    trial::recover(&state_path()?, &marker, &NativeCore)
}
pub fn world_boot_guard_required() -> io::Result<bool> {
    Ok(trial::effective(&state_path()?, &NativeCore.trial_file())?.is_some())
}
// A socket timeout or an in-flight profile switch is not a confirmed stop.
// Propagate it so polling clients can retry without discarding their last view.
fn read_runtime(
    active: Option<&str>,
    ready: bool,
    read: impl FnOnce() -> io::Result<Value>,
) -> io::Result<Option<Value>> {
    let Some(id) = active.filter(|_| ready) else { return Ok(None) };
    let live = read()?;
    if live["active"].as_str() != Some(id) {
        return Err(io::Error::other("World profile changed during read"));
    }
    Ok(Some(live))
}

pub fn world_status() -> io::Result<Value> {
    let s = read_state()?;
    let runtime = read_runtime(s.active.as_deref(), Path::new(READY).try_exists()?, native_status)?;
    Ok(status_value(&s, runtime.as_ref()))
}

fn status_value(s: &State, runtime: Option<&Value>) -> Value {
    let active = &s.active;
    let p = s.profiles.iter().find(|p| Some(&p.id) == active.as_ref());
    let runtime = runtime.filter(|status| active.is_some() && status["active"].as_str() == active.as_deref());
    let mode = runtime
        .and_then(core_mode)
        .or_else(|| p.map(|profile| profile.mode.as_str()))
        .unwrap_or("rule");
    let mut value = json!({
        "schemaVersion": 1, "enabled": active.is_some(), "active": runtime.is_some(),
        "safeMode": false, "profile": active, "source": p.map(|v| &v.id),
        "revision": p.map(|v| v.revision.to_string()),
        "mode": mode,
        "diagnostics": runtime.and_then(|status| status.get("diagnostics")),
        "diagnosticNodeLabels": runtime.map(log_events::diagnostic_node_labels)
    });
    if let Some(issue) = runtime
        .and_then(|status| status["globalModeIssue"].as_str())
        .and_then(global_outbound_code)
    {
        value["globalModeIssue"] = json!(issue);
    }
    value
}
pub fn world_profile_revision(id: &str) -> io::Result<u64> {
    source_id(id)?;
    read_state()?
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .map(|profile| profile.revision)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))
}
pub fn world_sources() -> io::Result<Value> {
    let s = read_state()?;
    Ok(
        json!({"schemaVersion":1,"profiles":s.profiles.iter().map(|v|profile_value(v,Some(&v.id)==s.active.as_ref())).collect::<Vec<_>>()}),
    )
}
pub fn world_source_text(id: &str) -> io::Result<Value> {
    let profile = stored_profile(id)?;
    let text = fs::read_to_string(&profile.source_file)?;
    let url = profile.subscription_url(Some(&text));
    let mut detail =
        json!({"schemaVersion":2,"source":id,"revision":profile.revision.to_string(),"content":text});
    detail["kind"] = json!(if url.is_some() { "subscription" } else { "yaml" });
    if let Ok(summary) = profile_summary::summarize(text.as_bytes()) {
        detail["remoteNodeLists"] = json!(subscription::remote_providers(&summary).len());
    }
    if let Some(url) = url {
        detail["url"] = json!(url);
        if let Some(info) = profile.subscription_info {
            detail["subscriptionInfo"] = json!(info);
        }
    }
    Ok(detail)
}

pub fn world_validate_yaml(bytes: &[u8]) -> io::Result<Value> {
    if bytes.is_empty() {
        return Ok(json!({"valid": false}));
    }
    let mut child = Command::new(CLI)
        .args(["profile-v1", "validate", "-"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child.stdin.take().expect("piped validator input").write_all(bytes);
    let output = child.wait_with_output()?;
    written?;
    if !output.status.success() {
        return Err(io::Error::other("World validator unavailable"));
    }
    serde_json::from_slice(&output.stdout).map_err(io::Error::other)
}
fn stored_profile(id: &str) -> io::Result<Profile> {
    source_id(id)?;
    read_state()?
        .profiles
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))
}

trait ProfileRuntime {
    fn trial_file(&self) -> PathBuf { Path::new(READY).with_file_name("trial.json") }
    fn stop_and_clear(&self) -> io::Result<()>;
    fn inspect(&self, source: &Path) -> io::Result<Value>;
    fn refresh_providers(
        &self, dir: &Path, profile: &Profile, active: bool, names: &[&str],
        allowed: &dyn Fn() -> bool,
    ) -> io::Result<Value> where Self: Sized {
        subscription::refresh_providers(self, dir, profile, active, names, allowed)
    }
    fn render(&self, source: &Path, target: &Path, mode: &str) -> io::Result<()>;
    fn preflight(&self, directory: &Path, config: &Path) -> io::Result<()>;
    fn restart_and_wait(&self) -> io::Result<()>;
    fn preconnect_state(&self, id: &str) -> io::Result<(String, bool)> {
        let live = native_status()?;
        if live["active"].as_str() != Some(id) {
            return Err(refused("World active profile changed"));
        }
        live["diagnostics"]["instance"].as_str()
            .zip(live["diagnostics"]["preconnect"]["enabled"].as_bool())
            .map(|(instance, enabled)| (instance.to_owned(), enabled))
            .ok_or_else(|| refused("World preconnect status unavailable"))
    }
    fn patch_preconnect(&self, id: &str, instance: &str, enabled: bool) -> io::Result<()> {
        let result = native_request(&json!({"op":"preconnect","profile":id,"instance":instance,"enabled":enabled}))?;
        if result["active"].as_str() == Some(id) && result["instance"].as_str() == Some(instance)
            && result["enabled"].as_bool() == Some(enabled)
        { Ok(()) } else { Err(refused("World preconnect reply mismatch")) }
    }
}

struct NativeCore;

// A subscription can import nodes, but only the local YAML editor may grant a
// device direct access to them. Keep the authorization outside the downloaded
// document. A content-addressed record also preserves the previous staged slot
// if validation fails or the operator rolls back an edit.
fn render_with_origin(
    runtime: &impl ProfileRuntime, source: &Path, target: &Path, mode: &str, remote: bool,
) -> io::Result<()> {
    runtime.render(source, target, mode)?;
    let raw = fs::read(target)?;
    if !raw.windows(b"elysium-".len()).any(|word| word == b"elysium-") {
        return Ok(());
    }
    let mut doc: Value = serde_json::from_slice(&raw)?;
    let fields = doc.as_object_mut().ok_or_else(|| refused("invalid rendered World profile"))?;
    let forged = fields.remove("elysium-native-local-desktop-ref");
    let grants = fields.remove("elysium-desktop-fronts");
    if forged.is_none() && grants.is_none() { return Ok(()) }
    if let Some(grants) = grants.filter(|_| !remote) {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(&grants)?;
        if bytes.len() > 256 * 1024 { return Err(refused("desktop authorization list too large")); }
        let key = format!("{:x}", Sha256::digest(&bytes));
        let parent = target.parent().ok_or_else(|| refused("invalid World profile directory"))?;
        let record = parent.join(format!(".desktop-fronts-{key}.json"));
        if !record.try_exists()? { write_atomic(&record, &bytes)?; }
        fields.insert("elysium-native-local-desktop-ref".into(), json!(key));
    }
    write_atomic(target, &serde_json::to_vec(&doc)?)
}

trait RuntimeControl: ProfileRuntime {
    fn mode(&self) -> io::Result<String>;
    fn patch_mode(&self, mode: &str) -> io::Result<()>;
}

impl RuntimeControl for NativeCore {
    fn mode(&self) -> io::Result<String> {
        core_mode(&native_status()?)
            .map(str::to_owned)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown NativeCore mode"))
    }

    fn patch_mode(&self, mode: &str) -> io::Result<()> {
        native_request(&json!({"op":"mode", "mode":mode}))?;
        Ok(())
    }

}

impl ProfileRuntime for NativeCore {
    fn stop_and_clear(&self) -> io::Result<()> {
        service("stop").and(clear_network_policy())
    }
    fn inspect(&self, source: &Path) -> io::Result<Value> {
        inspect(source)
    }

    fn render(&self, source: &Path, target: &Path, mode: &str) -> io::Result<()> {
        run_cli(&[
            "render",
            source
                .to_str()
                .ok_or_else(|| refused("invalid source path"))?,
            target
                .to_str()
                .ok_or_else(|| refused("invalid config path"))?,
            mode,
        ])?;
        Ok(())
    }

    fn preflight(&self, directory: &Path, config: &Path) -> io::Result<()> {
        let mut check = Command::new(RUNNER);
        check.arg("--candidate").arg(directory).arg(config)
            .env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let result = crate::package_command::capture(&mut check, 256 * 1024, Duration::from_secs(120), true);
        if let Ok(output)=result {
            if output.status.success() {return Ok(())}
            if output.status.code()==Some(78) {
                return Err(io::Error::other(TransitionError("world_flow_offload_incompatible")))
            }
            let message=String::from_utf8_lossy(&output.stderr);
            for (diagnostic,code) in [
                ("error: \"tls_client_fingerprint\"","world_tls_client_fingerprint"),
                ("error: \"no_supported_nodes\"","world_no_supported_nodes"),
                ("unsupported DNS fake IP range","world_preflight_dns_range"),
                ("unsupported DNS mode, address range or transport","world_preflight_dns_mode"),
                ("DNS policy requires at least one nameserver","world_preflight_dns_servers"),
                ("DNS server requires numeric UDP/TLS or HTTPS endpoint","world_preflight_dns_servers"),
                ("DNS policy requires numeric bootstrap resolvers","world_preflight_dns_bootstrap"),
                ("recursive DNS upstream references own listener","world_preflight_dns_loop"),
                ("mixed self-referential front DNS pool","world_preflight_dns_loop"),
                ("cyclic or excessive DNS hosts aliases","world_preflight_dns_loop"),
                ("unsupported routing rule or option","world_preflight_rules"),
            ] {
                if message.contains(diagnostic){return Err(io::Error::other(TransitionError(code)))}
            }
        }
        Err(io::Error::other(TransitionError("world_config_preflight_failed")))
    }

    fn restart_and_wait(&self) -> io::Result<()> {
        let selected = trial::effective(&state_path()?, &self.trial_file())?
            .ok_or_else(|| refused("World runtime config missing"))?;
        match fs::remove_file(READY) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        service("restart")?;
        wait_ready(&selected.config)
    }
}
pub fn world_import(
    id: &str,
    b: &[u8],
    expected: Option<u64>,
    refresh: bool,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() {
        return Err(refused("World import authorization expired"));
    }
    let root = root()?;
    if refresh {
        save_preset_at(&root, id, b, expected, allowed, &NativeCore)
    } else {
        import_profile_at(&root, id, b, expected, None, allowed, &NativeCore)
    }
}

// The writer guard and task admission cover both phases. The native core
// migrates the committed choices when switching profiles and refreshing nodes.
fn save_preset_at(
    root: &Path,
    id: &str,
    bytes: &[u8],
    expected: Option<u64>,
    allowed: impl Fn() -> bool,
    runtime: &impl ProfileRuntime,
) -> io::Result<Value> {
    let mut receipt = import_profile_at(root, id, bytes, expected, None, &allowed, runtime)?;
    // The new revision is already durable. A later refresh failure must not
    // report a failed save or make a retry submit an obsolete revision.
    let update = || -> io::Result<Value> {
        let state = read_state_at(&root.join("state.json"))?;
        let profile = state.profiles.iter().find(|p| {
            p.id == id && receipt["revision"] == p.revision.to_string()
        }).ok_or_else(|| refused("World profile changed"))?;
        let names = subscription::remote_providers(&receipt["summary"]);
        provider_receipt(
            &root.join("profiles").join(id), profile, state.active.as_deref() == Some(id),
            &names, &allowed, runtime,
        )
    };
    receipt["refresh"] = update().unwrap_or_else(|_| json!({
        "sourceChanged":false,"providersChecked":0,"providersFailed":[],
        "providersChanged":false,"refreshError":"core_unavailable"
    }));
    Ok(receipt)
}

pub fn world_save_subscription(
    id: &str,
    url: &str,
    expected: Option<u64>,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() {
        return Err(refused("World subscription authorization expired"));
    }
    replace_subscription_at(
        &root()?,
        id,
        Some(url),
        expected,
        allowed,
        &NativeCore,
        subscription::fetch,
    )
}

pub fn world_refresh_subscription(
    id: &str,
    expected: Option<u64>,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() {
        return Err(refused("World subscription authorization expired"));
    }
    replace_subscription_at(
        &root()?,
        id,
        None,
        expected,
        allowed,
        &NativeCore,
        subscription::fetch,
    )
}

fn replace_subscription_at(
    root: &Path,
    id: &str,
    url: Option<&str>,
    expected: Option<u64>,
    allowed: impl Fn() -> bool,
    runtime: &impl ProfileRuntime,
    fetch: impl FnOnce(&str) -> io::Result<subscription::Download>,
) -> io::Result<Value> {
    source_id(id)?;
    if !allowed() {
        return Err(refused("World subscription authorization expired"));
    }
    let state_path = root.join("state.json");
    let state = read_state_at(&state_path)?;
    let previous = state.profiles.iter().find(|profile| profile.id == id);
    if expected.is_some_and(|revision| previous.map(|p| p.revision) != Some(revision))
        || (url.is_some() && expected.is_none() && previous.is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "World profile changed",
        ));
    }
    let saved = previous.and_then(|profile| profile.subscription_url(None));
    if previous.is_some() && saved.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "World profile is not a subscription",
        ));
    }
    let url = url
        .or(saved.as_deref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World subscription unavailable"))?;
    let downloaded = fetch(url);
    if !allowed() {
        return Err(refused("World subscription authorization expired"));
    }
    let active = state.active.as_deref() == Some(id);
    let dir = root.join("profiles").join(id);
    let same_link = previous.filter(|_| saved.as_deref() == Some(url));
    // If the main source fails, still refresh the last valid profile's lists.
    let check_saved = |profile: &Profile, source_error: Option<io::Error>| -> io::Result<Value> {
        let summary = runtime.inspect(Path::new(&profile.source_file))?;
        let names = subscription::remote_providers(&summary);
        let source_error = match source_error {
            Some(error) if names.is_empty() => return Err(error),
            other => other,
        };
        let mut refresh = provider_receipt(&dir, profile, active, &names, &allowed, runtime)?;
        if let Some(error) = source_error {
            refresh["sourceError"] = json!(world_transition_error(&error).or_else(|| world_download_error(&error)).unwrap_or(
                if error.kind() == io::ErrorKind::InvalidData { "world_invalid_yaml" }
                else { "world_provider_unavailable" }
            ));
        }
        Ok(json!({"schemaVersion":2,"source":id,"revision":profile.revision.to_string(),
            "summary":summary,"refresh":refresh}))
    };
    let downloaded = match downloaded {
        Ok(response) => response,
        Err(error) => return match same_link {
            Some(profile) => check_saved(profile, Some(error)),
            None => Err(error),
        },
    };
    let info_changed = previous.and_then(|p| p.subscription_info.as_ref()) != downloaded.info.as_ref();
    if let Some(profile) = same_link
        && fs::read(&profile.source_file).is_ok_and(|old| old == downloaded.bytes)
    {
        let mut receipt = check_saved(profile, None)?;
        if info_changed {
            if !allowed() {
                return Err(refused("World subscription authorization expired"));
            }
            // The successful offline refresh may have published a new config slot.
            let mut state = read_state_at(&state_path)?;
            let entry = state.profiles.iter_mut().find(|p| p.id == id && p.revision == profile.revision)
                .ok_or_else(|| refused("World profile unavailable"))?;
            entry.subscription_info = downloaded.info;
            write_atomic(&state_path, &serde_json::to_vec(&state)?)?;
            receipt["refresh"]["subscriptionInfoChanged"] = json!(true);
        }
        return Ok(receipt);
    }
    let mut receipt = match import_profile_at(root, id, &downloaded.bytes, previous.map(|p| p.revision),
        Some((url, downloaded.info)), &allowed, runtime) {
        Ok(receipt) => receipt,
        Err(error) => return match same_link {
            Some(profile) if error.kind() == io::ErrorKind::InvalidData
                || world_transition_error(&error).is_some_and(|code| code.starts_with("world_preflight_"))
                || matches!(
                world_transition_error(&error),
                Some("world_config_preflight_failed" | "world_profile_restored")
            ) =>
                check_saved(profile, Some(error)),
            _ => Err(error),
        },
    };
    let updated = read_state_at(&state_path)?;
    let profile = updated.profiles.iter().find(|p| p.id == id)
        .ok_or_else(|| refused("World profile unavailable"))?;
    let names = subscription::remote_providers(&receipt["summary"]);
    let mut refresh = provider_receipt(&dir, profile, active, &names, &allowed, runtime)?;
    refresh["sourceChanged"] = json!(true);
    if info_changed { refresh["subscriptionInfoChanged"] = json!(true); }
    receipt["refresh"] = refresh;
    Ok(receipt)
}

fn provider_receipt(
    dir: &Path, profile: &Profile, active: bool, names: &[&str],
    allowed: &dyn Fn() -> bool, runtime: &impl ProfileRuntime,
) -> io::Result<Value> {
    if !allowed() {
        return Err(refused("World refresh authorization expired"));
    }
    let mut receipt = if names.is_empty() { json!({"providerErrors":{},"providersChanged":false}) } else {
        match runtime.refresh_providers(dir, profile, active, names, allowed) {
            Ok(report) => report,
            Err(error) if !allowed() || error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
            Err(_) => json!({"providerErrors":{},"providersChanged":false,"refreshError":"core_unavailable"}),
        }
    };
    let checked_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .ok().map(|elapsed| elapsed.as_secs());
    receipt["sourceChanged"] = json!(false);
    receipt["providersChecked"] = json!(names.len());
    receipt["providersFailed"] = json!(names.iter().filter(|n|receipt["providerErrors"].get(**n).is_some()).collect::<Vec<_>>());
    receipt["checkedAt"] = json!(checked_at);
    Ok(receipt)
}

// Compare full rendered documents, including local desktop authorization.
// Only the top-level standby switch is safe to apply to an existing route graph.
fn preconnect_only(mut old: Value, mut new: Value) -> Option<bool> {
    let previous = old.as_object_mut()?.remove("elysium-socks5-preconnect");
    let next = new.as_object_mut()?.remove("elysium-socks5-preconnect");
    if old != new || previous == next { return None; }
    let flag = |value: &Option<Value>| match value { Some(v) => v.as_bool(), None => Some(false) };
    flag(&previous)?;
    let requested = flag(&next)?;
    // Older rendered files can also grant standby to their chained landing nodes.
    let projected = new["proxies"].as_array().into_iter().flatten()
        .any(|node| node["elysium-preconnect"] == true);
    Some(requested || projected)
}

fn commit_preconnect(
    state_file: &Path, next: &State, id: &str, enabled: bool, runtime: &impl ProfileRuntime,
) -> io::Result<()> {
    let (instance, previous) = runtime.preconnect_state(id)?;
    trial::commit_with(state_file, next, runtime, || {
        // If the acknowledgement was lost, a readback from the same running
        // core still proves it applied the desired value.
        runtime.patch_preconnect(id, &instance, enabled).or_else(|error| {
            if runtime.preconnect_state(id).is_ok_and(|(now, flag)| now == instance && flag == enabled) {
                Ok(())
            } else { Err(error) }
        })
    }, |_| {
        // The old on-disk slot is authoritative again. Prefer online rollback.
        if let Ok((current, actual)) = runtime.preconnect_state(id) {
            if actual == previous || runtime.patch_preconnect(id, &current, previous).is_ok() {
                return Ok(());
            }
        }
        runtime.restart_and_wait().map_err(restore_failed)
    })
}

fn import_profile_at(
    root: &Path,
    id: &str,
    b: &[u8],
    expected: Option<u64>,
    subscription_data: Option<(&str, Option<subscription::SubscriptionInfo>)>,
    allowed: impl Fn() -> bool,
    runtime: &impl ProfileRuntime,
) -> io::Result<Value> {
    source_id(id)?;
    if b.is_empty() || b.len() > MAX_IMPORT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid World import size",
        ));
    }
    let d = root.join("profiles").join(id);
    fs::create_dir_all(&d)?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700))?;
    let state_file = root.join("state.json");
    let mut state = read_state_at(&state_file)?;
    let previous = state.profiles.iter().find(|p| p.id == id);
    if expected != previous.map(|p| p.revision) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "World profile changed",
        ));
    }
    let rev = previous
        .map_or(0, |p| p.revision)
        .checked_add(1)
        .ok_or_else(|| refused("World profile revision exhausted"))?;
    let active = state.active.as_deref() == Some(id);
    // Stage into the other slot so publishing state.json switches source and
    // revision together. Existing profiles point at the original source.yaml.
    let first = d.join("source.yaml");
    let input = if previous.is_some_and(|p| Path::new(&p.source_file) == first) {
        d.join("source.next.yaml")
    } else {
        first
    };
    write_atomic(&input, b)?;
    let summary = runtime.inspect(&input)?;
    if !allowed() {
        return Err(refused("World import authorization expired"));
    }
    let mode = previous
        .map(|p| p.mode.clone())
        .unwrap_or_else(|| "rule".into());
    let candidate = previous.map_or_else(|| d.join("native-runtime.json"), |p| next_runtime_config(&d, p));
    let rendered = d.join("native-runtime.incoming");
    // Validate and stage the replacement before touching the active settings.
    render_with_origin(runtime, &input, &rendered, &mode, subscription_data.is_some())?;
    let current_config = previous.and_then(|profile| profile.config_file.as_deref()).map(Path::new);
    let mut hot_preconnect = None;
    let equivalent = if active
        && let Some(old) = current_config.and_then(|path| fs::read(path).ok())
    {
        let new = fs::read(&rendered)?;
        new == old || serde_json::from_slice::<Value>(&old).ok().zip(
            serde_json::from_slice::<Value>(&new).ok()).is_some_and(|(before, after)| {
                if before == after { return true; }
                if subscription_data.is_none() {
                    hot_preconnect = preconnect_only(before, after);
                }
                false
            })
    } else { false };
    if active && !equivalent {
        fs::rename(&rendered, &candidate)?;
        runtime.preflight(&d, &candidate)?;
    } else {
        fs::remove_file(rendered)?;
    }
    let config_file = if active && !equivalent {
        Some(candidate.display().to_string())
    } else if let Some(path) = current_config {
        Some(path.display().to_string())
    } else if let Some(prior) = previous.filter(|_| !active && d.join(".native-assets").is_dir()) {
        // Older offline refreshes kept the verified snapshot without a runtime
        // filename in the index. Recreate its exact source before replacing it.
        render_with_origin(runtime, Path::new(&prior.source_file), &candidate, &prior.mode,
            prior.subscription_url(None).is_some())?;
        Some(candidate.display().to_string())
    } else {
        None
    };
    if !allowed() {
        return Err(refused("World import authorization expired"));
    }
    let p = Profile {
        id: id.into(),
        name: id.into(),
        revision: rev,
        mode: mode.clone(),
        enabled: active,
        source_file: input.display().to_string(),
        // An inactive edit changes the source for the next activation. Keep its
        // last accepted runtime so preparation can recover refreshed providers.
        config_file,
        subscription_url: subscription_data.as_ref().map(|(url, _)| (*url).to_owned()),
        subscription_info: subscription_data.and_then(|(_, info)| info),
    };
    if let Some(index) = state.profiles.iter().position(|p| p.id == id) {
        state.profiles[index] = p;
    } else {
        state.profiles.push(p);
    }
    if let Some(enabled) = hot_preconnect {
        commit_preconnect(&state_file, &state, id, enabled, runtime)?;
    } else if active && !equivalent {
        trial::commit(&state_file, &state, runtime)?;
    } else {
        write_atomic(&state_file, &serde_json::to_vec(&state)?)?;
    }
    Ok(json!({"schemaVersion":2,"source":id,"revision":rev.to_string(),"summary":summary}))
}
pub fn world_apply(
    id: &str,
    revision: u64,
    failure: &str,
    _ordinal: Option<usize>,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() || !matches!(failure,"block"|"direct") {
        return Err(refused("World activation refused"));
    }
    apply_profile_at(&root()?, id, revision, allowed, &NativeCore)
}

fn next_runtime_config(directory: &Path, profile: &Profile) -> PathBuf {
    let first = directory.join("native-runtime.json");
    if profile.config_file.as_deref().map(Path::new) == Some(first.as_path()) {
        directory.join("native-runtime.next.json")
    } else {
        first
    }
}

fn apply_profile_at(
    root: &Path,
    id: &str,
    revision: u64,
    allowed: impl Fn() -> bool,
    runtime: &impl RuntimeControl,
) -> io::Result<Value> {
    source_id(id)?;
    let state_file = root.join("state.json");
    let mut next = read_state_at(&state_file)?;
    let profile = next
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))?;
    if profile.revision != revision {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "World profile changed",
        ));
    }
    let directory = root.join("profiles").join(id);
    let candidate = next_runtime_config(&directory, profile);
    render_with_origin(runtime, Path::new(&profile.source_file), &candidate, &profile.mode, profile.subscription_url(None).is_some())?;
    runtime.preflight(&directory, &candidate)?;
    if !allowed() {
        return Err(refused("World activation authorization expired"));
    }
    profile.config_file = Some(candidate.display().to_string());
    next.active = Some(id.into());
    for p in &mut next.profiles {
        p.enabled = p.id == id;
    }
    trial::commit(&state_file, &next, runtime)?;
    Ok(
        json!({"schemaVersion":2,"active":true,"profile":id,"source":id,"revision":revision.to_string()}),
    )
}
pub fn world_enable(allowed: impl Fn() -> bool) -> io::Result<Value> {
    let s = read_state()?;
    let id = s
        .active
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))?;
    let p = s
        .profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| refused("World profile missing"))?;
    world_apply(&id, p.revision, "block", None, allowed)
}
pub fn world_mode(mode: &str, allowed: impl Fn() -> bool) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() || !matches!(mode, "rule" | "global" | "direct") {
        return Err(refused("invalid World mode"));
    }
    set_mode_at(&root()?, mode, allowed, &NativeCore)
}

fn set_mode_at(
    root: &Path,
    mode: &str,
    allowed: impl Fn() -> bool,
    runtime: &impl RuntimeControl,
) -> io::Result<Value> {
    let state_file = root.join("state.json");
    let mut state = read_state_at(&state_file)?;
    let id = state
        .active
        .clone()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))?;
    source_id(&id)?;
    let profile = state
        .profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or_else(|| refused("World profile missing"))?;
    // The renderer writes JSON. Copy the effective config, including any
    // profile-specific resources, changing exactly the field PATCH changes.
    let config = profile.config_file.as_ref().ok_or_else(|| refused("World config missing"))?;
    let mut document: Value = serde_json::from_slice(&fs::read(config)?)?;
    let settings = document.as_object_mut().ok_or_else(|| refused("invalid World config"))?;
    let persist = profile.mode != mode || settings.get("mode").and_then(Value::as_str) != Some(mode);
    let previous = runtime.mode()?;
    if persist {
        let directory = root.join("profiles").join(&id);
        let candidate = next_runtime_config(&directory, profile);
        settings.insert("mode".into(), json!(mode));
        write_atomic(&candidate, &serde_json::to_vec(&document)?)?;
        // Associate the new runtime filename with the current provider data
        // before publishing it. The running core still switches modes online.
        runtime.preflight(&directory, &candidate)?;
        fs::File::open(&directory)?.sync_all()?;
        profile.config_file = Some(candidate.display().to_string());
        profile.mode = mode.into();
    }
    if !allowed() {
        return Err(refused("World mode authorization expired"));
    }
    let apply = || -> io::Result<()> {
        if previous != mode {
            runtime.patch_mode(mode)?;
            if runtime.mode()? != mode {
                return Err(io::Error::other("NativeCore mode did not change"));
            }
        }
        if persist {
            write_atomic(&state_file, &serde_json::to_vec(&state)?)?;
        }
        Ok(())
    };
    if let Err(error) = apply() {
        // A failed PATCH/readback can still mean that the core changed mode.
        let restore_online = || {
            let in_previous_mode = || runtime.mode().ok().as_deref() == Some(previous.as_str());
            if in_previous_mode() {
                return true;
            }
            let _ = runtime.patch_mode(&previous);
            in_previous_mode()
        };
        if previous != mode && !restore_online() {
            runtime.restart_and_wait().map_err(restore_failed)?;
            // The core also persists its mode and may have loaded that newer value.
            if !restore_online() {
                return Err(io::Error::other(TransitionError("world_restore_failed")));
            }
        }
        return Err(error);
    }
    Ok(json!({"schemaVersion":1,"mode":mode,"active":true,"profile":id}))
}
pub fn world_delete(id: &str, allowed: impl Fn() -> bool) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() {
        return Err(refused("World delete authorization expired"));
    }
    let mut s = read_state()?;
    if !s.profiles.iter().any(|p| p.id == id) {
        return Err(io::ErrorKind::NotFound.into());
    }
    if s.active.as_deref() == Some(id) {
        let stop_error = service("stop").err();
        let cleanup_error = clear_network_policy().err();
        if let Some(error) = stop_error {
            return Err(error);
        }
        if let Some(error) = cleanup_error {
            return Err(error);
        }
        s.active = None;
    }
    s.profiles.retain(|p| p.id != id);
    let d = profile_dir(id)?;
    if d.exists() {
        fs::remove_dir_all(d)?;
    }
    write_state(&s)?;
    Ok(json!({"schemaVersion":1,"deleted":id}))
}
pub fn world_disable(allowed: impl Fn() -> bool) -> io::Result<Value> {
    let _guard = write_guard()?;
    if !allowed() {
        return Err(refused("World disable authorization expired"));
    }
    let mut s = read_state()?;
    // Run the cleanup guard independently of procd.  This covers a runner
    // that exited before its EXIT trap ran and removes every stale policy
    // rule through the shared network script.
    let stop_error = service("stop").err();
    let cleanup_error = clear_network_policy().err();
    if let Some(error) = stop_error {
        return Err(error);
    }
    if let Some(error) = cleanup_error {
        return Err(error);
    }
    s.active = None;
    for p in &mut s.profiles {
        p.enabled = false
    }
    write_state(&s)?;
    Ok(json!({"schemaVersion":2,"enabled":false,"active":false}))
}

#[path="world_core_control.rs"]
mod native_control;
use native_control::{native_request,native_request_at,native_status,node_catalog};
pub fn world_runtime_groups(
    group_filter: Option<&str>,
    offset: usize,
    limit: usize,
) -> io::Result<Value> {
    let summary = active_summary(&read_state()?)?;
    let (proxies,providers) = node_catalog(&native_status()?);
    Ok(native_nodes::Catalog::new(&proxies, &providers, &summary).groups(group_filter, offset, limit))
}
pub fn world_runtime_connections() -> io::Result<Value> {
    native_request(&json!({"op":"connections"}))
}
fn provider_summaries(data: &Value) -> Vec<Value> {
    let Some(entries) = data["providers"].as_object() else {
        return Vec::new();
    };
    entries.iter().filter(|(_, v)| v["vehicleType"].as_str() != Some("Compatible")).map(|(name, v)| {
        let nodes = v["proxies"].as_array().map(Vec::len);
        let rules = v["ruleCount"].as_u64();
        let loaded = rules.is_some_and(|n| n > 0) || nodes.is_some_and(|n| n > 0);
        json!({"name":name,"type":v["vehicleType"].as_str().unwrap_or("unknown"),
            "behavior":v["behavior"],"status":if loaded {"ready"} else {"empty"},"nodeCount":nodes,"ruleCount":rules})
    }).collect()
}
fn active_summary(state: &State) -> io::Result<std::sync::Arc<Value>> {
    match state.profiles.iter().find(|p| Some(&p.id) == state.active.as_ref()) {
        Some(p) => profile_summary::read(Path::new(&p.source_file)),
        None => Ok(Default::default()),
    }
}
pub fn world_dashboard() -> io::Result<Value> {
    let s = read_state()?;
    let active = s.active.clone();
    let profile = s.profiles.iter().find(|p| Some(&p.id) == active.as_ref());
    let summary = active_summary(&s)?;
    let live = read_runtime(active.as_deref(), Path::new(READY).try_exists()?, native_status)?;
    let status = live.as_ref().unwrap_or(&Value::Null);
    if active.is_some() && !status["rules"].is_array() {
        return Err(io::Error::other("World rules unavailable"));
    }
    let (proxies,providers) = node_catalog(status);
    let groups = native_nodes::Catalog::new(&proxies,&providers,&summary).groups(None,0,200);
    let nodes = summary["nodes"].as_array().cloned().unwrap_or_default();
    let rules: Vec<_> = status["rules"].as_array().into_iter().flatten().filter_map(|raw| {
        let mut fields = raw.as_str()?.split(',');
        let kind = fields.next()?;
        let payload = fields.next()?;
        Some(if kind == "MATCH" { json!({"type":kind,"payload":"","proxy":payload}) }
             else {json!({"type":kind,"payload":payload,"proxy":fields.next()?})})
    }).collect();
    let rule_providers = &summary["ruleProviders"];
    let core_active = live.is_some();
    let mode = core_mode(status)
        .or_else(|| profile.map(|p| p.mode.as_str()))
        .unwrap_or("rule");
    Ok(
        json!({"schemaVersion":1,"profile":active,"revision":profile.map(|p|p.revision.to_string()),"active":active.is_some()&&core_active,"mode":mode,"groups":groups["groups"],"nodes":nodes,"rules":rules,"ruleProviders":rule_providers,"proxyProviders":provider_summaries(&providers)}),
    )
}
pub fn world_runtime_delay(
    generation: &str,
    target: &str,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    if !allowed() || generation.is_empty() || target.is_empty() {
        return Err(refused("World delay authorization expired"));
    }
    let mut receipt = world_measure_targets(None, &[target.to_owned()], allowed)?;
    receipt["schemaVersion"] = json!(1);
    receipt["generation"] = json!(generation);
    receipt["target"] = json!(target);
    Ok(receipt)
}
pub struct WorldRuntimeChange {
    pub generation: String,
    pub mode: String,
    pub group: Option<(String, String)>,
}
pub fn world_runtime_change(
    c: WorldRuntimeChange,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    if !allowed() {
        return Err(refused("World selection refused"));
    }
    if let Some((g, t)) = c.group {
        let _guard = write_guard()?;
        let mut receipt = native_request(&json!({"op":"select","group":g,"member":t}))?;
        receipt["group"] = json!(g);
        receipt["member"] = json!(t);
        return Ok(receipt);
    }
    let mut receipt = world_mode(&c.mode, allowed)?;
    receipt["schemaVersion"] = json!(2);
    receipt["generation"] = json!(c.generation);
    Ok(receipt)
}
pub fn world_nodes(
    id: &str,
    offset: usize,
    limit: usize,
    q: &str,
    _group: &str,
) -> io::Result<Value> {
    let v = profile_summary::read(Path::new(&stored_profile(id)?.source_file))?;
    let mut n = v["nodes"].as_array().cloned().unwrap_or_default();
    n.retain(|x| {
        q.is_empty()
            || x["name"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .contains(&q.to_lowercase())
    });
    let total = n.len();
    Ok(
        json!({"schemaVersion":2,"source":id,"offset":offset,"limit":limit,"total":total,"nodes":n.into_iter().skip(offset).take(limit).collect::<Vec<_>>() }),
    )
}
pub fn world_select(id: &str, ordinal: usize, revision: u64) -> io::Result<Value> {
    world_apply(id, revision, "block", Some(ordinal), || true)
}
pub fn world_refresh(
    id: &str,
    url: Option<&str>,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let s = read_state()?;
    let p = s
        .profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))?;
    if url.is_some() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Use the subscription editor to update a URL"));
    }
    if p.subscription_url(None).is_some() {
        return world_refresh_subscription(id, Some(p.revision), allowed);
    }
    world_apply(id, p.revision, "block", None, allowed)
}
pub fn world_refresh_resources(
    id: &str,
    revision: u64,
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let _guard = write_guard()?;
    let dir = profile_dir(id)?;
    let state = read_state()?;
    let profile = state.profiles.iter().find(|profile| profile.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "World profile unavailable"))?;
    if profile.revision != revision {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "World profile changed"));
    }
    let summary = NativeCore.inspect(Path::new(&profile.source_file))?;
    let names = subscription::remote_providers(&summary);
    let refresh = provider_receipt(&dir, profile, state.active.as_deref() == Some(id),
        &names, &allowed, &NativeCore)?;
    Ok(json!({"schemaVersion":2,"source":id,"revision":revision.to_string(),"refresh":refresh}))
}
pub fn world_logs() -> io::Result<Value> {
    let mut command = Command::new("logread");
    command
        .args(["-l", "400"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let output = crate::package_command::capture(
        &mut command, 512 * 1024, Duration::from_secs(2), false,
    )
    .map_err(|_| io::Error::other("World system log unavailable"))?;
    if !output.status.success() {
        return Err(io::Error::other("World system log unavailable"));
    }
    let mut logs = log_events::observed_logs(&String::from_utf8_lossy(&output.stdout));
    if let Some(world) = logs["world"].as_array_mut()
        && world.is_empty() && Path::new(READY).exists()
    {
        world.push(json!("当前 World 网络接管已就绪"));
    }
    Ok(logs)
}

#[cfg(test)]
mod transition_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct Runtime {
        root: PathBuf,
        live_mode: RefCell<String>,
        starts: RefCell<Vec<Option<String>>>,
        patches: RefCell<Vec<String>>,
        preflight_ok: Cell<bool>,
        fail_candidates: Cell<bool>,
        fail_restore: Cell<bool>,
        lose_patch_reply: Cell<bool>,
        refused_patch: Cell<Option<(&'static str, &'static str)>>,
        restarted_mode: Cell<Option<&'static str>>,
    }

    impl Runtime {
        fn new(case: &str) -> Self {
            let root = std::env::temp_dir().join(format!("world-transition-{case}-{}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let mut state = State { active: Some("old".into()), ..State::default() };
            for (id, mode) in [("old", "global"), ("other", "rule")] {
                let dir = root.join("profiles").join(id);
                fs::create_dir_all(&dir).unwrap();
                let source = dir.join("source.yaml");
                let config = dir.join("native-runtime.json");
                let payload = serde_json::to_vec(&json!({"mode":mode,"rules":["MATCH,DIRECT"]})).unwrap();
                fs::write(&source, &payload).unwrap();
                fs::write(&config, &payload).unwrap();
                // Mimic the profile-specific directory containing NativeCore's persisted selections.
                fs::write(dir.join("cache.db"), id).unwrap();
                state.profiles.push(Profile {
                    id: id.into(), name: id.into(), revision: 3, mode: mode.into(),
                    enabled: id == "old", source_file: source.display().to_string(),
                    config_file: Some(config.display().to_string()), subscription_url: None,
                    subscription_info: None,
                });
            }
            write_atomic(&root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
            Self {
                root, live_mode: RefCell::new("global".into()),
                starts: RefCell::default(), patches: RefCell::default(),
                preflight_ok: Cell::new(true), fail_candidates: Cell::new(false),
                fail_restore: Cell::new(false), lose_patch_reply: Cell::new(false),
                refused_patch: Cell::new(None), restarted_mode: Cell::new(None),
            }
        }

        fn state(&self) -> State {
            read_state_at(&self.root.join("state.json")).unwrap()
        }
    }

    impl Drop for Runtime {
        fn drop(&mut self) { fs::remove_dir_all(&self.root).unwrap(); }
    }

    impl ProfileRuntime for Runtime {
        fn trial_file(&self) -> PathBuf { self.root.join("control/trial.json") }
        fn stop_and_clear(&self) -> io::Result<()> {
            assert!(self.state().active.is_none());
            self.starts.borrow_mut().push(None);
            Ok(())
        }
        fn inspect(&self, _: &Path) -> io::Result<Value> { unreachable!() }

        fn render(&self, source: &Path, target: &Path, _: &str) -> io::Result<()> {
            fs::copy(source, target).map(|_| ())
        }

        fn preflight(&self, directory: &Path, config: &Path) -> io::Result<()> {
            assert_eq!(config.parent(), Some(directory));
            assert!(config.is_file());
            if self.preflight_ok.get() { Ok(()) } else { Err(io::Error::other("invalid config")) }
        }

        fn restart_and_wait(&self) -> io::Result<()> {
            let active = trial::effective(&self.root.join("state.json"), &self.trial_file())?.unwrap();
            let id = active.id;
            self.starts.borrow_mut().push(Some(id.clone()));
            let dir = self.root.join("profiles").join(&id);
            assert_eq!(fs::read_to_string(dir.join("cache.db"))?, id);
            let config = Path::new(&active.config);
            assert_eq!(config.parent(), Some(dir.as_path()));
            let doc: Value = serde_json::from_slice(&fs::read(config)?)?;
            assert_eq!(doc["mode"], active.mode);
            if (id == "other" && self.fail_candidates.get()) || (id == "old" && self.fail_restore.get()) {
                return Err(io::Error::other("startup failed"));
            }
            let loaded_mode = self.restarted_mode.take().map(str::to_owned).unwrap_or(active.mode);
            self.live_mode.replace(loaded_mode);
            Ok(())
        }
    }

    impl RuntimeControl for Runtime {
        fn mode(&self) -> io::Result<String> { Ok(self.live_mode.borrow().clone()) }

        fn patch_mode(&self, mode: &str) -> io::Result<()> {
            self.patches.borrow_mut().push(mode.to_owned());
            if let Some((target, code)) = self.refused_patch.get()
                && mode == target
            {
                self.refused_patch.set(None);
                return Err(io::Error::other(TransitionError(code)));
            }
            self.live_mode.replace(mode.to_owned());
            if self.lose_patch_reply.replace(false) { Err(io::ErrorKind::TimedOut.into()) } else { Ok(()) }
        }

    }

    #[test]
    fn remote_desktop_fronts_and_replayed_local_reference_do_not_grant_direct_access() {
        let runtime = Runtime::new("desktop-fronts");
        let dir = runtime.root.join("profiles/old");
        let input = dir.join("source.yaml");
        let target = dir.join("candidate");
        let grants = json!([{"client":"192.0.2.7","node":"A","server":"jp.example","port":443,"type":"trojan"}]);
        fs::write(&input, serde_json::to_vec(&json!({"elysium-desktop-fronts":grants})).unwrap()).unwrap();
        render_with_origin(&runtime, &input, &target, "rule", false).unwrap();
        let approved: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        let key = approved["elysium-native-local-desktop-ref"].as_str().unwrap();
        let record: Value = serde_json::from_slice(&fs::read(dir.join(format!(".desktop-fronts-{key}.json"))).unwrap()).unwrap();
        assert_eq!(record, grants);
        fs::write(&input, serde_json::to_vec(&json!({"elysium-desktop-fronts":grants,"elysium-native-local-desktop-ref":key})).unwrap()).unwrap();
        render_with_origin(&runtime, &input, &target, "rule", true).unwrap();
        let untrusted: Value = serde_json::from_slice(&fs::read(target).unwrap()).unwrap();
        assert_eq!(untrusted, json!({}));
    }

    #[test]
    fn online_modes_keep_connections_and_persist_the_verified_mode() {
        let runtime = Runtime::new("online");
        for mode in ["direct", "rule", "global", "global"] {
            set_mode_at(&runtime.root, mode, || true, &runtime).unwrap();
            assert_eq!(runtime.mode().unwrap(), mode);
            let profile = &runtime.state().profiles[0];
            assert_eq!(profile.mode, mode);
            let doc: Value = serde_json::from_slice(&fs::read(profile.config_file.as_ref().unwrap()).unwrap()).unwrap();
            assert_eq!(doc, json!({"mode":mode,"rules":["MATCH,DIRECT"]}));
        }
        assert_eq!(runtime.patches.borrow().as_slice(), ["direct","rule","global"]);
        assert!(runtime.starts.borrow().is_empty());
    }

    #[test]
    fn failed_mode_commit_and_lost_control_reply_restore_online() {
        let runtime = Runtime::new("mode-fail");
        let state_path = runtime.root.join("state.json");
        let old = fs::read(&state_path).unwrap();
        runtime.lose_patch_reply.set(true);
        assert!(set_mode_at(&runtime.root, "direct", || true, &runtime).is_err());
        fs::create_dir(state_path.with_extension("incoming")).unwrap();
        assert!(set_mode_at(&runtime.root, "direct", || true, &runtime).is_err());
        assert_eq!(fs::read(&state_path).unwrap(), old);
        assert_eq!(runtime.mode().unwrap(), "global");
        assert_eq!(runtime.patches.borrow().as_slice(), ["direct","global","direct","global"]);
        assert!(runtime.starts.borrow().is_empty());
    }

    #[test]
    fn global_mode_refusals_leave_live_and_published_state_unchanged() {
        let runtime = Runtime::new("global-invalid");
        for (mode, code) in [
            ("rule", "world_global_outbound_required"),
            ("direct", "world_global_outbound_ambiguous"),
            ("direct", "world_global_outbound_unusable"),
        ] {
            set_mode_at(&runtime.root, mode, || true, &runtime).unwrap();
            runtime.patches.borrow_mut().clear();
            let state = runtime.root.join("state.json");
            let before = fs::read(&state).unwrap();
            runtime.refused_patch.set(Some(("global", code)));
            let error = set_mode_at(&runtime.root, "global", || true, &runtime).unwrap_err();
            assert_eq!(world_transition_error(&error), Some(code));
            assert_eq!(fs::read(state).unwrap(), before);
            assert_eq!(runtime.mode().unwrap(), mode);
            assert_eq!(runtime.patches.borrow().as_slice(), ["global"]);
            assert!(runtime.starts.borrow().is_empty());
        }
    }

    #[test]
    fn rollback_rechecks_the_core_mode_after_restarting_with_the_previous_config() {
        let runtime = Runtime::new("mode-rollback-restart");
        // An obsolete persisted Global mode has already fallen back to Rule in the core.
        runtime.live_mode.replace("rule".into());
        let state = runtime.root.join("state.json");
        let before = fs::read(&state).unwrap();
        runtime.lose_patch_reply.set(true);
        runtime.refused_patch.set(Some(("rule", "temporary_unavailable")));
        runtime.restarted_mode.set(Some("direct"));
        let error = set_mode_at(&runtime.root, "direct", || true, &runtime).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(fs::read(state).unwrap(), before);
        assert_eq!(runtime.mode().unwrap(), "rule");
        assert_eq!(runtime.patches.borrow().as_slice(), ["direct", "rule", "rule"]);
        assert_eq!(runtime.starts.borrow().as_slice(), [Some("old".into())]);
    }

    #[test]
    fn a_failed_live_read_is_never_a_confirmed_stop_or_empty_dashboard() {
        assert!(read_runtime(None, true, || unreachable!()).unwrap().is_none());
        assert!(read_runtime(Some("A"), false, || unreachable!()).unwrap().is_none());
        assert!(read_runtime(Some("A"), true, || Err(io::ErrorKind::TimedOut.into())).is_err());
        assert!(read_runtime(Some("A"), true, || Ok(json!({"active":"B"}))).is_err());
        let confirmed = json!({"active":"A","rules":[]});
        assert_eq!(read_runtime(Some("A"), true, || Ok(confirmed.clone())).unwrap(), Some(confirmed));
    }

    #[test]
    fn status_uses_the_matched_core_mode_and_only_publishes_known_global_issues() {
        let runtime = Runtime::new("status-global-fallback");
        let state = runtime.state();
        let mut live = json!({"active":"old","mode":"rule","globalModeIssue":"world_global_outbound_required"});
        let status = status_value(&state, Some(&live));
        assert_eq!(status["mode"], "rule");
        assert_eq!(status["globalModeIssue"], "world_global_outbound_required");
        live["globalModeIssue"] = json!("provider secrets must stay private");
        assert!(status_value(&state, Some(&live)).get("globalModeIssue").is_none());
        live["active"] = json!("other");
        let stale = status_value(&state, Some(&live));
        assert_eq!(stale["active"], false);
        assert_eq!(stale["mode"], "global");
    }

    #[test]
    fn mode_preparation_failure_keeps_the_live_mode_and_published_slot() {
        let runtime = Runtime::new("mode-prepare");
        let state = runtime.root.join("state.json");
        let before = fs::read(&state).unwrap();
        runtime.preflight_ok.set(false);
        assert!(set_mode_at(&runtime.root, "direct", || true, &runtime).is_err());
        assert_eq!(fs::read(state).unwrap(), before);
        assert_eq!(runtime.mode().unwrap(), "global");
        assert!(runtime.patches.borrow().is_empty() && runtime.starts.borrow().is_empty());
    }

    #[test]
    fn failed_preflight_never_stops_the_current_profile() {
        let runtime = Runtime::new("preflight");
        let old = fs::read(runtime.root.join("state.json")).unwrap();
        runtime.preflight_ok.set(false);
        assert!(apply_profile_at(&runtime.root, "other", 3, || true, &runtime).is_err());
        assert_eq!(fs::read(runtime.root.join("state.json")).unwrap(), old);
        assert!(runtime.starts.borrow().is_empty());
    }

    #[test]
    fn failed_switch_restarts_previous_config_and_reports_failed_recovery_separately() {
        let runtime = Runtime::new("restore");
        let old = fs::read(runtime.root.join("state.json")).unwrap();
        runtime.fail_candidates.set(true);
        for (fail_restore, code) in [(false, "world_profile_restored"), (true, "world_restore_failed")] {
            runtime.fail_restore.set(fail_restore);
            let err = apply_profile_at(&runtime.root, "other", 3, || true, &runtime).unwrap_err();
            assert_eq!(world_transition_error(&err), Some(code));
            assert_eq!(fs::read(runtime.root.join("state.json")).unwrap(), old);
            assert_eq!(runtime.starts.take(), [Some("other".into()), Some("old".into())]);
        }
        runtime.fail_candidates.set(false);
        apply_profile_at(&runtime.root, "other", 3, || true, &runtime).unwrap();
        assert_eq!(runtime.state().active.as_deref(), Some("other"));
        assert!(!runtime.state().profiles[0].enabled);
        assert_eq!(runtime.live_mode.borrow().as_str(), "rule");
    }

    #[test]
    fn first_enable_failure_restores_disabled_state_and_cleans_network() {
        let runtime = Runtime::new("first");
        let mut state = runtime.state();
        state.active = None;
        state.profiles[0].enabled = false;
        write_atomic(&runtime.root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
        runtime.fail_candidates.set(true);
        assert!(apply_profile_at(&runtime.root, "other", 3, || true, &runtime).is_err());
        assert_eq!(runtime.starts.take(), [Some("other".into()), None]);
        assert!(runtime.state().active.is_none());
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use std::cell::RefCell;

    const OLD: &[u8] = b"rules: [MATCH,DIRECT]";
    const NEW: &[u8] = b"rules: [MATCH,Proxy]";

    struct Fixture {
        root: PathBuf,
        calls: RefCell<Vec<&'static str>>,
        fail: Option<&'static str>,
        standby: std::cell::Cell<bool>,
    }

    impl Fixture {
        fn new(case: &str, fail: Option<&'static str>) -> Self {
            let root =
                std::env::temp_dir().join(format!("world-import-{case}-{}", std::process::id()));
            fs::create_dir(&root).unwrap();
            Self {
                root,
                calls: RefCell::default(),
                fail,
                standby: std::cell::Cell::new(false),
            }
        }

        fn record(&self, action: &'static str) -> io::Result<()> {
            self.calls.borrow_mut().push(action);
            if self.fail == Some(action) || (self.fail == Some("no-restore") && matches!(action, "restart" | "restore")) {
                Err(io::Error::other(action))
            } else {
                Ok(())
            }
        }

        fn seed_active(&self) {
            let dir = self.root.join("profiles/main");
            fs::create_dir_all(&dir).unwrap();
            let source = dir.join("source.yaml");
            let config = dir.join("native-runtime.json");
            fs::write(&source, OLD).unwrap();
            fs::write(&config, OLD).unwrap();
            let state = State {
                profiles: vec![Profile {
                    id: "main".into(),
                    name: "main".into(),
                    revision: 7,
                    mode: "global".into(),
                    enabled: true,
                    source_file: source.display().to_string(),
                    config_file: Some(config.display().to_string()),
                    subscription_url: None,
                    subscription_info: None,
                }],
                active: Some("main".into()),
            };
            write_atomic(
                &self.root.join("state.json"),
                &serde_json::to_vec(&state).unwrap(),
            )
            .unwrap();
        }

        fn state(&self) -> State {
            read_state_at(&self.root.join("state.json")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    impl ProfileRuntime for Fixture {
        fn trial_file(&self) -> PathBuf { self.root.join("control/trial.json") }
        fn stop_and_clear(&self) -> io::Result<()> { unreachable!() }
        fn preconnect_state(&self, id: &str) -> io::Result<(String, bool)> {
            assert_eq!(id, "main");
            Ok(("same-process".into(), self.standby.get()))
        }
        fn patch_preconnect(&self, id: &str, instance: &str, enabled: bool) -> io::Result<()> {
            assert_eq!((id, instance), ("main", "same-process"));
            self.standby.set(enabled);
            self.record("hot")
        }
        fn refresh_providers(
            &self, _dir: &Path, _profile: &Profile, active: bool, names: &[&str],
            _allowed: &dyn Fn() -> bool,
        ) -> io::Result<Value> {
            assert_eq!(names, ["regional", "Tokyo / 1"]);
            self.record(if active { "refresh-active" } else { "refresh-inactive" })?;
            Ok(json!({"providerErrors":{"regional":"http_403"},"providersChanged":false}))
        }
        fn preflight(&self, _: &Path, _: &Path) -> io::Result<()> {
            if self.fail == Some("preflight") {
                Err(io::Error::other(TransitionError("world_config_preflight_failed")))
            } else { Ok(()) }
        }

        fn inspect(&self, source: &Path) -> io::Result<Value> {
            self.record("inspect")?;
            let contents = fs::read(source)?;
            if contents == b"broken" {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "test invalid source"));
            }
            if contents == OLD {
                return Ok(json!({"proxyProviders":[
                    {"name":"regional","type":"http"},{"name":"local","type":"file"},
                    {"name":"inline","type":"inline"},{"name":"Tokyo / 1","type":"http"}
                ]}));
            }
            assert!(contents == NEW || serde_json::from_slice::<Value>(&contents).is_ok());
            Ok(json!({"groups": []}))
        }
        fn render(&self, source: &Path, config: &Path, mode: &str) -> io::Result<()> {
            self.record("render")?;
            if source.parent().unwrap().ends_with("main") {
                assert_eq!(mode, "global");
                assert_eq!(self.state().profiles[0].revision, 7);
            } else {
                assert_eq!(mode, "rule");
            }
            fs::copy(source, config)?;
            Ok(())
        }
        fn restart_and_wait(&self) -> io::Result<()> {
            let profile = trial::effective(&self.root.join("state.json"), &self.trial_file())?.unwrap();
            assert_eq!(profile.id, "main");
            let config = &profile.config;
            if profile.revision == 7 {
                assert_eq!(fs::read(config)?, OLD);
                return self.record("restore");
            }
            assert_eq!(profile.revision, 8);
            assert_eq!(fs::read(config)?, NEW);
            assert_ne!(Path::new(config), self.root.join("profiles/main/native-runtime.json"));
            self.record("restart")
        }
    }

    #[test]
    fn standby_only_save_commits_or_rolls_back_online() {
        for (case, fail, commit) in [("hot", None, true), ("lost", Some("hot"), true), ("disk", None, false)] {
            let runtime = Fixture::new(case, fail);
            runtime.seed_active();
            let base = runtime.root.join("profiles/main");
            let original = json!({"mode":"global","rules":["MATCH,Front"],"proxy-groups":[{"name":"Front"}]});
            let mut change = original.clone();
            change["elysium-socks5-preconnect"] = true.into();
            let bytes = serde_json::to_vec(&change).unwrap();
            let old = serde_json::to_vec(&original).unwrap();
            fs::write(base.join("native-runtime.json"), &old).unwrap();
            fs::write(base.join("source.yaml"), &old).unwrap();
            if !commit { fs::create_dir(runtime.root.join("state.incoming")).unwrap(); }
            let result = import_profile_at(&runtime.root, "main", &bytes, Some(7), None, || true, &runtime);
            assert_eq!(result.is_ok(), commit);
            assert_eq!(runtime.standby.get(), commit);
            let profile = &runtime.state().profiles[0];
            assert_eq!(profile.revision, if commit {8} else {7});
            assert_eq!(fs::read(&profile.source_file).unwrap(), if commit {&bytes} else {&old}.as_slice());
            assert_eq!(fs::read(profile.config_file.as_ref().unwrap()).unwrap(), fs::read(&profile.source_file).unwrap());
            assert_eq!(profile.mode, "global");
            assert!(!runtime.trial_file().exists());
            assert_eq!(*runtime.calls.borrow(), if commit {vec!["inspect","render","hot"]} else {vec!["inspect","render","hot","hot"]});
        }
    }

    #[test]
    fn other_profile_edits_cannot_use_the_preconnect_shortcut() {
        let base = json!({"rules":["MATCH,Front"],"elysium-socks5-preconnect":false});
        let mut changed = base.clone();
        changed["elysium-socks5-preconnect"] = true.into();
        let compare = |value: &Value| preconnect_only(base.clone(), value.clone());
        assert_eq!(compare(&changed), Some(true));
        changed["rules"] = json!(["MATCH,DIRECT"]);
        assert_eq!(compare(&changed), None);
        changed = base.clone();
        changed["elysium-socks5-preconnect"] = "yes".into();
        assert_eq!(compare(&changed), None);
    }

    #[test]
    fn saving_an_equivalent_local_document_keeps_live_config_and_persists_source() {
        let document = json!({"rules":["MATCH,Front"],"elysium-socks5-preconnect":true});
        let original = serde_json::to_vec(&document).unwrap();
        for source in [original.clone(), serde_json::to_vec_pretty(&document).unwrap()] {
            let runtime = Fixture::new("same-local", Some("preflight"));
            runtime.seed_active();
            let saved = runtime.state().profiles.remove(0);
            fs::write(&saved.source_file, &original).unwrap();
            fs::write(saved.config_file.as_ref().unwrap(), &original).unwrap();
            runtime.standby.set(true);

            let result = import_profile_at(&runtime.root, "main", &source, Some(7), None, || true, &runtime).unwrap();
            assert_eq!(result["revision"], "8");
            let current = runtime.state().profiles.remove(0);
            assert_eq!(current.config_file, saved.config_file);
            assert_eq!(fs::read(&current.source_file).unwrap(), source);
            assert_eq!(fs::read(current.config_file.unwrap()).unwrap(), original);
            assert!(runtime.standby.get());
            assert_eq!(runtime.calls.take(), ["inspect", "render"]);
        }
    }

    #[test]
    fn active_replacement_renders_new_source_in_previous_mode_before_restart() {
        let runtime = Fixture::new("active", None);
        runtime.seed_active();
        let result =
            import_profile_at(&runtime.root, "main", NEW, Some(7), None, || true, &runtime).unwrap();
        assert_eq!(result["revision"], "8");
        assert_eq!(runtime.state().profiles[0].revision, 8);
        assert_eq!(
            *runtime.calls.borrow(),
            ["inspect", "render", "restart"]
        );
    }

    #[test]
    fn preset_saves_then_refreshes_the_committed_revision_once() {
        for (case, active) in [("preset-inactive", false), ("preset-active", true)] {
            let runtime = Fixture::new(case, None);
            if active { runtime.seed_active(); }
            let id = if active { "main" } else { "Elysium" };
            let receipt = save_preset_at(&runtime.root, id, OLD, active.then_some(7), || true, &runtime).unwrap();
            assert_eq!(receipt["revision"], if active { "8" } else { "1" });
            assert_eq!(receipt["refresh"]["providersChecked"], 2);
            assert_eq!(receipt["refresh"]["providersFailed"], json!(["regional"]));
            assert_eq!(receipt["refresh"]["providerErrors"]["regional"], "http_403");
            let refresh = if active { "refresh-active" } else { "refresh-inactive" };
            assert_eq!(*runtime.calls.borrow(), ["inspect", "render", refresh]);
            let state = runtime.state();
            assert_eq!(state.active.as_deref(), active.then_some(id));
            assert_eq!(fs::read(&state.profiles[0].source_file).unwrap(), OLD);
            assert!(save_preset_at(&runtime.root, id, OLD, None, || true, &runtime).is_err());
            assert_eq!(runtime.calls.borrow().len(), 3);
        }
    }

    #[test]
    fn preset_does_not_refresh_failed_saves_or_roll_back_on_refresh_failure() {
        let runtime = Fixture::new("preset-failure", Some("refresh-inactive"));
        let save = |data| save_preset_at(&runtime.root, "Elysium", data, None, || true, &runtime);
        assert!(save(b"broken").is_err());
        assert_eq!(*runtime.calls.borrow(), ["inspect"]);
        let result = save(OLD).unwrap();
        assert_eq!(result["refresh"]["refreshError"], "core_unavailable");
        assert_eq!(result["revision"], "1");
        assert_eq!(runtime.state().profiles[0].revision, 1);
        assert_eq!(*runtime.calls.borrow(), ["inspect", "inspect", "render", "refresh-inactive"]);
    }

    #[test]
    fn inactive_import_leaves_active_runtime_alone_and_stale_revision_is_rejected() {
        let runtime = Fixture::new("inactive", None);
        runtime.seed_active();
        import_profile_at(&runtime.root, "other", NEW, None, None, || true, &runtime).unwrap();
        import_profile_at(&runtime.root, "other", NEW, Some(1), None, || true, &runtime).unwrap();
        assert_eq!(
            import_profile_at(&runtime.root, "other", NEW, None, None, || true, &runtime)
                .unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let stale =
            import_profile_at(&runtime.root, "main", NEW, Some(6), None, || true, &runtime).unwrap_err();
        assert_eq!(stale.kind(), io::ErrorKind::AlreadyExists);
        let state = runtime.state();
        assert_eq!(state.active.as_deref(), Some("main"));
        assert_eq!(state.profiles[1].revision, 2);
        assert_eq!(
            fs::read(state.profiles[0].config_file.as_ref().unwrap()).unwrap(),
            OLD
        );
        assert_eq!(*runtime.calls.borrow(), ["inspect", "render", "inspect", "render"]);
    }

    #[test]
    fn inactive_edit_keeps_last_rendered_config_until_reactivation() {
        let runtime = Fixture::new("inactive-edited-after-use", None);
        runtime.seed_active();
        let mut state = runtime.state();
        state.active = None;
        state.profiles[0].enabled = false;
        let saved_config = state.profiles[0].config_file.clone().unwrap();
        write_atomic(&runtime.root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
        import_profile_at(&runtime.root, "main", NEW, Some(7), None, || true, &runtime).unwrap();
        let updated = runtime.state();
        assert!(updated.active.is_none());
        let profile = &updated.profiles[0];
        assert_eq!(profile.config_file.as_ref(), Some(&saved_config));
        assert_eq!(fs::read(saved_config).unwrap(), OLD);
        assert_eq!(fs::read(&profile.source_file).unwrap(), NEW);
        assert_eq!(*runtime.calls.borrow(), ["inspect", "render"]);
    }

    #[test]
    fn editing_legacy_offline_profile_recovers_its_prior_source() {
        let runtime = Fixture::new("inactive-without-slot", None);
        runtime.seed_active();
        let mut state = runtime.state();
        state.active = None;
        state.profiles[0].enabled = false;
        state.profiles[0].config_file = None;
        fs::create_dir(runtime.root.join("profiles/main/.native-assets")).unwrap();
        write_atomic(&runtime.root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
        import_profile_at(&runtime.root, "main", NEW, Some(7), None, || true, &runtime).unwrap();
        let state = runtime.state();
        let profile = &state.profiles[0];
        assert_eq!(fs::read(profile.config_file.as_ref().unwrap()).unwrap(), OLD);
        assert_eq!(fs::read(&profile.source_file).unwrap(), NEW);
        assert!(state.active.is_none());
    }

    #[test]
    fn subscription_download_failure_and_stale_revision_preserve_active_source() {
        let runtime = Fixture::new("subscription-preserve", None);
        runtime.seed_active();
        let state_path = runtime.root.join("state.json");
        let mut state = runtime.state();
        state.profiles[0].subscription_url = Some("https://example.invalid/original".to_owned());
        write_atomic(&state_path, &serde_json::to_vec(&state).unwrap()).unwrap();
        let original = fs::read(&state_path).unwrap();
        let stale = replace_subscription_at(
            &runtime.root, "main", Some("https://example.invalid/updated"), Some(6),
            || true, &runtime, |_| panic!("stale revision must not fetch"),
        ).unwrap_err();
        assert_eq!(stale.kind(), io::ErrorKind::AlreadyExists);
        let failed = replace_subscription_at(
            &runtime.root, "main", Some("https://example.invalid/updated"), Some(7),
            || true, &runtime, |_| Err(io::Error::new(io::ErrorKind::TimedOut, "download")),
        ).unwrap_err();
        assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
        assert_eq!(fs::read(state_path).unwrap(), original);
        assert!(runtime.calls.borrow().is_empty());

        let updated = replace_subscription_at(
            &runtime.root, "main", Some("https://example.invalid/updated"), Some(7),
            || true, &runtime, |_| Ok(subscription::Download { bytes: NEW.to_vec(), info: None }),
        ).unwrap();
        assert_eq!(updated["revision"], "8");
        assert!(updated.get("url").is_none());
        let state = runtime.state();
        assert_eq!(state.profiles[0].subscription_url.as_deref(), Some("https://example.invalid/updated"));
    }

    #[test]
    fn failed_edits_preserve_or_restore_the_previous_active_revision() {
        for failure in ["inspect", "render", "restart"] {
            let runtime = Fixture::new(failure, Some(failure));
            runtime.seed_active();
            assert!(
                import_profile_at(&runtime.root, "main", NEW, Some(7), None, || true, &runtime).is_err()
            );
            let state = runtime.state();
            let profile = &state.profiles[0];
            assert_eq!(state.active.as_deref(), Some("main"));
            assert_eq!(profile.revision, 7);
            assert!(profile.enabled);
            assert_eq!(fs::read(&profile.source_file).unwrap(), OLD);
            assert_eq!(fs::read(profile.config_file.as_ref().unwrap()).unwrap(), OLD);
            let expected: &[&str] = match failure {
                "inspect" => &["inspect"],
                "render" => &["inspect", "render"],
                _ => &["inspect", "render", "restart", "restore"],
            };
            assert_eq!(&*runtime.calls.borrow(), expected);
        }
    }

    #[test]
    fn every_subscription_refresh_checks_upstream_and_its_own_http_providers() {
        let link = "https://example.invalid/subscription";
        for active in [true, false] {
            let runtime = Fixture::new(if active { "same-live" } else { "same-offline" }, None);
            runtime.seed_active();
            let path = runtime.root.join("state.json");
            let mut state = runtime.state();
            state.profiles[0].subscription_url = Some(link.to_owned());
            if !active {
                state.active = None;
                state.profiles[0].enabled = false;
            }
            let saved = serde_json::to_vec(&state).unwrap();
            write_atomic(&path, &saved).unwrap();
            for (index, url) in [None, Some(link), None].into_iter().enumerate() {
                let receipt = replace_subscription_at(
                    &runtime.root, "main", url, Some(7), || true, &runtime,
                    |requested| {
                        assert_eq!(requested, link);
                        runtime.record("download")?;
                        if index == 2 {
                            Err(io::Error::new(io::ErrorKind::TimedOut, "test download timeout"))
                        } else {
                            Ok(subscription::Download { bytes: OLD.to_vec(), info: None })
                        }
                    },
                ).unwrap();
                assert_eq!(receipt["refresh"]["sourceChanged"], false);
                assert_eq!(receipt["refresh"]["sourceError"].is_string(), index == 2);
                assert_eq!(receipt["refresh"]["providersChecked"], 2);
                assert_eq!(receipt["refresh"]["providersFailed"], json!(["regional"]));
                assert_eq!(receipt["revision"], "7");
                assert_eq!(fs::read(&path).unwrap(), saved);
                let route = if active { "refresh-active" } else { "refresh-inactive" };
                assert_eq!(runtime.calls.take(), ["download", "inspect", route]);
            }
        }
    }

    #[test]
    fn equivalent_rendered_subscription_preserves_running_config() {
        let runtime = Fixture::new("equivalent", None);
        runtime.seed_active();
        let path = runtime.root.join("state.json");
        let mut state = runtime.state();
        let old_config = state.profiles[0].config_file.clone().unwrap();
        state.profiles[0].subscription_info = serde_json::from_value(json!({"expire":10})).unwrap();
        fs::write(&old_config, NEW).unwrap();
        state.profiles[0].subscription_url = Some("https://example.invalid/old".to_owned());
        write_atomic(&path, &serde_json::to_vec(&state).unwrap()).unwrap();
        let new_url = "https://example.invalid/new";
        let receipt = replace_subscription_at(&runtime.root, "main", Some(new_url),
            Some(7), || true, &runtime, |_| Ok(subscription::Download { bytes: NEW.to_vec(), info: None })).unwrap();
        assert_eq!(receipt["revision"], "8");
        assert_eq!(receipt["refresh"]["sourceChanged"], true);
        assert_eq!(runtime.calls.take(), ["inspect", "render"]);
        let state = runtime.state();
        assert_eq!(state.profiles[0].subscription_url.as_deref(), Some(new_url));
        assert!(state.profiles[0].subscription_info.is_none());
        assert_eq!(state.profiles[0].config_file.as_deref(), Some(old_config.as_str()));
    }

    #[test]
    fn header_only_change_updates_quota_without_touching_source_revision_or_runtime() {
        let link = "https://example.invalid/subscription";
        let runtime = Fixture::new("quota-only", None);
        runtime.seed_active();
        let mut state = runtime.state();
        state.profiles[0].subscription_url = Some(link.into());
        write_atomic(&runtime.root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
        for value in [json!({"total":100,"download":6}), json!({"total":100,"download":9}), Value::Null] {
            let receipt = replace_subscription_at(&runtime.root, "main", Some(link), Some(7), || true,
                &runtime, |_| Ok(subscription::Download {
                    bytes: OLD.to_vec(), info: serde_json::from_value(value.clone()).unwrap(),
                })).unwrap();
            assert_eq!(receipt["revision"], "7");
            assert_eq!(receipt["refresh"]["sourceChanged"], false);
            assert_eq!(receipt["refresh"]["subscriptionInfoChanged"], true);
            assert_eq!(json!(runtime.state().profiles[0].subscription_info), value);
            assert_eq!(runtime.calls.take(), ["inspect", "refresh-active"]);
        }
    }

    #[test]
    fn rejected_new_main_checks_old_lists_only_when_previous_configuration_is_usable() {
        let link = "https://example.invalid/refresh";
        for (failure, input, code) in [
            ("bad-yaml", b"broken".as_slice(), "world_invalid_yaml"),
            ("preflight", NEW, "world_config_preflight_failed"),
            ("restart", NEW, "world_profile_restored"),
            ("no-restore", NEW, "world_restore_failed"),
        ] {
            let runtime = Fixture::new(&format!("candidate-{failure}"), Some(failure));
            runtime.seed_active();
            let mut state = runtime.state();
            state.profiles[0].subscription_url = Some(link.into());
            write_atomic(&runtime.root.join("state.json"), &serde_json::to_vec(&state).unwrap()).unwrap();
            let result = replace_subscription_at(&runtime.root, "main", Some(link), Some(7), || true,
                &runtime, |_| Ok(subscription::Download { bytes: input.to_vec(), info: None }));
            if failure == "no-restore" {
                assert_eq!(world_transition_error(&result.unwrap_err()), Some(code));
                assert!(!runtime.calls.borrow().contains(&"refresh-active"));
            } else {
                let receipt = result.unwrap();
                assert_eq!(receipt["revision"], "7");
                assert_eq!(receipt["refresh"]["sourceError"], code);
                assert_eq!(receipt["refresh"]["providersChecked"], 2);
                assert_eq!(runtime.calls.borrow().last(), Some(&"refresh-active"));
            }
        }
    }
}
