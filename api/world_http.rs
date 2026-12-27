//! Authenticated World sources and admitted background operations.
use super::*;
use crate::{
    auth::{SecureRandom, SystemSecureRandom},
    package_submission::refuse,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use serde_json::Value;
use std::sync::{Mutex, mpsc};

pub(super) const SOURCES: &str = "/api/v1/world/sources";
pub(super) const NODES: &str = "/api/v1/world/nodes";
pub(super) const TASK: &str = "/api/v1/world/task";
pub(super) const IMPORT: &str = "/api/v1/world/import";
pub(super) const VALIDATE: &str = "/api/v1/world/validate";
const STATUS: &str = "/api/v1/world/status";
const CONFIG: &str = "/api/v1/world/config";
const LOGS: &str = "/api/v1/world/logs";
const GROUPS: &str = "/api/v1/world/runtime/groups";
const CONNECTIONS: &str = "/api/v1/world/runtime/connections";
const DELAY: &str = "/api/v1/world/runtime/delay";
const DASHBOARD: &str = "/api/v1/world/dashboard";
const ACTION: &str = "/api/v1/world/action";
static LATEST: Mutex<Option<Task>> = Mutex::new(None);
static EVENTS: Mutex<std::collections::VecDeque<String>> =
    Mutex::new(std::collections::VecDeque::new());

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
enum State {
    Receiving,
    Accepted,
    Running,
    Succeeded,
    Failed,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: String,
    action: &'static str,
    #[serde(rename = "profile")]
    source: String,
    state: State,
    error: Option<&'static str>,
    receipt: Option<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Intent {
    Apply {
        source: String,
        revision: String,
        failure: String,
        #[serde(rename = "exitOrdinal")]
        exit_ordinal: Option<usize>,
        #[serde(rename = "entry")]
        _legacy_entry: Option<()>,
    },
    Runtime {
        generation: String,
        mode: String,
        group: Option<RuntimeChoice>,
    },
    Enable {},
    Disable {},
    Refresh {
        source: String,
        url: Option<String>,
        revision: Option<String>,
    },
    SaveSubscription {
        source: String,
        revision: Option<String>,
        url: String,
    },
    RefreshResources {
        source: String,
        revision: String,
    },
    Select {
        source: String,
        ordinal: usize,
        revision: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeChoice {
    id: String,
    target: String,
}

enum Work {
    Runtime {
        generation: String,
        mode: String,
        group: Option<RuntimeChoice>,
    },
    Apply {
        source: String,
        revision: u64,
        failure: String,
        exit_ordinal: Option<usize>,
    },
    Enable,
    Disable,
    Refresh {
        source: String,
        expected: Option<u64>,
    },
    SaveSubscription {
        source: String,
        expected: Option<u64>,
        url: String,
    },
    RefreshResources {
        source: String,
        revision: u64,
    },
    Select {
        source: String,
        ordinal: usize,
        revision: u64,
    },
    Import {
        source: String,
        bytes: Vec<u8>,
        expected: Option<u64>,
        refresh: bool,
    },
}
impl Work {
    fn identity(&self) -> (&'static str, &str) {
        match self {
            Self::Refresh { source, .. } => ("refresh", source),
            Self::SaveSubscription { source, .. } => ("saveSubscription", source),
            Self::RefreshResources { source, .. } => ("refreshResources", source),
            Self::Select { source, .. } => ("select", source),
            Self::Import { source, .. } => ("import", source),
            Self::Apply { source, .. } => ("apply", source),
            Self::Enable => ("enable", ""),
            Self::Disable => ("disable", ""),
            Self::Runtime { .. } => ("runtime", ""),
        }
    }
}
fn auth_request(request: &Request) -> AuthRequest<'_> {
    AuthRequest {
        method: &request.method,
        path: request.path.split('?').next().unwrap_or(&request.path),
        content_type: request.content_type.as_deref(),
        host: request.host.as_deref(),
        origin: request.origin.as_deref(),
        cookie: request.cookie.as_deref(),
        csrf_token: request.csrf_token.as_deref(),
        body: &request.body,
    }
}
fn source_id(source: &str) -> bool {
    !matches!(source, "" | "." | "..")
        && source.len() <= 64
        && source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn live(source: RuntimeSource) -> bool {
    source == RuntimeSource::Openwrt
        && std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_none()
        && cfg!(target_os = "linux")
}
pub(super) fn handles(path: &str) -> bool {
    matches!(
        path,
        SOURCES
            | NODES
            | TASK
            | STATUS
            | CONFIG
            | LOGS
            | GROUPS
            | CONNECTIONS
            | DELAY
            | DASHBOARD
            | ACTION
    )
}

fn source_upload_query(params: &str) -> Option<(&str, Option<u64>, bool)> {
    // Only the preset form opts into remote refresh. A manual YAML upload
    // (including a custom profile called Elysium) keeps its local semantics.
    let (params, refresh) = match params.strip_suffix("&refresh=1") {
        Some(rest) => (rest, true),
        None => (params, false),
    };
    let params = params.strip_prefix("source=")?;
    let (source, expected) = match params.split_once("&revision=") {
        Some((source, revision)) => {
            let expected = revision
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0 && value.to_string() == revision)?;
            (source, Some(expected))
        }
        None => (params, None),
    };
    (source_id(source) && (!refresh || source == "Elysium")).then_some((source, expected, refresh))
}

fn query(input: Option<&str>) -> Option<(String, usize, usize, String, String)> {
    let mut source = None;
    let mut offset = None;
    let mut limit = None;
    let mut name = None;
    let mut group = None;
    for field in input?.split('&') {
        let (key, value) = field.split_once('=')?;
        let value = decode(value)?;
        match key {
            "source" if source.is_none() && source_id(&value) => source = Some(value),
            "offset" if offset.is_none() => {
                offset = value.parse::<usize>().ok().filter(|v| *v <= 10_000)
            }
            "limit" if limit.is_none() => {
                limit = value
                    .parse::<usize>()
                    .ok()
                    .filter(|v| (1..=200).contains(v))
            }
            "q" if name.is_none() && value.len() <= 128 && !value.chars().any(char::is_control) => {
                name = Some(value)
            }
            "group"
                if group.is_none()
                    && (value.is_empty()
                        || value.len() == 64
                            && value
                                .bytes()
                                .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())) =>
            {
                group = Some(value)
            }
            _ => return None,
        }
        if (key == "offset" && offset.is_none()) || (key == "limit" && limit.is_none()) {
            return None;
        }
    }
    Some((
        source?,
        offset.unwrap_or(0),
        limit.unwrap_or(100),
        name.unwrap_or_default(),
        group.unwrap_or_default(),
    ))
}
fn runtime_query(input: Option<&str>) -> Option<Option<(String, usize, usize)>> {
    let Some(input) = input else {
        return Some(None);
    };
    let mut fields = std::collections::BTreeMap::new();
    for part in input.split('&') {
        let (key, value) = part.split_once('=')?;
        if !matches!(key, "group" | "offset" | "limit") || fields.insert(key, value).is_some() {
            return None;
        }
    }
    let group = *fields.get("group")?;
    if !runtime_target(group, true) {
        return None;
    }
    let offset = fields
        .get("offset")
        .copied()
        .unwrap_or("0")
        .parse::<usize>()
        .ok()
        .filter(|n| *n <= 10_130)?;
    let limit = fields
        .get("limit")
        .copied()
        .unwrap_or("48")
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=200).contains(n))?;
    Some(Some((group.into(), offset, limit)))
}
#[cfg(target_os = "linux")]
fn runtime_groups(page: Option<(String, usize, usize)>) -> Response {
    let (group, offset, limit) = page.map_or((None, 0, 48), |(g, o, l)| (Some(g), o, l));
    native(crate::system_update_install::world_runtime_groups(
        group.as_deref(),
        offset,
        limit,
    ))
}
#[cfg(not(target_os = "linux"))]
fn runtime_groups(_: Option<(String, usize, usize)>) -> Response {
    auth_response(refuse(503, "live_source_required"))
}

#[cfg(target_os = "linux")]
fn runtime_connections() -> Response {
    native(crate::system_update_install::world_runtime_connections())
}
#[cfg(not(target_os = "linux"))]
fn runtime_connections() -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn dashboard() -> Response {
    native(crate::system_update_install::world_dashboard())
}
#[cfg(not(target_os = "linux"))]
fn dashboard() -> Response {
    auth_response(refuse(503, "live_source_required"))
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum MeasureAction {
    Delay {
        target: String,
        group: Option<String>,
        #[serde(rename = "generation")]
        _generation: Option<String>,
    },
    DelayGroup { group: String, targets: Vec<String> },
}

#[cfg(target_os = "linux")]
fn action(request: &Request, authentication: &Arc<dyn AuthenticationService>) -> Response {
    let value: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => return auth_response(refuse(400, "invalid_world_action")),
    };
    let allowed = || {
        authentication
            .authorize(auth_request(request), Capability::NetworkWrite)
            .is_ok()
    };
    let result = match value["action"].as_str() {
        Some("activate") => {
            let profile = value["profile"].as_str().unwrap_or_default();
            let revision = value["revision"]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                .or_else(|| crate::system_update_install::world_profile_revision(profile).ok());
            match revision {
                Some(revision) => crate::system_update_install::world_apply(
                    profile, revision, "block", None, allowed,
                ),
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "World profile revision unavailable",
                )),
            }
        }
        Some("disable") => crate::system_update_install::world_disable(allowed),
        Some("mode") => crate::system_update_install::world_mode(
            value["mode"].as_str().unwrap_or_default(),
            allowed,
        ),
        Some("select") => {
            let group = value["group"].as_str().unwrap_or_default().to_owned();
            let target = value["target"].as_str().unwrap_or_default().to_owned();
            crate::system_update_install::world_runtime_change(
                crate::system_update_install::WorldRuntimeChange {
                    generation: "action".into(),
                    mode: "rule".into(),
                    group: Some((group, target)),
                },
                allowed,
            )
        }
        Some("delete") => crate::system_update_install::world_delete(
            value["profile"].as_str().unwrap_or_default(),
            allowed,
        ),
        Some("delay" | "delayGroup") => {
            let (group, targets) = match serde_json::from_slice::<MeasureAction>(&request.body) {
                Ok(MeasureAction::Delay { target, group, .. }) => (group, vec![target]),
                Ok(MeasureAction::DelayGroup { group, targets }) => (Some(group), targets),
                Err(_) => return auth_response(refuse(400, "invalid_world_delay")),
            };
            match crate::system_update_install::world_measure_targets(group.as_deref(), &targets, allowed) {
                Ok(receipt) => Ok(receipt),
                Err(error) => return match error.kind() {
                    io::ErrorKind::InvalidInput => auth_response(refuse(400, "invalid_world_delay")),
                    io::ErrorKind::PermissionDenied => auth_response(refuse(403, "world_operation_refused")),
                    io::ErrorKind::WouldBlock => auth_response(refuse(429, "world_delay_busy")),
                    _ => auth_response(refuse(503, "world_delay_unavailable")),
                },
            }
        }
        Some("refresh") => crate::system_update_install::world_refresh(
            value["profile"].as_str().unwrap_or_default(),
            None,
            allowed,
        ),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid World action",
        )),
    };
    match result {
        Ok(receipt) => json_response(
            200,
            "OK",
            serde_json::json!({"schemaVersion":1,"task":null,"receipt":receipt}),
        ),
        Err(error) => native(Err(error)),
    }
}
#[cfg(not(target_os = "linux"))]
fn action(_: &Request, _: &Arc<dyn AuthenticationService>) -> Response {
    auth_response(refuse(503, "live_source_required"))
}

fn decode(text: &str) -> Option<String> {
    let mut output = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        output.push(match byte {
            b'+' => b' ',
            b'%' => {
                let high = (bytes.next()? as char).to_digit(16)?;
                let low = (bytes.next()? as char).to_digit(16)?;
                (high * 16 + low) as u8
            }
            value => value,
        });
    }
    String::from_utf8(output).ok()
}

fn revision_value(revision: &str) -> Option<u64> {
    let value = revision.parse::<u64>().ok()?;
    (value != 0 && value.to_string() == revision).then_some(value)
}
fn intent(bytes: &[u8]) -> Option<Work> {
    if bytes.len() > 16384 || bytes.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    let work = match serde_json::from_slice::<Intent>(bytes).ok()? {
        Intent::Apply {
            source,
            revision,
            failure,
            exit_ordinal,
            ..
        } => {
            if !matches!(failure.as_str(),"block" | "direct")
                || exit_ordinal.is_some_and(|ordinal| !(1..=10_000).contains(&ordinal))
            {
                return None;
            }
            Work::Apply {
                source,
                revision: revision_value(&revision)?,
                failure,
                exit_ordinal,
            }
        }
        Intent::Runtime {
            generation,
            mode,
            group,
        } => {
            if !runtime_id(&generation)
                || !matches!(mode.as_str(), "rule" | "global" | "direct")
                || group.as_ref().is_some_and(|g| {
                    !runtime_target(&g.id, true) || !runtime_target(&g.target, false)
                })
            {
                return None;
            }
            Work::Runtime {
                generation,
                mode,
                group,
            }
        }
        Intent::Enable {} => Work::Enable,
        Intent::Disable {} => Work::Disable,
        Intent::Refresh { source, url, revision } => {
            if url.is_some() {
                return None;
            }
            Work::Refresh {
                source,
                expected: match revision {
                    Some(value) => Some(revision_value(&value)?),
                    None => None,
                },
            }
        }
        Intent::SaveSubscription { source, revision, url } => {
            if url.is_empty() || url.len() > 8192 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return None;
            }
            Work::SaveSubscription {
                source,
                expected: match revision {
                    Some(value) => Some(revision_value(&value)?),
                    None => None,
                },
                url,
            }
        }
        Intent::RefreshResources { source, revision } => Work::RefreshResources {
            source,
            revision: revision_value(&revision)?,
        },
        Intent::Select {
            source,
            ordinal,
            revision,
        } => {
            let value = revision.parse::<u64>().ok()?;
            if value.to_string() != revision || !(1..=10_000).contains(&ordinal) {
                return None;
            }
            Work::Select {
                source,
                ordinal,
                revision: value,
            }
        }
    };
    (matches!(work, Work::Enable | Work::Disable | Work::Runtime { .. })
        || source_id(work.identity().1))
    .then_some(work)
}
fn runtime_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn runtime_target(value: &str, group: bool) -> bool {
    if !group && matches!(value, "DIRECT" | "REJECT") {
        return true;
    }
    let prefix = value.as_bytes().first();
    (prefix == Some(&b'G') || !group && prefix == Some(&b'N'))
        && value.get(1..).is_some_and(runtime_id)
}

fn admitted(action: &'static str, source: &str, state: State) -> Result<Task, Response> {
    let mut latest = LATEST
        .lock()
        .map_err(|_| auth_response(refuse(503, "world_task_unavailable")))?;
    if latest
        .as_ref()
        .is_some_and(|t| matches!(t.state, State::Receiving | State::Accepted | State::Running))
    {
        return Err(auth_response(refuse(409, "world_task_busy")));
    }
    let mut nonce = [0u8; 16];
    SystemSecureRandom
        .fill(&mut nonce)
        .map_err(|_| auth_response(refuse(503, "world_task_unavailable")))?;
    use sha2::{Digest, Sha256};
    let task = Task {
        id: format!("{:x}", Sha256::digest(nonce)),
        action,
        source: source.to_owned(),
        state,
        error: None,
        receipt: None,
    };
    *latest = Some(task.clone());
    Ok(task)
}
fn finish(id: &str, result: Result<serde_json::Value, &'static str>) {
    if let Ok(mut latest) = LATEST.lock()
        && let Some(task) = latest.as_mut().filter(|task| task.id == id)
    {
        match result {
            Ok(receipt) => {
                task.state = State::Succeeded;
                task.receipt = Some(receipt);
            }
            Err(code) => {
                task.state = State::Failed;
                task.error = Some(code);
            }
        }
        if let Ok(mut events) = EVENTS.lock() {
            let refresh = task.receipt.as_ref().and_then(|receipt| receipt.get("refresh"));
            let partial = refresh.is_some_and(|r| r["sourceError"].is_string()
                || r["providersFailed"].as_array().is_some_and(|failed| !failed.is_empty()));
            let refresh_state = if refresh.is_some_and(|r| r["refreshError"].is_string()) {
                "节点更新未应用"
            } else if partial { "部分来源更新失败" } else { "succeeded" };
            events.push_front(format!(
                "{} · {}",
                task.action,
                task.error.unwrap_or(refresh_state)
            ));
            events.truncate(60);
        }
    }
}
fn start(
    task: Task,
    work: Work,
    request: &Request,
    authentication: &Arc<dyn AuthenticationService>,
) -> (Response, Option<mpsc::Sender<()>>) {
    let (deliver, wait) = mpsc::channel();
    let auth = Arc::clone(authentication);
    let mut request = request.clone();
    request.body.clear();
    let id = task.id.clone();
    let worker = std::thread::Builder::new()
        .name("world-operation".into())
        .spawn(move || {
            if wait.recv_timeout(Duration::from_secs(5)).is_err() {
                finish(&id, Err("submission_not_delivered"));
                return;
            }
            let allowed = || {
                auth.authorize(auth_request(&request), Capability::NetworkWrite)
                    .is_ok()
            };
            if !allowed() {
                finish(&id, Err("authorization_expired"));
                return;
            }
            if let Ok(mut latest) = LATEST.lock()
                && let Some(task) = latest.as_mut().filter(|task| task.id == id)
            {
                task.state = State::Running;
            }
            finish(&id, execute(work, allowed));
        });
    if worker.is_err() {
        finish(&task.id, Err("worker_unavailable"));
        return (auth_response(refuse(503, "world_task_unavailable")), None);
    }
    (
        json_response(202, "Accepted", json!({"schemaVersion":1,"task":task})),
        Some(deliver),
    )
}
#[cfg(target_os = "linux")]
fn execute(work: Work, allowed: impl Fn() -> bool) -> Result<serde_json::Value, &'static str> {
    use crate::system_update_install::{
        world_apply, world_disable, world_import, world_refresh_subscription,
        world_save_subscription, world_select,
    };
    if !allowed() {
        return Err("authorization_expired");
    }
    match work {
        Work::Runtime {
            generation,
            mode,
            group,
        } => {
            use crate::system_update_install::{WorldRuntimeChange, world_runtime_change};
            return world_runtime_change(
                WorldRuntimeChange {
                    generation,
                    mode,
                    group: group.map(|g| (g.id, g.target)),
                },
                allowed,
            )
            .map_err(|error| {
                if let Some(code) = crate::system_update_install::world_transition_error(&error) {
                    return code;
                }
                if let Some(code) = crate::system_update_install::world_rule_resources_error(&error)
                {
                    code
                } else {
                    match error.kind() {
                        io::ErrorKind::AlreadyExists => "world_runtime_changed",
                        io::ErrorKind::InvalidData => "world_route_rejected",
                        _ => "world_operation_refused",
                    }
                }
            });
        }
        Work::Refresh { source, expected } => {
            return world_refresh_subscription(&source, expected, allowed).map_err(subscription_error);
        }
        Work::SaveSubscription { source, url, expected } => {
            return world_save_subscription(&source, &url, expected, allowed).map_err(subscription_error);
        }
        Work::RefreshResources { source, revision } => {
            return crate::system_update_install::world_refresh_resources(
                &source, revision, allowed,
            )
            .map_err(|error| {
                if let Some(code) = crate::system_update_install::world_download_error(&error) {
                    return code;
                }
                match error.kind() {
                    io::ErrorKind::AlreadyExists => "world_source_changed",
                    io::ErrorKind::Unsupported => "world_provider_unsupported",
                    io::ErrorKind::InvalidData => "world_invalid_yaml",
                    _ => "world_operation_refused",
                }
            });
        }
        Work::Select {
            source,
            ordinal,
            revision,
        } => world_select(&source, ordinal, revision),
        Work::Import {
            source,
            bytes,
            expected,
            refresh,
        } => {
            return world_import(&source, &bytes, expected, refresh, allowed).map_err(|error| {
                if let Some(code) = crate::system_update_install::world_transition_error(&error) {
                    return code;
                }
                if let Some(code) = crate::system_update_install::world_download_error(&error) {
                    return code;
                }
                if error.kind() == io::ErrorKind::AlreadyExists {
                    "world_source_changed"
                } else if error.kind() == io::ErrorKind::Unsupported {
                    "world_provider_unsupported"
                } else if error.kind() == io::ErrorKind::ConnectionAborted {
                    "world_provider_unavailable"
                } else if error.kind() == io::ErrorKind::InvalidData {
                    "world_invalid_yaml"
                } else if error.kind() == io::ErrorKind::NotFound {
                    "world_empty_nodes"
                } else {
                    "world_operation_refused"
                }
            });
        }
        Work::Apply {
            source,
            revision,
            failure,
            exit_ordinal,
        } => {
            return world_apply(&source, revision, &failure, exit_ordinal, allowed).map_err(
                |error| {
                    if let Some(code) = crate::system_update_install::world_transition_error(&error) {
                        code
                    } else if let Some(code) =
                        crate::system_update_install::world_rule_resources_error(&error)
                    {
                        code
                    } else {
                        match error.kind() {
                            std::io::ErrorKind::AlreadyExists => "world_source_changed",
                            std::io::ErrorKind::InvalidInput => "world_selection_changed",
                            std::io::ErrorKind::InvalidData => "world_route_rejected",
                            std::io::ErrorKind::ConnectionAborted => "world_route_not_started",
                            _ => "world_operation_refused",
                        }
                    }
                },
            );
        }
        Work::Enable => {
            return crate::system_update_install::world_enable(allowed).map_err(|error| {
                if let Some(code) = crate::system_update_install::world_transition_error(&error) {
                    return code;
                }
                if let Some(code) = crate::system_update_install::world_rule_resources_error(&error)
                {
                    code
                } else {
                    match error.kind() {
                        io::ErrorKind::NotFound => "world_route_unconfigured",
                        io::ErrorKind::ConnectionAborted => "world_route_not_started",
                        _ => "world_operation_refused",
                    }
                }
            });
        }
        Work::Disable => world_disable(allowed),
    }
    .map_err(|_| "world_operation_refused")
}
#[cfg(target_os = "linux")]
fn subscription_error(error: io::Error) -> &'static str {
    crate::system_update_install::world_transition_error(&error)
        .or_else(|| crate::system_update_install::world_download_error(&error)).unwrap_or_else(|| match error.kind() {
        io::ErrorKind::AlreadyExists => "world_source_changed",
        io::ErrorKind::Unsupported | io::ErrorKind::NotFound => "world_subscription_required",
        io::ErrorKind::ConnectionAborted => "world_provider_unavailable",
        io::ErrorKind::InvalidData => "world_invalid_yaml",
        io::ErrorKind::InvalidInput => "world_subscription_size_invalid",
        _ => "world_operation_refused",
    })
}

#[cfg(not(target_os = "linux"))]
fn execute(work: Work, _: impl Fn() -> bool) -> Result<serde_json::Value, &'static str> {
    match work {
        Work::Select {
            ordinal, revision, ..
        } => {
            let _ = (ordinal, revision);
        }
        Work::Refresh { expected, .. } => {
            let _ = expected;
        }
        Work::SaveSubscription { expected, url, .. } => {
            let _ = (expected, url);
        }
        Work::RefreshResources { revision, .. } => {
            let _ = revision;
        }
        Work::Import {
            bytes, expected, ..
        } => {
            let _ = (bytes, expected);
        }
        Work::Apply {
            revision,
            failure,
            exit_ordinal,
            ..
        } => {
            let _ = (revision, failure, exit_ordinal);
        }
        Work::Runtime {
            generation,
            mode,
            group,
        } => {
            let _ = (generation, mode, group);
        }
        Work::Enable | Work::Disable => {}
    }
    Err("live_source_required")
}
pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
) -> (Response, Option<mpsc::Sender<()>>) {
    let fail = |status, code| (auth_response(refuse(status, code)), None);
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    let (path, params) = request
        .path
        .split_once('?')
        .map_or((request.path.as_str(), None), |(p, q)| (p, Some(q)));
    let valid_method = match path {
        CONFIG | DELAY => request.method == "POST",
        DASHBOARD => request.method == "GET",
        ACTION => request.method == "POST",
        TASK => matches!(request.method.as_str(), "GET" | "POST"),
        _ => request.method == "GET",
    };
    if !valid_method {
        return fail(405, "method_not_allowed");
    }
    let read = request.method == "GET";
    if let Err(response) = authentication.authorize(
        auth_request(request),
        if read {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        },
    ) {
        return (auth_response(response), None);
    }
    if (read || path == CONFIG) && !request.body.is_empty() {
        return fail(400, "unexpected_request_body");
    }
    if !matches!(path, NODES | CONFIG | GROUPS) && params.is_some() {
        return fail(400, "unexpected_query");
    }
    let page = if path == NODES {
        let Some(page) = query(params) else {
            return fail(400, "invalid_world_node_query");
        };
        Some(page)
    } else {
        None
    };
    if !live(source) {
        return fail(503, "live_source_required");
    }
    if path == DELAY {
        if !request.content_type.as_deref().is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return fail(415, "json_required");
        }
        return (delay(request, authentication), None);
    }
    if path == GROUPS {
        let Some(page) = runtime_query(params) else {
            return fail(400, "invalid_world_runtime_query");
        };
        return (runtime_groups(page), None);
    }
    if path == CONNECTIONS {
        return (runtime_connections(), None);
    }
    if path == DASHBOARD {
        return (dashboard(), None);
    }
    if path == ACTION {
        if !request.content_type.as_deref().is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
        }) {
            return fail(415, "json_required");
        }
        return (action(request, authentication), None);
    }
    if path == CONFIG {
        let Some(id) = params
            .and_then(|params| params.strip_prefix("source="))
            .filter(|id| source_id(id))
        else {
            return fail(400, "invalid_world_source");
        };
        return (source_text(id), None);
    }
    if path == LOGS {
        return (logs(), None);
    }
    if path == SOURCES {
        return (sources(), None);
    }
    if path == STATUS {
        return (status(), None);
    }
    if let Some((source, offset, limit, name, group)) = page {
        return (nodes(&source, offset, limit, &name, &group), None);
    }
    if read {
        let Ok(latest) = LATEST.lock() else {
            return fail(503, "world_task_unavailable");
        };
        return (
            json_response(200, "OK", json!({"schemaVersion":1,"task":latest.as_ref()})),
            None,
        );
    }
    if !request.content_type.as_deref().is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return fail(415, "json_required");
    }
    let Some(work) = intent(&request.body) else {
        return fail(400, "invalid_world_action");
    };
    let (action, source) = work.identity();
    let task = match admitted(action, source, State::Accepted) {
        Ok(task) => task,
        Err(response) => return (response, None),
    };
    start(task, work, request, authentication)
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelayRequest {
    generation: String,
    target: String,
}
#[cfg(any(test, target_os = "linux"))]
fn delay_intent(body: &[u8]) -> Option<DelayRequest> {
    if body.len() > 1024 {
        return None;
    }
    let value: DelayRequest = serde_json::from_slice(body).ok()?;
    (runtime_id(&value.generation) && runtime_target(&value.target, false)).then_some(value)
}
#[cfg(target_os = "linux")]
fn delay(request: &Request, authentication: &Arc<dyn AuthenticationService>) -> Response {
    let Some(value) = delay_intent(&request.body) else {
        return auth_response(refuse(400, "invalid_world_delay"));
    };
    let allowed = || {
        authentication
            .authorize(auth_request(request), Capability::NetworkWrite)
            .is_ok()
    };
    match crate::system_update_install::world_runtime_delay(
        &value.generation,
        &value.target,
        allowed,
    ) {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(429, "world_delay_busy"))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            auth_response(refuse(409, "world_selection_changed"))
        }
        Err(_) => auth_response(refuse(503, "world_delay_unavailable")),
    }
}
#[cfg(not(target_os = "linux"))]
fn delay(_: &Request, _: &Arc<dyn AuthenticationService>) -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn sources() -> Response {
    native(crate::system_update_install::world_sources())
}
#[cfg(target_os = "linux")]
fn source_text(id: &str) -> Response {
    native(crate::system_update_install::world_source_text(id))
}
#[cfg(not(target_os = "linux"))]
fn source_text(_: &str) -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn logs() -> Response {
    let events = EVENTS
        .lock()
        .map(|events| events.clone())
        .unwrap_or_default();
    log_response(crate::system_update_install::world_logs(), events)
}

#[cfg(any(target_os = "linux", test))]
fn log_response(
    result: io::Result<serde_json::Value>,
    events: std::collections::VecDeque<String>,
) -> Response {
    let mut value = match result {
        Ok(value) => value,
        Err(_) if events.is_empty() => return auth_response(refuse(503, "world_logs_unavailable")),
        Err(_) => serde_json::json!({
            "schemaVersion": 1,
            "world": ["系统运行日志暂时无法读取，此处仅显示管理操作记录"],
            "core": [],
            "kernel": null,
        }),
    };
    if let Some(lines) = value["world"].as_array_mut() {
        let history = events.into_iter().map(serde_json::Value::String);
        *lines = lines.drain(..).chain(history).take(120).collect();
    }
    json_response(200, "OK", value)
}
#[cfg(not(target_os = "linux"))]
fn logs() -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn status() -> Response {
    native(crate::system_update_install::world_status())
}
#[cfg(not(target_os = "linux"))]
fn status() -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(not(target_os = "linux"))]
fn sources() -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn nodes(source: &str, offset: usize, limit: usize, name: &str, group: &str) -> Response {
    native(crate::system_update_install::world_nodes(
        source, offset, limit, name, group,
    ))
}
#[cfg(not(target_os = "linux"))]
fn nodes(_: &str, _: usize, _: usize, _: &str, _: &str) -> Response {
    auth_response(refuse(503, "live_source_required"))
}
#[cfg(target_os = "linux")]
fn native(result: io::Result<serde_json::Value>) -> Response {
    match result {
        Ok(value) => json_response(200, "OK", value),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            auth_response(refuse(409, "world_busy"))
        }
        Err(error) => {
            let code = crate::system_update_install::world_transition_error(&error).unwrap_or("world_unavailable");
            if let Some(message) = global_outbound_message(code) {
                return json_response(409, "Conflict", json!({"error":code,"message":message}));
            }
            auth_response(refuse(503, code))
        }
    }
}

#[cfg(target_os = "linux")]
fn global_outbound_message(code: &str) -> Option<&'static str> {
    match code {
        "world_global_outbound_required" => Some("当前配置没有选定可用的全局代理出口。"),
        "world_global_outbound_ambiguous" => Some("当前配置有多条落地线路，请先明确选择全局代理出口。"),
        "world_global_outbound_unusable" => Some("当前选定的全局出口无法提供代理连接。"),
        _ => None,
    }
}

pub(super) fn validate(
    request: &Request,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
    reader: &mut impl Read,
) -> Response {
    let fail = |status, error| auth_response(refuse(status, error));
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    if request.method != "POST" {
        return fail(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(auth_request(request), Capability::NetworkWrite)
    {
        return auth_response(response);
    }
    if request.path != VALIDATE {
        return fail(400, "unexpected_query");
    }
    if !request.content_type.as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("application/octet-stream"))
    {
        return fail(415, "binary_subscription_required");
    }
    let Some(length) = length.filter(|size| *size <= 8 * 1024 * 1024) else {
        return fail(413, "world_subscription_size_invalid");
    };
    if !live(source) {
        return fail(503, "live_source_required");
    }
    let mut bytes = Vec::new();
    if reader.take(length).read_to_end(&mut bytes).is_err() || bytes.len() as u64 != length {
        return fail(400, "world_upload_incomplete");
    }
    if let Err(response) = authentication.authorize(auth_request(request), Capability::NetworkWrite)
    {
        return auth_response(response);
    }
    #[cfg(target_os = "linux")]
    return native(crate::system_update_install::world_validate_yaml(&bytes));
    #[cfg(not(target_os = "linux"))]
    fail(503, "live_source_required")
}

pub(super) fn upload(
    request: &Request,
    length: Option<u64>,
    source: RuntimeSource,
    authentication: &Arc<dyn AuthenticationService>,
    reader: &mut impl Read,
) -> (Response, Option<mpsc::Sender<()>>) {
    let fail = |status, code| (auth_response(refuse(status, code)), None);
    if !authentication.enabled() {
        return fail(503, "authentication_required");
    }
    if request.method != "POST" {
        return fail(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(auth_request(request), Capability::NetworkWrite)
    {
        return (auth_response(response), None);
    }
    if !request
        .content_type
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("application/octet-stream"))
    {
        return fail(415, "binary_subscription_required");
    }
    let Some((_, params)) = request.path.split_once('?') else {
        return fail(400, "world_source_required");
    };
    let Some((id, expected, refresh)) = source_upload_query(params) else {
        return fail(400, "invalid_world_source");
    };
    let Some(length) = length.filter(|n| *n > 0 && *n <= 8 * 1024 * 1024) else {
        return fail(413, "world_subscription_size_invalid");
    };
    if !live(source) {
        return fail(503, "live_source_required");
    }
    let task = match admitted("import", id, State::Receiving) {
        Ok(task) => task,
        Err(response) => return (response, None),
    };
    let mut bytes = Vec::new();
    if reader.take(length).read_to_end(&mut bytes).is_err() || bytes.len() as u64 != length {
        finish(&task.id, Err("upload_incomplete"));
        return fail(400, "world_upload_incomplete");
    }
    if let Err(response) = authentication.authorize(auth_request(request), Capability::NetworkWrite)
    {
        finish(&task.id, Err("authorization_expired"));
        return (auth_response(response), None);
    }
    let mut task = task;
    task.state = State::Accepted;
    if let Ok(mut latest) = LATEST.lock() {
        *latest = Some(task.clone());
    }
    start(
        task,
        Work::Import {
            source: id.to_owned(),
            bytes,
            expected,
            refresh,
        },
        request,
        authentication,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn accepts_native_policy_and_legacy_clients() {
        assert!(super::intent(br#"{"action":"apply","source":"home","revision":"1","failure":"block"}"#).is_some());
        assert!(super::intent(br#"{"action":"apply","source":"home","revision":"1","failure":"direct"}"#).is_some());
    }
    #[test]
    fn distinguishes_empty_world_logs_from_read_failure_and_retains_management_history() {
        let payload = |response: &Response| {
            serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()
        };
        let no_records = serde_json::json!({"schemaVersion":1,"world":[],"core":[],"kernel":null});
        let empty = log_response(Ok(no_records.clone()), Default::default());
        assert_eq!(empty.status, 200);
        assert_eq!(payload(&empty), no_records);

        let unreadable = || Err(io::Error::other("private reader diagnostic"));
        let error = log_response(unreadable(), Default::default());
        assert_eq!(error.status, 503);
        assert_eq!(payload(&error)["error"], "world_logs_unavailable");

        let partial = log_response(unreadable(), ["import · succeeded".to_owned()].into());
        assert_eq!(partial.status, 200);
        let partial = payload(&partial);
        assert_eq!(partial["world"][1], "import · succeeded");
        assert_eq!(partial["kernel"], serde_json::Value::Null);
        assert!(!partial.to_string().contains("private reader diagnostic"));
    }

    #[test]
    fn subscription_requests_require_canonical_revisions_and_explicit_url_updates() {
        let create = br#"{"action":"saveSubscription","source":"home","url":"https://example.invalid/?key=secret"}"#;
        assert!(matches!(super::intent(create), Some(super::Work::SaveSubscription { expected: None, .. })));
        let update = br#"{"action":"saveSubscription","source":"home","revision":"7","url":"https://example.invalid"}"#;
        assert!(matches!(super::intent(update), Some(super::Work::SaveSubscription { expected: Some(7), .. })));
        for invalid in [
            br#"{"action":"saveSubscription","source":"home","revision":7,"url":"https://example.invalid"}"#.as_slice(),
            br#"{"action":"saveSubscription","source":"home","revision":"07","url":"https://example.invalid"}"#,
            br#"{"action":"refresh","source":"home","url":"https://example.invalid","revision":"7"}"#,
        ] {
            assert!(super::intent(invalid).is_none());
        }
        let refresh = br#"{"action":"refresh","source":"home","revision":"7"}"#;
        assert!(matches!(super::intent(refresh), Some(super::Work::Refresh { expected: Some(7), .. })));
    }

    #[test]
    fn local_resource_refresh_requires_current_revision_and_never_accepts_an_arbitrary_url() {
        let valid = br#"{"action":"refreshResources","source":"local","revision":"12"}"#;
        assert!(matches!(
            super::intent(valid),
            Some(super::Work::RefreshResources { revision: 12, .. })
        ));
        for input in [
            r#"{"action":"refreshResources","source":"local","revision":"0"}"#,
            r#"{"action":"refreshResources","source":"local","revision":"01"}"#,
            r#"{"action":"refreshResources","source":"../other","revision":"12"}"#,
        ] {
            assert!(super::intent(input.as_bytes()).is_none());
        }
        for input in [
            r#"{"action":"refreshResources","source":"local","revision":"12","url":"https://example.invalid"}"#,
            r#"{"action":"refreshResources","source":"local","revision":"12","revision":"13"}"#,
        ] {
            assert!(serde_json::from_str::<super::Intent>(input).is_err());
        }
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn delay_intent_never_accepts_user_url_headers_or_duplicate_fields() {
        let good = serde_json::json!({"generation":"a".repeat(64),"target":format!("N{}", "b".repeat(64))});
        assert!(delay_intent(&serde_json::to_vec(&good).unwrap()).is_some());
        for key in ["url", "timeout", "headers"] {
            let mut bad = good.clone();
            bad[key] = "https://example.invalid".into();
            assert!(delay_intent(&serde_json::to_vec(&bad).unwrap()).is_none());
        }
        let duplicate = format!(
            "{{\"generation\":\"{}\",\"generation\":\"{}\",\"target\":\"DIRECT\"}}",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert!(delay_intent(duplicate.as_bytes()).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_delay_needs_session_network_write_origin_and_csrf_before_io() {
        let credential =
            PasswordCredential::create_admin(b"world-test", &SystemSecureRandom).unwrap();
        let (auth, cookie, csrf) = login(credential.clone());
        let mut write = request("POST", DELAY, b"{}");
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 401);
        write.cookie = Some(cookie);
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 403);
        write.csrf_token = Some(csrf);
        write.origin = Some("http://foreign.invalid".into());
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 403);
        write.origin = Some("http://router.test".into());
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 503);
        write.method = "GET".into();
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 405);
        write.method = "POST".into();
        let mut low = credential;
        low.capabilities.retain(|v| v != "network.write");
        let (low, cookie, csrf) = login(low);
        write.cookie = Some(cookie);
        write.csrf_token = Some(csrf);
        assert_eq!(route(&write, RuntimeSource::Mock, &low).0.status, 403);
    }

    #[test]
    fn world_runtime_intents_bind_generation_mode_and_known_target_shapes() {
        let generation = "a".repeat(64);
        let group = format!("G{}", "b".repeat(64));
        let target = format!("N{}", "c".repeat(64));
        let mut value = serde_json::json!({"action":"runtime","generation":generation,"mode":"rule","group":{"id":group,"target":target}});
        assert!(intent(&serde_json::to_vec(&value).unwrap()).is_some());
        for (key, invalid) in [("generation", "../bad"), ("mode", "automatic")] {
            let mut bad = value.clone();
            bad[key] = invalid.into();
            assert!(intent(&serde_json::to_vec(&bad).unwrap()).is_none());
        }
        value["group"]["target"] = "http://controller.invalid".into();
        assert!(intent(&serde_json::to_vec(&value).unwrap()).is_none());
        assert!(runtime_query(None).unwrap().is_none());
        assert!(runtime_query(Some(&format!("group={group}&offset=10129&limit=1"))).is_some());
        for query in [
            format!("group={group}&group={group}"),
            format!("group={group}&limit=201"),
            format!("group={group}&offset=10131"),
            format!("group={group}&path=/etc"),
            "group=DIRECT".into(),
        ] {
            assert!(runtime_query(Some(&query)).is_none());
        }
    }

    #[test]
    fn world_runtime_controls_require_session_capabilities_origin_and_csrf_before_io() {
        let credential =
            PasswordCredential::create_admin(b"world-test", &SystemSecureRandom).unwrap();
        let (auth, cookie, csrf) = login(credential.clone());
        let mut read = request("GET", GROUPS, b"");
        assert_eq!(route(&read, RuntimeSource::Mock, &auth).0.status, 401);
        read.cookie = Some(cookie.clone());
        assert_eq!(route(&read, RuntimeSource::Mock, &auth).0.status, 503);
        let body = serde_json::to_vec(
            &serde_json::json!({"action":"runtime","generation":"a".repeat(64),"mode":"direct"}),
        )
        .unwrap();
        let mut write = request("POST", TASK, &body);
        write.cookie = Some(cookie);
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 403);
        write.csrf_token = Some(csrf);
        write.origin = Some("http://foreign.invalid".into());
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 403);
        write.origin = Some("http://router.test".into());
        assert_eq!(route(&write, RuntimeSource::Mock, &auth).0.status, 503);
        let mut low = credential;
        low.capabilities.retain(|v| v != "network.write");
        let (low, cookie, csrf) = login(low);
        write.cookie = Some(cookie);
        write.csrf_token = Some(csrf);
        assert_eq!(route(&write, RuntimeSource::Mock, &low).0.status, 403);
    }

    #[test]
    fn editor_upload_query_requires_one_current_revision() {
        assert_eq!(source_upload_query("source=home"), Some(("home", None, false)));
        assert_eq!(
            source_upload_query("source=home&revision=12"),
            Some(("home", Some(12), false))
        );
        assert_eq!(source_upload_query("source=Elysium"), Some(("Elysium", None, false)));
        assert_eq!(source_upload_query("source=Elysium&refresh=1"), Some(("Elysium", None, true)));
        assert_eq!(
            source_upload_query("source=Elysium&revision=12&refresh=1"),
            Some(("Elysium", Some(12), true))
        );
        for query in [
            "source=home&refresh=1",
            "source=Elysium&refresh=1&refresh=1",
            "source=Elysium&revision=01&refresh=1",
            "source=Elysium&refresh=2",
            "source=home&revision=0",
            "source=home&revision=01",
            "source=home&revision=12&revision=13",
            "source=home&file=/etc/passwd",
        ] {
            assert!(source_upload_query(query).is_none());
        }
    }
    use crate::auth::{LocalAuthenticationService, PasswordCredential, SystemAuthClock};
    fn request(method: &str, path: &str, body: &[u8]) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            content_type: Some("application/json".into()),
            host: Some("router.test".into()),
            origin: Some("http://router.test".into()),
            cookie: None,
            csrf_token: None,
            body: body.into(),
            #[cfg(target_os = "linux")]
            range: None,
            #[cfg(target_os = "linux")]
            if_range: None,
        }
    }
    fn login(credential: PasswordCredential) -> (Arc<dyn AuthenticationService>, String, String) {
        let auth: Arc<dyn AuthenticationService> = Arc::new(LocalAuthenticationService::new(
            credential,
            SystemAuthClock,
            SystemSecureRandom,
            false,
        ));
        let response = auth.handle(auth_request(&request(
            "POST",
            "/api/v1/auth/login",
            br#"{"username":"Elysium","password":"world-test"}"#,
        )));
        assert_eq!(response.status, 200);
        let cookie = response.headers[0].1.split(';').next().unwrap().to_owned();
        let csrf = response.body["csrfToken"].as_str().unwrap().to_owned();
        (auth, cookie, csrf)
    }
    struct NeverRead;
    impl Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unauthorized or oversized import consumed the body")
        }
    }

    #[test]
    fn world_sources_and_imports_require_login_capability_origin_and_csrf_before_io() {
        let credential =
            PasswordCredential::create_admin(b"world-test", &SystemSecureRandom).unwrap();
        let (auth, cookie, csrf) = login(credential.clone());
        let mut config = request("POST", &format!("{CONFIG}?source=home"), b"");
        assert_eq!(route(&config, RuntimeSource::Mock, &auth).0.status, 401);
        config.cookie = Some(cookie.clone());
        assert_eq!(route(&config, RuntimeSource::Mock, &auth).0.status, 403);
        config.csrf_token = Some(csrf.clone());
        assert_eq!(route(&config, RuntimeSource::Mock, &auth).0.status, 503);
        assert_eq!(
            route(&request("GET", LOGS, b""), RuntimeSource::Mock, &auth)
                .0
                .status,
            401
        );
        let source = request("GET", SOURCES, b"");
        assert_eq!(route(&source, RuntimeSource::Mock, &auth).0.status, 401);
        let mut action = request("POST", TASK, br#"{"action":"refresh","source":"home"}"#);
        assert_eq!(route(&action, RuntimeSource::Mock, &auth).0.status, 401);
        action.cookie = Some(cookie.clone());
        assert_eq!(route(&action, RuntimeSource::Mock, &auth).0.status, 403);
        action.csrf_token = Some(csrf.clone());
        action.origin = Some("http://foreign.invalid".into());
        assert_eq!(route(&action, RuntimeSource::Mock, &auth).0.status, 403);
        action.origin = Some("http://router.test".into());
        assert_eq!(route(&action, RuntimeSource::Mock, &auth).0.status, 503);
        let mut low = credential;
        low.capabilities.retain(|v| v != "network.write");
        let (legacy, cookie, csrf) = login(low);
        action.cookie = Some(cookie);
        action.csrf_token = Some(csrf);
        assert_eq!(route(&action, RuntimeSource::Mock, &legacy).0.status, 403);
        let mut upload_request = request("POST", &format!("{IMPORT}?source=home"), b"");
        upload_request.content_type = Some("application/octet-stream".into());
        assert_eq!(
            upload(
                &upload_request,
                Some(8 * 1024 * 1024),
                RuntimeSource::Mock,
                &auth,
                &mut NeverRead
            )
            .0
            .status,
            401
        );
        let logged = auth.handle(auth_request(&request(
            "POST",
            "/api/v1/auth/login",
            br#"{"username":"Elysium","password":"world-test"}"#,
        )));
        upload_request.cookie = Some(logged.headers[0].1.split(';').next().unwrap().to_owned());
        assert_eq!(
            upload(
                &upload_request,
                Some(8 * 1024 * 1024),
                RuntimeSource::Mock,
                &auth,
                &mut NeverRead
            )
            .0
            .status,
            403
        );
        upload_request.csrf_token = Some(logged.body["csrfToken"].as_str().unwrap().to_owned());
        assert_eq!(
            upload(
                &upload_request,
                Some(8 * 1024 * 1024 + 1),
                RuntimeSource::Mock,
                &auth,
                &mut NeverRead
            )
            .0
            .status,
            413
        );
        assert_eq!(
            upload(
                &upload_request,
                Some(8 * 1024 * 1024),
                RuntimeSource::Mock,
                &auth,
                &mut NeverRead
            )
            .0
            .status,
            503
        );
    }

    #[test]
    fn no_delivery_and_revoked_session_never_start_a_native_operation() {
        let (auth, cookie, csrf) =
            login(PasswordCredential::create_admin(b"world-test", &SystemSecureRandom).unwrap());
        let mut request = request("POST", TASK, b"{}");
        request.cookie = Some(cookie);
        request.csrf_token = Some(csrf);
        let wait = |id: &str, code: &str| {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                {
                    let latest = LATEST.lock().unwrap();
                    if let Some(task) = latest
                        .as_ref()
                        .filter(|task| task.id == id && task.state == State::Failed)
                    {
                        assert_eq!(task.error, Some(code));
                        break;
                    }
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let task = admitted("select", "home", State::Accepted).unwrap();
        let id = task.id.clone();
        let (_, release) = start(
            task,
            Work::Select {
                source: "home".into(),
                ordinal: 1,
                revision: 1,
            },
            &request,
            &auth,
        );
        drop(release);
        wait(&id, "submission_not_delivered");
        let task = admitted("select", "home", State::Accepted).unwrap();
        let id = task.id.clone();
        let (_, release) = start(
            task,
            Work::Select {
                source: "home".into(),
                ordinal: 1,
                revision: 1,
            },
            &request,
            &auth,
        );
        let mut logout = request.clone();
        logout.path = "/api/v1/auth/logout".into();
        logout.body.clear();
        assert_eq!(auth.handle(auth_request(&logout)).status, 200);
        release.unwrap().send(()).unwrap();
        wait(&id, "authorization_expired");
    }
    #[test]
    fn node_queries_reject_duplicates_and_keep_unicode_search_bounded() {
        assert_eq!(
            query(Some("source=home&q=%E5%AE%B6%E5%BA%AD&limit=200")).unwrap(),
            ("home".into(), 0, 200, "家庭".into(), "".into())
        );
        for input in [
            "source=home&source=other",
            "source=home&limit=201",
            "source=home&offset=10001",
            "source=home&q=%0A",
            "source=home&token=secret",
            "source=home&q=%FF",
            "source=home&group=unknown",
            "source=home&group=&group=",
        ] {
            assert!(query(Some(input)).is_none());
        }
    }
    #[test]
    fn select_intent_requires_a_current_unambiguous_revision() {
        assert!(
            intent(br#"{"action":"select","source":"home","ordinal":2,"revision":"3"}"#).is_some()
        );
        for input in [
            br#"{"action":"select","source":"home","ordinal":0,"revision":"3"}"#.as_slice(),
            br#"{"action":"select","source":"home","ordinal":2,"revision":"03"}"#,
            br#"{"action":"select","source":"home","ordinal":2,"revision":"3","path":"/etc"}"#,
            br#"{"action":"select","source":"home","source":"other","ordinal":2,"revision":"3"}"#,
        ] {
            assert!(intent(input).is_none());
        }
    }
}
