use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use elysium_world::core::MihomoConfiguration;
use elysium_world::subscription::{
    Catalog, ImportError, MAX_INPUT_BYTES, NodeChoice, PersistentStore, SourceId, StorageError,
    UpdateError,
};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", test))]
mod core_lab;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProviderBundle {
    #[serde(default)]
    providers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pending: std::collections::BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Failure {
    status: &'static str,
    code: &'static str,
    detail: Option<ImportError>,
}

fn fail(code: &'static str, detail: Option<ImportError>) -> ExitCode {
    let _ = serde_json::to_writer(
        io::stderr(),
        &Failure {
            status: "rejected",
            code,
            detail,
        },
    );
    eprintln!();
    ExitCode::FAILURE
}

fn read_input(path: &OsString) -> Result<Vec<u8>, ExitCode> {
    read_bounded_input(path, MAX_INPUT_BYTES)
}
fn read_bounded_input(path: &OsString, limit: usize) -> Result<Vec<u8>, ExitCode> {
    let input: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin())
    } else {
        match File::open(path) {
            Ok(file) => Box::new(file),
            Err(_) => return Err(fail("inputUnavailable", None)),
        }
    };
    let mut bytes = Vec::new();
    if input
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(fail("inputUnavailable", None));
    }
    Ok(bytes)
}

fn output(value: &impl Serialize) -> ExitCode {
    if serde_json::to_writer(io::stdout(), value).is_err() {
        return ExitCode::FAILURE;
    }
    println!();
    ExitCode::SUCCESS
}

fn storage_error(error: StorageError) -> ExitCode {
    fail(
        match error {
            StorageError::Busy => "storageBusy",
            StorageError::UntrustedPath => "storageUntrusted",
            StorageError::InvalidState => "storedStateInvalid",
            StorageError::Io => "storageUnavailable",
        },
        None,
    )
}

fn absolute(path: &OsString) -> Result<PathBuf, ExitCode> {
    std::path::absolute(Path::new(path)).map_err(|_| fail("invalidPath", None))
}

fn choice<'a>(source: &'a SourceId, fields: &[OsString]) -> Result<NodeChoice<'a>, ExitCode> {
    let revision = fields[0]
        .to_str()
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| fail("invalidSourceRevision", None))?;
    let ordinal = fields[1]
        .to_str()
        .and_then(|s| s.parse().ok())
        .filter(|n| (1..=10_000).contains(n))
        .ok_or_else(|| fail("invalidNodeOrdinal", None))?;
    Ok(NodeChoice {
        source,
        revision,
        ordinal,
    })
}

fn crate_resource_bundle_limit() -> usize {
    elysium_world::rule_resources::MAX_RESOURCE_BYTES * 2 + 65536
}

fn state_command(arguments: &[OsString]) -> Result<ExitCode, ExitCode> {
    let directory = absolute(&arguments[1])?;
    let storage = PersistentStore::open(&directory).map_err(storage_error)?;
    let mut state = storage.load().map_err(storage_error)?;
    if arguments[0] == "sources" {
        let summaries: Vec<_> = state.iter().map(|(id,entry)| serde_json::json!({
            "source":id.as_str(),"revision":entry.revision.to_string(),"summary":entry.catalog.summary(),"providerStatuses":entry.provider_statuses(),"providerRefreshRequired":entry.requires_provider_refresh(),"ruleRefreshRequired":entry.requires_rule_refresh(),"runtimeMode":state.runtime.clone().unwrap_or_default().mode,
            "selectedOrdinal":entry.selected.and_then(|id|entry.catalog.nodes().iter().position(|node|node.id==id)).map(|index|index+1)
        })).collect();
        return Ok(output(&summaries));
    }
    let id = arguments[2]
        .to_str()
        .and_then(SourceId::new)
        .ok_or_else(|| fail("invalidSource", None))?;
    let revision = state.get(&id).map_or(0, |source| source.revision);
    if arguments[0] == "refresh-resources" {
        let expected = arguments[4]
            .to_str()
            .and_then(|value| value.parse::<u64>().ok());
        if expected != Some(revision) || revision == 0 {
            return Err(ExitCode::from(3));
        }
        let bytes = read_bounded_input(&arguments[3], crate_resource_bundle_limit())?;
        let resources: elysium_world::rule_resources::Snapshots =
            serde_json::from_slice(&bytes).map_err(|_| fail("invalidResourceBundle", None))?;
        let change = state
            .refresh_resources(&id, revision, &resources)
            .map_err(|_| fail("resourceRefreshRejected", None))?;
        if state
            .get(&id)
            .is_none_or(|source| source.requires_rule_refresh())
        {
            return Err(fail("ruleResourcesIncomplete", None));
        }
        storage.save(&state).map_err(storage_error)?;
        return Ok(output(
            &serde_json::json!({"status":"saved","revision":change.revision.to_string(),
            "ruleRefreshRequired":false,"ruleResourcesPending":false,"activeGenerationChanged":false}),
        ));
    }
    if matches!(
        arguments[0].to_str(),
        Some("import" | "import-providers" | "import-resources")
    ) {
        let resources_bundled = arguments[0] == "import-resources";
        let bundled = arguments[0] != "import";
        if let Some(expected) = arguments.get(if resources_bundled {
            6
        } else if bundled {
            5
        } else {
            4
        }) {
            let expected = expected
                .to_str()
                .and_then(|value| value.parse::<u64>().ok());
            if expected.is_none() || expected == Some(0) || expected != Some(revision) {
                return Err(ExitCode::from(3));
            }
        }
        let input = read_input(&arguments[3])?;
        let (providers, pending) = if bundled {
            let input = read_input(&arguments[4])?;
            if input.len() > MAX_INPUT_BYTES {
                return Err(fail("providerBundleTooLarge", None));
            }
            match serde_json::from_slice::<ProviderBundle>(&input) {
                Ok(bundle) => (bundle.providers, bundle.pending),
                Err(_) => (
                    serde_json::from_slice::<std::collections::BTreeMap<String, String>>(&input)
                        .map_err(|_| fail("invalidProviderBundle", None))?,
                    std::collections::BTreeMap::new(),
                ),
            }
        } else {
            (
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
            )
        };
        let resources = if resources_bundled {
            let bytes = read_bounded_input(&arguments[5], crate_resource_bundle_limit())?;
            if bytes.len() > crate_resource_bundle_limit() {
                return Err(fail("resourceBundleTooLarge", None));
            }
            serde_json::from_slice::<elysium_world::rule_resources::Snapshots>(&bytes)
                .map_err(|_| fail("invalidResourceBundle", None))?
        } else {
            Default::default()
        };
        let change = state
            .update_with_provider_statuses(
                &id,
                revision,
                &input,
                &providers,
                &pending,
                &resources,
            )
            .map_err(|error| match error {
                UpdateError::Import(detail) => fail("importRejected", Some(detail)),
                _ => fail("sourceUpdateRejected", None),
            })?;
        storage.save(&state).map_err(storage_error)?;
        let provider_statuses = state
            .get(&id)
            .map(|source| source.provider_statuses().clone())
            .unwrap_or_default();
        return Ok(output(
            &serde_json::json!({"status":"saved","revision":change.revision.to_string(),
            "added":change.added,"removed":change.removed,"renamed":change.renamed,
            "selectionRemoved":change.selection_removed,"providerStatuses":provider_statuses}),
        ));
    }
    if arguments[0] == "runtime-copy" || arguments[0] == "runtime-config" {
        let copy = arguments[0] == "runtime-copy";
        let mode_index = if copy { 4 } else { 3 };
        let mode = match arguments[mode_index].to_str() {
            Some("rule") => elysium_world::runtime::ProxyMode::Rule,
            Some("global") => elysium_world::runtime::ProxyMode::Global,
            Some("direct") => elysium_world::runtime::ProxyMode::Direct,
            _ => return Err(fail("invalidRuntimeMode", None)),
        };
        let mut settings = state.runtime.clone().unwrap_or_default();
        settings.mode = mode;
        if arguments.len() == 7 {
            let group = arguments[5]
                .to_str()
                .ok_or_else(|| fail("invalidRuntimeGroup", None))?;
            let target = arguments[6]
                .to_str()
                .ok_or_else(|| fail("invalidRuntimeTarget", None))?;
            if group.len() != 65 || target.len() > 65 {
                return Err(fail("invalidRuntimeChoice", None));
            }
            settings.choices.insert(group.into(), target.into());
        }
        let source = state.get(&id).ok_or_else(|| fail("sourceMissing", None))?;
        if mode == elysium_world::runtime::ProxyMode::Rule || arguments.len() == 7 {
            elysium_world::runtime::RuntimeGroups::build(&source.catalog, &settings)
                .map_err(|_| fail("runtimeGroupRejected", None))?;
        }
        state.runtime = Some(settings);
        if !copy {
            storage.save(&state).map_err(storage_error)?;
            return Ok(output(&serde_json::json!({"status":"runtimeConfigured"})));
        }
        let target = absolute(&arguments[3])?;
        if target == directory || target.join("state.json").exists() {
            return Err(fail("snapshotMustBeSeparate", None));
        }
        PersistentStore::open(&target)
            .map_err(storage_error)?
            .save(&state)
            .map_err(storage_error)?;
        return Ok(output(
            &serde_json::json!({"status":"sourceSnapshotSaved","revision":revision.to_string(),"runtimeApplied":false}),
        ));
    }
    let source = state.get(&id).ok_or_else(|| fail("sourceMissing", None))?;
    if matches!(
        arguments[0].to_str(),
        Some("runtime-groups" | "runtime-members")
    ) {
        let settings = state.runtime.clone().unwrap_or_default();
        let graph = elysium_world::runtime::RuntimeGroups::build(&source.catalog, &settings)
            .map_err(|_| fail("runtimeGroupsUnavailable", None))?;
        if arguments[0] == "runtime-groups" {
            return Ok(output(
                &serde_json::json!({"schemaVersion":1,"source":id.as_str(),"revision":revision.to_string(),"mode":settings.mode,"groups":graph.groups,"targets":graph.targets}),
            ));
        }
        let group = arguments[3]
            .to_str()
            .and_then(|id| graph.groups.iter().find(|g| g.id == id))
            .ok_or_else(|| fail("runtimeGroupMissing", None))?;
        let number = |index: usize| {
            arguments[index]
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
        };
        let offset = number(4)
            .filter(|n| *n <= 10_130)
            .ok_or_else(|| fail("invalidNodePage", None))?;
        let limit = number(5)
            .filter(|n| (1..=200).contains(n))
            .ok_or_else(|| fail("invalidNodePage", None))?;
        let members = group
            .members
            .iter()
            .skip(offset)
            .take(limit)
            .collect::<Vec<_>>();
        return Ok(output(
            &serde_json::json!({"schemaVersion":1,"group":group.id,"offset":offset,"total":group.total,"members":members}),
        ));
    }
    if arguments[0] == "source-text" {
        let mut stdout = io::stdout().lock();
        if writeln!(stdout, "{}", source.revision)
            .and_then(|()| stdout.write_all(source.original_input().as_bytes()))
            .is_err()
        {
            return Err(ExitCode::FAILURE);
        }
        return Ok(ExitCode::SUCCESS);
    }
    if arguments[0] == "pin-source" || arguments[0] == "pin-path" {
        let snapshot = if arguments[0] == "pin-source" {
            state.selected_source_snapshot(&id)
        } else {
            let exit = choice(&id, &arguments[4..6])?;
            let entry_id = arguments
                .get(6)
                .map(|value| {
                    value
                        .to_str()
                        .and_then(SourceId::new)
                        .ok_or_else(|| fail("invalidSource", None))
                })
                .transpose()?;
            let entry = entry_id
                .as_ref()
                .map(|source| choice(source, &arguments[7..9]))
                .transpose()?;
            state.route_snapshot(exit, entry)
        }
        .map_err(|error| {
            fail(
                match error {
                    UpdateError::RevisionConflict => "sourceRevisionConflict",
                    _ => "nodeSelectionRequired",
                },
                None,
            )
        })?;
        let target = absolute(&arguments[3])?;
        if target == directory {
            return Err(fail("snapshotMustBeSeparate", None));
        }
        let disk = PersistentStore::open(&target).map_err(storage_error)?;
        match std::fs::symlink_metadata(target.join("state.json")) {
            Ok(_) => return Err(fail("snapshotAlreadyPublished", None)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(fail("storageUnavailable", None)),
        }
        disk.save(&snapshot).map_err(storage_error)?;
        return Ok(output(
            &serde_json::json!({"status":"sourceSnapshotSaved","revision":source.revision.to_string(),"runtimeApplied":false}),
        ));
    }
    if arguments[0] == "nodes" {
        let offset = arguments[3]
            .to_str()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| *n <= 10_000)
            .ok_or_else(|| fail("invalidNodePage", None))?;
        let limit = arguments[4]
            .to_str()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (1..=200).contains(n))
            .ok_or_else(|| fail("invalidNodePage", None))?;
        let query = match arguments.get(5) {
            Some(value) => value
                .to_str()
                .ok_or_else(|| fail("invalidNodeQuery", None))?,
            None => "",
        };
        if query.len() > 128 || query.chars().any(char::is_control) {
            return Err(fail("invalidNodeQuery", None));
        }
        let query = query.to_lowercase();
        let group = arguments
            .get(6)
            .and_then(|value| value.to_str())
            .unwrap_or("");
        let filter = if group.is_empty() {
            None
        } else {
            Some(
                source
                    .catalog
                    .groups()
                    .iter()
                    .find(|item| item.id == group)
                    .ok_or_else(|| fail("groupMissing", None))?,
            )
        };
        let mut total = 0usize;
        let mut nodes = Vec::new();
        for (index, node) in source.catalog.nodes().iter().enumerate() {
            if filter.is_some_and(|group| !group.nodes.contains(&node.id)) {
                continue;
            }
            if !query.is_empty() && !node.name.to_lowercase().contains(&query) {
                continue;
            }
            if total >= offset && nodes.len() < limit {
                let name: String = node.name.chars().take(128).collect();
                let truncated = name.len() != node.name.len();
                nodes.push(serde_json::json!({"id":node.id.as_hex(),"ordinal":index+1,"name":name,"nameTruncated":truncated,"protocol":node.protocol,"selected":source.selected==Some(node.id),"runtimeValidationRequired":true,"requiresEntry":source.catalog.node_configuration(node).is_some_and(|config| config.get("dialer-proxy").is_some())}));
            }
            total += 1;
        }
        return Ok(output(
            &serde_json::json!({"schemaVersion":1,"source":id.as_str(),"revision":source.revision.to_string(),"offset":offset,"total":total,"nodes":nodes,"groups":source.catalog.groups()}),
        ));
    }
    if arguments[0] == "select" {
        if let Some(expected) = arguments.get(4) {
            let expected = expected
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| fail("invalidSourceRevision", None))?;
            if expected != revision {
                return Err(fail("sourceRevisionConflict", None));
            }
        }
        let index = arguments[3]
            .to_str()
            .and_then(|text| text.parse::<usize>().ok())
            .and_then(|index| index.checked_sub(1))
            .ok_or_else(|| fail("invalidNodeOrdinal", None))?;
        let node = source
            .catalog
            .nodes()
            .get(index)
            .ok_or_else(|| fail("nodeMissing", None))?
            .id;
        let revision = state
            .select(&id, revision, node)
            .map_err(|_| fail("selectionRejected", None))?;
        storage.save(&state).map_err(storage_error)?;
        return Ok(output(
            &serde_json::json!({"status":"selected","revision":revision.to_string()}),
        ));
    }
    let selected = source
        .selected
        .ok_or_else(|| fail("nodeSelectionRequired", None))?;
    let transparent = arguments[0] == "verify-transparent";
    let config = if transparent {
        let resolvers = arguments[5]
            .to_str()
            .ok_or_else(|| fail("invalidResolvers", None))?
            .split(',')
            .map(str::parse::<std::net::IpAddr>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| fail("invalidResolvers", None))?;
        MihomoConfiguration::for_runtime_route(&state, &id, &resolvers)
    } else {
        let port = arguments[5]
            .to_str()
            .and_then(|text| text.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| fail("invalidProxyPort", None))?;
        MihomoConfiguration::for_node(&source.catalog, selected, ([127, 0, 0, 1], port).into())
    }
    .map_err(|_| fail("coreAdapterReviewRequired", None))?;
    let runtime = absolute(&arguments[4])?;
    let core = absolute(&arguments[3])?;
    config
        .check(&core, &runtime)
        .map_err(|_| fail("coreValidationRejected", None))?;
    let summarize = |item: &elysium_world::subscription::SourceState| {
        item.catalog.nodes().iter().find(|node| Some(node.id) == item.selected)
            .map(|node| serde_json::json!({"name":node.name.chars().take(128).collect::<String>(),"protocol":node.protocol,"id":node.id.as_hex()}))
    };
    let path = state.runtime_route(&id).ok().map(|(exit, entry)| {
        serde_json::json!({"exit":summarize(exit),"entry":entry.and_then(summarize)})
    });
    Ok(output(
        &serde_json::json!({"status":"coreValidated","coreVersion":elysium_world::core::MIHOMO_VERSION,
        "listener":if transparent {"transparent"} else {"loopback"},"transparentRoutingActive":false,"path":path}),
    ))
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match arguments.first().and_then(|argument| argument.to_str()) {
        #[cfg(target_os = "linux")]
        Some("core-lab") => core_lab::execute(&arguments[1..]),
        #[cfg(target_os = "linux")]
        Some("guard-network") if arguments.len() == 2 => {
            native_command(&arguments).unwrap_or_else(|code| code)
        }
        #[cfg(target_os = "linux")]
        Some("observe-network") if arguments.len() == 2 => {
            let pid = arguments[1]
                .to_str()
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|pid| *pid > 1);
            let active =
                pid.is_some_and(|pid| elysium_world::supervisor::observe(pid).unwrap_or(false));
            output(&serde_json::json!({"active":active}))
        }
        #[cfg(target_os = "linux")]
        Some("run-transparent")
            if arguments.len() == 8
                || (arguments.len() == 9 && arguments[8] == "--preserve-policy-on-stop") =>
        {
            native_command(&arguments).unwrap_or_else(|code| code)
        }
        #[cfg(target_os = "linux")]
        Some("recover-network") if arguments.len() == 3 => {
            native_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("inspect") if arguments.len() == 2 => {
            let input = match read_input(&arguments[1]) {
                Ok(input) => input,
                Err(code) => return code,
            };
            match Catalog::parse(&input) {
                Ok(catalog) => output(&catalog.summary()),
                Err(error) => fail("importRejected", Some(error)),
            }
        }
        Some("sources") if arguments.len() == 2 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("runtime-copy") if matches!(arguments.len(), 5 | 7) => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("runtime-config") if arguments.len() == 4 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("runtime-groups") if arguments.len() == 3 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("runtime-members") if arguments.len() == 6 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("source-text") if arguments.len() == 3 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("refresh-resources") if arguments.len() == 5 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("geodata-snapshot") if arguments.len() == 4 => {
            let result = (|| {
                let input = read_input(&arguments[1])?;
                let document = elysium_world::subscription::Catalog::configuration_document(&input)
                    .map_err(|_| fail("geodataDocumentRejected", None))?;
                let kind = arguments[2]
                    .to_str()
                    .ok_or_else(|| fail("invalidGeodataKind", None))?;
                let bytes =
                    read_bounded_input(&arguments[3], elysium_world::geodata::MAX_DOWNLOAD_BYTES)?;
                let selected = elysium_world::geodata::project(&document, kind, &bytes)
                    .map_err(|_| fail("geodataSnapshotRejected", None))?;
                Ok(elysium_world::rule_resources::encode(&selected))
            })();
            match result {
                Ok(snapshot) => output(&serde_json::json!({"snapshot":snapshot})),
                Err(code) => code,
            }
        }
        Some("rule-plan") if arguments.len() == 2 => {
            match read_input(&arguments[1]).and_then(|input| {
                elysium_world::rule_resources::plan(&input)
                    .map_err(|_| fail("rulePlanRejected", None))
            }) {
                Ok(plan) => output(&plan),
                Err(code) => code,
            }
        }
        Some("import-resources") if matches!(arguments.len(), 6 | 7) => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("provider-plan") if arguments.len() == 2 => {
            match read_input(&arguments[1]).and_then(|input| {
                Catalog::provider_requests(&input)
                    .map_err(|detail| fail("providerPlanRejected", Some(detail)))
            }) {
                Ok(requests) => output(&requests),
                Err(code) => code,
            }
        }
        Some("import-providers") if matches!(arguments.len(), 5 | 6) => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("import") if arguments.len() == 5 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("import" | "select" | "pin-source") if arguments.len() == 4 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("pin-path") if matches!(arguments.len(), 6 | 9) => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("select") if arguments.len() == 5 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("nodes") if matches!(arguments.len(), 5..=7) => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("verify-core" | "verify-transparent") if arguments.len() == 6 => {
            state_command(&arguments).unwrap_or_else(|code| code)
        }
        Some("nft-plan") if arguments.len() == 4 => {
            let lan = arguments[1].to_str().unwrap_or("");
            let lease = arguments[2]
                .to_str()
                .and_then(|value| value.parse::<std::num::NonZeroU64>().ok());
            let failure = match arguments[3].to_str() {
                Some("direct") => elysium_world::OnProxyFailure::Direct,
                Some("block") => elysium_world::OnProxyFailure::Block,
                _ => return fail("invalidFailurePolicy", None),
            };
            let Some(plan) = lease.and_then(|lease| {
                elysium_world::transparent::TransparentPlan::new(lan, lease, failure)
            }) else {
                return fail("invalidNetworkPlan", None);
            };
            output(
                &serde_json::json!({"owner":plan.owner(),"active":plan.activate(),"afterCrash":plan.after_exit(false),
                "mark":elysium_world::transparent::MARK,"table":elysium_world::transparent::TABLE,
                "routeTable":elysium_world::transparent::ROUTE_TABLE,"rulePriority":elysium_world::transparent::RULE_PRIORITY,
                "ruleInterface":plan.rule_interface()}),
            )
        }
        _ => {
            #[cfg(target_os = "linux")]
            eprintln!("{}", core_lab::USAGE);
            eprintln!(
                "Usage: elysium-world inspect <file|->\n  import <state-directory> <source> <file|->\n  sources <state-directory>\n  select <state-directory> <source> <ordinal>\n  verify-core <state-directory> <source> <core-binary> <runtime-directory> <port>\n  verify-transparent <state-directory> <source> <core-binary> <runtime-directory> <DNS-IP[,DNS-IP]>\n  nft-plan <LAN-interface> <nonzero-lease> <direct|block>"
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn native_command(arguments: &[OsString]) -> Result<ExitCode, ExitCode> {
    if arguments[0] == "guard-network" {
        let directory = absolute(&arguments[1])?;
        let mut network = elysium_world::routing::NetworkSession::open(&directory)
            .map_err(|_| fail("networkOwnershipUnavailable", None))?;
        let mut random = [0u8; 8];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| fail("activationIdentityUnavailable", None))?;
        let lease = std::num::NonZeroU64::new(u64::from_ne_bytes(random))
            .ok_or_else(|| fail("activationIdentityUnavailable", None))?;
        network
            .guard_before_network(lease)
            .map_err(|_| fail("networkGuardRejected", None))?;
        return Ok(output(
            &serde_json::json!({"status":"guarded","lease":lease.to_string()}),
        ));
    }
    if arguments[0] == "recover-network" {
        let directory = absolute(&arguments[1])?;
        let explicit = match arguments[2].to_str() {
            Some("explicit") => true,
            Some("failure") => false,
            _ => return Err(fail("invalidRecoveryIntent", None)),
        };
        let mut network = elysium_world::routing::NetworkSession::open(&directory)
            .map_err(|_| fail("networkOwnershipUnavailable", None))?;
        network
            .recover(explicit)
            .map_err(|_| fail("networkRecoveryRejected", None))?;
        return Ok(output(
            &serde_json::json!({"status":"networkRecovered","explicitStop":explicit}),
        ));
    }
    let state = absolute(&arguments[1])?;
    let source = arguments[2]
        .to_str()
        .and_then(SourceId::new)
        .ok_or_else(|| fail("invalidSource", None))?;
    let core = absolute(&arguments[3])?;
    let runtime = absolute(&arguments[4])?;
    let network = absolute(&arguments[5])?;
    let failure = match arguments[6].to_str() {
        Some("direct") => elysium_world::OnProxyFailure::Direct,
        Some("block") => elysium_world::OnProxyFailure::Block,
        _ => return Err(fail("invalidFailurePolicy", None)),
    };
    let resolvers = arguments[7]
        .to_str()
        .ok_or_else(|| fail("invalidResolvers", None))?
        .split(',')
        .map(str::parse::<std::net::IpAddr>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| fail("invalidResolvers", None))?;
    let options = elysium_world::supervisor::Options {
        state: &state,
        source: &source,
        core: &core,
        runtime: &runtime,
        network: &network,
        failure,
        resolvers: &resolvers,
        retain_policy_on_stop: arguments.len() == 9,
    };
    let outcome = elysium_world::supervisor::run(options, |lease, pid| {
        eprintln!("elysium-world: runtime active");
        output(&serde_json::json!({"status":"active","lease":lease.to_string(),"corePid":pid}));
    })
    .map_err(|_| {
        eprintln!("elysium-world: runtime failed");
        fail("nativeRuntimeRejected", None)
    })?;
    let status = match outcome {
        elysium_world::supervisor::Outcome::Stopped => "stopped",
        elysium_world::supervisor::Outcome::CoreExited => "coreExited",
        elysium_world::supervisor::Outcome::PlatformChanged => "platformChanged",
    };
    eprintln!("elysium-world: runtime {status}");
    output(&serde_json::json!({"status":status}));
    Ok(if outcome == elysium_world::supervisor::Outcome::Stopped {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
