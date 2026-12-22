use std::collections::{BTreeMap, BTreeSet};

use super::{Catalog, ImportError, NodeId, ProviderState, ProviderStatus};

const MAX_SOURCES: usize = 64;
const MAX_TOTAL_INPUT_BYTES: usize = 32 * 1024 * 1024;

/// Internal source handle, independent of subscription URLs and their tokens.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourceId(String);

impl SourceId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn new(id: &str) -> Option<Self> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return None;
        }
        Some(Self(id.to_owned()))
    }
}

pub struct SourceState {
    pub revision: u64,
    pub catalog: Catalog,
    pub selected: Option<NodeId>,
    pub last_error: Option<ImportError>,
    pub(super) input: String,
    pub(super) providers: BTreeMap<String, String>,
    pub(super) provider_statuses: BTreeMap<String, ProviderStatus>,
    pub(crate) resources: crate::rule_resources::Snapshots,
    pub(super) legacy_providers: bool,
}

impl SourceState {
    pub fn requires_provider_refresh(&self) -> bool {
        self.legacy_providers
            || self
                .provider_statuses
                .values()
                .any(|status| matches!(status.status, ProviderState::Pending))
    }
    pub fn requires_rule_refresh(&self) -> bool {
        crate::rule_resources::snapshots_pending(self.catalog.document(), &self.resources)
    }
    pub fn original_input(&self) -> &str {
        &self.input
    }

    pub fn provider_statuses(&self) -> &BTreeMap<String, ProviderStatus> {
        &self.provider_statuses
    }

    fn pending_provider_errors(&self) -> BTreeMap<String, String> {
        self.provider_statuses
            .iter()
            .filter_map(|(name, status)| {
                matches!(status.status, ProviderState::Pending).then(|| {
                    (
                        name.clone(),
                        status
                            .error
                            .clone()
                            .unwrap_or_else(|| "provider_pending".into()),
                    )
                })
            })
            .collect()
    }
}

impl std::fmt::Debug for SourceState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceState")
            .field("revision", &self.revision)
            .field("catalog", &self.catalog)
            .field("selected", &self.selected)
            .field("last_error", &self.last_error)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportChange {
    pub revision: u64,
    pub added: usize,
    pub removed: usize,
    pub renamed: usize,
    pub selection_removed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateError {
    Import(ImportError),
    RevisionConflict,
    RevisionExhausted,
    StoreLimit,
    SourceMissing,
    NodeMissing,
}

/// In-memory candidates. A successful import still needs core and network review.
#[derive(Debug, Default)]
pub struct SubscriptionStore {
    pub(super) sources: BTreeMap<SourceId, SourceState>,
    pub runtime: Option<crate::runtime::RuntimeSettings>,
}

pub struct NodeChoice<'a> {
    pub source: &'a SourceId,
    pub revision: u64,
    pub ordinal: usize,
}

impl SubscriptionStore {
    /// Older runtimes require a one-source snapshot and cannot silently connect
    /// to the exit alone when booted with a two-hop selection.
    pub fn route_snapshot(
        &self,
        exit: NodeChoice<'_>,
        entry: Option<NodeChoice<'_>>,
    ) -> Result<Self, UpdateError> {
        let mut snapshot = Self::default();
        let exit_node = self.pin_choice(&mut snapshot, exit.source, &exit)?;
        if let Some(entry) = entry {
            let entry_node =
                self.pin_choice(&mut snapshot, &Self::entry_id(exit.source), &entry)?;
            if entry_node == exit_node {
                return Err(UpdateError::NodeMissing);
            }
        }
        Ok(snapshot)
    }

    fn pin_choice(
        &self,
        snapshot: &mut Self,
        id: &SourceId,
        choice: &NodeChoice<'_>,
    ) -> Result<NodeId, UpdateError> {
        let source = self.get(choice.source).ok_or(UpdateError::SourceMissing)?;
        if source.revision != choice.revision {
            return Err(UpdateError::RevisionConflict);
        }
        let node = choice
            .ordinal
            .checked_sub(1)
            .and_then(|index| source.catalog.nodes().get(index))
            .ok_or(UpdateError::NodeMissing)?
            .id;
        if source.legacy_providers {
            snapshot.update_legacy(id, source.input.as_bytes())?;
        } else {
            snapshot.update_with_provider_statuses(
                id,
                0,
                source.input.as_bytes(),
                &source.providers,
                &source.pending_provider_errors(),
                &source.resources,
            )?;
        }
        let copy = snapshot
            .sources
            .get_mut(id)
            .ok_or(UpdateError::SourceMissing)?;
        copy.revision = source.revision;
        copy.selected = Some(node);
        Ok(node)
    }

    fn entry_id(exit: &SourceId) -> SourceId {
        let id = if exit.as_str() == ".world-entry" {
            ".world-entry-2"
        } else {
            ".world-entry"
        };
        SourceId(id.into())
    }

    pub fn runtime_route(
        &self,
        exit: &SourceId,
    ) -> Result<(&SourceState, Option<&SourceState>), UpdateError> {
        let selected = self.get(exit).ok_or(UpdateError::SourceMissing)?;
        let entry = self.get(&Self::entry_id(exit));
        if self.sources.len() != 1 + usize::from(entry.is_some()) {
            return Err(UpdateError::StoreLimit);
        }
        Ok((selected, entry))
    }
    /// Isolate the chosen revision for runtime use. Subsequent candidate imports
    /// cannot replace this snapshot or carry unrelated sources into it.
    pub fn selected_source_snapshot(&self, source: &SourceId) -> Result<Self, UpdateError> {
        let original = self.get(source).ok_or(UpdateError::SourceMissing)?;
        let selected = original.selected.ok_or(UpdateError::NodeMissing)?;
        let mut snapshot = Self::default();
        if original.legacy_providers {
            snapshot.update_legacy(source, original.input.as_bytes())?;
        } else {
            snapshot.update_with_provider_statuses(
                source,
                0,
                original.input.as_bytes(),
                &original.providers,
                &original.pending_provider_errors(),
                &original.resources,
            )?;
        }
        let copy = snapshot
            .sources
            .get_mut(source)
            .ok_or(UpdateError::SourceMissing)?;
        copy.revision = original.revision;
        copy.selected = Some(selected);
        Ok(snapshot)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&SourceId, &SourceState)> {
        self.sources.iter()
    }

    pub fn get(&self, source: &SourceId) -> Option<&SourceState> {
        self.sources.get(source)
    }

    // Compatibility for an existing top-level-only snapshot. Never used for a new import.
    pub(super) fn update_legacy(
        &mut self,
        source: &SourceId,
        input: &[u8],
    ) -> Result<ImportChange, UpdateError> {
        let mut document = super::providers::document(input).map_err(UpdateError::Import)?;
        let object = document.as_object_mut().ok_or(UpdateError::SourceMissing)?;
        if !object.contains_key("proxies")
            || (!object.contains_key("proxy-providers") && !object.contains_key("proxy-groups"))
        {
            return Err(UpdateError::SourceMissing);
        }
        object.remove("proxy-providers");
        object.remove("proxy-groups");
        let used: usize = self
            .sources
            .values()
            .map(|state| state.catalog.input_bytes)
            .sum();
        if input.len() > MAX_TOTAL_INPUT_BYTES.saturating_sub(used) {
            return Err(UpdateError::StoreLimit);
        }
        let bytes = serde_json::to_vec(&document).map_err(|_| UpdateError::StoreLimit)?;
        let change = self.update(source, 0, &bytes)?;
        let stored = self
            .sources
            .get_mut(source)
            .ok_or(UpdateError::SourceMissing)?;
        stored.input = String::from_utf8(input.to_vec()).map_err(|_| UpdateError::SourceMissing)?;
        stored.catalog.input_bytes = input.len();
        stored.legacy_providers = true;
        Ok(change)
    }

    /// Use revision zero for a new source. Failure keeps the previous catalog.
    pub fn update(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<ImportChange, UpdateError> {
        self.update_with_providers(source, expected_revision, bytes, &BTreeMap::new())
    }

    pub fn update_with_providers(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        bytes: &[u8],
        providers: &BTreeMap<String, String>,
    ) -> Result<ImportChange, UpdateError> {
        self.update_with_resources(
            source,
            expected_revision,
            bytes,
            providers,
            &BTreeMap::new(),
        )
    }

    pub fn update_with_resources(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        bytes: &[u8],
        providers: &BTreeMap<String, String>,
        resources: &crate::rule_resources::Snapshots,
    ) -> Result<ImportChange, UpdateError> {
        self.update_with_provider_statuses(
            source,
            expected_revision,
            bytes,
            providers,
            &BTreeMap::new(),
            resources,
        )
    }

    pub fn update_with_provider_statuses(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        bytes: &[u8],
        providers: &BTreeMap<String, String>,
        pending: &BTreeMap<String, String>,
        resources: &crate::rule_resources::Snapshots,
    ) -> Result<ImportChange, UpdateError> {
        crate::rule_resources::validate(bytes, resources).map_err(|_| UpdateError::StoreLimit)?;
        let input_bytes = bytes
            .len()
            .saturating_add(providers.values().map(String::len).sum::<usize>())
            .saturating_add(resources.values().map(String::len).sum::<usize>());
        let previous = self.sources.get(source);
        if expected_revision != previous.map_or(0, |state| state.revision) {
            return Err(UpdateError::RevisionConflict);
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(UpdateError::RevisionExhausted)?;
        let current_bytes = previous.map_or(0, |state| state.catalog.input_bytes);
        let total_bytes: usize = self
            .sources
            .values()
            .map(|state| state.catalog.input_bytes)
            .sum();
        if (!self.sources.contains_key(source) && self.sources.len() >= MAX_SOURCES)
            || input_bytes > MAX_TOTAL_INPUT_BYTES - (total_bytes - current_bytes)
        {
            return Err(UpdateError::StoreLimit);
        }
        let mut catalog = match Catalog::parse_with_provider_statuses(bytes, providers, pending) {
            Ok(catalog) => catalog,
            Err(error) => {
                if let Some(state) = self.sources.get_mut(source) {
                    state.last_error = Some(error);
                }
                return Err(UpdateError::Import(error));
            }
        };
        catalog.input_bytes = input_bytes;
        let previous = self.sources.get(source);
        let old: BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|state| &state.catalog.nodes)
            .map(|node| (node.id, &node.name))
            .collect();
        let new: BTreeSet<_> = catalog.nodes.iter().map(|node| node.id).collect();
        let selected = previous
            .and_then(|state| state.selected)
            .filter(|id| new.contains(id));
        let change = ImportChange {
            revision,
            added: new.iter().filter(|id| !old.contains_key(id)).count(),
            removed: old.keys().filter(|id| !new.contains(id)).count(),
            renamed: catalog
                .nodes
                .iter()
                .filter(|node| old.get(&node.id).is_some_and(|name| **name != node.name))
                .count(),
            selection_removed: previous.is_some_and(|state| state.selected.is_some())
                && selected.is_none(),
        };
        let provider_statuses = catalog.provider_statuses().clone();
        self.sources.insert(
            source.clone(),
            SourceState {
                revision,
                catalog,
                selected,
                last_error: None,
                providers: providers.clone(),
                provider_statuses,
                resources: resources.clone(),
                legacy_providers: false,
                input: std::str::from_utf8(bytes)
                    .expect("the catalog validated UTF-8")
                    .to_owned(),
            },
        );
        Ok(change)
    }

    /// Refresh only resource snapshots against the exact saved input/providers.
    /// Published runtime generations are separate immutable stores.
    pub fn refresh_resources(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        resources: &crate::rule_resources::Snapshots,
    ) -> Result<ImportChange, UpdateError> {
        let previous = self.sources.get(source).ok_or(UpdateError::SourceMissing)?;
        if previous.revision != expected_revision {
            return Err(UpdateError::RevisionConflict);
        }
        if previous.legacy_providers {
            return Err(UpdateError::SourceMissing);
        }
        let input = previous.input.clone();
        let providers = previous.providers.clone();
        if crate::rule_resources::plan(input.as_bytes())
            .map_err(|_| UpdateError::StoreLimit)?
            .iter()
            .any(|request| !resources.contains_key(&request.name))
        {
            return Err(UpdateError::StoreLimit);
        }
        self.update_with_resources(
            source,
            expected_revision,
            input.as_bytes(),
            &providers,
            resources,
        )
    }

    pub fn select(
        &mut self,
        source: &SourceId,
        expected_revision: u64,
        node: NodeId,
    ) -> Result<u64, UpdateError> {
        let state = self
            .sources
            .get_mut(source)
            .ok_or(UpdateError::SourceMissing)?;
        if state.revision != expected_revision {
            return Err(UpdateError::RevisionConflict);
        }
        if !state.catalog.nodes.iter().any(|entry| entry.id == node) {
            return Err(UpdateError::NodeMissing);
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(UpdateError::RevisionExhausted)?;
        state.revision = revision;
        state.selected = Some(node);
        Ok(revision)
    }
}
