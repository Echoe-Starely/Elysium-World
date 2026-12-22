use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{NodeId, ProviderStatus, SourceId, SubscriptionStore};

const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024 + 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageError {
    Busy,
    UntrustedPath,
    InvalidState,
    Io,
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "World configuration storage {:?}", self)
    }
}

impl std::error::Error for StorageError {}

/// Keep this exclusive handle through load, modification and save.
pub struct PersistentStore {
    directory: PathBuf,
    _lock: File,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SavedState {
    schema_version: u8,
    sources: Vec<SavedSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime: Option<crate::runtime::RuntimeSettings>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedSource {
    id: String,
    revision: u64,
    input: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    providers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    provider_statuses: BTreeMap<String, ProviderStatus>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    resources: crate::rule_resources::Snapshots,
    selected: Option<NodeId>,
}

impl PersistentStore {
    pub fn open(directory: &Path) -> Result<Self, StorageError> {
        if !directory.is_absolute() {
            return Err(StorageError::UntrustedPath);
        }
        for ancestor in directory.ancestors() {
            if let Ok(metadata) = fs::symlink_metadata(ancestor)
                && metadata.file_type().is_symlink()
            {
                return Err(StorageError::UntrustedPath);
            }
        }
        if !directory.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(StorageError::Io),
            }
        }
        validate(directory, true)?;
        let lock_path = directory.join("state.lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        private_options(&mut options);
        let lock = options.open(&lock_path).map_err(|_| StorageError::Io)?;
        validate(&lock_path, false)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => StorageError::Busy,
            std::fs::TryLockError::Error(_) => StorageError::Io,
        })?;
        let value = Self {
            directory: directory.to_owned(),
            _lock: lock,
        };
        let temporary = value.directory.join("state.next");
        if temporary.exists() {
            validate(&temporary, false)?;
            fs::remove_file(&temporary).map_err(|_| StorageError::Io)?;
        }
        Ok(value)
    }

    pub fn load(&self) -> Result<SubscriptionStore, StorageError> {
        let path = self.directory.join("state.json");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(SubscriptionStore::default());
            }
            Err(_) => return Err(StorageError::Io),
            Ok(_) => {}
        }
        validate(&path, false)?;
        let mut options = OpenOptions::new();
        options.read(true);
        private_options(&mut options);
        let mut bytes = Vec::new();
        options
            .open(path)
            .map_err(|_| StorageError::Io)?
            .take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StorageError::Io)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StorageError::InvalidState);
        }
        let saved: SavedState =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidState)?;
        if saved.schema_version != 1 || saved.sources.len() > 64 {
            return Err(StorageError::InvalidState);
        }
        let mut store = SubscriptionStore::default();
        let mut seen = BTreeSet::new();
        for source in saved.sources {
            let id = SourceId::new(&source.id).ok_or(StorageError::InvalidState)?;
            if source.revision == 0 || !seen.insert(id.clone()) {
                return Err(StorageError::InvalidState);
            }
            let pending: BTreeMap<_, _> = source
                .provider_statuses
                .iter()
                .filter_map(|(name, status)| {
                    (status.status == super::ProviderState::Pending)
                        .then(|| (name.clone(), status.error.clone().unwrap_or_else(|| "provider_pending".into())))
                })
                .collect();
            if store
                .update_with_provider_statuses(
                    &id,
                    0,
                    source.input.as_bytes(),
                    &source.providers,
                    &pending,
                    &source.resources,
                )
                .is_err()
            {
                if !source.providers.is_empty()
                    || !source.provider_statuses.is_empty()
                    || !source.resources.is_empty()
                {
                    return Err(StorageError::InvalidState);
                }
                store
                    .update_legacy(&id, source.input.as_bytes())
                    .map_err(|_| StorageError::InvalidState)?;
            }
            let state = store
                .sources
                .get_mut(&id)
                .ok_or(StorageError::InvalidState)?;
            if source
                .selected
                .is_some_and(|id| !state.catalog.nodes().iter().any(|node| node.id == id))
            {
                return Err(StorageError::InvalidState);
            }
            state.revision = source.revision;
            state.selected = source.selected;
        }
        store.runtime = saved.runtime;
        if store
            .runtime
            .as_ref()
            .is_some_and(|r| r.choices.len() > 128)
        {
            return Err(StorageError::InvalidState);
        }
        Ok(store)
    }

    pub fn save(&self, store: &SubscriptionStore) -> Result<(), StorageError> {
        let saved = SavedState {
            schema_version: 1,
            runtime: store.runtime.clone(),
            sources: store
                .sources
                .iter()
                .map(|(id, state)| SavedSource {
                    id: id.as_str().to_owned(),
                    revision: state.revision,
                    input: state.input.clone(),
                    providers: state.providers.clone(),
                    provider_statuses: state.provider_statuses.clone(),
                    resources: state.resources.clone(),
                    selected: state.selected,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|_| StorageError::InvalidState)?;
        self.publish("state.json", &bytes)
    }

    pub(crate) fn publish_runtime(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.publish("mihomo.json", bytes)
    }

    pub(crate) fn publish_rule_resource(
        &self,
        filename: &str,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        if matches!(filename, "GeoIP.dat" | "GeoSite.dat") {
            return self.publish(filename, bytes);
        }
        let Some(rest) = filename.strip_prefix("world-rule-") else {
            return Err(StorageError::InvalidState);
        };
        let Some((hash, format)) = rest.split_once('.') else {
            return Err(StorageError::InvalidState);
        };
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
            || !matches!(format, "yaml" | "text" | "mrs")
        {
            return Err(StorageError::InvalidState);
        }
        self.publish(filename, bytes)
    }

    pub(crate) fn retire_rule_resources(&self, keep: &BTreeSet<&str>) -> Result<(), StorageError> {
        for entry in fs::read_dir(&self.directory).map_err(|_| StorageError::Io)? {
            let entry = entry.map_err(|_| StorageError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if keep.contains(name) {
                continue;
            }
            if matches!(name, "GeoIP.dat" | "GeoSite.dat") {
                validate(&entry.path(), false)?;
                fs::remove_file(entry.path()).map_err(|_| StorageError::Io)?;
                continue;
            }
            if !name.starts_with("world-rule-") {
                continue;
            }
            let rest = &name[11..];
            let Some((hash, format)) = rest.split_once('.') else {
                continue;
            };
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
                || !matches!(format, "yaml" | "text" | "mrs")
            {
                continue;
            }
            validate(&entry.path(), false)?;
            fs::remove_file(entry.path()).map_err(|_| StorageError::Io)?;
        }
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| StorageError::Io)?;
        Ok(())
    }

    pub(crate) fn publish_candidate(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.publish("mihomo.candidate.json", bytes)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_network_journal(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.directory.join("network.json");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StorageError::Io),
            Ok(_) => {}
        }
        validate(&path, false)?;
        let mut options = OpenOptions::new();
        options.read(true);
        private_options(&mut options);
        let mut bytes = Vec::new();
        options
            .open(path)
            .map_err(|_| StorageError::Io)?
            .take(8193)
            .read_to_end(&mut bytes)
            .map_err(|_| StorageError::Io)?;
        if bytes.len() > 8192 {
            return Err(StorageError::InvalidState);
        }
        Ok(Some(bytes))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn publish_network_journal(&self, bytes: &[u8]) -> Result<(), StorageError> {
        if bytes.len() > 8192 {
            return Err(StorageError::InvalidState);
        }
        self.publish("network.json", bytes)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn publish_network_batch(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.publish("network.nft", bytes)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn clear_network_journal(&self) -> Result<(), StorageError> {
        let path = self.directory.join("network.json");
        if fs::symlink_metadata(&path).is_ok() {
            validate(&path, false)?;
            fs::remove_file(path).map_err(|_| StorageError::Io)?;
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| StorageError::Io)?;
        }
        Ok(())
    }

    fn publish(&self, filename: &str, bytes: &[u8]) -> Result<(), StorageError> {
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StorageError::InvalidState);
        }
        let temporary = self.directory.join("state.next");
        let destination = self.directory.join(filename);
        if destination.exists() {
            validate(&destination, false)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        private_options(&mut options);
        let mut file = options.open(&temporary).map_err(|_| StorageError::Io)?;
        let result = (|| {
            file.write_all(bytes).map_err(|_| StorageError::Io)?;
            file.sync_all().map_err(|_| StorageError::Io)?;
            drop(file);
            fs::rename(&temporary, &destination).map_err(|_| StorageError::Io)?;
            #[cfg(unix)]
            File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| StorageError::Io)?;
            Ok(())
        })();
        if result.is_err() && temporary.exists() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn private_options(options: &mut OpenOptions) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = options;
}

fn validate(path: &Path, directory: bool) -> Result<(), StorageError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| StorageError::Io)?;
    if (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
        || metadata.file_type().is_symlink()
    {
        return Err(StorageError::UntrustedPath);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let required = if directory { 0o700 } else { 0o600 };
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != required
            || (!directory && metadata.nlink() != 1)
        {
            return Err(StorageError::UntrustedPath);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
