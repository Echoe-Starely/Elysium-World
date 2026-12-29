//! Read-only profile summaries for the management UI. Never cache source text,
//! subscription URLs, runtime state, node selections or validation failures.
use elysium_world::profile_input::{MAX_INPUT_BYTES, inspect_document};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{Arc, Mutex},
};

// Each entry holds the compact, credential-free catalog (not the routing rules).
// Bound both entry count and total serialized size even for unusually large lists.
const MAX_SUMMARIES: usize = 128;
const MAX_BYTES: usize = 2 * 1024 * 1024;
static CACHE: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());

struct Entry {
    digest: [u8; 32],
    value: Arc<Value>,
    size: usize,
}

pub(super) fn read(path: &Path) -> io::Result<Arc<Value>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    summarize(&bytes)
}

pub(super) fn summarize(bytes: &[u8]) -> io::Result<Arc<Value>> {
    if bytes.is_empty() || bytes.len() > MAX_INPUT_BYTES {
        return Err(io::Error::other("Invalid World profile size"));
    }
    // A source may be replaced at the same path, even within one clock tick.
    // Check the bytes we actually read, not just a path or a revision number.
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(index) = cache.iter().position(|entry| entry.digest == digest) {
        let entry = cache.remove(index).unwrap();
        let value = Arc::clone(&entry.value);
        cache.push_front(entry);
        return Ok(value);
    }
    // Serialize cache misses so simultaneous reloads cannot all parse the same
    // YAML or allocate many large parser trees. Live status never takes this lock.
    let mut summary =
        inspect_document(bytes).map_err(|_| io::Error::other("World profile was rejected"))?;
    if let Some(object) = summary.as_object_mut() {
        object.remove("rules");
    }
    let size = serde_json::to_vec(&summary)?.len();
    let value = Arc::new(summary);
    if size <= MAX_BYTES {
        let mut used = cache.iter().map(|entry| entry.size).sum::<usize>();
        while cache.len() >= MAX_SUMMARIES || used + size > MAX_BYTES {
            used -= cache.pop_back().unwrap().size;
        }
        cache.push_front(Entry {
            digest,
            value: Arc::clone(&value),
            size,
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloads_share_only_the_structural_view_of_identical_bytes() {
        let source =
            b"proxies: [{name: First, type: ss, password: fixture-secret}]\nrules: [MATCH]\n";
        let first = summarize(source).unwrap();
        assert!(Arc::ptr_eq(&first, &summarize(source).unwrap()));
        assert_eq!(first["nodes"][0]["name"], "First");
        assert!(!first.to_string().contains("fixture-secret"));
        assert!(first.get("rules").is_none());
        let other = summarize(
            b"proxies: [{name: Other, type: ss, password: fixture-secret}]\nrules: [MATCH]\n",
        )
        .unwrap();
        assert_eq!(other["nodes"][0]["name"], "Other");
        assert!(summarize(b"not: [valid").is_err());
        assert!(summarize(&vec![b'a'; MAX_INPUT_BYTES + 1]).is_err());
        assert_eq!(first["nodes"][0]["name"], "First");
    }

    #[test]
    fn source_replacement_and_removal_never_return_previous_contents() {
        let file = std::env::temp_dir().join(format!("world-summary-{}", std::process::id()));
        std::fs::write(&file, b"proxies: [{name: A, type: http}]\n").unwrap();
        assert_eq!(read(&file).unwrap()["nodes"][0]["name"], "A");
        std::fs::write(&file, b"proxies: [{name: B, type: http}]\n").unwrap();
        assert_eq!(read(&file).unwrap()["nodes"][0]["name"], "B");
        std::fs::remove_file(&file).unwrap();
        assert!(read(&file).is_err());
    }
}
