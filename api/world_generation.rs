//! Retire only an unpublished World generation after a preparation rejection.
use super::*;

pub(super) struct Pending<'a> {
    parent: &'a File,
    name: String,
    keep: bool,
}
impl<'a> Pending<'a> {
    pub(super) fn new(parent: &'a File, name: &str) -> Self {
        Self {
            parent,
            name: name.into(),
            keep: false,
        }
    }
    pub(super) fn keep(&mut self) {
        self.keep = true;
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.keep && retire(self.parent, &self.name).is_err() {
            eprintln!("World could not retire an unpublished generation.");
        }
    }
}
fn retire(parent: &File, name: &str) -> io::Result<()> {
    if !valid_generation(name) {
        return Err(refused("invalid generation"));
    }
    let directory = application_data::private_child(parent, name)?;
    let mut records = Vec::new();
    for record in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        let record = record?;
        let filename = record.file_name();
        let metadata = record.metadata()?;
        if !filename.to_str().is_some_and(|name| {
            matches!(
                name,
                "state.json" | "state.next" | "state.lock" | "path.json" | "path.incoming"
            )
        }) || !record.file_type()?.is_file()
            || metadata.uid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(refused("unknown unpublished generation entry"));
        }
        records.push(CString::new(filename.as_encoded_bytes())?);
    }
    for name in records {
        if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    directory.sync_all()?;
    let name = CString::new(name)?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    #[test]
    fn world_unpublished_generation_cleanup_keeps_published_and_unknown_files() {
        let path =
            std::env::temp_dir().join(format!("elysium-world-generation-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let parent = File::open(&path).unwrap();
        let one = "1".repeat(64);
        let two = "2".repeat(64);
        let three = "3".repeat(64);
        for name in [&one, &two, &three] {
            let child = application_data::private_child(&parent, name).unwrap();
            let _ = child;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join(name).join("state.json"))
                .unwrap();
        }
        {
            let _pending = Pending::new(&parent, &one);
        }
        assert!(!path.join(&one).exists());
        {
            let mut pending = Pending::new(&parent, &two);
            pending.keep();
        }
        assert!(path.join(&two).join("state.json").is_file());
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(&three).join("unknown"))
            .unwrap();
        assert!(retire(&parent, &three).is_err());
        assert!(path.join(&three).join("state.json").is_file());
        fs::remove_file(path.join(&three).join("unknown")).unwrap();
        retire(&parent, &three).unwrap();
        retire(&parent, &two).unwrap();
        drop(parent);
        fs::remove_dir(&path).unwrap();
    }
}
