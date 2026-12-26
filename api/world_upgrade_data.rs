//! Import the release-format data once, leaving a bootable copy for downgrade.
use super::*;
use std::fs::{DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;
fn copy_tree(src: &Path, dst: &Path, depth: u8, budget: &mut (u64, usize)) -> io::Result<()> {
    if depth > 12 || budget.1 == 0 {
        return Err(refused("profile tree exceeds migration limit"));
    }
    budget.1 -= 1;
    let meta = src.symlink_metadata()?;
    if meta.is_dir() {
        DirBuilder::new().mode(0o700).create(dst)?;
        for child in fs::read_dir(src)? {
            let child = child?;
            copy_tree(
                &child.path(),
                &dst.join(child.file_name()),
                depth + 1,
                budget,
            )?;
        }
        return File::open(dst)?.sync_all();
    }
    if !meta.is_file() || meta.len() > budget.0 {
        return Err(refused("invalid profile cache file"));
    }
    let mut src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)?;
    let mut dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dst)?;
    let written = io::copy(&mut (&mut src).take(meta.len() + 1), &mut dst)?;
    if written != meta.len() {
        return Err(refused("profile cache changed during migration"));
    }
    budget.0 -= written;
    dst.sync_all()
}
fn project_path(path: &str, old: &Path, new: &Path) -> io::Result<String> {
    let path = Path::new(path);
    if path.parent() != Some(old) || !path.symlink_metadata()?.is_file() {
        return Err(refused("invalid legacy profile path"));
    }
    Ok(new
        .join(path.file_name().ok_or_else(|| refused("invalid path"))?)
        .to_string_lossy()
        .into_owned())
}
pub(super) fn prepare(base: &Path) -> io::Result<PathBuf> {
    let target = base.join("native-v1");
    if target.try_exists()? && target.join("state.json").is_file() {
        return Ok(target);
    }
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(base.join(".native-migration.lock"))?;
    lock.lock()?;
    if target.try_exists()? && target.join("state.json").is_file() {
        return Ok(target);
    }
    let incoming = base.join("native-v1.incoming");
    if incoming.try_exists()? {
        if !incoming.symlink_metadata()?.is_dir() {
            return Err(refused("invalid migration staging directory"));
        }
        fs::remove_dir_all(&incoming)?;
    }
    DirBuilder::new().mode(0o700).create(&incoming)?;
    let mut state = read_state_at(&base.join("state.json"))?;
    if state.profiles.len() > 1024
        || state
            .active
            .as_ref()
            .is_some_and(|s| !state.profiles.iter().any(|p| &p.id == s))
    {
        return Err(refused("invalid legacy profile index"));
    }
    DirBuilder::new()
        .mode(0o700)
        .create(incoming.join("profiles"))?;
    let mut budget = (1024 * 1024 * 1024, 16384);
    for p in &mut state.profiles {
        source_id(&p.id)?;
        let old = base.join("profiles").join(&p.id);
        let new = target.join("profiles").join(&p.id);
        p.source_file = project_path(&p.source_file, &old, &new)?;
        let staged = incoming.join("profiles").join(&p.id);
        copy_tree(&old, &staged, 0, &mut budget)?;
        if let Some(path) = p.config_file.as_mut() {
            project_path(path, &old, &new)?;
            let mut runtime: Value = serde_json::from_slice(&fs::read(&*path)?)?;
            let routing = runtime
                .as_object_mut()
                .ok_or_else(|| refused("invalid previous runtime document"))?;
            routing.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "mode"
                        | "proxies"
                        | "proxy-groups"
                        | "proxy-providers"
                        | "rule-providers"
                        | "rules"
                        | "dns"
                        | "hosts"
                        | "ipv6"
                        | "elysium-socks5-preconnect"
                        | "elysium-anytls-preconnect"
                )
            });
            let filename = Path::new(&p.source_file)
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| refused("invalid original profile filename"))?;
            routing.insert("elysium-native-source-file".into(), json!(filename));
            write_atomic(
                &staged.join("native-runtime.json"),
                &serde_json::to_vec(&runtime)?,
            )?;
            *path = new
                .join("native-runtime.json")
                .to_string_lossy()
                .into_owned();
        }
        for retired in ["mihomo.yaml", "mihomo.next.yaml", "mihomo.incoming"] {
            let file = staged.join(retired);
            if file.is_file() && Path::new(&p.source_file).file_name() != file.file_name() {
                fs::remove_file(file)?
            }
        }
    }
    write_atomic(&incoming.join("state.json"), &serde_json::to_vec(&state)?)?;
    File::open(incoming.join("profiles"))?.sync_all()?;
    File::open(&incoming)?.sync_all()?;
    fs::rename(incoming, &target)?;
    File::open(base)?.sync_all()?;
    Ok(target)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imports_separate_files_and_preserves_legacy_state() {
        let base =
            std::env::temp_dir().join(format!("world-native-upgrade-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let old = base.join("profiles/home");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("source.yaml"), "proxies: []").unwrap();
        fs::write(old.join("run.json"), "{}").unwrap();
        let before = json!({"active":"home","profiles":[{"id":"home","name":"Home","revision":3,"mode":"rule","enabled":true,"sourceFile":old.join("source.yaml"),"configFile":old.join("run.json")}]});
        let bytes = serde_json::to_vec(&before).unwrap();
        fs::write(base.join("state.json"), &bytes).unwrap();
        let new = prepare(&base).unwrap();
        let after = read_state_at(&new.join("state.json")).unwrap();
        assert_eq!(after.profiles[0].revision, 3);
        assert!(
            after.profiles[0]
                .source_file
                .starts_with(new.to_str().unwrap())
        );
        let native = new.join("profiles/home/native-runtime.json");
        assert_eq!(
            after.profiles[0].config_file.as_deref().map(Path::new),
            Some(native.as_path())
        );
        let projected: Value = serde_json::from_slice(&fs::read(native).unwrap()).unwrap();
        assert_eq!(projected["elysium-native-source-file"], "source.yaml");
        assert_eq!(fs::read(old.join("run.json")).unwrap(), b"{}");
        fs::write(&after.profiles[0].source_file, "new").unwrap();
        assert_eq!(
            fs::read_to_string(old.join("source.yaml")).unwrap(),
            "proxies: []"
        );
        assert_eq!(fs::read(base.join("state.json")).unwrap(), bytes);
        assert_eq!(prepare(&base).unwrap(), new);
        fs::remove_dir_all(base).unwrap();
    }
}
