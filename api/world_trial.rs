//! Only a living activation may start its candidate. state.json always names
//! the last accepted configuration; /tmp is discarded on a device reboot.
use super::*;
use std::fs::{DirBuilder, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Target {
    pub(super) id: String,
    pub(super) config: String,
    pub(super) mode: String,
    pub(super) revision: u64,
}

fn target(state: &State) -> io::Result<Option<Target>> {
    let Some(id) = state.active.as_ref() else {
        return Ok(None);
    };
    source_id(id)?;
    let profile = state
        .profiles
        .iter()
        .find(|p| &p.id == id)
        .ok_or_else(|| refused("World active profile missing"))?;
    Ok(Some(Target {
        id: id.clone(),
        config: profile
            .config_file
            .clone()
            .ok_or_else(|| refused("World runtime config missing"))?,
        mode: profile.mode.clone(),
        revision: profile.revision,
    }))
}

enum Record {
    Absent,
    Live(Target),
    Abandoned(Target),
}

fn private_directory(dir: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(refused("invalid World control directory"));
    }
    Ok(())
}

fn record(path: &Path) -> io::Result<Record> {
    let open = || -> io::Result<File> {
        private_directory(path.parent().unwrap())?;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    let file = match open() {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Record::Absent),
        Err(e) => return Err(e),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > 16 * 1024
    {
        return Err(refused("invalid World trial record"));
    }
    let live = if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        false
    } else {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error);
        }
        true
    };
    let target = serde_json::from_reader(file)?;
    Ok(if live {
        Record::Live(target)
    } else {
        Record::Abandoned(target)
    })
}

pub(super) fn effective(state_file: &Path, marker: &Path) -> io::Result<Option<Target>> {
    if let Record::Live(candidate) = record(marker)? {
        return Ok(Some(candidate));
    }
    target(&read_state_at(state_file)?)
}

// Publish the already-locked inode. Readers never see an unlocked, half-written
// candidate. O_CLOEXEC keeps unrelated service children from inheriting the lease.
fn begin(path: &Path, candidate: &Target) -> io::Result<File> {
    let dir = path.parent().unwrap();
    match DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    private_directory(dir)?;
    if matches!(record(path)?, Record::Live(_)) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "World activation is in progress",
        ));
    }
    let staged = path.with_extension("incoming");
    let mut lease = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged)?;
    if unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    lease.set_len(0)?;
    serde_json::to_writer(&mut lease, candidate)?;
    fs::rename(staged, path)?;
    Ok(lease)
}

fn restore(runtime: &impl ProfileRuntime, had_active: bool) -> io::Result<()> {
    if had_active {
        runtime.restart_and_wait()
    } else {
        runtime.stop_and_clear()
    }
    .map_err(restore_failed)
}

pub(super) fn commit(
    state_file: &Path,
    next: &State,
    runtime: &impl ProfileRuntime,
) -> io::Result<()> {
    commit_with(state_file, next, runtime, || runtime.restart_and_wait(),
        |had_active| restore(runtime, had_active))
}

// Both online changes and service restarts use the same durable slots and
// abandoned-trial recovery. Only the way we activate and undo them differs.
pub(super) fn commit_with(
    state_file: &Path, next: &State, runtime: &impl ProfileRuntime,
    apply: impl FnOnce() -> io::Result<()>, undo: impl FnOnce(bool) -> io::Result<()>,
) -> io::Result<()> {
    let original = read_state_at(state_file)?;
    let candidate = target(next)?.ok_or_else(|| refused("World trial lacks a candidate"))?;
    let profile = next.profiles.iter().find(|p| p.id == candidate.id).unwrap();
    // Order the candidate files and directory entries before the commit in
    // state.json. Either state slot remains startable after a power cut.
    let config = Path::new(&candidate.config);
    File::open(&profile.source_file)?.sync_all()?;
    File::open(config)?.sync_all()?;
    let profile_dir = config
        .parent()
        .ok_or_else(|| refused("invalid World config path"))?;
    File::open(profile_dir)?.sync_all()?;
    File::open(
        profile_dir
            .parent()
            .ok_or_else(|| refused("invalid World profile path"))?,
    )?
    .sync_all()?;
    let state_dir = File::open(state_file.parent().unwrap())?;
    state_dir.sync_all()?;
    let next_json = serde_json::to_vec(next)?;
    let marker = runtime.trial_file();
    let lease = begin(&marker, &candidate)?;
    let mut renamed = false;
    let result = apply().and_then(|_| {
        write_atomic(state_file, &next_json)?;
        renamed = true;
        state_dir.sync_all()
    });
    if let Err(error) = result {
        drop(lease);
        if renamed {
            write_atomic(state_file, &serde_json::to_vec(&original)?).map_err(restore_failed)?;
            state_dir.sync_all().map_err(restore_failed)?;
        }
        undo(original.active.is_some())?;
        let _ = fs::remove_file(marker);
        return if original.active.is_some() {
            Err(io::Error::other(TransitionError("world_profile_restored")))
        } else {
            Err(error)
        };
    }
    // A stale marker for an already committed candidate is harmless at
    // startup. Keep it until the durable state and its directory are synced.
    let _ = fs::remove_file(marker);
    drop(lease);
    Ok(())
}

pub(super) fn recover(
    state_file: &Path,
    marker: &Path,
    runtime: &impl ProfileRuntime,
) -> io::Result<()> {
    let Record::Abandoned(candidate) = record(marker)? else {
        return Ok(());
    };
    let state = read_state_at(state_file)?;
    if target(&state)?.as_ref() != Some(&candidate) {
        restore(runtime, state.active.is_some())?;
    }
    fs::remove_file(marker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Recovery {
        dir: PathBuf,
        started: RefCell<Vec<Option<Target>>>,
    }

    impl ProfileRuntime for Recovery {
        fn trial_file(&self) -> PathBuf {
            self.dir.join("control/trial.json")
        }
        fn inspect(&self, _: &Path) -> io::Result<Value> {
            unreachable!()
        }
        fn render(&self, _: &Path, _: &Path, _: &str) -> io::Result<()> {
            unreachable!()
        }
        fn preflight(&self, _: &Path, _: &Path) -> io::Result<()> {
            unreachable!()
        }
        fn stop_and_clear(&self) -> io::Result<()> {
            self.started.borrow_mut().push(None);
            Ok(())
        }
        fn restart_and_wait(&self) -> io::Result<()> {
            self.started
                .borrow_mut()
                .push(effective(&self.dir.join("state.json"), &self.trial_file())?);
            Ok(())
        }
    }

    impl Drop for Recovery {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    fn selection(id: &str, slot: &str, revision: u64) -> State {
        State {
            active: Some(id.to_owned()),
            profiles: vec![Profile {
                id: id.into(),
                name: id.into(),
                revision,
                mode: "rule".into(),
                enabled: true,
                source_file: "source.yaml".into(),
                config_file: Some(slot.into()),
                subscription_url: None,
                subscription_info: None,
            }],
        }
    }

    #[test]
    fn interrupted_trials_recover_previous_profile_revision_or_disabled_state() {
        let dir = std::env::temp_dir().join(format!("world-trial-recovery-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let runtime = Recovery {
            dir,
            started: RefCell::default(),
        };
        let state_file = runtime.dir.join("state.json");
        let marker = runtime.trial_file();
        let saved = selection("A", "mihomo.yaml", 1);
        for (old, next) in [
            (saved.clone(), selection("B", "mihomo.yaml", 1)),
            (saved.clone(), selection("A", "mihomo.next.yaml", 2)),
            (State::default(), saved.clone()),
        ] {
            let original_bytes = serde_json::to_vec(&old).unwrap();
            write_atomic(&state_file, &original_bytes).unwrap();
            let candidate = target(&next).unwrap().unwrap();
            let lease = begin(&marker, &candidate).unwrap();
            assert_eq!(effective(&state_file, &marker).unwrap(), Some(candidate));
            assert_eq!(fs::read(&state_file).unwrap(), original_bytes);
            recover(&state_file, &marker, &runtime).unwrap();
            assert!(
                runtime.started.borrow().is_empty(),
                "living writer was interrupted"
            );

            drop(lease); // Kernel releases exactly this lock if the writer is killed.
            assert_eq!(
                effective(&state_file, &marker).unwrap(),
                target(&old).unwrap()
            );
            recover(&state_file, &marker, &runtime).unwrap();
            assert_eq!(runtime.started.take(), [target(&old).unwrap()]);
            assert!(!marker.exists());
            assert_eq!(
                effective(&state_file, &marker).unwrap(),
                target(&old).unwrap()
            );
        }
        // A process death after the durable commit must not interrupt B.
        let next = selection("B", "mihomo.yaml", 1);
        let lease = begin(&marker, &target(&next).unwrap().unwrap()).unwrap();
        write_atomic(&state_file, &serde_json::to_vec(&next).unwrap()).unwrap();
        drop(lease);
        recover(&state_file, &marker, &runtime).unwrap();
        assert!(!marker.exists());
        assert!(runtime.started.borrow().is_empty());
        assert_eq!(
            effective(&state_file, &marker).unwrap(),
            target(&next).unwrap()
        );
    }
}
