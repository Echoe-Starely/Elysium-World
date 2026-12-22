use super::{Runtime, Saved, Snapshot, override_for, persist};
use std::{io, sync::Arc, time::Duration};
use tokio::time::{Instant, sleep};

impl Runtime {
    pub(crate) async fn run_health(self: Arc<Self>) -> io::Result<()> {
        let mut changes = self.generations.subscribe();
        loop {
            let observed = self.snapshot();
            if let Snapshot::Managed { profile, .. } = observed.as_ref() {
                if profile.automatic().is_empty() {
                    drop(observed);
                    if changes.changed().await.is_err() {
                        return Ok(());
                    }
                    continue;
                }
                for (name, check) in profile.automatic() {
                    if !check.due(Instant::now()) {
                        continue;
                    }
                    let winner = tokio::select! {
                        biased;
                        changed=changes.changed()=>{if changed.is_err(){return Ok(())} break;},
                        member=check.measure(profile,name)=>member,
                    };
                    if winner != profile.selections()[name] {
                        if let Err(error) = self.publish_health(&observed, name, &winner).await {
                            eprintln!("automatic group update failed: {:?}", error.kind());
                        }
                        break;
                    }
                }
            }
            tokio::select! {
                changed=changes.changed()=>{if changed.is_err(){return Ok(())}},
                _=sleep(Duration::from_millis(250))=>{},
            }
        }
    }
    async fn publish_health(
        &self,
        observed: &Arc<Snapshot>,
        name: &str,
        winner: &str,
    ) -> io::Result<()> {
        let manager = self.manager.as_ref().expect("managed health loop");
        let mut saved = manager.saved.lock().await;
        if !Arc::ptr_eq(&self.snapshot(), observed) {
            return Ok(());
        }
        let Snapshot::Managed {
            id,
            generation,
            profile,
            mode,
            global_mode_issue,
            ..
        } = observed.as_ref()
        else {
            return Ok(());
        };
        let candidate = profile.apply_health(name, winner)?;
        let override_route = override_for(*mode, &candidate, &manager.settings)?;
        let generation = generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("generation overflow"))?;
        let mut choices = saved.choices.clone();
        choices.insert(id.clone(), candidate.selections().clone());
        let next = Saved {
            active: id.clone(),
            generation,
            choices,
            mode: *mode,
            cached: saved.cached.clone(),
            fingerprint: saved.fingerprint,
        };
        persist(&manager.state_file, &next)?;
        let mut current = self.current.write().expect("snapshot lock poisoned");
        if let Some(pool) = current.standby() {
            pool.retire();
        }
        *current = Arc::new(Snapshot::Managed {
            id: id.clone(),
            generation,
            profile: candidate,
            mode: *mode,
            override_route,
            global_mode_issue: *global_mode_issue,
        });
        self.generations.send_replace(generation);
        *saved = next;
        Ok(())
    }
}
