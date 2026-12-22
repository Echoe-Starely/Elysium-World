use super::*;
use crate::profile::{ProviderErrors, refresh_inputs};

#[derive(Debug)]
struct Unapplied {
    issues: ProviderErrors,
    reason: &'static str,
}

impl std::fmt::Display for Unapplied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("provider refresh could not apply a complete snapshot")
    }
}
impl std::error::Error for Unapplied {}

pub(super) async fn candidate(
    saved: &Saved,
    id: &str,
    source: &str,
    base: &Path,
    state_file: &Path,
    landing_preconnect: Option<bool>,
) -> io::Result<(Inputs, Profile, ProviderErrors)> {
    let hash: [u8; 32] = Sha256::digest(source.as_bytes()).into();
    let previous = saved
        .cached
        .as_ref()
        .filter(|key| key.source == hash)
        .map(|key| read_inputs_cache(state_file, key))
        .transpose()?;
    let (inputs, issues) = timeout(
        Duration::from_secs(30),
        refresh_inputs(source, base, previous.as_ref()),
    )
    .await??;
    if !issues.is_empty() {
        if issues.keys().any(|name| !inputs.has_provider(name)) {
            return Err(io::Error::other(Unapplied {
                issues,
                reason: "snapshot_unavailable",
            }));
        }
        if issues.len() == inputs.provider_count() {
            return Err(io::Error::other(Unapplied { issues, reason: "" }));
        }
    }
    let empty = Choices::new();
    let (inputs, profile) = match Profile::compile(
        inputs,
        saved.choices.get(id).unwrap_or(&empty),
        source,
        base,
        landing_preconnect,
    )
    .await
    {
        Ok(candidate) => candidate,
        Err(_) => {
            return Err(io::Error::other(Unapplied {
                issues,
                reason: "profile_validation",
            }));
        }
    };
    Ok((inputs, profile, issues))
}

pub(crate) fn management_result(result: io::Result<Value>) -> io::Result<Value> {
    let error = match result {
        Ok(receipt) => return Ok(receipt),
        Err(error) => error,
    };
    let Some(failure) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<Unapplied>())
    else {
        return Err(error);
    };
    let mut receipt = json!({"changed":false, "providerErrors":failure.issues});
    if !failure.reason.is_empty() {
        receipt["refreshError"] = json!(failure.reason);
    }
    Ok(receipt)
}
