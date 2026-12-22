use super::*;
use std::process::{Command, Stdio};

fn quoted_value(value: &str) -> io::Result<&str> {
    if value.is_empty()
        || value.len() > 8192
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '"'))
    {
        return Err(bad("invalid provider request field"));
    }
    Ok(value)
}
fn download(provider: &Value, limit: u64) -> io::Result<Vec<u8>> {
    let url = quoted_value(
        provider["url"]
            .as_str()
            .ok_or_else(|| bad("missing provider URL"))?,
    )?;
    let secure = url.starts_with("https://");
    if !secure && !url.starts_with("http://") {
        return Err(bad("unsupported provider URL scheme"));
    }
    if provider
        .get("proxy")
        .and_then(Value::as_str)
        .is_some_and(|s| s != "DIRECT" && !s.is_empty())
    {
        return Err(bad("provider needs a non-direct update route"));
    }
    let mut spec = format!("url = \"{url}\"\n");
    for (key, values) in provider["header"].as_object().into_iter().flatten() {
        if !matches!(key.to_ascii_lowercase().as_str(), "user-agent" | "accept") {
            return Err(bad("unsupported bootstrap request header"));
        }
        let list: Vec<_> = if let Some(s) = values.as_str() {
            vec![s]
        } else {
            values
                .as_array()
                .ok_or_else(|| bad("invalid request header"))?
                .iter()
                .map(|v| v.as_str().ok_or_else(|| bad("invalid request header")))
                .collect::<io::Result<_>>()?
        };
        for v in list {
            spec.push_str(&format!("header = \"{key}: {}\"\n", quoted_value(v)?))
        }
    }
    let mut child = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--proto-redir",
            if secure { "=https" } else { "=http,https" },
            "--disallow-username-in-url",
            "--location",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "4",
            "--max-time",
            "12",
            "--max-filesize",
            &limit.to_string(),
            "--user-agent",
            "clash.meta/1.19.34",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(spec.as_bytes());
    let mut bytes = Vec::new();
    let received = child
        .stdout
        .take()
        .unwrap()
        .take(limit + 1)
        .read_to_end(&mut bytes);
    if sent.is_err() || received.is_err() || bytes.len() as u64 > limit {
        let _ = child.kill();
        let _ = child.wait();
        return Err(bad("incomplete provider response"));
    }
    if !child.wait()?.success() || bytes.is_empty() {
        return Err(bad("provider unavailable"));
    }
    Ok(bytes)
}
pub(super) struct Seeds<'a> {
    pub assets: &'a Path,
    pub out: &'a Path,
    pub candidate: bool,
    pub pending: Vec<String>,
}
impl Seeds<'_> {
    pub fn resource(
        &mut self,
        dir: &Path,
        provider: &Value,
        prefix: &str,
        limit: u64,
        legacy_matches: bool,
    ) -> io::Result<PathBuf> {
        let legacy = cache_path(dir, provider, prefix)?;
        if provider["type"] != "http" {
            return Ok(legacy);
        }
        let key = format!("seed-{:x}", Sha256::digest(serde_json::to_vec(provider)?));
        let verified = self.assets.join(&key);
        if verified.is_file() {
            return Ok(verified);
        }
        if legacy_matches && legacy.is_file() {
            return Ok(legacy);
        }
        if !self.candidate {
            return Ok(verified);
        }
        if self.pending.len() >= 128 {
            return Err(bad("too many missing provider resources"));
        }
        let tmp = self.out.join(&key);
        if !self.pending.contains(&key) {
            private_write(&tmp, &download(provider, limit)?)?;
            self.pending.push(key)
        }
        Ok(tmp)
    }
}
pub(super) fn commit(directory: &Path, out: &Path) -> io::Result<()> {
    let manifest: Vec<String> =
        serde_json::from_slice(&read(&out.join("pending-seeds.json"), 16384)?)?;
    let assets = directory.canonicalize()?.join(".native-assets");
    if !assets.symlink_metadata()?.is_dir() {
        return Err(bad("invalid resource cache directory"));
    }
    for name in manifest {
        if name.len() != 69
            || !name.starts_with("seed-")
            || !name[5..].bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(bad("invalid seed identifier"));
        }
        write_blob(&assets.join(&name), &read(&out.join(&name), 32 << 20)?)?;
    }
    Ok(())
}
