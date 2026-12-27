//! Download a selected subscription without logging the private URL.
use super::*;
use std::process::Stdio;

pub(super) const MAX_LEGACY_WRAPPER: usize = 9000;
const MAX_TRAILER: usize = 16 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct SubscriptionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    download: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expire: Option<u64>,
}

pub(super) struct Download {
    pub(super) bytes: Vec<u8>,
    pub(super) info: Option<SubscriptionInfo>,
}

fn quota(header: &[u8]) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    for field in std::str::from_utf8(header).ok()?.split(';') {
        if let Some((key, value)) = field.trim().split_once('=')
            && let Ok(n) = value.trim().parse::<u64>()
            && n <= (1 << 53) - 1
        {
            match key.trim().to_ascii_lowercase().as_str() {
                "upload" => info.upload = Some(n),
                "download" => info.download = Some(n),
                "total" => info.total = Some(n),
                "expire" => info.expire = Some(n),
                _ => {}
            }
        }
    }
    (info != SubscriptionInfo::default()).then_some(info)
}

pub(super) fn remote_providers(summary: &Value) -> Vec<&str> {
    summary["proxyProviders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|provider| provider["type"] == "http")
        .filter_map(|provider| provider["name"].as_str())
        .collect()
}

pub(super) fn provider_result(receipt: &Value, names: &[&str]) -> io::Result<Value> {
    let invalid = || io::Error::other("invalid World provider receipt");
    let errors = receipt["providerErrors"].as_object().ok_or_else(invalid)?;
    for (name, reason) in errors {
        let code = reason.as_str().ok_or_else(invalid)?;
        if !names.contains(&name.as_str()) || !(matches!(code,
            "timeout" | "download" | "invalid_content" | "size_limit" | "redirect")
            || code.strip_prefix("http_").is_some_and(|s| s.len() == 3
                && s.bytes().all(|b| b.is_ascii_digit()) && matches!(s.parse::<u16>(), Ok(100..=599)))) {
            return Err(invalid());
        }
    }
    let mut result = json!({"providerErrors": errors, "providersChanged":receipt["changed"].as_bool().ok_or_else(invalid)?});
    if let Some(reason) = receipt.get("refreshError") {
        if !matches!(reason.as_str(), Some("snapshot_unavailable" | "profile_validation")) {
            return Err(invalid());
        }
        result["refreshError"] = reason.clone();
    }
    Ok(result)
}

pub(super) fn refresh_providers(
    runtime: &impl ProfileRuntime,
    dir: &Path,
    profile: &Profile,
    active: bool,
    names: &[&str],
    allowed: &dyn Fn() -> bool,
) -> io::Result<Value> {
    if names.is_empty(){return Ok(json!({"providerErrors":{},"providersChanged":false}))}
    if !allowed(){return Err(refused("World refresh authorization expired"))}
    if active {
        let receipt = native_request(&json!({"op":"refreshproviders"}))?;
        return provider_result(&receipt, names);
    }
    let temp=dir.join(".refresh-private");
    if temp.try_exists()?{fs::remove_dir_all(&temp)?}
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&temp)?;
    let rendered=next_runtime_config(dir, profile);
    let outcome=(||{
        render_with_origin(runtime, Path::new(&profile.source_file), &rendered, &profile.mode, profile.subscription_url(None).is_some())?;
        // A newly saved inactive preset may never have staged its rule files.
        // Use the matching app core and publish only validated resources.
        let core = "/usr/lib/elysium/world/world-core";
        let mut prepare = Command::new(core);
        prepare.env_clear().args(["native-prepare-v1", "prepare-refresh"])
            .arg(dir).arg(&rendered).arg(&temp);
        let prepared = crate::package_command::capture_observed(
            &mut prepare, 256 * 1024, Duration::from_secs(100), true,
            |_| if allowed() { Ok(()) } else { Err(refused("World refresh authorization expired")) },
        ).map_err(|_| io::Error::other("World subscription preparation interrupted"))?;
        if !prepared.status.success(){return Ok(json!({"providerErrors":{},"refreshError":"preparation","providersChanged":false}))}
        let mut cmd=Command::new(core);
        cmd.env_clear().arg("refresh-providers-offline").arg(temp.join("boot.json"));
        let output=crate::package_command::capture_observed(&mut cmd,256*1024,Duration::from_secs(45),false,|_|{
            if allowed(){Ok(())}else{Err(refused("World refresh authorization expired"))}
        }).map_err(|_|io::Error::other("World subscription refresh interrupted"))?;
        if !output.status.success(){return Err(io::Error::other("World subscription refresh interrupted"))}
        let receipt = provider_result(&serde_json::from_slice(&output.stdout)?, names)?;
        let failures = receipt["providerErrors"].as_object().unwrap().len();
        if receipt.get("refreshError").is_none() && failures < names.len() {
            if !allowed() { return Err(refused("World refresh authorization expired")); }
            let state_file = dir.parent().and_then(Path::parent)
                .ok_or_else(|| refused("World profile directory missing"))?.join("state.json");
            let mut state = read_state_at(&state_file)?;
            if state.active.as_deref() == Some(profile.id.as_str()) {
                return Err(refused("World profile changed during refresh"));
            }
            let entry = state.profiles.iter_mut()
                .find(|p| p.id == profile.id && p.revision == profile.revision && p.config_file == profile.config_file)
                .ok_or_else(|| refused("World profile changed during refresh"))?;
            let mut commit = Command::new(core);
            commit.env_clear().args(["native-prepare-v1", "commit-seeds"]).arg(dir).arg(&temp);
            let committed = crate::package_command::capture(
                &mut commit, 256 * 1024, Duration::from_secs(15), true,
            ).map_err(|_| io::Error::other("World rule cache publication interrupted"))?;
            if !committed.status.success() {
                return Err(io::Error::other("World rule cache publication failed"));
            }
            if !allowed() { return Err(refused("World refresh authorization expired")); }
            // This is the last accepted provider snapshot for this profile.
            // Keeping its rendered source also covers profiles never activated.
            fs::File::open(&rendered)?.sync_all()?;
            fs::File::open(dir)?.sync_all()?;
            entry.config_file = Some(rendered.display().to_string());
            write_atomic(&state_file, &serde_json::to_vec(&state)?)?;
        }
        Ok(receipt)
    })();
    let _=fs::remove_dir_all(&temp);
    outcome
}

#[derive(Debug)]
struct DownloadError(&'static str);

impl std::fmt::Display for DownloadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for DownloadError {}

pub(super) fn error_code(error: &io::Error) -> Option<&'static str> {
    Some(error.get_ref()?.downcast_ref::<DownloadError>()?.0)
}

fn failed(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, DownloadError(code))
}

pub(super) fn valid_url(url: &str) -> bool {
    if url.len() > 8192
        || url.contains(['"', '\\', '#'])
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?']).next())
        .is_some_and(|authority| !authority.is_empty() && !authority.contains('@'))
}

pub(super) fn legacy_url(source: &str) -> Option<String> {
    if source.len() > MAX_LEGACY_WRAPPER {
        return None;
    }
    let wrapper: Value = serde_json::from_str(source).ok()?;
    let url = wrapper["proxy-providers"]["subscription"]["url"].as_str()?;
    if !valid_url(url) {
        return None;
    }
    // Only the exact document generated by the previous URL import form
    // identifies a legacy subscription. Unrelated provider configs stay YAML.
    let original = json!({
        "proxy-providers": {"subscription": {
            "type": "http", "url": url, "interval": 3600, "path": "./providers/subscription.yaml"
        }},
        "proxy-groups": [{"name": "Proxies", "type": "select", "use": ["subscription"]}],
        "rules": ["MATCH,Proxies"],
    });
    (wrapper == original).then(|| url.to_owned())
}

pub(super) fn fetch(url: &str) -> io::Result<Download> {
    if !valid_url(url) {
        return Err(failed("world_download_invalid_request"));
    }
    let redirects = if url.starts_with("https://") {
        "=https"
    } else {
        "=http,https"
    };
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--proto-redir",
            redirects,
            "--disallow-username-in-url",
            "--location",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "8",
            "--max-time",
            "25",
            "--max-filesize",
            &MAX_IMPORT.to_string(),
            "--user-agent",
            "clash.meta/1.19.34",
            "--write-out",
            "\\n%header{subscription-userinfo}\\n%{http_code}\\n%{size_download}",
            "--config",
            "-",
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("world_download_tool_unavailable"))?;
    // Keep tokens out of process arguments, environment, and diagnostic text.
    let mut input = child.stdin.take().expect("piped curl configuration");
    let sent = writeln!(input, "url = \"{url}\"").is_ok();
    drop(input);
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("piped curl response")
        .take((MAX_IMPORT + MAX_TRAILER + 1) as u64)
        .read_to_end(&mut bytes);
    if !sent || read.is_err() || bytes.len() > MAX_IMPORT + MAX_TRAILER {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed(if bytes.len() > MAX_IMPORT + MAX_TRAILER {
            "world_download_too_large"
        } else {
            "world_download_connect_failed"
        }));
    }
    let status = child
        .wait()
        .map_err(|_| failed("world_download_connect_failed"))?;
    if !status.success() {
        return Err(failed(match status.code() {
            Some(1 | 3) => "world_download_invalid_request",
            Some(28) => "world_download_timeout",
            Some(47) => "world_download_http_rejected",
            Some(51 | 58 | 60 | 77 | 80 | 82 | 83 | 90 | 91) => "world_download_tls_failed",
            Some(63) => "world_download_too_large",
            _ => "world_download_connect_failed",
        }));
    }
    decode_response(bytes)
}

fn decode_response(mut bytes: Vec<u8>) -> io::Result<Download> {
    let bad = || failed("world_download_connect_failed");
    let size_at = bytes.iter().rposition(|b| *b == b'\n').ok_or_else(bad)?;
    let size = std::str::from_utf8(&bytes[size_at + 1..])
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or_else(bad)?;
    let status_at = size_at
        .checked_sub(4)
        .filter(|i| bytes[*i] == b'\n')
        .ok_or_else(bad)?;
    if size > MAX_IMPORT || size >= status_at || bytes[size] != b'\n' {
        return Err(bad());
    }
    let http = std::str::from_utf8(&bytes[status_at + 1..size_at])
        .ok()
        .and_then(|value| value.parse::<u16>().ok());
    match http {
        Some(200..=299) if size > 0 => {
            let info = quota(&bytes[size + 1..status_at]);
            bytes.truncate(size);
            if let Ok(body) = std::str::from_utf8(&bytes) {
                let body = body.trim_start_matches('\u{feff}').trim();
                if body.is_empty() {
                    return Err(failed("world_download_empty"));
                }
                // Some subscription endpoints label valid Clash YAML as HTML.
                // Identify an actual returned web page by its markup instead.
                if let Some(markup) = body.strip_prefix('<')
                    && let Some(tag) = markup.split(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>')).next()
                    && ["!doctype", "html", "head", "body", "br"]
                        .iter().any(|candidate| tag.eq_ignore_ascii_case(candidate))
                {
                    return Err(failed("world_subscription_not_config"));
                }
            }
            Ok(Download { bytes, info })
        }
        _ => Err(failed(match http {
            Some(200..=299) => "world_download_empty",
            Some(401) => "world_download_http_unauthorized",
            Some(403) => "world_download_http_forbidden",
            Some(404 | 410) => "world_download_http_not_found",
            Some(429) => "world_download_http_rate_limited",
            Some(500..=599) => "world_download_http_server_failed",
            _ => "world_download_http_rejected",
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_refresh_receipt_accepts_only_declared_names_and_public_failure_codes() {
        let result = provider_result(&json!({"changed":true,"providerErrors":{"mitce":"http_403"}}), &["WD", "mitce"]).unwrap();
        assert_eq!(result["providersChanged"], true);
        assert_eq!(result["providerErrors"], json!({"mitce":"http_403"}));
        assert!(provider_result(&json!({"changed":false,"providerErrors":{"bad":"http_403"}}), &["WD"]).is_err());
        assert!(provider_result(&json!({"changed":false,"providerErrors":{"WD":"sensitive URL"}}), &["WD"]).is_err());
        assert!(provider_result(&json!({"changed":false,"providerErrors":{},"refreshError":"sensitive details"}), &["WD"]).is_err());
    }

    #[test]
    fn migrated_links_only_match_the_previous_import_form() {
        let profile = r#"{"proxy-providers":{"subscription":{"type":"http","url":"https://example.invalid/sub?key=secret","interval":3600,"path":"./providers/subscription.yaml"}},"proxy-groups":[{"name":"Proxies","type":"select","use":["subscription"]}],"rules":["MATCH,Proxies"]}"#;
        assert_eq!(
            legacy_url(profile).as_deref(),
            Some("https://example.invalid/sub?key=secret")
        );
        assert!(legacy_url(&profile.replace("3600", "7200")).is_none());
        assert!(legacy_url(&profile.replace("MATCH,Proxies", "MATCH,DIRECT")).is_none());
        assert!(!valid_url("https://example.invalid/\nheader=bad"));
        assert!(!valid_url("https://user:password@example.invalid/"));
        assert!(!valid_url("file:///tmp/subscription"));
    }

    #[test]
    fn quota_response_keeps_body_bytes_and_only_supported_numeric_fields() {
        let body = b"proxies: []\n\n";
        let mut bytes = body.to_vec();
        bytes.extend_from_slice(
            b"\n Upload=0; download=45; total=600; expire=0; token=secret\n200\n",
        );
        bytes.extend_from_slice(body.len().to_string().as_bytes());
        let download = decode_response(bytes).unwrap();
        assert_eq!(download.bytes, body);
        assert_eq!(
            json!(download.info),
            json!({"upload":0,"download":45,"total":600,"expire":0})
        );
        assert!(quota(b"token=secret; total=unknown; upload=-1").is_none());
        assert!(decode_response(b"x\n\n403\n1".to_vec()).is_err());
        assert!(decode_response(b"x\n\n200\n2".to_vec()).is_err());
        assert!(
            decode_response(b"x\n\n200\n1".to_vec())
                .unwrap()
                .info
                .is_none()
        );
    }

    #[test]
    fn airport_refresh_reads_only_the_final_response_quota_after_redirect() {
        let server = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = server.local_addr().unwrap();
        let body = b"proxies: []\n";
        let thread = std::thread::spawn(move || {
            for redirected in [false, true] {
                let (mut socket, _) = server.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                // Providers may negotiate entirely different documents for
                // the same URL. Model the alternative base64 URI response so
                // an unrecognized client cannot pass the body assertion.
                let is_clash = request.split(|byte| *byte == b'\n')
                    .any(|line| line == b"User-Agent: clash.meta/1.19.34\r");
                if redirected && is_clash {
                    write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSubscription-Userinfo: download=35; total=200\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
                    socket.write_all(body).unwrap();
                } else if redirected {
                    let uri_list = b"dHJvamFuOi8vZml4dHVyZUBleGFtcGxlLmludmFsaWQ6NDQz";
                    write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", uri_list.len()).unwrap();
                    socket.write_all(uri_list).unwrap();
                } else {
                    write!(socket, "HTTP/1.1 302 Found\r\nLocation: http://{address}/final\r\nSubscription-Userinfo: total=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            }
        });
        let result = fetch(&format!("http://{address}/airport")).unwrap();
        thread.join().unwrap();
        assert_eq!(result.bytes, body);
        assert_eq!(json!(result.info), json!({"total":200,"download":35}));
    }

    #[test]
    fn a_success_status_can_return_a_web_page_instead_of_a_subscription() {
        for (body, code) in [
            ("\u{feff} \n<!DOCTYPE html><html>private activation message</html>", "world_subscription_not_config"),
            ("<HTML lang=\"en\">login</HTML>", "world_subscription_not_config"),
            ("\u{feff} \r\n ", "world_download_empty"),
        ] {
            let bytes = format!("{body}\n\n200\n{}", body.len()).into_bytes();
            let error = decode_response(bytes).err().expect("invalid subscription response");
            assert_eq!(error_code(&error), Some(code));
        }
    }
}
