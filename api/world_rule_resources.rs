//! Host-owned binary rule downloads; the core receives only offline snapshots.
use super::*;
use std::time::Instant;
const MAX_RESOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_BYTES: usize = 4 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    name: String,
    url: String,
    size_limit: usize,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default, rename = "userAgent")]
    user_agent: Option<String>,
    #[serde(default)]
    headers: super::download::Headers,
}
pub(super) fn download(
    home: &Home,
    input: &Path,
    allowed: &impl Fn() -> bool,
) -> io::Result<BTreeMap<String, String>> {
    let plan = command(&["rule-plan".into(), input.into()])?;
    let requests: Vec<Request> = serde_json::from_value(plan)?;
    let result = resolve(requests, allowed, |request, remaining, timeout| {
        let fetch = if request.kind.is_some() {
            super::download::fetch_with_world_fallback
        } else {
            super::download::fetch_with_headers
        };
        let bytes = fetch(
            &request.url,
            request.user_agent.as_deref(),
            &request.headers,
            remaining,
            timeout,
        )
        .map_err(|error| super::download::for_stage(error, super::download::Stage::Rule))?;
        if let Some(kind) = &request.kind {
            private_state::replace_recoverable(
                &home.directory,
                c"geodata.input",
                c"geodata.incoming",
                &bytes,
            )?;
            let result = (|| {
                let bytes = capture_world(
                    &[
                        "geodata-snapshot".into(),
                        input.into(),
                        kind.into(),
                        home.path.join("geodata.input").into(),
                    ],
                    8 * 1024 * 1024 + 65536,
                    Duration::from_secs(15),
                )?;
                let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                let text = value["snapshot"]
                    .as_str()
                    .ok_or_else(|| refused("invalid geographic snapshot"))?;
                if !text.len().is_multiple_of(2) || text.len() > MAX_SINGLE_BYTES * 2 {
                    return Err(refused("invalid geographic snapshot"));
                }
                text.as_bytes()
                    .chunks_exact(2)
                    .map(|pair| {
                        let text = std::str::from_utf8(pair)
                            .map_err(|_| refused("invalid geographic snapshot"))?;
                        u8::from_str_radix(text, 16)
                            .map_err(|_| refused("invalid geographic snapshot"))
                    })
                    .collect::<io::Result<Vec<u8>>>()
            })();
            if unsafe { libc::unlinkat(home.directory.as_raw_fd(), c"geodata.input".as_ptr(), 0) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
            home.directory.sync_all()?;
            return result;
        }
        Ok(bytes)
    })?;
    home.validate()?;
    Ok(result)
}
fn resolve(
    requests: Vec<Request>,
    allowed: &impl Fn() -> bool,
    mut fetch: impl FnMut(&Request, usize, Duration) -> io::Result<Vec<u8>>,
) -> io::Result<BTreeMap<String, String>> {
    if requests.len() > 66 {
        return Err(refused("World rule resource count"));
    }
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut remaining = MAX_RESOURCE_BYTES;
    let mut result = BTreeMap::new();
    let mut cached = BTreeMap::<(String, Option<String>, super::download::Headers), Vec<u8>>::new();
    for request in requests {
        if request.name.is_empty()
            || request.name.len() > 128
            || request.name.chars().any(char::is_control)
            || request.user_agent.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || result.contains_key(&request.name)
            || !super::download::valid_headers(&request.headers)
            || request.size_limit == 0
            || request.size_limit
                > if request.kind.is_some() {
                    24 * 1024 * 1024
                } else {
                    MAX_SINGLE_BYTES
                } || request.kind.as_ref().is_some_and(|kind| {
            !matches!(
                (kind.as_str(), request.name.as_str(), request.url.as_str()),
                (
                    "geosite",
                    ".world-geosite",
                    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat"
                ) | (
                    "geoip",
                    ".world-geoip",
                    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat"
                )
            )
        }) || !allowed() || Instant::now() >= deadline
        {
            return Err(refused("World rule resource refused"));
        }
        validate_url(&request.url)?;
        let limit = if request.kind.is_some() {
            request.size_limit
        } else {
            remaining.min(request.size_limit)
        };
        if limit == 0 {
            return Err(refused("World rule resource budget"));
        }
        let key = (
            request.url.clone(),
            request.user_agent.clone(),
            request.headers.clone(),
        );
        let payload = if let Some(bytes) = cached.get(&key) {
            bytes.clone()
        } else {
            let timeout = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(15));
            let bytes = fetch(&request, limit, timeout)?;
            cached.insert(key, bytes.clone());
            bytes
        };
        if payload.is_empty()
            || payload.len() > remaining.min(MAX_SINGLE_BYTES).min(request.size_limit)
            || !allowed()
        {
            return Err(refused("World rule resource budget or authorization"));
        }
        remaining -= payload.len();
        let mut encoded = String::with_capacity(payload.len() * 2);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in payload {
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 15) as usize] as char)
        }
        result.insert(request.name, encoded);
    }
    if !allowed() || Instant::now() >= deadline {
        return Err(refused("World rule resource authorization expired"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(name: &str) -> Request {
        Request {
            name: name.into(),
            url: "https://example.invalid/rules.mrs".into(),
            size_limit: 4096,
            kind: None,
            user_agent: None,
            headers: BTreeMap::new(),
        }
    }
    #[test]
    fn world_geographic_downloads_require_owned_source_and_budget_selected_bytes() {
        let mut geo = request(".world-geoip");
        geo.kind = Some("geoip".into());
        geo.url =
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat".into();
        geo.size_limit = 24 * 1024 * 1024;
        let selected = resolve(vec![geo], &|| true, |request, limit, _| {
            assert_eq!(request.kind.as_deref(), Some("geoip"));
            assert_eq!(limit, 24 * 1024 * 1024);
            Ok(vec![1; 1024])
        })
        .unwrap();
        assert_eq!(selected[".world-geoip"].len(), 2048);
        let mut bad = request(".world-geoip");
        bad.kind = Some("geoip".into());
        assert!(
            resolve(vec![bad], &|| true, |_, _, _| panic!(
                "unowned geographic source"
            ))
            .is_err()
        );
    }
    #[test]
    fn world_rule_download_is_binary_bounded_and_rechecks_authorization() {
        let mut calls = 0;
        let value = resolve(
            vec![request("a"), request("b")],
            &|| true,
            |_, limit, timeout| {
                calls += 1;
                assert_eq!(limit, 4096);
                assert!(timeout <= Duration::from_secs(15));
                Ok(vec![0, 255, 128])
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(value["a"], "00ff80");
        assert_eq!(value["a"], value["b"]);
        let allowed = std::cell::Cell::new(true);
        assert!(
            resolve(vec![request("a")], &|| allowed.get(), |_, _, _| {
                allowed.set(false);
                Ok(vec![1])
            })
            .is_err()
        );
        assert!(
            resolve(vec![request("a")], &|| false, |_, _, _| panic!(
                "unauthorized download"
            ))
            .is_err()
        );
    }
    #[test]
    fn rule_provider_private_headers_are_forwarded_and_separate_download_cache_entries() {
        let mut one = request("one");
        one.headers
            .insert("Authorization".into(), vec!["Bearer one".into()]);
        let mut two = request("two");
        two.headers
            .insert("Authorization".into(), vec!["Bearer two".into()]);
        let mut seen = Vec::new();
        resolve(vec![one, two], &|| true, |request, _, _| {
            seen.push(request.headers["Authorization"][0].clone());
            Ok(vec![1])
        })
        .unwrap();
        assert_eq!(seen, vec!["Bearer one", "Bearer two"]);
    }
    #[test]
    fn world_rule_download_rejects_local_paths_duplicates_and_oversize() {
        let mut bad = request("a");
        bad.url = "file:///etc/shadow".into();
        assert!(resolve(vec![bad], &|| true, |_, _, _| panic!("local file read")).is_err());
        assert!(
            resolve(vec![request("a"), request("a")], &|| true, |_, _, _| Ok(
                vec![1]
            ))
            .is_err()
        );
        assert!(resolve(vec![request("a")], &|| true, |_, _, _| Ok(vec![1; 4097])).is_err());
    }
}
