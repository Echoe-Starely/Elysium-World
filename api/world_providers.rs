//! Bounded provider downloads for a versioned, atomic World source import.
use super::*;
use std::time::Instant;

#[derive(Serialize)]
pub(super) struct Bundle {
    pub providers: BTreeMap<String, String>,
    pub pending: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    name: String,
    url: String,
    #[serde(default, rename = "userAgent")]
    user_agent: Option<String>,
    #[serde(default)]
    headers: super::download::Headers,
}

pub(super) fn download(
    home: &Home,
    input: &Path,
    input_bytes: usize,
    allowed: &impl Fn() -> bool,
) -> io::Result<Bundle> {
    let plan = command(&["provider-plan".into(), input.into()]).map_err(|error| {
        if error.kind() != io::ErrorKind::Unsupported {
            return error;
        }
        io::Error::new(
            io::ErrorKind::Unsupported,
            "World provider configuration is not supported",
        )
    })?;
    let requests: Vec<Request> = serde_json::from_value(plan)?;
    if requests.len() > 16 {
        return Err(refused("World provider count exceeded"));
    }
    let (resolved, pending) = resolve_partial(
        requests,
        input_bytes,
        allowed,
        |request, remaining, limit| {
            let bytes = super::download::fetch_with_headers(
                &request.url,
                request.user_agent.as_deref(),
                &request.headers,
                remaining,
                limit,
            )
            .map_err(|error| super::download::for_stage(error, super::download::Stage::Provider))?;
            String::from_utf8(bytes).map_err(|_| refused("World provider text is invalid"))
        },
    )?;
    home.validate()?;
    Ok(Bundle {
        providers: resolved,
        pending,
    })
}

fn pending_error(error: &io::Error) -> Option<&'static str> {
    let code = super::download::code(error).or_else(|| match error.to_string().as_str() {
        "world_provider_http_forbidden" => Some("world_provider_http_forbidden"),
        _ => None,
    })?;
    Some(match code {
        "world_provider_connect_failed"
        | "world_provider_timeout"
        | "world_provider_tls_failed"
        | "world_provider_http_unauthorized"
        | "world_provider_http_forbidden"
        | "world_provider_http_not_found"
        | "world_provider_http_rate_limited"
        | "world_provider_http_server_failed"
        | "world_provider_http_rejected"
        | "world_provider_tool_unavailable"
        | "world_provider_empty" => code,
        _ => return None,
    })
}

fn resolve_partial(
    requests: Vec<Request>,
    input_bytes: usize,
    allowed: &impl Fn() -> bool,
    mut fetch: impl FnMut(&Request, usize, Duration) -> io::Result<String>,
) -> io::Result<(BTreeMap<String, String>, BTreeMap<String, String>)> {
    if requests.len() > 16 || input_bytes > MAX_IMPORT {
        return Err(refused("World provider limit exceeded"));
    }
    let mut result = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut fetched = BTreeMap::<(String, Option<String>, super::download::Headers), Result<String, &'static str>>::new();
    let mut remaining = MAX_IMPORT.saturating_sub(input_bytes);
    let deadline = Instant::now() + Duration::from_secs(45);
    for request in requests {
        if request.name.is_empty()
            || request.name.len() > 128
            || request.name.chars().any(char::is_control)
            || request.user_agent.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || result.contains_key(&request.name)
            || pending.contains_key(&request.name)
            || !super::download::valid_headers(&request.headers)
            || !allowed()
            || Instant::now() >= deadline
        {
            return Err(refused("World provider request refused"));
        }
        validate_url(&request.url)?;
        let key = (
            request.url.clone(),
            request.user_agent.clone(),
            request.headers.clone(),
        );
        let fetched_result = if let Some(existing) = fetched.get(&key) {
            existing.clone()
        } else {
            let limit = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(15));
            let cached = match fetch(&request, remaining, limit) {
                Ok(text) => Ok(text),
                Err(error) => match pending_error(&error) {
                    Some(code) => Err(code),
                    None => return Err(error),
                },
            };
            fetched.insert(key.clone(), cached.clone());
            cached
        };
        match fetched_result {
            Ok(payload) => {
                remaining = remaining
                    .checked_sub(payload.len())
                    .ok_or_else(|| refused("World provider input limit exceeded"))?;
                result.insert(request.name, payload);
            }
            Err(code) => {
                pending.insert(request.name, code.to_owned());
            }
        }
    }
    if !allowed() {
        return Err(refused("World provider authorization expired"));
    }
    Ok((result, pending))
}

fn resolve(
    requests: Vec<Request>,
    input_bytes: usize,
    allowed: &impl Fn() -> bool,
    mut fetch: impl FnMut(&Request, usize, Duration) -> io::Result<String>,
) -> io::Result<BTreeMap<String, String>> {
    if requests.len() > 16 || input_bytes > MAX_IMPORT {
        return Err(refused("World provider limit exceeded"));
    }
    let mut result = BTreeMap::new();
    let mut fetched = BTreeMap::<(String, Option<String>, super::download::Headers), String>::new();
    let mut remaining = MAX_IMPORT.saturating_sub(input_bytes);
    let deadline = Instant::now() + Duration::from_secs(45);
    for request in requests {
        if request.name.is_empty()
            || request.name.len() > 128
            || request.name.chars().any(char::is_control)
            || request.user_agent.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > 512 || value.chars().any(char::is_control)
            })
            || result.contains_key(&request.name)
            || !super::download::valid_headers(&request.headers)
            || !allowed()
            || Instant::now() >= deadline
        {
            return Err(refused("World provider request refused"));
        }
        validate_url(&request.url)?;
        let key = (
            request.url.clone(),
            request.user_agent.clone(),
            request.headers.clone(),
        );
        let payload = if let Some(existing) = fetched.get(&key) {
            existing.clone()
        } else {
            let limit = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(15));
            let text = fetch(&request, remaining, limit)?;
            fetched.insert(key, text.clone());
            text
        };
        remaining = remaining
            .checked_sub(payload.len())
            .ok_or_else(|| refused("World provider input limit exceeded"))?;
        result.insert(request.name, payload);
    }
    if !allowed() {
        return Err(refused("World provider authorization expired"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(name: &str) -> Request {
        Request {
            name: name.into(),
            url: "https://example.invalid/provider".into(),
            user_agent: None,
            headers: BTreeMap::new(),
        }
    }
    #[test]
    fn world_provider_user_agent_is_passed_and_part_of_cache_identity() {
        let mut one = request("one");
        one.user_agent = Some("clash-test".into());
        let mut two = request("two");
        two.user_agent = Some("different-test".into());
        let mut seen = Vec::new();
        resolve(vec![one, two], 0, &|| true, |request, _, _| {
            seen.push(request.user_agent.clone());
            Ok("proxies: []".into())
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![Some("clash-test".into()), Some("different-test".into())]
        );
        let mut bad = request("bad");
        bad.user_agent = Some("x\nHeader: value".into());
        assert!(
            resolve(vec![bad], 0, &|| true, |_, _, _| panic!(
                "invalid header sent"
            ))
            .is_err()
        );
    }
    #[test]
    fn private_authorization_headers_are_forwarded_and_separate_download_cache_entries() {
        let mut one = request("one");
        one.headers
            .insert("Authorization".into(), vec!["Bearer one".into()]);
        let mut two = request("two");
        two.headers
            .insert("Authorization".into(), vec!["Bearer two".into()]);
        let mut seen = Vec::new();
        resolve(vec![one, two], 0, &|| true, |request, _, _| {
            seen.push(request.headers["Authorization"][0].clone());
            Ok("proxies: []".into())
        })
        .unwrap();
        assert_eq!(seen, vec!["Bearer one", "Bearer two"]);
        let mut bad = request("bad");
        bad.headers.insert(
            "Authorization".into(),
            vec!["fixture\r\nInjected: value".into()],
        );
        assert!(
            resolve(vec![bad], 0, &|| true, |_, _, _| panic!(
                "invalid private header must not be sent"
            ))
            .is_err()
        );
    }

    #[test]
    fn world_provider_downloads_deduplicate_urls_and_recheck_authorization() {
        let mut calls = 0;
        let result = resolve(
            vec![request("one"), request("two")],
            128,
            &|| true,
            |_, limit, timeout| {
                calls += 1;
                assert_eq!(limit, MAX_IMPORT - 128);
                assert!(timeout <= Duration::from_secs(15));
                Ok("proxies: []".into())
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(result.len(), 2);
        let allowed = std::cell::Cell::new(true);
        assert!(
            resolve(vec![request("one")], 128, &|| allowed.get(), |_, _, _| {
                allowed.set(false);
                Ok("proxies: []".into())
            })
            .is_err()
        );
        assert!(
            resolve(vec![request("one")], 128, &|| false, |_, _, _| panic!(
                "unauthorized fetch"
            ))
            .is_err()
        );
    }

    #[test]
    fn world_provider_downloads_reject_invalid_urls_duplicates_and_aggregate_overflow() {
        let mut bad = request("bad");
        bad.url = "file:///etc/shadow".into();
        assert!(resolve(vec![bad], 0, &|| true, |_, _, _| panic!("local file read")).is_err());
        assert!(
            resolve(
                vec![request("same"), request("same")],
                0,
                &|| true,
                |_, _, _| Ok("valid".into())
            )
            .is_err()
        );
        assert!(
            resolve(
                vec![request("big")],
                MAX_IMPORT - 1,
                &|| true,
                |_, _, _| Ok("too big".into())
            )
            .is_err()
        );
        let result = resolve(vec![request("offline")], 0, &|| true, |_, _, _| {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "download failed",
            ))
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn partial_provider_resolution_keeps_success_and_records_transport_failure() {
        let good = request("kuromis");
        let bad = request("良心云");
        let (resolved, pending) = resolve_partial(
            vec![good, bad],
            128,
            &|| true,
            |request, _, _| {
                if request.name == "良心云" {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "world_provider_http_forbidden",
                    ));
                }
                Ok("proxies: []".into())
            },
        )
        .unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(pending.get("良心云").map(String::as_str), Some("world_provider_http_forbidden"));
    }
}
