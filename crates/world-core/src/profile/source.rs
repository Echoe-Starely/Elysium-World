use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use elysium_world::subscription::{Catalog, MAX_INPUT_BYTES};
use reqwest::{Client, Url, header::USER_AGENT};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use super::{Graph, invalid};

fn download_url(input: &str) -> io::Result<Url> {
    let url = Url::parse(input).map_err(|_| invalid("invalid subscription URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("unsupported subscription URL"));
    }
    Ok(url)
}

async fn download(
    client: &Client,
    input: &str,
    agent: Option<&str>,
    headers: &BTreeMap<String, Vec<String>>,
    budget: &mut usize,
) -> io::Result<Vec<u8>> {
    let mut url = download_url(input)?;
    let mut include_private = true;
    let mut redirects = 0;
    let mut response = loop {
        let mut request = client.get(url.clone()).header(
            USER_AGENT,
            agent
                .filter(|_| include_private)
                .unwrap_or("clash.meta/1.19.34"),
        );
        if include_private {
            for (name, values) in headers {
                for value in values {
                    request = request.header(name, value);
                }
            }
        }
        let response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                io::Error::new(io::ErrorKind::TimedOut, "subscription request timed out")
            } else {
                invalid("subscription download failed")
            }
        })?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            break response;
        }
        if redirects >= 5 {
            return Err(invalid("too many subscription redirects"));
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| invalid("invalid subscription redirect"))?;
        let next = url
            .join(location)
            .map_err(|_| invalid("invalid subscription redirect"))?;
        let next = download_url(next.as_str())?;
        if url.scheme() == "https" && next.scheme() == "http" {
            return Err(invalid("insecure subscription redirect"));
        }
        include_private &= url.origin() == next.origin();
        url = next;
        redirects += 1;
    };
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "subscription HTTP status {}",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|n| n > *budget as u64)
    {
        return Err(invalid("subscription size budget exceeded"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| invalid("incomplete subscription download"))?
    {
        if chunk.len() > *budget {
            *budget = 0;
            return Err(invalid("subscription size budget exceeded"));
        }
        *budget -= chunk.len();
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn read_main(source: &str, base: &Path, client: &Client) -> io::Result<Vec<u8>> {
    if source.starts_with("https://") || source.starts_with("http://") {
        let mut budget = MAX_INPUT_BYTES;
        return download(client, source, None, &BTreeMap::new(), &mut budget).await;
    }
    let mut contents = Vec::new();
    tokio::fs::File::open(base.join(source))
        .await?
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut contents)
        .await?;
    if contents.len() > MAX_INPUT_BYTES {
        return Err(invalid("profile file too large"));
    }
    Ok(contents)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inputs {
    document: String,
    providers: BTreeMap<String, String>,
}

impl Inputs {
    pub(crate) fn provider_count(&self) -> usize {
        self.providers.len()
    }
    pub(crate) fn has_provider(&self, name: &str) -> bool {
        self.providers.contains_key(name)
    }
    pub(crate) fn has_remote_providers(&self) -> bool {
        !self.providers.is_empty()
    }
    pub(super) fn compile(&self, base: &Path, allow_files: bool) -> io::Result<Graph> {
        let catalog = Catalog::parse_for_routing(self.document.as_bytes(), &self.providers)
            .map_err(io::Error::other)?;
        Graph::compile_at(catalog, base, allow_files)
    }
}

pub(super) async fn read(
    source: &str,
    base: &Path,
    offline: bool,
    seeds: &BTreeMap<String, PathBuf>,
) -> io::Result<Inputs> {
    Ok(load(source, base, offline, seeds, None, false).await?.0)
}

pub(crate) type ProviderErrors = BTreeMap<String, String>;

fn error_code(error: &io::Error) -> String {
    let message = error.to_string();
    if let Some(status) = message.strip_prefix("subscription HTTP status ") {
        return format!("http_{status}");
    }
    match message.as_str() {
        _ if error.kind() == io::ErrorKind::TimedOut => "timeout",
        "invalid provider encoding" | "invalid provider node list" => "invalid_content",
        "subscription size budget exceeded" => "size_limit",
        "too many subscription redirects"
        | "invalid subscription redirect"
        | "insecure subscription redirect" => "redirect",
        _ => "download",
    }
    .into()
}

pub(crate) async fn refresh(
    source: &str,
    base: &Path,
    previous: Option<&Inputs>,
) -> io::Result<(Inputs, ProviderErrors)> {
    load(source, base, false, &BTreeMap::new(), previous, true).await
}

async fn load(
    source: &str,
    base: &Path,
    offline: bool,
    seeds: &BTreeMap<String, PathBuf>,
    previous: Option<&Inputs>,
    refresh: bool,
) -> io::Result<(Inputs, ProviderErrors)> {
    // Fetches belong to the subscription control plane. Do not pick up a
    // desktop's proxy; redirect header handling is explicit in download().
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| invalid("subscription HTTP client unavailable"))?;
    if offline && (source.starts_with("https://") || source.starts_with("http://")) {
        return Err(invalid("offline check needs a local profile"));
    }
    let input = read_main(source, base, &client).await?;
    let (input, requests) = tokio::task::spawn_blocking(move || {
        Catalog::provider_requests(&input).map(|requests| (input, requests))
    })
    .await
    .map_err(|_| invalid("subscription parsing task failed"))?
    .map_err(io::Error::other)?;
    let mut budget = MAX_INPUT_BYTES - input.len();
    let mut providers = BTreeMap::new();
    let mut first_error = None;
    let mut issues = BTreeMap::new();
    // Bind fallback to the exact parent document. A renamed source or changed
    // URL/headers must never inherit a snapshot from the old subscription.
    let previous = previous.filter(|old| old.document.as_bytes() == input);
    for request in requests {
        let seed = if let Some(path) = seeds.get(&request.name) {
            match tokio::fs::File::open(path).await {
                Ok(file) => {
                    let mut data = Vec::new();
                    file.take(budget as u64 + 1).read_to_end(&mut data).await?;
                    if data.len() > budget {
                        return Err(invalid("provider cache exceeds size budget"));
                    }
                    budget -= data.len();
                    Some(data)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && !offline => None,
                Err(_) => return Err(invalid("unavailable provider cache")),
            }
        } else {
            None
        };
        let result = if let Some(data) = seed {
            Ok(data)
        } else if offline {
            Err(invalid("offline check needs materialized providers"))
        } else {
            download(
                &client,
                &request.url,
                request.user_agent.as_deref(),
                &request.headers,
                &mut budget,
            )
            .await
        }
        .and_then(|data| String::from_utf8(data).map_err(|_| invalid("invalid provider encoding")));
        let result = if refresh {
            match result {
                Ok(text) => tokio::task::spawn_blocking(move || {
                    let doc = Catalog::validated_provider_document(text.as_bytes())
                        .map_err(|_| invalid("invalid provider node list"))?;
                    crate::dns::provider_hosts::validate_provider(&doc)
                        .map_err(|_| invalid("invalid provider node list"))?;
                    Ok(text)
                })
                .await
                .map_err(|_| invalid("provider validation interrupted"))?,
                Err(error) => Err(error),
            }
        } else {
            result
        };
        match result {
            Ok(text) => {
                providers.insert(request.name, text);
            }
            Err(error) => {
                if refresh {
                    issues.insert(request.name.clone(), error_code(&error));
                    if let Some(old) = previous.and_then(|old| old.providers.get(&request.name)) {
                        providers.insert(request.name, old.clone());
                    }
                } else {
                    first_error.get_or_insert(error);
                }
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok((
        Inputs {
            document: String::from_utf8(input).map_err(|_| invalid("invalid profile encoding"))?,
            providers,
        },
        issues,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn http_reply(listener: TcpListener, response: String) -> String {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 8192);
        }
        stream.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(bytes).unwrap().to_ascii_lowercase()
    }

    #[tokio::test]
    async fn cross_origin_redirect_drops_private_headers_and_enforces_body_budget() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/subscription", first.local_addr().unwrap());
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/payload\r\nContent-Length: 0\r\n\r\n",
            second.local_addr().unwrap()
        );
        let a = tokio::spawn(http_reply(first, redirect));
        let b = tokio::spawn(http_reply(
            second,
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".into(),
        ));
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let headers = BTreeMap::from([("X-Private".into(), vec!["fixture".into()])]);
        let mut budget = 4;
        let err = download(&client, &url, Some("private-agent"), &headers, &mut budget)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "subscription size budget exceeded");
        assert!(a.await.unwrap().contains("x-private: fixture"));
        let dest = b.await.unwrap();
        assert!(!dest.contains("x-private"));
        assert!(!dest.contains("private-agent"));
    }

    #[tokio::test]
    async fn a_failed_provider_still_checks_later_providers_and_rejects_the_candidate() {
        let main = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let main_url = format!("http://{}/root", main.local_addr().unwrap());
        let document = serde_json::json!({"proxy-providers":{
            "A":{"type":"http","url":format!("http://{}/first",first.local_addr().unwrap())},
            "B":{"type":"http","url":format!("http://{}/second",second.local_addr().unwrap())}
        }})
        .to_string();
        let ok = |data: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{data}",
                data.len()
            )
        };
        let a = tokio::spawn(http_reply(main, ok(&document)));
        let b = tokio::spawn(http_reply(
            first,
            "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".into(),
        ));
        let c = tokio::spawn(http_reply(second, ok("proxies: []")));
        let error = super::read(&main_url, Path::new("."), false, &BTreeMap::new())
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "subscription HTTP status 503");
        assert!(a.await.unwrap().starts_with("get /root "));
        assert!(b.await.unwrap().starts_with("get /first "));
        let second = tokio::time::timeout(Duration::from_secs(2), c)
            .await
            .unwrap()
            .unwrap();
        assert!(second.starts_with("get /second "));
    }
}
