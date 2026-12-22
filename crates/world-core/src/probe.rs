use crate::{BoxStream, profile::Route, socks::Target};
use reqwest::Url;
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;

const DEFAULT: &str = "https://www.gstatic.com/generate_204";

#[derive(Clone)]
pub(crate) struct Check {
    url: Url,
    codes: Vec<(u16, u16)>,
}

impl Check {
    pub(crate) fn new(url: Option<&str>, expected: Option<&str>) -> io::Result<Self> {
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid health check URL or status range",
            )
        };
        let raw = url.unwrap_or(DEFAULT);
        let url = Url::parse(raw).map_err(|_| bad())?;
        if raw.len() > 2048
            || !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || url.password().is_some()
            || !url.username().is_empty()
            || url.fragment().is_some()
        {
            return Err(bad());
        }
        let mut codes = Vec::new();
        let expected = expected.unwrap_or("*");
        if expected != "*" {
            let code = |s: &str| {
                s.parse::<u16>()
                    .ok()
                    .filter(|v| (100..=599).contains(v))
                    .ok_or_else(bad)
            };
            for spec in expected.split('/') {
                let (lo, hi) = spec.split_once('-').unwrap_or((spec, spec));
                let range = (code(lo)?, code(hi)?);
                if range.0 > range.1 || codes.len() >= 32 {
                    return Err(bad());
                }
                codes.push(range);
            }
        }
        Ok(Self { url, codes })
    }

    async fn connect(&self, route: &Route) -> io::Result<BoxStream> {
        let host = self.url.host_str().unwrap();
        let port = self.url.port_or_known_default().unwrap();
        let target = Target::new(host, port)?;
        let stream = crate::open_route(route, &target)
            .await
            .map_err(|e| io::Error::new(e.kind, e.stage))?;
        if self.url.scheme() == "https" {
            let name =
                rustls::pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
                    .map_err(|_| io::Error::other("invalid health check TLS name"))?;
            Ok(Box::new(
                TlsConnector::from(Arc::new(crate::tls::client_config(None)?))
                    .connect(name, stream)
                    .await?,
            ))
        } else {
            Ok(stream)
        }
    }

    fn request_target(&self) -> (String, String) {
        let host = self.url.host_str().unwrap();
        let mut path = self.url.path().to_owned();
        if let Some(query) = self.url.query() {
            path.push('?');
            path.push_str(query);
        }
        let authority = self
            .url
            .port()
            .map(|p| format!("{host}:{p}"))
            .unwrap_or_else(|| host.to_owned());
        (path, authority)
    }

    pub(crate) async fn run(&self, route: &Route) -> io::Result<u64> {
        let started = Instant::now();
        let mut stream = self.connect(route).await?;
        let (path, authority) = self.request_target();
        stream
            .write_all(
                format!("HEAD {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        stream.flush().await?;
        let mut line = String::new();
        BufReader::new(stream.take(1024))
            .read_line(&mut line)
            .await?;
        let mut fields = line.split_ascii_whitespace();
        if !line.ends_with('\n')
            || !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            || !fields
                .next()
                .and_then(|v| v.parse::<u16>().ok())
                .is_some_and(|v| {
                    (100..=599).contains(&v)
                        && (self.codes.is_empty()
                            || self.codes.iter().any(|(lo, hi)| (*lo..=*hi).contains(&v)))
                })
        {
            return Err(io::Error::other(
                "health check returned an unexpected HTTP status",
            ));
        }
        Ok((started.elapsed().as_millis() as u64).max(1))
    }

    async fn pair(&self, route: &Route, budget: Duration) -> io::Result<(u64, Option<u64>)> {
        let started = Instant::now();
        let deadline = started + budget;
        let mut driver = tokio::task::JoinSet::new();
        let (path, authority) = self.request_target();
        let request = || {
            http::Request::head(&path)
                .header(http::header::HOST, &authority)
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .map_err(io::Error::other)
        };
        let mut sender = timeout_at(deadline, async {
            let io = hyper_util::rt::TokioIo::new(self.connect(route).await?);
            // This sender owns one stream. A closed first connection must never
            // be silently redialled and reported as a warm measurement.
            let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(io::Error::other)?;
            driver.spawn(connection);
            let response = sender
                .send_request(request()?)
                .await
                .map_err(io::Error::other)?;
            if response.status() != http::StatusCode::NO_CONTENT {
                return Err(io::Error::other("manual probe expected HTTP 204"));
            }
            Ok::<_, io::Error>(sender)
        })
        .await??;
        let first = started.elapsed().as_millis().max(1) as u64;
        let second = Instant::now();
        let reused = timeout_at(deadline, async {
            sender.ready().await.ok()?;
            let response = sender.send_request(request().ok()?).await.ok()?;
            (response.status() == http::StatusCode::NO_CONTENT)
                .then(|| second.elapsed().as_millis().max(1) as u64)
        })
        .await
        .ok()
        .flatten();
        Ok((first, reused))
    }
}

pub async fn https(route: &Route) -> io::Result<u64> {
    Check::new(None, Some("204"))?.run(route).await
}

pub(crate) async fn https_pair(route: &Route, budget: Duration) -> io::Result<(u64, Option<u64>)> {
    Check::new(None, Some("204"))?.pair(route, budget).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn manual_probe_times_two_requests_on_the_same_socket() {
        for close in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/generate_204", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                for pause in [10, 40] {
                    let mut request = String::new();
                    while !request.ends_with("\r\n\r\n") {
                        assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
                    }
                    assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    let keep = if close { "close" } else { "keep-alive" };
                    reader
                        .get_mut()
                        .write_all(
                            format!("HTTP/1.1 204 No Content\r\nConnection: {keep}\r\n\r\n")
                                .as_bytes(),
                        )
                        .await
                        .unwrap();
                    if close {
                        break;
                    }
                }
            });
            let check = Check::new(Some(&url), Some("204")).unwrap();
            let (cold, reused) = check
                .pair(&Route::Direct, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(cold >= 10);
            if close {
                assert_eq!(reused, None);
            } else {
                assert!(reused.unwrap() >= 40);
            }
            server.await.unwrap();
        }
    }
}
