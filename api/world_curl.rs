//! Official curl transport; redirects are followed explicitly so private
//! provider headers never migrate to a different origin or to plaintext.
use super::*;
use std::time::Instant;

fn authority(url: &str) -> io::Result<(&str, &str, &str)> {
    super::super::validate_url(url)?;
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| failed("world_download_invalid_request"))?;
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    Ok((scheme, &rest[..split], &rest[split..]))
}
fn redirect(base: &str, location: &str) -> io::Result<String> {
    let location = location.split('#').next().unwrap_or_default();
    let (scheme, host, path) = authority(base)?;
    let url = if location.starts_with("http://") || location.starts_with("https://") {
        location.to_owned()
    } else if location.starts_with("//") {
        format!("{scheme}:{location}")
    } else if location.starts_with('/') {
        format!("{scheme}://{host}{location}")
    } else if location.starts_with('?') {
        format!(
            "{scheme}://{host}{}{location}",
            path.split('?').next().unwrap_or("/")
        )
    } else {
        let path = path.split('?').next().unwrap_or_default();
        let parent = path.rsplit_once('/').map_or("/", |(p, _)| p);
        format!("{scheme}://{host}{parent}/{location}")
    };
    authority(&url)?;
    Ok(url)
}
fn same_origin(left: &str, right: &str) -> bool {
    match (authority(left), authority(right)) {
        (Ok((ls, lh, _)), Ok((rs, rh, _))) => ls == rs && lh.eq_ignore_ascii_case(rh),
        _ => false,
    }
}
fn http_failure(status: u16) -> io::Error {
    failed(match status {
        401 => "world_download_http_unauthorized",
        403 => "world_download_http_forbidden",
        404 | 410 => "world_download_http_not_found",
        429 => "world_download_http_rate_limited",
        500..=599 => "world_download_http_server_failed",
        _ => "world_download_http_rejected",
    })
}
fn parse(bytes: &[u8], limit: usize) -> io::Result<(u16, Option<String>, Vec<u8>)> {
    let boundary = bytes
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .filter(|n| *n <= 16 * 1024)
        .ok_or_else(|| failed("world_download_connect_failed"))?;
    let header = std::str::from_utf8(&bytes[..boundary])
        .map_err(|_| failed("world_download_connect_failed"))?;
    let mut lines = header.split("\r\n");
    let line = lines
        .next()
        .ok_or_else(|| failed("world_download_connect_failed"))?;
    let mut parts = line.split_whitespace();
    if !matches!(
        parts.next(),
        Some("HTTP/1.1" | "HTTP/1.0" | "HTTP/2" | "HTTP/3")
    ) {
        return Err(failed("world_download_connect_failed"));
    }
    let status = parts
        .next()
        .and_then(|n| n.parse::<u16>().ok())
        .filter(|n| (200..=599).contains(n))
        .ok_or_else(|| failed("world_download_connect_failed"))?;
    let mut location = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| failed("world_download_connect_failed"))?;
        if name.eq_ignore_ascii_case("location") {
            if location.is_some() {
                return Err(failed("world_download_invalid_request"));
            }
            let value = value.trim();
            if value.len() > 8192 || value.chars().any(char::is_control) {
                return Err(failed("world_download_invalid_request"));
            }
            location = Some(value.to_owned());
        }
    }
    let body = &bytes[boundary + 4..];
    if body.len() > limit {
        return Err(failed("world_download_too_large"));
    }
    Ok((status, location, body.to_vec()))
}
pub(super) fn fetch(
    url: &str,
    user_agent: &str,
    headers: &Headers,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    fetch_using(url, user_agent, headers, limit, timeout, false)
}
pub(super) fn fetch_proxy(
    url: &str,
    user_agent: &str,
    headers: &Headers,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    fetch_using(url, user_agent, headers, limit, timeout, true)
}
fn fetch_using(
    url: &str,
    user_agent: &str,
    headers: &Headers,
    limit: usize,
    timeout: Duration,
    through_world: bool,
) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut url = url.to_owned();
    let mut headers = headers.clone();
    for _ in 0..=5 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(failed("world_download_timeout"));
        }
        let mut command = Command::new("/usr/bin/curl");
        // No --location: curl's arbitrary X-* headers otherwise survive host
        // changes. TLS verification stays enabled; no inherited proxy settings.
        command.args([
            "--silent",
            "--show-error",
            "--compressed",
            "--suppress-connect-headers",
            "--http1.1",
            "--noproxy",
            if through_world { "" } else { "*" },
            "--proto",
            "=http,https",
            "--connect-timeout",
            "10",
            "--dump-header",
            "-",
            "--output",
            "-",
            "--user-agent",
            user_agent,
        ]);
        if through_world {
            command.args(["--proxy", "http://127.0.0.1:17890"]);
        }
        command.args([
            "--max-time",
            &format!("{:.3}", remaining.as_secs_f64()),
            "--max-filesize",
            &limit.to_string(),
        ]);
        for (name, values) in &headers {
            for value in values {
                command.arg("--header").arg(format!("{name}: {value}"));
            }
        }
        command
            .arg("--url")
            .arg(&url)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let captured = package_command::capture_world_download(
            &mut command,
            limit.saturating_add(16 * 1024 + 4),
            remaining,
        )
        .map_err(|error| match error.failure {
            CaptureFailure::Timeout => failed("world_download_timeout"),
            CaptureFailure::OutputLimit => failed("world_download_too_large"),
            _ => failed("world_download_tool_unavailable"),
        })?;
        if !captured.status.success() {
            return Err(failed(match captured.status.code() {
                Some(28) => "world_download_timeout",
                Some(51 | 58 | 60 | 77 | 80 | 82 | 83 | 90 | 91) => "world_download_tls_failed",
                Some(63) => "world_download_too_large",
                _ => "world_download_connect_failed",
            }));
        }
        let (status, location, body) = parse(&captured.stdout, limit)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let next = redirect(
                &url,
                location.as_deref().ok_or_else(|| http_failure(status))?,
            )?;
            if url.starts_with("https://") && next.starts_with("http://") {
                return Err(failed("world_download_tls_failed"));
            }
            if !same_origin(&url, &next) {
                headers.clear();
            }
            url = next;
        } else if (200..=299).contains(&status) {
            if body.is_empty() {
                return Err(failed("world_download_empty"));
            }
            return Ok(body);
        } else {
            return Err(http_failure(status));
        }
    }
    Err(failed("world_download_http_rejected"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    #[test]
    fn redirect_resolution_and_parser_keep_private_details_internal() {
        assert_eq!(
            redirect("https://a.test/a/b?old", "/c?new").unwrap(),
            "https://a.test/c?new"
        );
        assert_eq!(
            redirect("https://a.test/a/b", "../c").unwrap(),
            "https://a.test/a/../c"
        );
        assert!(!same_origin("https://a.test/a", "http://a.test/a"));
        assert!(!same_origin("https://a.test/a", "https://b.test/a"));
        assert_eq!(
            parse(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", 4)
                .unwrap()
                .0,
            403
        );
        assert!(parse(b"HTTP/1.1 200 OK\r\n\r\nabcdef", 4).is_err());
        assert!(
            parse(
                b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
                4
            )
            .is_err()
        );
    }
    #[test]
    fn real_curl_preserves_same_origin_headers_and_strips_cross_origin_headers() {
        let one = TcpListener::bind("127.0.0.1:0").unwrap();
        let two = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", one.local_addr().unwrap());
        let target = format!("http://{}/final", two.local_addr().unwrap());
        let receiver = std::thread::spawn(move || {
            let (mut stream, _) = two.accept().unwrap();
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(!request.contains("authorization:") && !request.contains("x-private:"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxies",
                )
                .unwrap();
        });
        let server = std::thread::spawn(move || {
            for location in ["/second".to_owned(), target] {
                let (mut stream, _) = one.accept().unwrap();
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                assert!(
                    request.contains("authorization: dummy")
                        && request.contains("x-private: dummy")
                );
                stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            }
        });
        let headers = Headers::from([
            ("Authorization".into(), vec!["dummy".into()]),
            ("X-Private".into(), vec!["dummy".into()]),
        ]);
        assert_eq!(
            fetch(
                &format!("{origin}/first"),
                "test",
                &headers,
                1024,
                Duration::from_secs(5)
            )
            .unwrap(),
            b"proxies"
        );
        server.join().unwrap();
        receiver.join().unwrap();
    }
}
