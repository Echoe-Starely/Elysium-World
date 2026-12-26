//! Fixed subscription transport with bounded output and public, credential-free errors.
use crate::package_command::{self, Failure as CaptureFailure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    process::Command,
    time::Duration,
};
pub(super) type Headers = BTreeMap<String, Vec<String>>;
#[path = "world_curl.rs"]
mod curl;
pub(super) enum Stage {
    Provider,
    Rule,
}

pub(super) fn for_stage(error: io::Error, stage: Stage) -> io::Error {
    macro_rules! stage_code {
        ($($suffix:literal),+ $(,)?) => { match code(&error) {
            $(Some(concat!("world_download_", $suffix)) => match stage {
                Stage::Provider => concat!("world_provider_", $suffix),
                Stage::Rule => concat!("world_rule_", $suffix),
            },)+
            _ => return error,
        }};
    }
    let mapped = stage_code!(
        "tls_failed",
        "timeout",
        "http_unauthorized",
        "http_forbidden",
        "http_not_found",
        "http_rate_limited",
        "http_server_failed",
        "http_rejected",
        "connect_failed",
        "invalid_request",
        "tool_unavailable",
        "too_large",
        "empty"
    );
    failed(mapped)
}

pub(super) fn valid_headers(headers: &Headers) -> bool {
    if headers.len() > 32 {
        return false;
    }
    let mut names = BTreeSet::new();
    let mut bytes = 0usize;
    for (name, values) in headers {
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !names.insert(lower.clone())
            || [
                "content-length",
                "transfer-encoding",
                "connection",
                "trailer",
                "te",
                "upgrade",
                "user-agent",
            ]
            .contains(&lower.as_str())
            || values.is_empty()
            || values.len() > 8
        {
            return false;
        }
        for value in values {
            bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
            if value.is_empty()
                || value.len() > 4096
                || value.chars().any(char::is_control)
                || bytes > 16 * 1024
            {
                return false;
            }
        }
    }
    true
}

#[derive(Debug)]
struct DownloadFailure(&'static str);

impl fmt::Display for DownloadFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for DownloadFailure {}

fn failed(code: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, DownloadFailure(code))
}

pub(super) fn code(error: &io::Error) -> Option<&'static str> {
    error
        .get_ref()?
        .downcast_ref::<DownloadFailure>()
        .map(|failure| failure.0)
}

fn response_failure(exit: Option<i32>, stderr: &[u8]) -> io::Error {
    let diagnostic = String::from_utf8_lossy(stderr);
    // Inspect fixed downloader diagnostic lines. Never expose its URL-bearing output.
    if exit == Some(5)
        || diagnostic.lines().any(|line| {
            line.starts_with("Connection error: Invalid SSL certificate")
                || line
                    .starts_with("Connection error: Server hostname does not match SSL certificate")
                || line.starts_with("SSL verify error:")
                || line.starts_with("SSL error:")
        })
    {
        return failed("world_download_tls_failed");
    }
    if diagnostic
        .lines()
        .any(|line| line.starts_with("Connection error: Connection timed out"))
    {
        return failed("world_download_timeout");
    }
    if let Some(status) = diagnostic
        .lines()
        .filter_map(|line| line.strip_prefix("HTTP error "))
        .find_map(|value| value.trim().parse::<u16>().ok())
    {
        return failed(match status {
            401 => "world_download_http_unauthorized",
            403 => "world_download_http_forbidden",
            404 | 410 => "world_download_http_not_found",
            429 => "world_download_http_rate_limited",
            500..=599 => "world_download_http_server_failed",
            _ => "world_download_http_rejected",
        });
    }
    if exit == Some(8)
        || diagnostic
            .lines()
            .any(|line| line.starts_with("HTTP error "))
    {
        return failed("world_download_http_rejected");
    }
    failed("world_download_connect_failed")
}

pub(super) fn fetch(
    url: &str,
    user_agent: Option<&str>,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    fetch_with_world_fallback(url, user_agent, &Headers::new(), limit, timeout)
}

/// Fixed World route fallback for subscriptions and built-in geographic data.
/// Explicit DIRECT node/rule-provider downloads never call this function.
pub(super) fn fetch_with_world_fallback(
    url: &str,
    user_agent: Option<&str>,
    headers: &Headers,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let proxy_ready = std::path::Path::new("/usr/bin/curl").is_file()
        && (|| {
            let home = super::Home::open(false).ok()?;
            let policy = home.policy().ok()?;
            let generation = policy
                .generation
                .as_deref()
                .filter(|g| policy.enabled && super::valid_generation(g))?;
            drop(super::delay::controller(generation).ok()?);
            Some(())
        })()
        .is_some();
    let started = std::time::Instant::now();
    let direct_timeout = if proxy_ready {
        timeout.min(Duration::from_secs(6))
    } else {
        timeout
    };
    match fetch_with_headers(url, user_agent, headers, limit, direct_timeout) {
        Ok(bytes) => Ok(bytes),
        Err(error)
            if proxy_ready
                && matches!(
                    code(&error),
                    Some(
                        "world_download_timeout"
                            | "world_download_connect_failed"
                            | "world_download_tls_failed"
                            | "world_download_http_forbidden"
                            | "world_download_http_server_failed"
                    )
                ) =>
        {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(error);
            }
            curl::fetch_proxy(
                url,
                user_agent.unwrap_or("ClashMeta/1.19.34; mihomo/1.19.34"),
                headers,
                limit,
                remaining,
            )
        }
        Err(error) => Err(error),
    }
}

pub(super) fn fetch_with_headers(
    url: &str,
    user_agent: Option<&str>,
    headers: &Headers,
    limit: usize,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    super::validate_url(url)?;
    let user_agent = user_agent.unwrap_or("ClashMeta/1.19.34; mihomo/1.19.34");
    if limit == 0
        || limit > 24 * 1024 * 1024
        || timeout.is_zero()
        || user_agent.is_empty()
        || user_agent.len() > 512
        || user_agent.chars().any(char::is_control)
        || !valid_headers(headers)
    {
        return Err(failed("world_download_invalid_request"));
    }
    if std::path::Path::new("/usr/bin/curl").is_file() {
        return curl::fetch(url, user_agent, headers, limit, timeout);
    }
    // uclient forwards custom headers during cross-host redirects. Keep the
    // legacy header-free bootstrap, but never pass private headers to it.
    if !headers.is_empty() {
        return Err(failed("world_download_tool_unavailable"));
    }
    let mut command = Command::new("/bin/uclient-fetch");
    command.args(["-T", "10", "-U", user_agent, "-O", "-"]);
    for (name, values) in headers {
        for value in values {
            command.arg(format!("--header={name}: {value}"));
        }
    }
    command
        .arg(url)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    capture(&mut command, limit, timeout)
}

fn capture(command: &mut Command, limit: usize, timeout: Duration) -> io::Result<Vec<u8>> {
    if limit == 0 || limit > 24 * 1024 * 1024 {
        return Err(failed("world_download_invalid_request"));
    }
    let output =
        package_command::capture_world_download(command, limit, timeout).map_err(|error| {
            match error.failure {
                CaptureFailure::Timeout => failed("world_download_timeout"),
                CaptureFailure::OutputLimit => failed("world_download_too_large"),
                CaptureFailure::Io(_) => failed("world_download_tool_unavailable"),
                CaptureFailure::InvalidLimits => failed("world_download_invalid_request"),
            }
        })?;
    if !output.status.success() {
        return Err(response_failure(output.status.code(), &output.stderr));
    }
    if output.stdout.is_empty() {
        return Err(failed("world_download_empty"));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_errors_classify_the_fixed_diagnostics_without_exposing_urls() {
        for (exit, diagnostic, expected) in [
            (
                5,
                "Connection error: Invalid SSL certificate",
                "world_download_tls_failed",
            ),
            (
                4,
                "Connection error: Connection timed out",
                "world_download_timeout",
            ),
            (8, "HTTP error 401", "world_download_http_unauthorized"),
            (8, "HTTP error 403", "world_download_http_forbidden"),
            (8, "HTTP error 404", "world_download_http_not_found"),
            (8, "HTTP error 429", "world_download_http_rate_limited"),
            (8, "HTTP error 503", "world_download_http_server_failed"),
            (
                4,
                "Failed to send request: Operation not permitted",
                "world_download_connect_failed",
            ),
        ] {
            let stderr =
                format!("Downloading 'https://private.invalid/?token=secret'\n{diagnostic}\n");
            let error = response_failure(Some(exit), stderr.as_bytes());
            assert_eq!(code(&error), Some(expected));
            assert_eq!(error.to_string(), expected);
            assert!(!error.to_string().contains("secret"));
        }
        let error = response_failure(
            Some(4),
            b"Downloading 'https://private.invalid/SSL%20error:/secret'\n",
        );
        assert_eq!(code(&error), Some("world_download_connect_failed"));
    }

    #[test]
    fn download_failure_codes_are_specific_to_transport_errors() {
        assert_eq!(code(&io::Error::other("world_download_timeout")), None);
    }

    #[test]
    fn nested_transport_stage_preserves_http_status_without_url_or_private_header_values() {
        let original = response_failure(
            Some(8),
            b"Downloading https://private.invalid/?token=fixture\nHTTP error 403\n",
        );
        let provider = for_stage(original, Stage::Provider);
        assert_eq!(code(&provider), Some("world_provider_http_forbidden"));
        assert!(!provider.to_string().contains("fixture"));
        let rule = for_stage(failed("world_download_timeout"), Stage::Rule);
        assert_eq!(code(&rule), Some("world_rule_timeout"));
        let syntax = io::Error::new(io::ErrorKind::InvalidData, "invalid source");
        assert_eq!(
            for_stage(syntax, Stage::Provider).kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn geographic_download_budget_accepts_large_databases_and_still_bounds_output() {
        let bytes = capture(
            Command::new("/bin/sh").args(["-c", "head -c 17825792 /dev/zero"]),
            24 * 1024 * 1024,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(bytes.len(), 17 * 1024 * 1024);
        assert!(bytes.iter().all(|byte| *byte == 0));

        let error = capture(
            Command::new("/bin/sh").args(["-c", "printf 123"]),
            2,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(code(&error), Some("world_download_too_large"));

        let error = capture(
            &mut Command::new("/definitely-not-a-program"),
            24 * 1024 * 1024 + 1,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(code(&error), Some("world_download_invalid_request"));
    }
}
