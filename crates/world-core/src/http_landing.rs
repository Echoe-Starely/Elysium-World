use std::io::{self, ErrorKind};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

use crate::{BoxStream, socks::Target};

pub type ProxyTls<'a> = (&'a TlsConnector, ServerName<'static>);

const MAX_RESPONSE_HEAD: usize = 16 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

pub(crate) fn validate_credentials(user: &str, password: &str) -> io::Result<()> {
    // RFC 7617 separates user and password with the first colon.
    if user.contains(':')
        || [user, password]
            .iter()
            .any(|part| part.len() > 4096 || part.bytes().any(|byte| byte.is_ascii_control()))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid HTTP proxy credentials",
        ));
    }
    Ok(())
}

fn connect_request(target: &Target, credentials: Option<(&str, &str)>) -> io::Result<String> {
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, password)) = credentials {
        validate_credentials(user, password)?;
        let token = STANDARD.encode(format!("{user}:{password}"));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&token);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Ok(request)
}

async fn line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    remaining: &mut usize,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    buf.clear();
    let count = reader
        .take(*remaining as u64)
        .read_until(b'\n', buf)
        .await?;
    *remaining -= count;
    if !buf.ends_with(b"\r\n") {
        return Err(invalid("incomplete or oversized HTTP proxy response"));
    }
    buf.truncate(count - 2);
    Ok(())
}

fn valid_field_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| *byte == b'\t' || !byte.is_ascii_control())
}

fn valid_field(field: &[u8]) -> bool {
    let Some(colon) = field.iter().position(|b| *b == b':') else {
        return false;
    };
    colon != 0
        && field[..colon]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
        && valid_field_value(&field[colon + 1..])
}

fn status_code(line: &[u8]) -> io::Result<u16> {
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(|| invalid("invalid HTTP proxy status line"))?;
    if status.len() < 3
        || !status[..3].iter().all(u8::is_ascii_digit)
        || (status.len() > 3 && (status[3] != b' ' || !valid_field_value(&status[4..])))
    {
        return Err(invalid("invalid HTTP proxy status code"));
    }
    Ok(u16::from(status[0] - b'0') * 100
        + u16::from(status[1] - b'0') * 10
        + u16::from(status[2] - b'0'))
}

/// Establish a TCP tunnel using only the supplied stream through the selected front.
/// The optional connector authenticates the landing itself before Basic credentials are sent.
pub async fn connect(
    stream: BoxStream,
    target: &Target,
    credentials: Option<(&str, &str)>,
    tls: Option<ProxyTls<'_>>,
) -> io::Result<BoxStream> {
    let request = connect_request(target, credentials)?;
    let mut stream: BoxStream = match tls {
        Some((connector, name)) => {
            crate::timing::stage("landing-tls");
            let tls_stream = connector.connect(name, stream).await?;
            if tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|protocol| protocol != b"http/1.1")
            {
                return Err(invalid("unsupported HTTPS proxy application protocol"));
            }
            Box::new(tls_stream)
        }
        None => stream,
    };
    crate::timing::stage("http-connect");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::with_capacity(4096, stream);
    let mut remaining = MAX_RESPONSE_HEAD;
    let mut buf = Vec::new();
    loop {
        line(&mut reader, &mut remaining, &mut buf).await?;
        let status = status_code(&buf)?;
        loop {
            line(&mut reader, &mut remaining, &mut buf).await?;
            if buf.is_empty() {
                break;
            }
            if !valid_field(&buf) {
                return Err(invalid("malformed HTTP proxy header"));
            }
        }
        match status {
            // Preserve any target data read together with the last header.
            200..=299 => return Ok(Box::new(reader)),
            101 => return Err(invalid("unexpected HTTP proxy protocol switch")),
            100..=199 => continue,
            407 => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "HTTP proxy authentication failed",
                ));
            }
            504 => {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "HTTP proxy CONNECT timed out",
                ));
            }
            300..=599 => {
                return Err(io::Error::other(format!(
                    "HTTP proxy CONNECT rejected (status {status})"
                )));
            }
            _ => return Err(invalid("invalid HTTP proxy status code")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn basic_auth_and_coalesced_tunnel_payload() {
        let (client, mut proxy) = duplex(2048);
        let server = tokio::spawn(async move {
            let expected = b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n";
            let mut request = vec![0; expected.len()];
            proxy.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            proxy.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\nearly site data").await.unwrap();
            assert_eq!(proxy.read_u8().await.unwrap(), 42);
        });
        let mut tunnel = connect(
            Box::new(client),
            &"[::1]:443".parse().unwrap(),
            Some(("u", "p")),
            None,
        )
        .await
        .unwrap();
        let mut payload = [0; 15];
        tunnel.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"early site data");
        tunnel.write_all(&[42]).await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejection_does_not_leak_proxy_reply_or_retry() {
        let (client, mut proxy) = duplex(2048);
        let fixture = tokio::spawn(async move {
            let expected = b"CONNECT foo.invalid:443 HTTP/1.1\r\nHost: foo.invalid:443\r\n\r\n";
            let mut request = vec![0; expected.len()];
            proxy.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            proxy
                .write_all(b"HTTP/1.1 407 secret-text\r\nProxy-Authenticate: Basic realm=x\r\n\r\n")
                .await
                .unwrap();
            let mut more = Vec::new();
            proxy.read_to_end(&mut more).await.unwrap();
            assert!(more.is_empty());
        });
        let err = connect(
            Box::new(client),
            &"foo.invalid:443".parse().unwrap(),
            None,
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(!err.to_string().contains("secret-text"));
        fixture.await.unwrap();
    }

    #[tokio::test]
    async fn bounds_aggregate_informational_and_final_headers() {
        let (client, mut proxy) = duplex(32768);
        let mut headers = b"HTTP/1.1 103 Early Hints\r\nHint: ".to_vec();
        headers.resize(MAX_RESPONSE_HEAD - 5, b'a');
        headers.extend_from_slice(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
        proxy.write_all(&headers).await.unwrap();
        let err = connect(
            Box::new(client),
            &"foo.invalid:443".parse().unwrap(),
            None,
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_invalid_framing_and_basic_username() {
        assert!(!valid_field(b"folded field"));
        assert!(!valid_field(b"Host : ok"));
        assert!(!valid_field(b"X: hello\rworld"));
        assert!(status_code(b"HTTP/1.1 20").is_err());
        assert!(status_code(b"HTTP/1.1 2000").is_err());
        let target = "foo.invalid:443".parse().unwrap();
        assert!(connect_request(&target, Some(("bad:user", "secret"))).is_err());
    }
}
