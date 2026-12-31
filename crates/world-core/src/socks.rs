use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    host: Host,
    port: u16,
}

impl Target {
    pub(crate) fn from_ip(ip: IpAddr, port: u16) -> io::Result<Self> {
        if port == 0 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "zero target port"));
        }
        Ok(Self {
            host: Host::Ip(ip),
            port,
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    // The front or landing relays replies with the remote IP even when it resolved a name.
    // This check is only used on a private association for a single destination.
    pub(crate) fn matches_reply(&self, source: &Self) -> bool {
        self.port == source.port
            && match (&self.host, &source.host) {
                (Host::Domain(_), Host::Ip(_)) => true,
                (Host::Domain(a), Host::Domain(b)) => a
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(b.trim_end_matches('.')),
                (a, b) => a == b,
            }
    }
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        match self.host {
            Host::Ip(ip) => Some(ip),
            Host::Domain(_) => None,
        }
    }

    pub(crate) fn domain(&self) -> Option<&str> {
        match &self.host {
            Host::Domain(name) => Some(name),
            Host::Ip(_) => None,
        }
    }

    pub fn new(host: &str, port: u16) -> io::Result<Self> {
        if port == 0 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "zero target port"));
        }
        let host = if let Ok(ip) = host.parse::<IpAddr>() {
            Host::Ip(ip)
        } else if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Host::Ip(IpAddr::V6(inner.parse().map_err(|_| {
                io::Error::new(ErrorKind::InvalidInput, "invalid IPv6 target")
            })?))
        } else {
            Self::validate_domain(host)?;
            Host::Domain(host.to_owned())
        };
        Ok(Self { host, port })
    }

    fn validate_domain(name: &str) -> io::Result<()> {
        let bare = name.strip_suffix('.').unwrap_or(name);
        if bare.len() > 253
            || bare.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid target hostname",
            ));
        }
        Ok(())
    }

    pub(crate) fn append_address(&self, bytes: &mut Vec<u8>) {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                bytes.push(IPV4);
                bytes.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                bytes.push(IPV6);
                bytes.extend_from_slice(&ip.octets());
            }
            Host::Domain(name) => {
                bytes.extend_from_slice(&[DOMAIN, name.len() as u8]);
                bytes.extend_from_slice(name.as_bytes());
            }
        }
        bytes.extend_from_slice(&self.port.to_be_bytes());
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(ip) => write!(f, "{}", SocketAddr::new(*ip, self.port)),
            Host::Domain(name) => write!(f, "{}:{}", name, self.port),
        }
    }
}

impl FromStr for Target {
    type Err = io::Error;

    fn from_str(s: &str) -> io::Result<Self> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            if matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "scoped IPv6 cannot be forwarded",
                ));
            }
            return Self::new(&addr.ip().to_string(), addr.port());
        }
        let invalid = || io::Error::new(ErrorKind::InvalidInput, "invalid target address");
        let (name, port) = s.rsplit_once(':').ok_or_else(invalid)?;
        if name.contains(':') || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        Self::new(name, port.parse().map_err(|_| invalid())?)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

async fn read_address<S: AsyncRead + Unpin>(stream: &mut S, kind: u8) -> io::Result<Host> {
    match kind {
        IPV4 => {
            let mut buf = [0; 4];
            stream.read_exact(&mut buf).await?;
            Ok(Host::Ip(Ipv4Addr::from(buf).into()))
        }
        DOMAIN => {
            let len = stream.read_u8().await?;
            let mut buf = vec![0; usize::from(len)];
            stream.read_exact(&mut buf).await?;
            let name = String::from_utf8(buf).map_err(|_| invalid("invalid hostname encoding"))?;
            Target::validate_domain(&name).map_err(|_| invalid("invalid target hostname"))?;
            Ok(Host::Domain(name))
        }
        IPV6 => {
            let mut buf = [0; 16];
            stream.read_exact(&mut buf).await?;
            Ok(Host::Ip(Ipv6Addr::from(buf).into()))
        }
        _ => Err(invalid("unknown SOCKS address type")),
    }
}

/// Negotiate the local no-auth TCP endpoint. The caller reports success only after dialing.
pub async fn request<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Target> {
    // The usual single-method greeting fits in one read. Limit read-ahead
    // to three bytes so a valid pipelined CONNECT stays on the stream.
    let mut greeting = [0; 2 + u8::MAX as usize];
    let n = stream.read(&mut greeting[..3]).await?;
    if n < 2 {
        stream.read_exact(&mut greeting[n..2]).await?;
    }
    if greeting[0] != VERSION {
        return Err(invalid("unsupported SOCKS version"));
    }
    let end = 2 + usize::from(greeting[1]);
    if n.max(2) < end {
        stream.read_exact(&mut greeting[n.max(2)..end]).await?;
    }
    if !greeting[2..end].contains(&NO_AUTH) {
        stream.write_all(&[VERSION, 0xff]).await?;
        stream.flush().await?;
        return Err(invalid("no supported local SOCKS authentication method"));
    }
    stream.write_all(&[VERSION, NO_AUTH]).await?;
    stream.flush().await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != VERSION || header[2] != 0 {
        reply(stream, 1).await?;
        return Err(invalid("invalid SOCKS request header"));
    }
    if header[1] != 1 {
        reply(stream, 7).await?;
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "only TCP CONNECT is supported",
        ));
    }
    if !matches!(header[3], IPV4 | DOMAIN | IPV6) {
        reply(stream, 8).await?;
        return Err(invalid("unsupported SOCKS request address type"));
    }
    // Read a fixed-size address and its port together, without consuming
    // any bytes of a pipelined application request.
    let (host, port) = match header[3] {
        IPV4 => {
            let mut bytes = [0; 6];
            stream.read_exact(&mut bytes).await?;
            (
                Host::Ip(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into()),
                u16::from_be_bytes([bytes[4], bytes[5]]),
            )
        }
        IPV6 => {
            let mut bytes = [0; 18];
            stream.read_exact(&mut bytes).await?;
            let ip: [u8; 16] = bytes[..16].try_into().unwrap();
            (
                Host::Ip(Ipv6Addr::from(ip).into()),
                u16::from_be_bytes([bytes[16], bytes[17]]),
            )
        }
        kind => {
            let host = match read_address(stream, kind).await {
                Err(err) if err.kind() == ErrorKind::InvalidData => {
                    reply(stream, 1).await?;
                    return Err(err);
                }
                result => result?,
            };
            (host, stream.read_u16().await?)
        }
    };
    if port == 0 {
        reply(stream, 1).await?;
        return Err(invalid("zero target port"));
    }
    Ok(Target { host, port })
}

pub async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, status: u8) -> io::Result<()> {
    stream
        .write_all(&[VERSION, status, 0, IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

/// Connect to a site over an existing stream to the selected landing proxy.
#[cfg(test)]
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Target,
    credentials: Option<(&str, &str)>,
) -> io::Result<()> {
    connect_with_greeting(stream, target, credentials, MethodGreeting::Fresh).await
}

pub(crate) enum MethodGreeting {
    Fresh,
    AlreadySent,
    Negotiated,
    Standby(std::time::Duration),
}

pub(crate) async fn connect_with_greeting<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Target,
    credentials: Option<(&str, &str)>,
    method: MethodGreeting,
) -> io::Result<()> {
    authenticate(stream, credentials, method).await?;
    crate::timing::stage("socks-connect");
    let mut req = vec![VERSION, 1, 0];
    target.append_address(&mut req);
    command(stream, &req).await?;
    Ok(())
}

pub(crate) async fn associate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    landing: &Target,
    credentials: Option<(&str, &str)>,
) -> io::Result<Target> {
    authenticate(stream, credentials, MethodGreeting::Fresh).await?;
    crate::timing::stage("socks-associate");
    // The front chooses the outbound UDP source, which we cannot predict (RFC 1928 §7).
    let (host, port) = command(stream, &[VERSION, 3, 0, IPV4, 0, 0, 0, 0, 0, 0]).await?;
    if port == 0 {
        return Err(invalid("SOCKS UDP relay returned zero port"));
    }
    let public_landing = match landing.host {
        Host::Domain(_) => true,
        Host::Ip(ip) => crate::dns::policy::safe_policy_destination(ip),
    };
    let host = match host {
        Host::Ip(ip)
            if ip.is_unspecified()
                || (public_landing && !crate::dns::policy::safe_policy_destination(ip)) =>
        {
            landing.host.clone()
        }
        other => other,
    };
    Ok(Target { host, port })
}

pub(crate) fn greeting(password_method: bool) -> [u8; 3] {
    [VERSION, 1, if password_method { PASSWORD } else { NO_AUTH }]
}

#[derive(Debug)]
struct StaleGreeting;

impl fmt::Display for StaleGreeting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SOCKS method greeting did not complete")
    }
}
impl std::error::Error for StaleGreeting {}

pub(crate) fn stale_greeting(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<StaleGreeting>())
}

// Only transport closure or silence during the method exchange permits replacing a spare.
// Errors after this boundary may follow credential or CONNECT bytes and cannot be replayed.
pub(crate) async fn negotiate_method<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    password_method: bool,
    sent: bool,
) -> io::Result<()> {
    let greeting = greeting(password_method);
    if !sent {
        stream.write_all(&greeting).await?;
        stream.flush().await?;
    }
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != VERSION {
        return Err(invalid("invalid landing SOCKS version"));
    }
    if reply[1] != greeting[2] {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "landing rejected SOCKS authentication method",
        ));
    }
    Ok(())
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: Option<(&str, &str)>,
    method: MethodGreeting,
) -> io::Result<()> {
    if credentials
        .is_some_and(|(u, p)| !(1..=255).contains(&u.len()) || !(1..=255).contains(&p.len()))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid SOCKS credential length",
        ));
    }
    if !matches!(method, MethodGreeting::Negotiated) {
        crate::timing::stage("socks-method");
        let exchange = negotiate_method(
            stream,
            credentials.is_some(),
            matches!(method, MethodGreeting::AlreadySent),
        );
        match method {
            MethodGreeting::Standby(limit) => tokio::time::timeout(limit, exchange)
                .await
                .map_err(|_| io::Error::new(ErrorKind::TimedOut, StaleGreeting))?,
            _ => exchange.await,
        }
        .map_err(|error| match error.kind() {
            ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted => io::Error::new(error.kind(), StaleGreeting),
            _ => error,
        })?;
    }
    if let Some((user, password)) = credentials {
        crate::timing::stage("socks-auth");
        let mut auth = Vec::with_capacity(3 + user.len() + password.len());
        auth.extend_from_slice(&[1, user.len() as u8]);
        auth.extend_from_slice(user.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await?;
        stream.flush().await?;
        let mut response = [0; 2];
        stream.read_exact(&mut response).await?;
        if response[0] != 1 {
            return Err(invalid("invalid landing authentication version"));
        }
        if response[1] != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "landing SOCKS authentication failed",
            ));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct CommandFailure(u8);

impl fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "landing SOCKS command failed (code {})", self.0)
    }
}
impl std::error::Error for CommandFailure {}

pub(crate) fn transport_failure(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
    ) && !error
        .get_ref()
        .is_some_and(|cause| cause.is::<CommandFailure>())
}

pub(crate) fn command_unsupported(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<CommandFailure>())
        .is_some_and(|reply| reply.0 == 7)
}

#[cfg(target_os = "linux")]
pub(crate) fn command_rejected(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<CommandFailure>())
}

async fn command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
) -> io::Result<(Host, u16)> {
    stream.write_all(req).await?;
    stream.flush().await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != VERSION || header[2] != 0 {
        return Err(invalid("invalid landing SOCKS response"));
    }
    if header[1] != 0 {
        // The UDP cache must only learn from a complete, well-formed REP 0x07.
        // Truncated replies and unsupported address types do not establish a chain-wide capability.
        if header[1] == 7 {
            read_address(stream, header[3]).await?;
            stream.read_u16().await?;
        }
        let kind = match header[1] {
            2 => ErrorKind::PermissionDenied,
            3 => ErrorKind::NetworkUnreachable,
            4 => ErrorKind::HostUnreachable,
            5 => ErrorKind::ConnectionRefused,
            6 => ErrorKind::TimedOut,
            7 | 8 => ErrorKind::Unsupported,
            _ => ErrorKind::Other,
        };
        return Err(io::Error::new(kind, CommandFailure(header[1])));
    }
    Ok((
        read_address(stream, header[3]).await?,
        stream.read_u16().await?,
    ))
}

pub(crate) async fn read_target<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Target> {
    let kind = stream.read_u8().await?;
    let host = read_address(stream, kind).await?;
    let port = stream.read_u16().await?;
    if port == 0 {
        return Err(invalid("invalid datagram address"));
    }
    Ok(Target { host, port })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};

    #[tokio::test(start_paused = true)]
    async fn only_an_unanswered_spare_greeting_can_be_retried() {
        let target: Target = "site.invalid:443".parse().unwrap();
        let creds = Some(("u", "p"));
        let limit = std::time::Duration::from_millis(100);
        let (mut conn, mut peer) = duplex(128);
        let error =
            connect_with_greeting(&mut conn, &target, creds, MethodGreeting::Standby(limit))
                .await
                .unwrap_err();
        assert!(stale_greeting(&error));
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        drop(conn);
        let mut transmitted = Vec::new();
        peer.read_to_end(&mut transmitted).await.unwrap();
        assert_eq!(transmitted, greeting(true));

        let (mut conn, mut peer) = duplex(128);
        let server = tokio::spawn(async move {
            expect(&mut peer, &greeting(true)).await;
            peer.write_all(&[VERSION, PASSWORD]).await.unwrap();
            expect(&mut peer, &[1, 1, b'u', 1, b'p']).await;
            drop(peer);
        });
        let error =
            connect_with_greeting(&mut conn, &target, creds, MethodGreeting::Standby(limit))
                .await
                .unwrap_err();
        assert!(!stale_greeting(&error));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn prewritten_greeting_still_waits_for_method_and_auth_replies() {
        let (mut client, mut peer) = duplex(96);
        let target = "site.invalid:443".parse().unwrap();
        let attempt = tokio::spawn(async move {
            connect_with_greeting(
                &mut client,
                &target,
                Some(("u", "p")),
                MethodGreeting::AlreadySent,
            )
            .await
        });
        // The greeting went in the front's initial stream write; it must not be repeated.
        let mut octet = [0; 1];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), peer.read(&mut octet))
                .await
                .is_err()
        );
        peer.write_all(&[5, 2]).await.unwrap();
        expect(&mut peer, b"\x01\x01u\x01p").await;
        peer.write_all(&[1, 1]).await.unwrap();
        assert_eq!(
            attempt.await.unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(peer.read(&mut octet).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn only_complete_command_unsupported_reply_marks_a_landing() {
        for (response, unsupported) in [
            (&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0][..], true),
            (&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0], false),
            (&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0], false),
            (&[5, 7, 0, 1], false),
            (&[5, 7, 0, 99], false),
            (&[5, 7, 1, 1, 0, 0, 0, 0, 0, 0], false),
            (&[4, 7, 0, 1, 0, 0, 0, 0, 0, 0], false),
        ] {
            let (mut client, mut peer) = duplex(96);
            peer.write_all(response).await.unwrap();
            peer.shutdown().await.unwrap();
            let error = command(&mut client, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap_err();
            assert_eq!(command_unsupported(&error), unsupported);
        }
    }

    async fn expect(s: &mut DuplexStream, expected: &[u8]) {
        let mut actual = vec![0; expected.len()];
        s.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn target_authority_is_unambiguous() {
        assert_eq!(
            "[::1]:443".parse::<Target>().unwrap().to_string(),
            "[::1]:443"
        );
        assert_eq!(
            Target::new("2001:db8::1", 80).unwrap().to_string(),
            "[2001:db8::1]:80"
        );
        assert_eq!(
            "site.invalid.:443".parse::<Target>().unwrap().to_string(),
            "site.invalid.:443"
        );
        for bad in [
            "userinfo@site:80",
            "a..b:80",
            "site/path:80",
            "site\r\n:80",
            "::1:80",
            "[fe80::1%4]:80",
            "site:0",
            "site:65536",
        ] {
            assert!(bad.parse::<Target>().is_err(), "accepted {bad:?}");
        }
    }

    #[tokio::test]
    async fn fragmented_ip_requests_do_not_consume_pipelined_payload() {
        for addr in ["192.0.2.7:443", "[2001:db8::7]:443"] {
            let target = addr.parse::<Target>().unwrap();
            let mut bytes = vec![5, 1, 0];
            target.append_address(&mut bytes);
            bytes.extend_from_slice(b"TLS");
            let (mut browser, mut inbound) = duplex(1);
            let client = tokio::spawn(async move {
                browser.write_all(&[5, 1, 0]).await.unwrap();
                expect(&mut browser, &[5, 0]).await;
                browser.write_all(&bytes).await.unwrap();
            });
            assert_eq!(request(&mut inbound).await.unwrap().to_string(), addr);
            expect(&mut inbound, b"TLS").await;
            client.await.unwrap();
        }
    }

    #[tokio::test]
    async fn inbound_domain_preserves_payload_until_relay() {
        let (mut browser, mut inbound) = duplex(96);
        let browser_task = tokio::spawn(async move {
            browser.write_all(&[5, 2, 2, 0]).await.unwrap();
            expect(&mut browser, &[5, 0]).await;
            browser
                .write_all(b"\x05\x01\x00\x03\x0bfoo.invalid\x01\xbbTLS")
                .await
                .unwrap();
            expect(&mut browser, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        });
        let target = request(&mut inbound).await.unwrap();
        assert_eq!(target.to_string(), "foo.invalid:443");
        reply(&mut inbound, 0).await.unwrap();
        expect(&mut inbound, b"TLS").await;
        browser_task.await.unwrap();
    }

    #[tokio::test]
    async fn inbound_rejects_udp_and_unsupported_authentication() {
        let (mut browser, mut inbound) = duplex(32);
        browser.write_all(&[5, 1, 2]).await.unwrap();
        assert!(request(&mut inbound).await.is_err());
        expect(&mut browser, &[5, 255]).await;

        let (mut browser, mut inbound) = duplex(32);
        browser.write_all(&[5, 1, 0, 5, 3, 0, 1]).await.unwrap();
        assert_eq!(
            request(&mut inbound).await.unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        expect(&mut browser, &[5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }

    #[tokio::test]
    async fn authenticated_landing_receives_hostname_and_keeps_payload() {
        let (mut front_stream, mut landing) = duplex(96);
        let fixture = tokio::spawn(async move {
            expect(&mut landing, &[5, 1, 2]).await;
            landing.write_all(&[5, 2]).await.unwrap();
            expect(&mut landing, b"\x01\x01u\x01p").await;
            landing.write_all(&[1, 0]).await.unwrap();
            expect(&mut landing, b"\x05\x01\x00\x03\x0bfoo.invalid\x01\xbb").await;
            let mut bound = vec![5, 0, 0, 4];
            bound.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            bound.extend_from_slice(&[0, 0, 42]);
            landing.write_all(&bound).await.unwrap();
        });
        let target = "foo.invalid:443".parse().unwrap();
        connect(&mut front_stream, &target, Some(("u", "p")))
            .await
            .unwrap();
        assert_eq!(front_stream.read_u8().await.unwrap(), 42);
        fixture.await.unwrap();
    }

    #[tokio::test]
    async fn noauth_landing_accepts_ipv6_target_and_domain_bound_reply() {
        let (mut front_stream, mut landing) = duplex(96);
        let fixture = tokio::spawn(async move {
            expect(&mut landing, &[5, 1, 0]).await;
            landing.write_all(&[5, 0]).await.unwrap();
            let mut connect_request = vec![5, 1, 0, 4];
            connect_request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            connect_request.extend_from_slice(&443u16.to_be_bytes());
            expect(&mut landing, &connect_request).await;
            landing
                .write_all(b"\x05\x00\x00\x03\x05bound\x00\x00")
                .await
                .unwrap();
        });
        connect(&mut front_stream, &"[::1]:443".parse().unwrap(), None)
            .await
            .unwrap();
        fixture.await.unwrap();
    }

    #[tokio::test]
    async fn landing_auth_downgrade_and_auth_failure_never_send_target() {
        for negotiated_method in [NO_AUTH, PASSWORD] {
            let (mut front_stream, mut landing) = duplex(96);
            let fixture = tokio::spawn(async move {
                expect(&mut landing, &[5, 1, 2]).await;
                landing.write_all(&[5, negotiated_method]).await.unwrap();
                if negotiated_method == PASSWORD {
                    expect(&mut landing, b"\x01\x01u\x01p").await;
                    landing.write_all(&[1, 1]).await.unwrap();
                }
                let mut rest = Vec::new();
                landing.read_to_end(&mut rest).await.unwrap();
                assert!(rest.is_empty());
            });
            let target = "192.0.2.1:443".parse().unwrap();
            let err = connect(&mut front_stream, &target, Some(("u", "p")))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            drop(front_stream);
            fixture.await.unwrap();
        }
    }

    #[tokio::test]
    async fn wildcard_udp_relay_uses_selected_landing_and_requires_nonzero_port() {
        let landing = "named-exit.invalid:1080".parse().unwrap();
        for port in [0_u16, 4321] {
            let (mut stream, mut peer) = duplex(96);
            let fixture = tokio::spawn(async move {
                expect(&mut peer, &[5, 1, 0]).await;
                peer.write_all(&[5, 0]).await.unwrap();
                expect(&mut peer, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0]).await.unwrap();
                peer.write_u16(port).await.unwrap();
            });
            let result = associate(&mut stream, &landing, None).await;
            if port == 0 {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
            } else {
                assert_eq!(result.unwrap().to_string(), "named-exit.invalid:4321");
            }
            fixture.await.unwrap();
        }
    }

    #[tokio::test]
    async fn private_or_loopback_udp_relay_uses_selected_landing_when_public_and_preserves_local_fixtures()
     {
        let public_landing: Target = "named-exit.invalid:1080".parse().unwrap();
        for reply_ip in [
            [10, 0, 0, 5],
            [172, 17, 0, 2],
            [192, 168, 1, 2],
            [127, 0, 0, 1],
        ] {
            let (mut stream, mut peer) = duplex(96);
            let fixture = tokio::spawn(async move {
                expect(&mut peer, &[5, 1, 0]).await;
                peer.write_all(&[5, 0]).await.unwrap();
                expect(&mut peer, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                let mut reply = vec![5, 0, 0, 1];
                reply.extend_from_slice(&reply_ip);
                reply.extend_from_slice(&4321u16.to_be_bytes());
                peer.write_all(&reply).await.unwrap();
            });
            let relay = associate(&mut stream, &public_landing, None).await.unwrap();
            assert_eq!(relay.to_string(), "named-exit.invalid:4321");
            fixture.await.unwrap();
        }

        let local_landing: Target = "127.0.0.1:1080".parse().unwrap();
        let (mut stream, mut peer) = duplex(96);
        let fixture = tokio::spawn(async move {
            expect(&mut peer, &[5, 1, 0]).await;
            peer.write_all(&[5, 0]).await.unwrap();
            expect(&mut peer, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 2, 0x10, 0xe1])
                .await
                .unwrap();
        });
        let relay = associate(&mut stream, &local_landing, None).await.unwrap();
        assert_eq!(relay.to_string(), "127.0.0.2:4321");
        fixture.await.unwrap();
    }
}
