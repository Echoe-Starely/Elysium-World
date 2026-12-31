use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use reqwest::{
    Client, Url,
    dns::{Addrs, Name as HttpName, Resolve, Resolving},
};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

#[path = "health.rs"]
mod health;

const LIMIT: usize = 65535;
const DEADLINE: Duration = Duration::from_secs(4);
tokio::task_local! {
    pub(super) static QUERY_DEADLINE: Instant;
    pub(super) static TAIL_DEADLINE: watch::Receiver<Option<Instant>>;
}

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Debug)]
struct CoolingDown;

impl std::fmt::Display for CoolingDown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DNS upstream pool is cooling down")
    }
}
impl std::error::Error for CoolingDown {}

pub(super) fn is_cooling_down(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<CoolingDown>())
}

pub(super) fn is_transport_failure(error: &io::Error) -> bool {
    is_cooling_down(error)
        || matches!(
            error.kind(),
            io::ErrorKind::TimedOut
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::NotConnected
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::BrokenPipe
        )
}

// Keep explicit DNS replies and TLS validation failures distinct from
// transport errors. Never include the reqwest error (it may contain a URL).
fn doh_error(error: reqwest::Error) -> io::Error {
    if error.is_timeout() {
        return io::ErrorKind::TimedOut.into();
    }
    let mut cause = std::error::Error::source(&error);
    while let Some(err) = cause {
        if let Some(io) = err.downcast_ref::<io::Error>()
            && is_transport_failure(io)
        {
            return io.kind().into();
        }
        cause = err.source();
    }
    invalid("DNS over HTTPS connection failed")
}

pub(super) fn temporary_dns_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotFound
    )
}

pub(super) fn question(name: &str, kind: RecordType) -> io::Result<Message> {
    let mut m = Message::new();
    let mut name = Name::from_ascii(name).map_err(|_| invalid("invalid DNS name"))?;
    name.set_fqdn(true);
    m.set_id(rand::random())
        .set_recursion_desired(true)
        .add_query(Query::query(name, kind));
    Ok(m)
}
pub(super) fn validate(query: &Message, wire: &[u8]) -> io::Result<Message> {
    let m = Message::from_vec(wire).map_err(|_| invalid("invalid DNS response"))?;
    if m.message_type() != MessageType::Response
        || m.op_code() != OpCode::Query
        || m.id() != query.id()
        || m.queries() != query.queries()
    {
        return Err(invalid("DNS server returned an unusable response"));
    }
    match m.response_code() {
        ResponseCode::NoError | ResponseCode::NXDomain => Ok(m),
        code => {
            let reason = match code {
                ResponseCode::ServFail => "server-failure",
                ResponseCode::Refused => "server-refused",
                _ => "invalid-response",
            };
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                super::verification::Failure::local(reason),
            ))
        }
    }
}
pub(super) fn addresses(m: &Message) -> Vec<IpAddr> {
    let Some(q) = m.query() else {
        return Vec::new();
    };
    let mut owners = HashSet::from([q.name().clone()]);
    for _ in 0..16 {
        let mut more = Vec::new();
        for record in m.answers() {
            if record.dns_class() == DNSClass::IN
                && owners.contains(record.name())
                && let RData::CNAME(next) = record.data()
                && !owners.contains(&next.0)
            {
                more.push(next.0.clone());
            }
        }
        if more.is_empty() {
            break;
        }
        owners.extend(more);
    }
    m.answers()
        .iter()
        .filter(|r| {
            r.dns_class() == DNSClass::IN
                && owners.contains(r.name())
                && r.record_type() == q.query_type()
        })
        .filter_map(|r| match r.data() {
            RData::A(a) => Some(a.0.into()),
            RData::AAAA(a) => Some(a.0.into()),
            _ => None,
        })
        .collect()
}
async fn plain(server: SocketAddr, query: &Message, encoded: &[u8]) -> io::Result<Message> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    socket.send(encoded).await?;
    let mut buf = vec![0; LIMIT];
    let n = socket.recv(&mut buf).await?;
    let reply = validate(query, &buf[..n])?;
    if !reply.truncated() {
        return Ok(reply);
    }
    framed(TcpStream::connect(server).await?, query, encoded).await
}

async fn framed(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    query: &Message,
    encoded: &[u8],
) -> io::Result<Message> {
    stream
        .write_u16(
            u16::try_from(encoded.len()).map_err(|_| invalid("DNS query exceeds size limit"))?,
        )
        .await?;
    stream.write_all(encoded).await?;
    stream.flush().await?;
    let n = stream.read_u16().await? as usize;
    let mut buf = vec![0; n];
    stream.read_exact(&mut buf).await?;
    let reply = validate(query, &buf)?;
    if reply.truncated() {
        return Err(invalid("truncated DNS over TCP response"));
    }
    Ok(reply)
}
#[derive(Clone)]
enum Endpoint {
    Plain(SocketAddr),
    Tls(SocketAddr, tokio_rustls::TlsConnector),
    Https(Url),
}

// State belongs to one configured upstream. Clones used by concurrent
// exchanges share it. A new profile starts with a fresh set of servers.
#[derive(Clone)]
pub(super) struct Server {
    endpoint: Endpoint,
    health: Arc<health::Health>,
}
impl Server {
    fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            health: Arc::default(),
        }
    }

    pub(super) fn tls(address: SocketAddr, connector: tokio_rustls::TlsConnector) -> Self {
        Self::new(Endpoint::Tls(address, connector))
    }

    pub(super) fn plain_addr(&self) -> Option<&SocketAddr> {
        match &self.endpoint {
            Endpoint::Plain(addr) => Some(addr),
            _ => None,
        }
    }

    pub(super) fn is_https(&self) -> bool {
        matches!(self.endpoint, Endpoint::Https(_))
    }

    pub(super) fn cooling_down(&self) -> bool {
        self.health.cooling_down()
    }

    pub(super) fn health_snapshot(&self) -> serde_json::Value {
        self.health.snapshot(match self.endpoint {
            Endpoint::Plain(_) => "udp",
            Endpoint::Tls(..) => "tls",
            Endpoint::Https(_) => "https",
        })
    }

    pub(super) fn parse(s: &str) -> io::Result<Self> {
        if let Some(url) = s.strip_prefix("https://") {
            let u = Url::parse(s).map_err(|_| invalid("invalid DNS over HTTPS server"))?;
            if url.is_empty()
                || u.host_str().is_none()
                || !u.username().is_empty()
                || u.password().is_some()
                || u.fragment().is_some()
            {
                return Err(invalid("unsupported DNS over HTTPS option"));
            }
            return Ok(Self::new(Endpoint::Https(u)));
        }
        let tls = s.starts_with("tls://");
        let port = if tls { 853 } else { 53 };
        let s = s
            .strip_prefix("tls://")
            .or_else(|| s.strip_prefix("udp://"))
            .unwrap_or(s);
        let ip = s
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
            .map(IpAddr::V6)
            .or_else(|| s.parse::<IpAddr>().ok());
        let server = ip
            .map(|a| SocketAddr::new(a, port))
            .or_else(|| s.parse().ok())
            .ok_or_else(|| invalid("DNS server requires numeric UDP/TLS or HTTPS endpoint"))?;
        if server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || super::is_fake(server.ip())
        {
            return Err(invalid("invalid DNS server address"));
        }
        if tls {
            Ok(Self::tls(
                server,
                Arc::new(crate::tls::client_config(None)?).into(),
            ))
        } else {
            Ok(Self::new(Endpoint::Plain(server)))
        }
    }
}
pub(super) async fn exchange(
    servers: &[Server],
    client: Option<&Client>,
    query: Message,
    via_chain: bool,
) -> io::Result<Message> {
    exchange_with_preference(servers, client, query, via_chain, None, None).await
}

// An eligible fallback can restore the original deadline for pending primary
// attempts. A transport reaching that deadline is a real health observation,
// unlike cancellation because another endpoint won the same pool race.
pub(super) async fn exchange_with_preference(
    servers: &[Server],
    client: Option<&Client>,
    query: Message,
    via_chain: bool,
    preference: Option<watch::Receiver<Option<Instant>>>,
    remaining: Option<&mut JoinSet<io::Result<Message>>>,
) -> io::Result<Message> {
    let per_pool_deadline = Instant::now() + DEADLINE;
    let deadline = QUERY_DEADLINE
        .try_with(|deadline| (*deadline).min(per_pool_deadline))
        .unwrap_or(per_pool_deadline);
    if deadline <= Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let encoded = Arc::new(query.to_vec().map_err(|_| invalid("invalid DNS query"))?);
    let query = Arc::new(query);
    let mut tasks = JoinSet::new();
    for server in servers {
        let Some(attempt) = server.health.begin(query.query().map(Query::query_type)) else {
            continue;
        };
        let endpoint = server.endpoint.clone();
        let preference = preference.clone();
        let (query, encoded, client) = (query.clone(), encoded.clone(), client.cloned());
        let chain = via_chain.then(super::chain).flatten();
        tasks.spawn(async move {
            let start = Instant::now();
            if start >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let work = timeout_at(deadline, async move {
                match endpoint {
                    Endpoint::Plain(address) => plain(address, &query, &encoded).await,
                    Endpoint::Tls(address, connector) => {
                        // A scoped proxy chain carries DoT through the selected
                        // front and landing when the upstream is unreachable or
                        // must stay unobservable from the domestic path. Without
                        // a chain the query still uses the direct connection.
                        let tcp: crate::BoxStream = match chain.as_deref() {
                            Some(chain) => {
                                let target = crate::socks::Target::new(
                                    &address.ip().to_string(),
                                    address.port(),
                                )?;
                                chain.open(&target).await?
                            }
                            None => Box::new(TcpStream::connect(address).await?),
                        };
                        let stream = connector.connect(address.ip().into(), tcp).await?;
                        framed(stream, &query, &encoded).await
                    }
                    Endpoint::Https(url) => {
                        let mut res = client
                            .ok_or_else(|| invalid("bootstrap DNS must use IP addresses"))?
                            .post(url)
                            .header("content-type", "application/dns-message")
                            .header("accept", "application/dns-message")
                            .body(encoded.as_ref().clone())
                            .send()
                            .await
                            .map_err(doh_error)?;
                        if !res.status().is_success()
                            || res.content_length().is_some_and(|n| n > LIMIT as u64)
                            || !res
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| {
                                    v.split(';').next().is_some_and(|s| {
                                        s.trim().eq_ignore_ascii_case("application/dns-message")
                                    })
                                })
                        {
                            return Err(invalid("invalid DNS over HTTPS response"));
                        }
                        let mut body = Vec::new();
                        while let Some(chunk) = res.chunk().await.map_err(|error| {
                            if error.is_timeout() {
                                io::ErrorKind::TimedOut.into()
                            } else {
                                invalid("incomplete DNS response")
                            }
                        })? {
                            if body.len() + chunk.len() > LIMIT {
                                return Err(invalid("DNS response exceeds size limit"));
                            }
                            body.extend_from_slice(&chunk);
                        }
                        let reply = validate(&query, &body)?;
                        if reply.truncated() {
                            return Err(invalid("truncated DNS over HTTPS response"));
                        }
                        Ok(reply)
                    }
                }
            });
            let mut effective = deadline;
            let result = if let Some(mut rx) = preference {
                let cutoff = async {
                    let limit = match rx.wait_for(Option::is_some).await {
                        Ok(v) => v.unwrap_or(deadline).min(deadline),
                        Err(_) => deadline,
                    };
                    tokio::time::sleep_until(limit).await;
                    limit
                };
                tokio::select! {
                    biased;
                    r = work => r.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
                    limit = cutoff => {
                        effective = limit;
                        Err(io::ErrorKind::TimedOut.into())
                    }
                }
            } else {
                work.await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            };
            attempt.finish(start, effective, &result);
            result
        });
    }
    if tasks.is_empty() && !servers.is_empty() {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, CoolingDown));
    }
    let mut tail_rx = TAIL_DEADLINE.try_with(Clone::clone).ok();
    let mut cap = tail_rx
        .as_mut()
        .and_then(|rx| *rx.borrow_and_update())
        .map(|limit| limit.min(deadline));
    let mut first_error = None;
    loop {
        let sleep_deadline = cap;
        tokio::select! {
            result = tasks.join_next() => {
                match result {
                    Some(Ok(Ok(response))) => {
                        // Only an in-budget UDP proof can keep the rest of its
                        // own backup race. All other callers cancel as before.
                        if let Some(remaining) = remaining {
                            *remaining = tasks;
                        }
                        return Ok(response);
                    }
                    Some(Ok(Err(error))) => {
                        if first_error.as_ref().is_none_or(|first| {
                            temporary_dns_error(first) && !temporary_dns_error(&error)
                        }) {
                            first_error = Some(error);
                        }
                    }
                    Some(Err(error)) => {
                        if first_error.is_none() {
                            first_error = Some(io::Error::new(
                                io::ErrorKind::Interrupted,
                                format!("DNS worker failed: {error}"),
                            ));
                        }
                    }
                    None => break,
                }
            }
            _ = async {
                match sleep_deadline {
                    Some(limit) => tokio::time::sleep_until(limit).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if first_error.is_none() {
                    first_error = Some(io::ErrorKind::TimedOut.into());
                }
                break;
            }
            changed = async {
                match tail_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending::<Result<(), watch::error::RecvError>>().await,
                }
            } => {
                match changed {
                    Ok(()) => {
                        cap = tail_rx
                            .as_ref()
                            .and_then(|rx| *rx.borrow())
                            .map(|limit| limit.min(deadline));
                    }
                    Err(_) => {
                        tail_rx = None;
                    }
                }
            }
        }
    }
    Err(first_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "configured DNS servers failed")
    }))
}

pub(super) struct Bootstrap(pub Vec<Server>, pub bool);
pub(super) async fn families(
    v4: impl Future<Output = io::Result<Message>>,
    v6: impl Future<Output = io::Result<Message>>,
    ipv6: bool,
) -> Vec<IpAddr> {
    fn ips(result: io::Result<Message>) -> Vec<IpAddr> {
        result.as_ref().ok().map(addresses).unwrap_or_default()
    }
    if !ipv6 {
        return ips(v4.await);
    }
    tokio::pin!(v4, v6);
    // A missing address family must not hold up a usable answer by the upstream deadline.
    let (mut first, second_is_v6) =
        tokio::select! {r=&mut v4=>(ips(r),true),r=&mut v6=>(ips(r),false)};
    let other = async {
        if second_is_v6 {
            ips(v6.await)
        } else {
            ips(v4.await)
        }
    };
    let wait = Duration::from_millis(100);
    let mut second = if first.is_empty() {
        other.await
    } else {
        timeout(wait, other).await.unwrap_or_default()
    };
    if second_is_v6 {
        first.append(&mut second);
        first
    } else {
        second.append(&mut first);
        second
    }
}
impl Resolve for Bootstrap {
    fn resolve(&self, name: HttpName) -> Resolving {
        let name = name.as_str().to_owned();
        let servers = self.0.clone();
        let ipv6 = self.1;
        Box::pin(async move {
            let servers = &servers;
            let name = &name;
            let query =
                |kind| async move { exchange(servers, None, question(name, kind)?, false).await };
            let addresses: Vec<_> = families(query(RecordType::A), query(RecordType::AAAA), ipv6)
                .await
                .into_iter()
                .filter(|ip| !super::is_fake(*ip))
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if addresses.is_empty() {
                return Err(invalid("could not bootstrap DNS over HTTPS server").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}
