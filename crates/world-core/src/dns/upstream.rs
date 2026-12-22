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

const LIMIT: usize = 65535;
const DEADLINE: Duration = Duration::from_secs(4);
tokio::task_local! {
    pub(super) static QUERY_DEADLINE: Instant;
    pub(super) static TAIL_DEADLINE: watch::Receiver<Option<Instant>>;
}

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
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
fn validate(query: &Message, wire: &[u8]) -> io::Result<Message> {
    let m = Message::from_vec(wire).map_err(|_| invalid("invalid DNS response"))?;
    if m.message_type() != MessageType::Response
        || m.op_code() != OpCode::Query
        || m.id() != query.id()
        || m.queries() != query.queries()
        || !matches!(
            m.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return Err(invalid("DNS server returned an unusable response"));
    }
    Ok(m)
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
pub(super) enum Server {
    Plain(SocketAddr),
    Tls(SocketAddr, tokio_rustls::TlsConnector),
    Https(Url),
}
impl Server {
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
            return Ok(Self::Https(u));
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
            Ok(Self::Tls(
                server,
                Arc::new(crate::tls::client_config(None)?).into(),
            ))
        } else {
            Ok(Self::Plain(server))
        }
    }
}
pub(super) async fn exchange(
    servers: &[Server],
    client: Option<&Client>,
    query: Message,
    via_chain: bool,
) -> io::Result<Message> {
    let per_pool_deadline = Instant::now() + DEADLINE;
    let deadline = QUERY_DEADLINE
        .try_with(|deadline| (*deadline).min(per_pool_deadline))
        .unwrap_or(per_pool_deadline);
    let encoded = Arc::new(query.to_vec().map_err(|_| invalid("invalid DNS query"))?);
    let query = Arc::new(query);
    let mut tasks = JoinSet::new();
    for server in servers.iter().cloned() {
        let (query, encoded, client) = (query.clone(), encoded.clone(), client.cloned());
        let chain = via_chain.then(super::chain).flatten();
        tasks.spawn(async move {
            timeout_at(deadline, async move {
                match server {
                    Server::Plain(address) => plain(address, &query, &encoded).await,
                    Server::Tls(address, connector) => {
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
                    Server::Https(url) => {
                        let mut res = client
                            .ok_or_else(|| invalid("bootstrap DNS must use IP addresses"))?
                            .post(url)
                            .header("content-type", "application/dns-message")
                            .header("accept", "application/dns-message")
                            .body(encoded.as_ref().clone())
                            .send()
                            .await
                            .map_err(|error| {
                                if error.is_timeout() {
                                    io::ErrorKind::TimedOut.into()
                                } else {
                                    invalid("DNS over HTTPS connection failed")
                                }
                            })?;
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
                        while let Some(chunk) = res
                            .chunk()
                            .await
                            .map_err(|error| {
                                if error.is_timeout() {
                                    io::ErrorKind::TimedOut.into()
                                } else {
                                    invalid("incomplete DNS response")
                                }
                            })?
                        {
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
            })
            .await?
        });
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
                    Some(Ok(Ok(response))) => return Ok(response),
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
        io::Error::new(
            io::ErrorKind::NotFound,
            "configured DNS servers failed",
        )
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
            let query = |kind| async move { exchange(servers, None, question(name, kind)?, false).await };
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
