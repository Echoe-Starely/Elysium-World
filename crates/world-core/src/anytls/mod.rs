mod padding;
mod wire;

use crate::{BoxStream, socks::Target, tls};
use padding::Scheme;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, split,
    },
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsConnector;
use wire::{Frame, SharedScheme, Writer};

const IDLE_LIMIT: usize = 8;
const IDLE_OPEN_TIMEOUT: Duration = Duration::from_secs(2);
const OPEN_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub(crate) struct Options {
    pub alpn: Vec<String>,
    idle_session_check_interval: u32,
    idle_session_timeout: u32,
    min_idle_session: usize,
}

impl Options {
    pub fn valid(&self) -> bool {
        self.alpn.iter().all(|s| !s.is_empty() && s.len() <= 255)
            && self.alpn.iter().map(|s| s.len() + 1).sum::<usize>() <= u16::MAX as usize
            && self.min_idle_session <= IDLE_LIMIT
    }

    fn duration(seconds: u32) -> Duration {
        Duration::from_secs(if seconds <= 5 { 30 } else { u64::from(seconds) })
    }
}

struct Session {
    seq: u64,
    next_stream: u32,
    initial_settings: Option<String>,
    writer: Writer,
    events: mpsc::Receiver<io::Result<Frame>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl Session {
    fn healthy(&self) -> bool {
        !self.reader_task.is_finished() && !self.writer_task.is_finished() && self.next_stream != 0
    }

    fn reusable(&mut self) -> bool {
        if !self.healthy() {
            return false;
        }
        // The old stream may have closed just as the session was put back.
        // Drain the bounded queue before sending a fresh target over this session.
        for _ in 0..2 {
            match self.events.try_recv() {
                Ok(Ok(event)) if event.id < self.next_stream => (),
                Err(mpsc::error::TryRecvError::Empty) => return true,
                _ => return false,
            }
        }
        self.healthy()
    }

    async fn open(&mut self, request: &[u8]) -> io::Result<u32> {
        let id = self.next_stream;
        self.next_stream = id.checked_add(1).unwrap_or(0);
        let mut bytes = Vec::new();
        if let Some(settings) = self.initial_settings.take() {
            wire::append(&mut bytes, wire::SETTINGS, 0, settings.as_bytes());
        }
        wire::append(&mut bytes, wire::SYN, id, &[]);
        wire::append(&mut bytes, wire::DATA, id, request);
        wire::send(&self.writer, bytes).await?;
        loop {
            let frame = self.events.recv().await.ok_or_else(wire::closed)??;
            if frame.id < id {
                continue;
            } // Late frames from a previously closed stream.
            if frame.id != id || frame.kind != wire::ACK {
                return Err(wire::invalid());
            }
            if !frame.data.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "AnyTLS front refused the target",
                ));
            }
            return Ok(id);
        }
    }
}

struct Idle {
    since: Instant,
    session: Session,
}

type Pool = Mutex<Vec<Idle>>;

pub(crate) struct AnyTlsFront {
    pub(crate) peer: crate::dns::provider_hosts::Endpoint,
    name: ServerName<'static>,
    connector: TlsConnector,
    auth: [u8; 32],
    scheme: SharedScheme,
    pool: Arc<Pool>,
    sequence: AtomicU64,
    reaper: OnceLock<()>,
    options: Options,
}

impl AnyTlsFront {
    pub(crate) fn new(
        server: String,
        server_name: String,
        password: String,
        ca_pem: Option<String>,
        options: Options,
    ) -> io::Result<Self> {
        let peer = server.parse::<Target>()?.to_string();
        let name = if server_name.is_empty() {
            peer.rsplit_once(':')
                .expect("validated address")
                .0
                .trim_matches(['[', ']'])
        } else {
            &server_name
        };
        let name = ServerName::try_from(name.to_owned()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid AnyTLS front TLS server name",
            )
        })?;
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty AnyTLS front credential",
            ));
        }
        if !options.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid AnyTLS session or ALPN options",
            ));
        }
        let mut tls = tls::client_config(ca_pem.as_deref())?;
        tls.alpn_protocols = options.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        Ok(Self {
            peer: peer.into(),
            name,
            connector: TlsConnector::from(Arc::new(tls)),
            auth: Sha256::digest(password.as_bytes()).into(),
            scheme: Arc::new(RwLock::new(Arc::new(Scheme::default()))),
            pool: Arc::new(Mutex::new(Vec::new())),
            sequence: AtomicU64::new(0),
            reaper: OnceLock::new(),
            options,
        })
    }

    async fn new_session(&self) -> io::Result<Session> {
        let scheme = Arc::clone(&self.scheme.read().expect("padding lock poisoned"));
        crate::timing::front_reuse(false);
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        let mut tls = crate::front_dial::tls(peers, &self.connector, &self.name).await?;
        crate::timing::stage("anytls-login");
        let padding = scheme.auth_padding();
        let mut login = Vec::with_capacity(34 + padding);
        login.extend_from_slice(&self.auth);
        login.extend_from_slice(&(padding as u16).to_be_bytes());
        login.resize(34 + padding, 0);
        tls.write_all(&login).await?;
        tls.flush().await?;
        let (r, w) = split(tls);
        let (tx, rx) = mpsc::channel(4);
        let (notify, events) = mpsc::channel(2);
        let initial_settings = Some(format!(
            "v=2\nclient=elysium-world/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            scheme.checksum
        ));
        let writer_task = tokio::spawn(wire::write_loop(w, rx, scheme));
        let writer = tx.clone();
        let schemes = self.scheme.clone();
        let reader_task = tokio::spawn(async move {
            if let Err(err) = wire::read_loop(r, &notify, writer, schemes).await {
                let _ = notify.send(Err(err)).await;
            }
        });
        Ok(Session {
            seq: self.sequence.fetch_add(1, Ordering::Relaxed),
            next_stream: 1,
            initial_settings,
            writer: tx,
            events,
            reader_task,
            writer_task,
        })
    }

    fn idle(&self) -> Option<Session> {
        self.reaper.get_or_init(|| {
            let pool = Arc::downgrade(&self.pool);
            let options = self.options.clone();
            tokio::spawn(async move {
                loop {
                    sleep(Options::duration(options.idle_session_check_interval)).await;
                    let Some(pool) = pool.upgrade() else { return };
                    let mut idle = pool.lock().expect("pool lock poisoned");
                    idle.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.session.seq));
                    let mut retained = 0;
                    idle.retain_mut(|entry| {
                        if !entry.session.healthy() {
                            return false;
                        }
                        if entry.since.elapsed() >= Options::duration(options.idle_session_timeout)
                        {
                            if retained >= options.min_idle_session {
                                return false;
                            }
                            entry.since = Instant::now();
                        }
                        retained += 1;
                        true
                    });
                }
            });
        });
        let mut idle = self.pool.lock().expect("pool lock poisoned");
        idle.retain_mut(|e| e.session.reusable());
        let i = idle
            .iter()
            .enumerate()
            .max_by_key(|(_, e)| e.session.seq)?
            .0;
        Some(idle.swap_remove(i).session)
    }

    pub(crate) async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        let mut address = Vec::new();
        target.append_address(&mut address);
        self.open_request(&address).await
    }

    pub(crate) async fn open_datagrams(&self, target: &Target) -> io::Result<BoxStream> {
        // UoT v2 connected mode. Send both the magic target (port 0) and UoT
        // destination before waiting for the AnyTLS v2 acknowledgement.
        let name = b"sp.v2.udp-over-tcp.arpa";
        let mut request = vec![3, name.len() as u8];
        request.extend_from_slice(name);
        request.extend_from_slice(&[0, 0, 1]);
        target.append_address(&mut request);
        self.open_request(&request).await
    }

    async fn open_request(&self, request: &[u8]) -> io::Result<BoxStream> {
        timeout(OPEN_TIMEOUT, async {
            if let Some(mut session) = self.idle() {
                crate::timing::front_reuse(true);
                crate::timing::stage("anytls-stream");
                let idle_open = timeout(IDLE_OPEN_TIMEOUT, session.open(request))
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                match idle_open {
                    Ok(id) => return Ok(self.serve(session, id)),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::NotConnected
                                | io::ErrorKind::TimedOut
                        ) => {}
                    Err(err) => return Err(err),
                }
                // A stale idle session failed before a user stream was released. No application bytes were sent.
            }
            let mut session = self.new_session().await?;
            crate::timing::stage("anytls-stream");
            let id = session.open(request).await?;
            Ok(self.serve(session, id))
        })
        .await?
    }

    fn serve(&self, session: Session, id: u32) -> BoxStream {
        let (handle, worker) = duplex(32768);
        let (owner, dropped) = oneshot::channel();
        let (acked, progress) = watch::channel(0);
        let pool = Arc::downgrade(&self.pool);
        let (finished, completion) = oneshot::channel();
        tokio::spawn(async move {
            let result = bridge(session, id, worker, dropped, acked, pool).await;
            let _ = finished.send(result);
        });
        Box::new(Stream {
            inner: handle,
            _owner: owner,
            completion: Some(completion),
            progress,
            written: 0,
            flushing: None,
        })
    }
}

struct Stream {
    inner: DuplexStream,
    _owner: oneshot::Sender<()>,
    completion: Option<oneshot::Receiver<io::Result<()>>>,
    progress: watch::Receiver<u64>,
    written: u64,
    flushing: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buf.filled().len();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if filled == buf.filled().len()
            && let Some(done) = &mut self.completion
        {
            let result = std::task::ready!(Pin::new(done).poll(cx));
            self.completion = None;
            return Poll::Ready(result.unwrap_or_else(|_| Err(wire::closed())));
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                self.written += n as u64;
                self.flushing = None;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // An in-memory duplex write can finish before the TLS frame is flushed.
        // Relay callers rely on flush/shutdown for all preceding bytes.
        if *self.progress.borrow() >= self.written {
            return Poll::Ready(Ok(()));
        }
        if self.flushing.is_none() {
            let mut progress = self.progress.clone();
            let written = self.written;
            self.flushing = Some(Box::pin(async move {
                progress
                    .wait_for(|ack| *ack >= written)
                    .await
                    .map(|_| ())
                    .map_err(|_| wire::closed())
            }));
        }
        let result = self
            .flushing
            .as_mut()
            .expect("installed flush waiter")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            self.flushing = None;
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn upload(
    reader: &mut (impl AsyncRead + Unpin),
    sender: &Writer,
    id: u32,
    progress: watch::Sender<u64>,
) -> io::Result<()> {
    let mut buf = [0; 16384];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        let mut packet = Vec::with_capacity(7 + n);
        wire::append(&mut packet, wire::DATA, id, &buf[..n]);
        wire::send(sender, packet).await?;
        progress.send_modify(|ack| *ack += n as u64);
    }
}

async fn download(
    out: &mut (impl AsyncWrite + Unpin),
    events: &mut mpsc::Receiver<io::Result<Frame>>,
    id: u32,
) -> io::Result<()> {
    loop {
        let frame = events.recv().await.ok_or_else(wire::closed)??;
        if frame.id < id {
            continue;
        }
        if frame.id != id {
            return Err(wire::invalid());
        }
        match frame.kind {
            wire::DATA => out.write_all(&frame.data).await?,
            wire::FIN => return Ok(()),
            _ => return Err(wire::invalid()),
        }
    }
}

async fn bridge(
    mut session: Session,
    id: u32,
    local: DuplexStream,
    mut dropped: oneshot::Receiver<()>,
    progress: watch::Sender<u64>,
    pool: Weak<Pool>,
) -> io::Result<()> {
    let (mut read, mut write) = split(local);
    let remote_fin = {
        let send = upload(&mut read, &session.writer, id, progress);
        let receive = download(&mut write, &mut session.events, id);
        tokio::pin!(send, receive);
        tokio::select! {
            res = &mut receive => {res?; true}
            res = &mut send => {
                res?;
                // AnyTLS FIN closes the entire stream. Preserve reverse traffic after a local write-half close.
                tokio::select! {
                    res = receive => {res?; true}
                    _ = &mut dropped => false,
                }
            }
            _ = &mut dropped => {
                // Drain bytes already accepted from the caller before the FIN, including when
                // the owner drops just after a successful write without a separate flush.
                send.await?;
                false
            }
        }
    };
    if !remote_fin {
        let mut packet = Vec::new();
        wire::append(&mut packet, wire::FIN, id, &[]);
        wire::send(&session.writer, packet).await?;
    }
    if let Some(pool) = pool.upgrade() {
        let mut idle = pool.lock().expect("pool lock poisoned");
        if session.healthy() && idle.len() < IDLE_LIMIT {
            idle.push(Idle {
                since: Instant::now(),
                session,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn stale_idle_session_timeout_falls_back_to_fresh_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let encoded = STANDARD.encode(cert.cert.der());
        let pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n");
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        let expected_auth: [u8; 32] = Sha256::digest(b"anytls-test").into();
        let server = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut auth = [0u8; 34];
            stream.read_exact(&mut auth).await.unwrap();
            assert_eq!(&auth[..32], &expected_auth);
            let padding = usize::from(u16::from_be_bytes([auth[32], auth[33]]));
            let mut skip = vec![0u8; padding];
            stream.read_exact(&mut skip).await.unwrap();
            loop {
                let mut hdr = [0u8; 7];
                stream.read_exact(&mut hdr).await.unwrap();
                let kind = hdr[0];
                let id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
                let mut body = vec![0u8; len];
                stream.read_exact(&mut body).await.unwrap();
                if kind == wire::SYN {
                    let mut reply = Vec::new();
                    wire::append(&mut reply, 10, 0, b"v=2\n");
                    wire::append(&mut reply, wire::ACK, id, &[]);
                    stream.write_all(&reply).await.unwrap();
                    stream.flush().await.unwrap();
                    break;
                }
            }
        });

        let front = AnyTlsFront::new(
            addr.to_string(),
            "localhost".into(),
            "anytls-test".into(),
            Some(pem),
            Options::default(),
        )
        .unwrap();

        let (writer, mut dead_rx) = mpsc::channel(4);
        let (_notify, events) = mpsc::channel(2);
        let reader_task = tokio::spawn(std::future::pending::<()>());
        let writer_task = tokio::spawn(async move {
            while dead_rx.recv().await.is_some() {}
        });
        front.pool.lock().unwrap().push(Idle {
            since: Instant::now(),
            session: Session {
                seq: 0,
                next_stream: 1,
                initial_settings: None,
                writer,
                events,
                reader_task,
                writer_task,
            },
        });

        let target: Target = "192.0.2.50:443".parse().unwrap();
        let stream = timeout(Duration::from_secs(4), front.open(&target))
            .await
            .expect("stale idle session should fall back well before OPEN_TIMEOUT")
            .expect("fresh AnyTLS session should succeed");
        drop(stream);
        server.await.unwrap();
    }
}
