mod delivery;
mod intake;
mod mux;
mod padding;
mod wire;

use crate::{BoxStream, socks::Target, tls};
pub(crate) use delivery::run as relay_tcp;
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
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, split},
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsConnector;
use wire::{Frame, SharedScheme, Writer};

const IDLE_LIMIT: usize = 8;
const IDLE_OPEN_TIMEOUT: Duration = Duration::from_secs(2);
const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
// A full 64 KiB frame can leave a tiny tail in the peer-to-origin TCP
// write on a loopback link once IP and TCP headers are accounted for.
const DATA_LIMIT: usize = 60 * 1024 - 7;
// Bound sustained uploads to four TLS records. Read larger replies
// in fewer passes without waiting to fill a buffer on a short response.
pub(crate) const READ_SIZES: crate::relay::ReadSizes = crate::relay::ReadSizes {
    upload: DATA_LIMIT,
    download: 32 * 1024,
    // With full frames this limits one poll to 240 KiB. Leave
    // time for other streams and the TLS reader even on a writable socket.
    upload_batch: 4,
};

#[derive(Clone, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub(crate) struct Options {
    pub alpn: Vec<String>,
    idle_session_check_interval: u32,
    idle_session_timeout: u32,
    min_idle_session: usize,
    half_close_timeout: Option<u32>,
}

impl Options {
    pub fn valid(&self) -> bool {
        self.alpn.iter().all(|s| !s.is_empty() && s.len() <= 255)
            && self.alpn.iter().map(|s| s.len() + 1).sum::<usize>() <= u16::MAX as usize
            && self.min_idle_session <= IDLE_LIMIT
            && self
                .half_close_timeout
                .is_none_or(|seconds| seconds <= 1800)
    }

    fn duration(seconds: u32) -> Duration {
        Duration::from_secs(if seconds <= 5 { 30 } else { u64::from(seconds) })
    }
}

struct Session {
    inbound: Arc<wire::ReadState>,
    seq: u64,
    next_stream: u32,
    initial_settings: Option<String>,
    writer: Writer,
    events: mpsc::Receiver<io::Result<Frame>>,
    reader: Reader,
}

enum Reader {
    Dedicated(JoinHandle<()>),
    Shared(mux::Lease),
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Reader::Dedicated(task) = &self.reader {
            task.abort();
        }
    }
}

impl Session {
    fn attach(&self, sink: delivery::Sink) {
        match &self.reader {
            Reader::Shared(lease) => lease.attach(sink),
            Reader::Dedicated(_) => {
                // ACK has been consumed. A server-first greeting already in
                // this channel must not be overtaken by a later direct write.
                let mut current = self.inbound.direct.lock().expect("AnyTLS direct writer");
                if self.events.is_empty() && !self.events.is_closed() {
                    *current = Some(sink);
                }
            }
        }
    }

    fn detach(&self) {
        match &self.reader {
            Reader::Shared(lease) => lease.detach(),
            Reader::Dedicated(_) => {
                *self.inbound.direct.lock().expect("AnyTLS direct writer") = None;
            }
        }
    }

    fn break_group(&self) {
        if let Reader::Shared(lease) = &self.reader {
            lease.close();
        }
    }

    fn blocked(&self) -> Duration {
        self.inbound.blocked()
    }

    fn healthy(&self) -> bool {
        matches!(&self.reader, Reader::Dedicated(task) if !task.is_finished())
            && self.writer.reusable()
            && self.next_stream != 0
    }

    fn reusable(&mut self) -> bool {
        if !self.healthy() {
            return false;
        }
        // The old stream may have closed just as the session was put back.
        // Drain the bounded queue before sending a fresh target over this session.
        for _ in 0..self.events.max_capacity() {
            match self.events.try_recv() {
                Ok(Ok(event)) if event.id < self.next_stream => (),
                Err(mpsc::error::TryRecvError::Empty) => return true,
                _ => return false,
            }
        }
        self.healthy()
    }

    fn begin(&mut self, request: &[u8]) -> (u32, Vec<u8>) {
        let id = self.next_stream;
        self.next_stream = id.checked_add(1).unwrap_or(0);
        let mut bytes = Vec::new();
        if let Some(settings) = self.initial_settings.take() {
            wire::append(&mut bytes, wire::SETTINGS, 0, settings.as_bytes());
        }
        wire::append(&mut bytes, wire::SYN, id, &[]);
        wire::append(&mut bytes, wire::DATA, id, request);
        (id, bytes)
    }

    async fn open(&mut self, request: &[u8]) -> io::Result<u32> {
        let (id, bytes) = self.begin(request);
        self.writer.send(&bytes).await?;
        self.ack(id).await
    }

    async fn ack(&mut self, id: u32) -> io::Result<u32> {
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
    overflow: mux::Pool,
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
            overflow: mux::Pool::default(),
            sequence: AtomicU64::new(0),
            reaper: OnceLock::new(),
            options,
        })
    }

    async fn login(&self, tls: &mut (impl AsyncWrite + Unpin), scheme: &Scheme) -> io::Result<()> {
        crate::timing::stage("anytls-login");
        let padding = scheme.auth_padding();
        let mut login = Vec::with_capacity(34 + padding);
        login.extend_from_slice(&self.auth);
        login.extend_from_slice(&(padding as u16).to_be_bytes());
        login.resize(34 + padding, 0);
        tls.write_all(&login).await?;
        tls.flush().await
    }

    async fn new_session(&self, routes: Option<Arc<mux::Routes>>) -> io::Result<Session> {
        let scheme = Arc::clone(&self.scheme.read().expect("padding lock poisoned"));
        crate::timing::front_reuse(false);
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        let inbound = routes
            .as_ref()
            .map(|r| r.inbound.clone())
            .unwrap_or_default();
        let (r, tx) = if !self.peer.chained() {
            // A direct front can adapt TCP reads below TLS, including on a
            // dedicated session. Chained transports must keep their own I/O.
            let mut tls =
                crate::front_dial::tls_on::<intake::Intake>(peers, &self.connector, &self.name)
                    .await?;
            self.login(&mut tls, &scheme).await?;
            Writer::split_tcp(tls, scheme.clone(), inbound.clone())
        } else {
            let mut tls = self
                .peer
                .stream(peers, Some((&self.connector, &self.name)))
                .await?;
            self.login(&mut tls, &scheme).await?;
            let (r, w) = split(tls);
            (r, Writer::new(w, scheme.clone(), inbound.clone()))
        };
        let (notify, events) = mpsc::channel(2);
        let initial_settings = Some(format!(
            "v=2\nclient=elysium-world/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            scheme.checksum
        ));
        let writer = tx.clone();
        let schemes = self.scheme.clone();
        let guard = routes.map(mux::Guard);
        let reading = inbound.clone();
        let reader_task = tokio::spawn(async move {
            if let Err(err) = wire::read_loop(
                r,
                &notify,
                writer,
                schemes,
                guard.as_ref().map(|g| &*g.0),
                &reading,
            )
            .await
            {
                let _ = notify.send(Err(err)).await;
            }
        });
        Ok(Session {
            inbound,
            seq: self.sequence.fetch_add(1, Ordering::Relaxed),
            next_stream: 1,
            initial_settings,
            writer: tx,
            events,
            reader: Reader::Dedicated(reader_task),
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
        let permit = self.overflow.dedicated();
        if permit.is_none() && !self.peer.chained() {
            return Ok(Box::new(
                timeout(OPEN_TIMEOUT, Box::pin(self.overflow.open(self, &address))).await??,
            ));
        }
        let mut stream = self.open_request(&address).await?;
        stream.permit = permit;
        Ok(Box::new(stream))
    }

    pub(crate) async fn open_datagrams(&self, target: &Target) -> io::Result<BoxStream> {
        // UoT v2 connected mode. Send both the magic target (port 0) and UoT
        // destination before waiting for the AnyTLS v2 acknowledgement.
        let name = b"sp.v2.udp-over-tcp.arpa";
        let mut request = vec![3, name.len() as u8];
        request.extend_from_slice(name);
        request.extend_from_slice(&[0, 0, 1]);
        target.append_address(&mut request);
        Ok(Box::new(self.open_request(&request).await?))
    }

    async fn open_request(&self, request: &[u8]) -> io::Result<Stream> {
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
            let mut session = self.new_session(None).await?;
            crate::timing::stage("anytls-stream");
            let id = session.open(request).await?;
            Ok(self.serve(session, id))
        })
        .await?
    }

    fn serve(&self, session: Session, id: u32) -> Stream {
        Stream::new(
            session,
            id,
            Arc::downgrade(&self.pool),
            self.options.half_close_timeout,
        )
    }
}

// A frame belongs to the stream until the TLS write has completed. Poll once
// here and only schedule a writer if the socket actually applies backpressure.
type PendingWrite = JoinHandle<io::Result<()>>;

struct Stream {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    session: Option<Session>,
    id: u32,
    pool: Weak<Pool>,
    pending: Option<PendingWrite>,
    partial: Option<(Vec<u8>, usize)>,
    write_closed: bool,
    peer_fin: bool,
    half_idle: Duration,
    #[cfg(target_os = "linux")]
    client_gone: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    blocked_at_reset: Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    waiting: Option<std::task::Waker>,
}

fn park(session: Session, pool: &Weak<Pool>) {
    if session.healthy()
        && let Some(pool) = pool.upgrade()
    {
        let mut idle = pool.lock().expect("pool lock poisoned");
        if idle.len() < IDLE_LIMIT {
            idle.push(Idle {
                since: Instant::now(),
                session,
            });
        }
    }
}

impl Stream {
    fn new(session: Session, id: u32, pool: Weak<Pool>, seconds: Option<u32>) -> Self {
        Self {
            permit: None,
            session: Some(session),
            id,
            pool,
            pending: None,
            partial: None,
            write_closed: false,
            peer_fin: false,
            blocked_at_reset: Duration::ZERO,
            #[cfg(target_os = "linux")]
            client_gone: None,
            half_idle: Duration::from_secs(seconds.map(u64::from).unwrap_or(30)),
            deadline: None,
            waiting: None,
        }
    }

    fn finish(&mut self) {
        self.permit = None;
        let remote = self.peer_fin;
        let Some(mut session) = self.session.take() else {
            return;
        };
        // A cancelled receiver must release a blocked group dispatcher
        // immediately, even if the final TLS write is still pending.
        session.detach();
        if matches!(session.reader, Reader::Shared(_)) {
            session.events.close();
        }
        let pending = self.pending.take();
        if remote && pending.is_none() {
            park(session, &self.pool);
            return;
        }
        let pool = self.pool.clone();
        let id = self.id;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                // A drop immediately after a successful write must not let FIN
                // or a new open overtake data accepted under backpressure.
                if let Some(task) = pending
                    && !matches!(task.await, Ok(Ok(())))
                {
                    session.break_group();
                    return;
                }
                if !remote {
                    let mut fin = Vec::with_capacity(7);
                    wire::append(&mut fin, wire::FIN, id, &[]);
                    if session.writer.send(&fin).await.is_err() {
                        session.break_group();
                        return;
                    }
                }
                park(session, &pool);
            });
        }
    }

    fn flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(task) = self.pending.as_mut() {
            let result = std::task::ready!(Pin::new(task).poll(cx));
            self.pending = None;
            if let Err(error) = result.unwrap_or_else(|_| Err(wire::closed())) {
                self.write_failed();
                return Poll::Ready(Err(error));
            }
            if self.peer_fin {
                self.finish();
            }
        }
        Poll::Ready(Ok(()))
    }

    fn write_failed(&mut self) {
        if let Some(session) = &self.session {
            session.break_group();
        }
        self.session = None;
        if let Some(waker) = self.waiting.take() {
            waker.wake();
        }
    }

    fn delivered(&mut self) {
        if let Some(timer) = &mut self.deadline {
            self.blocked_at_reset = self
                .session
                .as_ref()
                .map_or(Duration::ZERO, Session::blocked);
            timer.as_mut().reset(Instant::now() + self.half_idle);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.peer_fin || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some((data, pos)) = this.partial.take() {
                let n = buf.remaining().min(data.len() - pos);
                buf.put_slice(&data[pos..pos + n]);
                if pos + n == data.len() {
                    wire::recycle(data);
                } else {
                    this.partial = Some((data, pos + n));
                }
                this.delivered();
                return Poll::Ready(Ok(()));
            }
            let Some(session) = this.session.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            // Consume queued bytes before checking the idle timer. EOF from
            // the client says nothing about the length of the response.
            match session.events.poll_recv(cx) {
                Poll::Ready(Some(Ok(frame)))
                    if frame.id < this.id
                        || (frame.id == this.id
                            && frame.kind == wire::DATA
                            && frame.data.is_empty()) =>
                {
                    // Empty DATA and late frames never renew the timeout.
                    // poll_recv applies Tokio's cooperative budget.
                    continue;
                }
                Poll::Ready(Some(Ok(frame))) if frame.id == this.id && frame.kind == wire::DATA => {
                    this.partial = Some((frame.data, 0));
                }
                Poll::Ready(Some(Ok(frame))) if frame.id == this.id && frame.kind == wire::FIN => {
                    // The write half may have its own task waiting for the
                    // in-flight TLS write. Keep its JoinHandle and waker in
                    // place until flush reports the actual result or Drop.
                    this.peer_fin = true;
                    if this.pending.is_none() {
                        this.finish();
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(other) => {
                    this.session = None;
                    return Poll::Ready(Err(match other {
                        Some(Err(error)) => error,
                        Some(Ok(_)) => wire::invalid(),
                        None => wire::closed(),
                    }));
                }
                Poll::Pending => {
                    if let Some(timer) = &mut this.deadline {
                        if timer.as_mut().poll(cx).is_ready() {
                            if !session.events.is_empty() {
                                // A cooperative yield can report Pending with
                                // a complete frame still in the channel.
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                            // A slow sibling may have kept our next frame
                            // unread on the shared socket. Only charge the
                            // interval for which the group could make progress.
                            let blocked = session.blocked();
                            let extra = blocked.saturating_sub(this.blocked_at_reset);
                            let mut deadline = timer.deadline() + extra;
                            // A long DATA frame may still be arriving. Its
                            // most recent payload byte counts for this ID only.
                            if let Some(at) = session.inbound.latest(this.id) {
                                deadline = deadline.max(at + this.half_idle);
                            }
                            if deadline > timer.deadline() {
                                this.blocked_at_reset = blocked;
                                timer.as_mut().reset(deadline);
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                            this.finish();
                            return Poll::Ready(Ok(()));
                        }
                    } else if !this.write_closed
                        && this
                            .waiting
                            .as_ref()
                            .is_none_or(|w| !w.will_wake(cx.waker()))
                    {
                        this.waiting = Some(cx.waker().clone());
                    }
                    #[cfg(target_os = "linux")]
                    if this.write_closed
                        && let Some(check) = &mut this.client_gone
                        && check.as_mut().poll(cx).is_ready()
                    {
                        this.finish();
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.flush_write(cx))?;
        let Some(session) = this.session.as_ref().filter(|_| !this.write_closed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(DATA_LIMIT);
        match session.writer.write_data(cx, this.id, &buf[..n]) {
            Ok(task) => this.pending = task,
            Err(err) => {
                this.write_failed();
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_write(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.flush_write(cx))?;
        if !this.write_closed && !this.peer_fin {
            // The route lock orders this boundary with the reader's last
            // direct write. All subsequent data re-arms the per-stream timer
            // through the normal queue, including the suffix of a short write.
            if let Some(session) = &this.session {
                session.detach();
            }
            this.write_closed = true;
            if !this.half_idle.is_zero() {
                this.blocked_at_reset = this
                    .session
                    .as_ref()
                    .map_or(Duration::ZERO, Session::blocked);
                this.deadline = Some(Box::pin(sleep(this.half_idle)));
            }
            if let Some(waker) = this.waiting.take() {
                waker.wake();
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use tokio::io::{AsyncReadExt, duplex};
    use tokio::net::TcpListener;

    fn stream_fixture(
        seconds: Option<u32>,
    ) -> (
        Stream,
        mpsc::Sender<io::Result<Frame>>,
        tokio::io::DuplexStream,
    ) {
        let (stream, peer) = duplex(1);
        let (_, output) = split(Box::new(stream) as BoxStream);
        let scheme = Scheme::parse(b"stop=1\n0=4-4").unwrap();
        let inbound = Arc::new(wire::ReadState::default());
        let writer = Writer::new(output, Arc::new(scheme), inbound.clone());
        let (tx, events) = mpsc::channel(4);
        let session = Session {
            inbound,
            seq: 0,
            next_stream: 3,
            initial_settings: None,
            writer,
            events,
            reader: Reader::Dedicated(tokio::spawn(std::future::pending())),
        };
        (Stream::new(session, 2, Weak::new(), seconds), tx, peer)
    }

    fn data(id: u32, bytes: &[u8]) -> io::Result<Frame> {
        Ok(Frame {
            kind: wire::DATA,
            id,
            data: bytes.to_vec(),
        })
    }

    #[tokio::test]
    async fn reused_dedicated_session_rejects_late_bytes_before_direct_delivery() {
        let (mut stream, tx, _peer) = stream_fixture(None);
        let session = stream.session.as_ref().unwrap();
        let inbound = session.inbound.clone();
        let (socket, mut client) = delivery::sockets().await;
        let (sink, mut output, activity) = delivery::output(2, socket);
        session.attach(sink);
        let (input, mut source) = duplex(128);
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let reader = wire::read_loop(input, &tx, session.writer.clone(), schemes, None, &inbound);
        tokio::pin!(reader);

        let mut frames = Vec::new();
        wire::append(&mut frames, wire::DATA, 1, b"stale");
        wire::append(&mut frames, wire::DATA, 2, b"ok");
        source.write_all(&frames).await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert!(activity().is_none());
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        output.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn dedicated_full_queue_during_ack_keeps_the_greeting_in_order() {
        let (mut stream, tx, _peer) = stream_fixture(None);
        let session = stream.session.as_mut().unwrap();
        let inbound = session.inbound.clone();
        let (socket, _client) = delivery::sockets().await;
        let (sink, _output, activity) = delivery::output(2, socket);
        let (input, mut source) = duplex(128);
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let reader = wire::read_loop(input, &tx, session.writer.clone(), schemes, None, &inbound);
        tokio::pin!(reader);

        // The reader is waiting for room for the first bytes of stream 2
        // when the relay drains old events and the ACK, then attaches.
        for _ in 1..tx.max_capacity() {
            assert!(tx.try_send(data(1, b"stale")).is_ok());
        }
        let ack = Frame {
            kind: wire::ACK,
            id: 2,
            data: vec![],
        };
        assert!(tx.try_send(Ok(ack)).is_ok());
        let mut frames = Vec::new();
        wire::append(&mut frames, wire::DATA, 2, b"hello");
        wire::append(&mut frames, wire::DATA, 2, b"!");
        source.write_all(&frames).await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert_eq!(tx.capacity(), 0);
        assert_eq!(session.ack(2).await.unwrap(), 2);
        session.attach(sink);
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert!(activity().is_none());
        let mut reply = [0; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello!");
    }

    #[tokio::test]
    async fn dedicated_client_eof_moves_a_partially_received_frame_to_the_queue() {
        let (mut stream, tx, _peer) = stream_fixture(Some(2));
        let session = stream.session.as_ref().unwrap();
        let inbound = session.inbound.clone();
        let (socket, mut client) = delivery::sockets().await;
        let (sink, _output, activity) = delivery::output(2, socket);
        session.attach(sink);
        let (input, mut source) = duplex(128);
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let reader = wire::read_loop(input, &tx, session.writer.clone(), schemes, None, &inbound);
        tokio::pin!(reader);

        let mut packet = Vec::new();
        wire::append(&mut packet, wire::DATA, 2, b"head");
        wire::header(&mut packet, wire::DATA, 2, 4);
        packet.push(b't');
        source.write_all(&packet).await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert!(activity().is_some());
        let mut buf = [0; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"head");
        stream.shutdown().await.unwrap();
        assert!(inbound.direct.lock().unwrap().is_none());
        source.write_all(b"ail").await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tail");
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_keeps_split_responses_and_rearms_only_for_current_bytes() {
        let (mut stream, tx, _peer) = stream_fixture(None);
        tx.send(data(2, b"h")).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'h');
        stream.shutdown().await.unwrap();
        tokio::time::advance(Duration::from_secs(23)).await;
        tx.send(data(1, b"old")).await.unwrap();
        tx.send(data(2, b"abcd")).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        tokio::time::advance(Duration::from_secs(18)).await;
        let mut buf = [0; 3];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"bcd");
        tokio::time::advance(Duration::from_secs(25)).await;
        tx.send(data(2, b"")).await.unwrap();
        tx.send(data(1, b"old")).await.unwrap();
        let before = Instant::now();
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(before.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_with_no_local_timer_ends_on_peer_fin() {
        let (mut stream, tx, _peer) = stream_fixture(Some(0));
        let pool = Arc::new(Mutex::new(Vec::new()));
        stream.pool = Arc::downgrade(&pool);
        stream.shutdown().await.unwrap();
        assert!(stream.deadline.is_none());
        assert!(
            timeout(Duration::from_secs(65), stream.read_u8())
                .await
                .is_err()
        );
        tx.send(data(2, b"last")).await.unwrap();
        tx.send(Ok(Frame {
            kind: wire::FIN,
            id: 2,
            data: vec![],
        }))
        .await
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"last");
        assert_eq!(pool.lock().unwrap().len(), 1);
        assert!(stream.write_all(b"late").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_reader_is_woken_when_write_half_closes_and_remote_error_is_reported() {
        let (stream, tx, _peer) = stream_fixture(Some(2));
        let (mut rd, mut wr) = split(stream);
        let reader = tokio::spawn(async move { rd.read_u8().await });
        tokio::task::yield_now().await;
        wr.shutdown().await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), reader)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        drop(tx);
        let (mut stream, tx, _peer) = stream_fixture(Some(2));
        tx.send(Err(io::ErrorKind::ConnectionReset.into()))
            .await
            .unwrap();
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert!(stream.session.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn queued_data_wins_over_elapsed_deadline() {
        let (mut stream, tx, _peer) = stream_fixture(Some(1));
        stream.shutdown().await.unwrap();
        tx.send(data(2, b"ab")).await.unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(stream.read_u8().await.unwrap(), b'b');
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_data_expires_from_its_last_byte_without_leaking_a_prefix() {
        let (mut stream, tx, _peer) = stream_fixture(Some(2));
        let session = stream.session.as_ref().unwrap();
        let progress = session.inbound.clone();
        let writer = session.writer.clone();
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let (input, mut source) = duplex(64);
        let reader = wire::read_loop(input, &tx, writer, schemes, None, &progress);
        tokio::pin!(reader);
        stream.shutdown().await.unwrap();
        tokio::time::advance(Duration::from_millis(1200)).await;
        let mut packet = Vec::new();
        wire::header(&mut packet, wire::DATA, 2, 32);
        packet.extend_from_slice(b"partial");
        source.write_all(&packet).await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        let last = Instant::now();
        tokio::time::advance(Duration::from_millis(1500)).await;
        let mut byte = [0];
        let read = stream.read(&mut byte);
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert_eq!(read.await.unwrap(), 0);
        assert_eq!(last.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn peer_fin_cannot_complete_or_steal_a_pending_flush() {
        for fail in [false, true] {
            let (mut stream, tx, mut peer) = stream_fixture(None);
            let pool = Arc::new(Mutex::new(Vec::new()));
            stream.pool = Arc::downgrade(&pool);
            stream.write_all(b"payload").await.unwrap();
            let (mut rd, mut wr) = split(stream);
            let mut flush = Box::pin(wr.flush());
            assert!(futures_util::poll!(&mut flush).is_pending());
            tx.send(Ok(Frame {
                kind: wire::FIN,
                id: 2,
                data: Vec::new(),
            }))
            .await
            .unwrap();
            assert_eq!(rd.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(rd.read(&mut [0]).await.unwrap(), 0);
            assert!(futures_util::poll!(&mut flush).is_pending());
            assert!(pool.lock().unwrap().is_empty());
            if fail {
                drop(peer);
            } else {
                let mut frame = [0; 14];
                peer.read_exact(&mut frame).await.unwrap();
                assert_eq!(&frame[7..], b"payload");
            }
            let result = timeout(Duration::from_secs(2), flush).await.unwrap();
            assert_eq!(result.is_err(), fail);
            assert_eq!(pool.lock().unwrap().len(), usize::from(!fail));
            assert!(wr.write_all(b"after-fin").await.is_err());
        }
    }

    #[tokio::test]
    async fn drop_under_backpressure_flushes_one_frame_before_fin() {
        let (mut stream, _tx, mut peer) = stream_fixture(None);
        stream.write_all(b"payload").await.unwrap();
        assert!(stream.pending.is_some());
        drop(stream);
        let mut expected = Vec::new();
        wire::append(&mut expected, wire::DATA, 2, b"payload");
        wire::append(&mut expected, wire::FIN, 2, &[]);
        let mut actual = Vec::new();
        timeout(Duration::from_secs(2), peer.read_to_end(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_reply_queue_does_not_abort_an_accepted_upload() {
        let (mut stream, tx, mut peer) = stream_fixture(None);
        let session = stream.session.as_ref().unwrap();
        let inbound = session.inbound.clone();
        let (input, mut source) = duplex(128);
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let reader = wire::read_loop(input, &tx, session.writer.clone(), schemes, None, &inbound);
        tokio::pin!(reader);

        for _ in 0..tx.max_capacity() {
            assert!(tx.try_send(data(2, b"x")).is_ok());
        }
        let mut frame = Vec::new();
        wire::append(&mut frame, wire::DATA, 2, b"tail");
        source.write_all(&frame).await.unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());

        // Only the first byte fits on the wire. The write must resume
        // without sending a second header when the reader drains.
        let mut expected = Vec::new();
        wire::append(&mut expected, wire::DATA, 2, b"upload");
        stream.write_all(b"upload").await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(36)).await;
        tokio::task::yield_now().await;
        assert_eq!(inbound.blocked(), Duration::from_secs(36));
        let mut queued = vec![0; tx.max_capacity()];
        stream.read_exact(&mut queued).await.unwrap();
        assert_eq!(queued, vec![b'x'; tx.max_capacity()]);
        assert!(futures_util::poll!(&mut reader).is_pending());
        let mut tail = [0; 4];
        stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"tail");

        let mut actual = vec![0; expected.len()];
        timeout(Duration::from_secs(2), async {
            tokio::try_join!(stream.flush(), peer.read_exact(&mut actual))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(inbound.blocked(), Duration::from_secs(36));
    }

    #[tokio::test]
    async fn upload_limits_do_not_clip_maximum_peer_frames() {
        let (mut stream, tx, _peer) = stream_fixture(None);
        let session = stream.session.as_ref().unwrap();
        let inbound = session.inbound.clone();
        let (input, mut source) = duplex(4096);
        let schemes = Arc::new(RwLock::new(Arc::new(Scheme::default())));
        let reader = wire::read_loop(input, &tx, session.writer.clone(), schemes, None, &inbound);
        let payload: Vec<_> = (0..usize::from(u16::MAX))
            .map(|i| (i % 251) as u8)
            .collect();
        let mut frames = Vec::new();
        wire::append(&mut frames, wire::DATA, 2, &payload);
        wire::append(&mut frames, wire::DATA, 2, b"!");
        wire::append(&mut frames, wire::FIN, 2, &[]);
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let exchange = async {
            source.write_all(&frames).await.unwrap();
            stream.read_to_end(&mut reply).await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::select! {
                () = exchange => (),
                early = reader => panic!("wire reader stopped early: {early:?}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(reply.len(), payload.len() + 1);
        assert_eq!(&reply[..payload.len()], payload);
        assert_eq!(reply.last(), Some(&b'!'));
    }

    #[tokio::test]
    async fn a_large_write_spans_whole_frames_and_preserves_the_final_byte() {
        let (mut stream, _events, _) = stream_fixture(None);
        let session = stream.session.as_mut().unwrap();
        let (client, mut peer) = duplex(2 * DATA_LIMIT + 22);
        let (_, output) = split(Box::new(client) as BoxStream);
        let scheme = Scheme::parse(b"stop=1\n0=4-4").unwrap();
        session.writer = Writer::new(output, Arc::new(scheme), session.inbound.clone());
        let body: Vec<_> = (0..2 * DATA_LIMIT + 1).map(|i| (i % 251) as u8).collect();

        // The AnyTLS adapter itself has to split writes even when an outer
        // transport is responsible for reading data from the local socket.
        let mut expected = Vec::new();
        for block in body.chunks(DATA_LIMIT) {
            wire::append(&mut expected, wire::DATA, 2, block);
        }
        let mut actual = vec![0; expected.len()];
        let upload = async {
            stream.write_all(&body).await?;
            stream.flush().await
        };
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(upload, peer.read_exact(&mut actual))
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn half_close_timeout_is_bounded() {
        for (s, valid) in [(0, true), (1, true), (1800, true), (1801, false)] {
            let options: Options =
                serde_json::from_value(serde_json::json!({"half-close-timeout":s})).unwrap();
            assert_eq!(options.half_close_timeout, Some(s));
            assert_eq!(options.valid(), valid);
        }
    }

    #[tokio::test]
    async fn cancelled_write_retires_session_before_more_frames_can_follow() {
        let (stream, mut peer) = duplex(1);
        let (_, output) = split(Box::new(stream) as BoxStream);
        let writer = Writer::new(output, Arc::new(Scheme::default()), Arc::default());
        assert!(writer.reusable());
        {
            let send = writer.send(b"longer than one byte");
            tokio::pin!(send);
            assert!(futures_util::poll!(&mut send).is_pending());
            peer.read_u8().await.unwrap();
        }
        assert!(!writer.reusable());
        assert_eq!(
            writer.send(b"next").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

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

        let (dead, _other) = duplex(8192);
        let (_, output) = split(Box::new(dead) as BoxStream);
        let inbound = Arc::new(wire::ReadState::default());
        let writer = Writer::new(output, Arc::new(Scheme::default()), inbound.clone());
        let (_notify, events) = mpsc::channel(2);
        let reader_task = tokio::spawn(std::future::pending::<()>());
        front.pool.lock().unwrap().push(Idle {
            since: Instant::now(),
            session: Session {
                inbound,
                seq: 0,
                next_stream: 1,
                initial_settings: None,
                writer,
                events,
                reader: Reader::Dedicated(reader_task),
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
