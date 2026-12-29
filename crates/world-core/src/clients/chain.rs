//! An outbound client asks its selected predecessor for a connected
//! stream. No listening socket, process-wide proxy setting or direct path.
use crate::{dns, profile::Route, socks::Target, udp_route};
use std::{
    collections::BTreeMap,
    ffi::{CStr, c_char, c_int},
    io,
    os::fd::FromRawFd,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    runtime::Handle,
    time::timeout,
};

static ROUTES: LazyLock<Mutex<BTreeMap<u64, Arc<Binding>>>> = LazyLock::new(Default::default);
static NEXT: AtomicU64 = AtomicU64::new(1);
const OPEN: Duration = Duration::from_secs(20);

struct Binding {
    runtime: Handle,
    route: Route,
    dns: Option<Arc<dns::Policy>>,
    closed: tokio::sync::watch::Receiver<()>,
}
pub(super) struct Registration {
    pub(super) id: u64,
    // Closing this channel also stops a half-closed stream whose remote
    // would otherwise keep a retired predecessor and its DNS policy alive.
    _lifetime: tokio::sync::watch::Sender<()>,
}
impl Registration {
    pub(super) fn new(route: &Route) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let (lifetime, closed) = tokio::sync::watch::channel(());
        let via = Binding {
            runtime: Handle::current(),
            route: route.clone(),
            dns: dns::active(),
            closed,
        };
        ROUTES.lock().unwrap().insert(id, Arc::new(via));
        Self {
            id,
            _lifetime: lifetime,
        }
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        // Dropping the last Arc can unregister an earlier hop recursively.
        let removed = ROUTES.lock().unwrap().remove(&self.id);
        drop(removed);
    }
}

// The Go side transfers one owned, nonblocking Unix socket on every call.
// Copy its C string synchronously. No Rust reference crosses the FFI boundary.
pub(super) unsafe extern "C" fn dispatch(
    id: u64,
    fd: c_int,
    address: *const c_char,
    udp: c_int,
) -> c_int {
    std::panic::catch_unwind(|| -> Option<c_int> {
        let socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        let target: Target = unsafe { CStr::from_ptr(address) }
            .to_str()
            .ok()?
            .parse()
            .ok()?;
        let via = ROUTES.lock().ok()?.get(&id)?.clone();
        if !matches!(via.route,Route::Proxy{udp:enabled,..} if udp==0||enabled) {
            return None;
        }
        let runtime = via.runtime.clone();
        runtime.spawn(async move {
            if let Ok(stream) = UnixStream::from_std(socket) {
                let mut closed = via.closed.clone();
                tokio::select! {
                    biased;
                    _=closed.changed()=>(),
                    _=dns::scope(via.dns.clone(),serve(stream,&via.route,&target,udp!=0))=>(),
                }
            }
        });
        Some(1)
    })
    .ok()
    .flatten()
    .unwrap_or(0)
}

// Native stream layers use the same route and datagram framing as the
// adapter callback. Poll each predecessor in its own cancellable task so
// deep chains do not recurse on a Tokio worker's stack.
pub(crate) fn tunnel(route: &Route, target: Target, udp: bool) -> crate::BoxStream {
    let via = route.clone();
    let policy = dns::active();
    crate::obfs::bridge(move |pipe| {
        dns::scope(policy, async move {
            if !matches!(via,Route::Proxy{udp:enabled,..} if !udp||enabled) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if udp {
                relay(pipe, &via, &target).await
            } else {
                serve(pipe, &via, &target, false).await
            }
        })
    })
}

async fn relay(stream: impl crate::Transport, route: &Route, target: &Target) -> io::Result<()> {
    let (mut rx, mut tx) = tokio::io::split(stream);
    let mut payload = vec![0u8; u16::MAX as usize];
    let n = rx.read_u16().await? as usize;
    rx.read_exact(&mut payload[..n]).await?;
    let (flow, _) = timeout(
        OPEN,
        udp_route::open(route, target, None, None, &payload[..n]),
    )
    .await??;
    // The reader is never restarted midway through a length prefix.
    let send = async {
        loop {
            let n = rx.read_u16().await? as usize;
            rx.read_exact(&mut payload[..n]).await?;
            flow.send(&payload[..n]).await?;
        }
    };
    let recv = async {
        loop {
            let reply = flow.recv().await?;
            let len = u16::try_from(reply.len()).map_err(|_| io::ErrorKind::InvalidData)?;
            tx.write_u16(len).await?;
            tx.write_all(&reply).await?;
        }
    };
    tokio::select! {r=send=>r,r=recv=>r}
}

async fn serve(
    mut stream: impl crate::Transport,
    route: &Route,
    target: &Target,
    udp: bool,
) -> io::Result<()> {
    if udp {
        stream.write_u8(1).await?;
        return relay(stream, route, target).await;
    }
    let mut rejected = false;
    let direct = crate::DirectDial {
        approved: None,
        deadline: None,
    };
    let mut remote = timeout(
        OPEN,
        crate::dial(route, target, direct, None, &mut rejected),
    )
    .await?
    .map_err(|e| io::Error::from(e.kind))?;
    stream.write_u8(1).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut remote).await?;
    Ok(())
}
