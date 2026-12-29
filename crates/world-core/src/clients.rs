//! Typed outbound libraries, statically linked into the Linux core. Rust owns
//! selection, resolution, lifecycle and cancellation. No local proxy listener.
pub(crate) mod chain;
use crate::{BoxStream, dns::provider_hosts::Endpoint, socks::Target};
use serde_json::Value;
use std::{
    ffi::{CString, c_char, c_int},
    io,
    net::{IpAddr, SocketAddr},
    os::fd::IntoRawFd,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::UnixStream,
    sync::Mutex,
};

unsafe extern "C" {
    #[cfg(target_env = "musl")]
    fn _rt0_amd64_linux_lib(argc: isize, argv: *const *const c_char);
    fn WorldClientCheck(body: *const u8, len: c_int) -> c_int;
    fn WorldClientNew(
        body: *const u8,
        len: c_int,
        peer: *const c_char,
        home: *const c_char,
        route: u64,
        dispatch: u64,
    ) -> u64;
    fn WorldClientClose(client: u64);
    fn WorldFlowOpen(client: u64, fd: c_int, target: *const c_char, udp: c_int) -> u64;
    fn WorldFlowCancel(flow: u64);
}

fn initialize() {
    #[cfg(target_env = "musl")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // The runtime may retain argv. Supply argv[0], terminating NULL,
            // an empty environment and an AT_NULL auxiliary vector.
            let mut args = [std::ptr::null(); 5];
            args[0] = c"world-core".as_ptr();
            let args = Box::leak(Box::new(args));
            // SAFETY: native/build.sh verifies and replaces the sole musl
            // constructor. Both the name and argv live for the process.
            unsafe { _rt0_amd64_linux_lib(1, args.as_ptr()) };
        });
    }
}

// A closed set of tags also prevents diagnostic labels containing user data.
const KINDS: &[&str] = &[
    "anytls",
    "gost-relay",
    "hysteria",
    "hysteria2",
    "http",
    "mieru",
    "naive",
    "openvpn",
    "shadowquic",
    "snell",
    "socks5",
    "ss",
    "ssr",
    "ssh",
    "sudoku",
    "masque",
    "trusttunnel",
    "trojan",
    "tuic",
    "vless",
    "vmess",
    "wireguard",
    "easytier",
    "tailscale",
    "zerotier",
];
pub(crate) fn mesh(kind: &str) -> bool {
    matches!(kind, "easytier" | "tailscale" | "zerotier")
}

// C.Path is process-wide. Derive its root from the same persistent slot as
// the saved selections, before starting the single managed runtime.
static STATE: OnceLock<PathBuf> = OnceLock::new();

pub(crate) fn state_path(policy: &Path) {
    STATE.get_or_init(|| policy.with_extension("networks"));
}

#[derive(Clone, Copy)]
enum Family {
    Dual,
    OnlyV4,
    OnlyV6,
    PreferV4,
    PreferV6,
}

impl Family {
    fn parse(entry: &Value) -> Option<Self> {
        let Some(raw) = entry.get("ip-version") else {
            return Some(Self::Dual);
        };
        Some(match raw.as_str()?.to_ascii_lowercase().as_str() {
            "dual" => Self::Dual,
            "ipv4" => Self::OnlyV4,
            "ipv6" => Self::OnlyV6,
            "ipv4-prefer" => Self::PreferV4,
            "ipv6-prefer" => Self::PreferV6,
            _ => return None,
        })
    }
    fn apply(self, peers: &mut Vec<SocketAddr>) -> io::Result<()> {
        match self {
            Self::Dual => {}
            Self::OnlyV4 => peers.retain(SocketAddr::is_ipv4),
            Self::OnlyV6 => peers.retain(SocketAddr::is_ipv6),
            Self::PreferV4 => peers.sort_by_key(SocketAddr::is_ipv6),
            Self::PreferV6 => peers.sort_by_key(SocketAddr::is_ipv4),
        }
        if peers.is_empty() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(())
    }
}

pub(crate) struct Settings {
    body: Arc<[u8]>,
    authority: String,
    family: Family,
    kind: &'static str,
    pub udp: bool,
    pub(crate) udp_in_stream: bool,
    pub(crate) needs_datagrams: bool,
}

fn header_values(value: &Value) -> bool {
    let valid = |v: &Value| {
        v.as_str()
            .is_some_and(|s| http::HeaderValue::try_from(s).is_ok())
    };
    value
        .as_array()
        .map_or_else(|| valid(value), |values| values.iter().all(valid))
}

// VMess HTTP supports multiple values per header. TLSMirror steps use
// ordered header records, while WebSocket and HTTP CONNECT use a map.
fn headers(value: &Value) -> bool {
    let name = |key: &str| http::HeaderName::try_from(key).is_ok();
    match value {
        Value::Object(map) => map.iter().all(|(key, v)| name(key) && header_values(v)),
        Value::Array(list) => list.iter().all(|entry| {
            entry["name"].as_str().is_some_and(name)
                && entry.get("value").is_none_or(header_values)
                && entry.get("values").is_none_or(header_values)
        }),
        _ => false,
    }
}

fn inline_only(value: &Value, kind: &str, local: bool) -> bool {
    match value {
        Value::Object(map) => map.iter().all(|(key, v)| match key.as_str() {
            "dialer-proxy" => false,
            "fingerprint" => v.as_str().is_some_and(|pin| {
                crate::trojan::CertificatePolicy::from_options(false, None, Some(pin)).is_some()
            }),
            "client-fingerprint" => matches!(
                v.as_str(),
                Some(
                    "chrome"
                        | "firefox"
                        | "safari"
                        | "ios"
                        | "android"
                        | "edge"
                        | "360"
                        | "qq"
                        | "random"
                        | "randomized"
                        | "none"
                        | ""
                )
            ),
            "host" | "sni" | "servername" | "path" => {
                !v.as_str().is_some_and(|s| s.chars().any(char::is_control))
            }
            "headers" | "ws-headers" => headers(v),
            "certificate" => v
                .as_str()
                .is_some_and(|s| s.is_empty() || s.contains("-----BEGIN CERTIFICATE-----")),
            "private-key" if !matches!(kind, "masque" | "wireguard") => {
                v.as_str().is_some_and(|s| {
                    s.is_empty() || (s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----"))
                })
            }
            "planet" => {
                local
                    && v.as_str()
                        .is_some_and(|s| !s.starts_with('/') && !s.contains(".."))
            }
            "interface-name" | "routing-mark" | "realm-opts" | "download-settings"
            | "state-dir"
                if !local =>
            {
                false
            }
            _ => inline_only(v, kind, local),
        }),
        Value::Array(items) => items.iter().all(|v| inline_only(v, kind, local)),
        _ => true,
    }
}

impl Settings {
    pub fn parse(entry: &Value, local: bool) -> Option<Self> {
        let kind = KINDS
            .iter()
            .copied()
            .find(|k| Some(*k) == entry["type"].as_str())?;
        // A malformed first-party profile must not gain a more permissive
        // interpretation just because another transport is linked.
        if (kind == "anytls"
            && entry["skip-cert-verify"] == true
            && entry.get("fingerprint").is_none())
            || (kind == "snell" && entry["mode"] == "unsafe-raw")
            || (kind == "tuic"
                && entry.get("token").is_some()
                && (entry.get("uuid").is_some() || entry.get("password").is_some()))
            || (matches!(kind, "ss" | "ssr")
                && matches!(entry["cipher"].as_str(), Some("none" | "plain" | "")))
            || (kind == "vless" && entry.get("uuid").is_none())
            || (kind == "vmess" && entry.get("uuid").is_none())
        {
            return None;
        }
        if !inline_only(entry, kind, local)
            || (mesh(kind) && !local)
            || (kind == "wireguard" && entry.get("peers").is_some())
            || (kind == "tuic" && entry.get("ip").is_some())
            || (kind == "masque" && entry.get("name-cert-verify").is_some())
        {
            return None;
        }
        if kind == "ssh"
            && (entry["host-key"].as_array().is_none_or(Vec::is_empty)
                || (entry["password"].as_str().unwrap_or("").is_empty()
                    && entry["private-key"].as_str().unwrap_or("").is_empty()))
        {
            return None;
        }
        if entry.get("udp").is_some_and(|v| !v.is_boolean()) {
            return None;
        }
        let family = Family::parse(entry)?;
        let authority = if mesh(kind) {
            String::new()
        } else {
            let port = entry["port"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .or_else(|| {
                    if kind != "mieru" {
                        return None;
                    }
                    entry["port-range"]
                        .as_str()?
                        .split('-')
                        .next()?
                        .parse()
                        .ok()
                })?;
            Target::new(entry["server"].as_str()?, port)
                .ok()?
                .to_string()
        };
        let body = serde_json::to_vec(entry).ok()?;
        let len = c_int::try_from(body.len()).ok()?;
        initialize();
        // SAFETY: Go copies the input before returning. No Rust pointers retained.
        let udp = match unsafe { WorldClientCheck(body.as_ptr(), len) } {
            1 => false,
            2 => true,
            _ => return None,
        };
        Some(Self {
            body: body.into(),
            authority,
            family,
            kind,
            udp,
            needs_datagrams: matches!(
                kind,
                "hysteria" | "hysteria2" | "tuic" | "shadowquic" | "wireguard" | "masque"
            ) || (kind == "ss" && entry["plugin"] == "kcptun")
                || (kind == "mieru" && entry["transport"] == "UDP")
                || (kind == "openvpn" && entry["proto"] != "tcp")
                || (kind == "trusttunnel" && entry["quic"] == true),
            udp_in_stream: entry["udp-over-tcp"] == true
                || (entry["smux"]["enabled"] == true && entry["smux"]["only-tcp"] != true)
                || matches!(
                    kind,
                    "trojan" | "snell" | "vmess" | "vless" | "anytls" | "gost-relay" | "sudoku"
                )
                || (kind == "mieru" && entry["transport"] == "TCP")
                || (kind == "openvpn" && entry["proto"] == "tcp")
                || (kind == "trusttunnel" && entry["quic"] != true),
        })
    }
    pub fn build(&self) -> Front {
        Front {
            peer: self.authority.clone().into(),
            family: self.family,
            kind: self.kind,
            body: self.body.clone(),
            client: Mutex::new(None),
        }
    }
}

struct Client(u64, #[allow(dead_code)] Option<chain::Registration>);
impl Drop for Client {
    fn drop(&mut self) {
        unsafe { WorldClientClose(self.0) }
    }
}
pub(crate) struct Front {
    pub peer: Endpoint,
    pub kind: &'static str,
    family: Family,
    body: Arc<[u8]>,
    client: Mutex<Option<(Option<IpAddr>, Arc<Client>)>>,
}
fn unavailable() -> io::Error {
    io::Error::other("native client connection failed")
}
impl Front {
    async fn connect(&self, ip: Option<IpAddr>) -> io::Result<Arc<Client>> {
        let mut cache = self.client.lock().await;
        if let Some((addr, client)) = &*cache
            && addr == &ip
        {
            return Ok(client.clone());
        }
        let peer = CString::new(ip.map(|v| v.to_string()).unwrap_or_default())?;
        let body = self.body.clone();
        let home = std::env::var_os("WORLD_NETWORK_STATE_DIR")
            .map(PathBuf::from)
            .or_else(|| STATE.get().cloned())
            .unwrap_or_else(|| "/var/lib/elysium-world/networks".into());
        if mesh(self.kind) {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&home)?;
        }
        let home = CString::new(home.as_os_str().as_encoded_bytes())?;
        let registration = self.peer.via.as_ref().map(chain::Registration::new);
        let client = tokio::task::spawn_blocking(move || {
            // SAFETY: these arguments are copied during the call. A returned
            // handle is owned exactly once even if the caller cancels.
            let id = unsafe {
                WorldClientNew(
                    body.as_ptr(),
                    body.len() as c_int,
                    peer.as_ptr(),
                    home.as_ptr(),
                    registration.as_ref().map_or(0, |via| via.id),
                    chain::dispatch as *const () as usize as u64,
                )
            };
            if id == 0 {
                Err(unavailable())
            } else {
                Ok(Arc::new(Client(id, registration)))
            }
        })
        .await
        .map_err(io::Error::other)??;
        *cache = Some((ip, client.clone()));
        Ok(client)
    }

    pub async fn open(&self, target: &Target, udp: bool) -> io::Result<BoxStream> {
        let target = if udp && target.domain().is_some() {
            crate::dns::resolve(crate::dns::Purpose::Client, target)
                .await?
                .into_iter()
                .next()
                .ok_or_else(unavailable)?
                .to_string()
        } else {
            target.to_string()
        };
        let target = CString::new(target)?;
        if mesh(self.kind) {
            return self.start(None, &target, udp).await;
        }
        let mut peers = self.peer.resolve().await?;
        self.family.apply(&mut peers)?;
        let racing = std::sync::atomic::AtomicBool::new(false);
        crate::address_race::connect(peers, crate::address_race::Path::Front(&racing), |peer| {
            self.start(Some(peer.ip()), &target, udp)
        })
        .await
    }

    async fn start(
        &self,
        ip: Option<IpAddr>,
        target: &CString,
        udp: bool,
    ) -> io::Result<BoxStream> {
        let owner = self.connect(ip).await?;
        let (stream, other) = UnixStream::pair()?;
        // SAFETY: transfer one owned fd on both success and failure. The Go
        // side copies the target and duplicates then closes this descriptor.
        let id = unsafe {
            WorldFlowOpen(
                owner.0,
                other.into_std()?.into_raw_fd(),
                target.as_ptr(),
                udp.into(),
            )
        };
        if id == 0 {
            return Err(unavailable());
        }
        let mut flow = Flow {
            stream,
            id,
            _owner: owner,
        };
        if flow.read_u8().await? != 1 {
            return Err(unavailable());
        }
        Ok(Box::new(flow))
    }
}

struct Flow {
    stream: UnixStream,
    id: u64,
    _owner: Arc<Client>,
}
impl Drop for Flow {
    fn drop(&mut self) {
        // Cancellation also interrupts a pending handshake or UDP receive.
        unsafe { WorldFlowCancel(self.id) }
    }
}
impl AsyncRead for Flow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Flow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
