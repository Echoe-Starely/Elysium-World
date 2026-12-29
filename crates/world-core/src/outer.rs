//! Native TLS outer transports shared by Shadowsocks and Snell.
//! The caller owns endpoint resolution and dialing. No paths or executables
//! are accepted from a subscription.
use crate::{BoxStream, trojan::CertificatePolicy};
use meow_transport::{
    jls::{self, JlsConfig},
    restls::{self, RestlsConfig},
    shadow_tls,
    tls::{ClientCert, TlsConfig, TlsLayer, TlsVersion, is_supported_fingerprint},
};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::Deserialize;
use serde_json::Value;
use std::{io, sync::Arc};
use zeroize::Zeroizing;

mod verified;

pub(crate) enum Outer {
    Verified(verified::Config),
    Shadow {
        tls: TlsLayer,
        version: u8,
        password: Zeroizing<String>,
        strict: bool,
    },
    Restls(RestlsConfig),
    Jls(JlsConfig),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Options {
    host: String,
    #[serde(default)]
    password: String,
    version: Option<u8>,
    alpn: Option<Vec<String>>,
    strict_mode: Option<bool>,
    client_fingerprint: Option<String>,
    certificate: Option<String>,
    private_key: Option<String>,
    version_hint: Option<String>,
    restls_script: Option<String>,
    force_tls12: Option<bool>,
    username: Option<String>,
    skip_cert_verify: Option<bool>,
    name_cert_verify: Option<String>,
    fingerprint: Option<String>,
    ca_str: Option<String>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid outer transport")
}
impl Outer {
    pub fn parse(kind: &str, opts: Value, profile: Option<String>) -> io::Result<Arc<Self>> {
        Self::build(kind, opts, profile, false)
    }
    pub fn parse_snell(kind: &str, opts: Value, profile: Option<String>) -> io::Result<Arc<Self>> {
        Self::build(kind, opts, profile, true)
    }
    fn build(
        kind: &str,
        opts: Value,
        profile: Option<String>,
        snell: bool,
    ) -> io::Result<Arc<Self>> {
        let o: Options = serde_json::from_value(opts).map_err(|_| invalid())?;
        if ServerName::try_from(o.host.as_str()).is_err()
            || o.name_cert_verify
                .as_deref()
                .is_some_and(|n| ServerName::try_from(n).is_err())
            || o.alpn
                .as_ref()
                .is_some_and(|a| a.len() > 32 || a.iter().any(|v| v.is_empty() || v.len() > 255))
            || o.password.len() > 4096
            || (profile.is_some()
                && o.client_fingerprint.is_some()
                && profile != o.client_fingerprint)
        {
            return Err(invalid());
        }
        let profile = profile
            .or(o.client_fingerprint.clone())
            .filter(|s| !matches!(s.as_str(), "" | "none"));
        let shadow_only = o.version.is_some()
            || o.strict_mode.is_some()
            || profile.is_some()
            || o.certificate.is_some()
            || o.private_key.is_some();
        let restls_only =
            o.restls_script.is_some() || o.force_tls12.is_some() || o.version_hint.is_some();
        let policy = CertificatePolicy::from_options(
            o.skip_cert_verify.unwrap_or(false),
            o.ca_str.as_deref(),
            o.fingerprint.as_deref(),
        )
        .ok_or_else(invalid)?;
        let pin = if let CertificatePolicy::Fingerprint(p) = policy {
            Some(p)
        } else {
            None
        };
        let skip = matches!(policy, CertificatePolicy::Skip);
        let mut roots = Vec::new();
        if let Some(pem) = &o.ca_str {
            crate::tls::roots(Some(pem))?;
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.push(cert.map_err(|_| invalid())?.to_vec());
            }
        }
        let layer = match kind {
            "shadow-tls" if !restls_only && o.username.is_none() => {
                let version = o.version.unwrap_or(2);
                if !(1..=3).contains(&version)
                    || (version > 1 && o.password.is_empty())
                    || (version != 3 && o.strict_mode.is_some())
                    || profile
                        .as_deref()
                        .is_some_and(|f| !is_supported_fingerprint(f))
                {
                    return Err(invalid());
                }
                if version == 3
                    && (pin.is_some()
                        || o.name_cert_verify.is_some()
                        || !roots.is_empty()
                        || o.certificate.is_some()
                        || o.private_key.is_some()
                        || o.skip_cert_verify == Some(false))
                {
                    return Ok(Arc::new(Self::Verified(verified::Config::new(
                        o, profile, pin,
                    )?)));
                }
                let mut cfg = TlsConfig::new(o.host);
                cfg.fingerprint = profile;
                cfg.strip_hybrid_pq = version == 2;
                cfg.alpn = o
                    .alpn
                    .unwrap_or_else(|| vec!["h2".into(), "http/1.1".into()]);
                cfg.skip_cert_verify = skip;
                cfg.cert_pin = pin;
                cfg.verify_name = o.name_cert_verify;
                cfg.additional_roots = roots;
                cfg.client_cert = match (o.certificate, o.private_key) {
                    (None, None) => None,
                    (Some(c), Some(k))
                        if c.starts_with("-----BEGIN CERTIFICATE-----")
                            && k.starts_with("-----BEGIN ") =>
                    {
                        Some(ClientCert {
                            cert_pem: c.into_bytes(),
                            key_pem: k.into_bytes(),
                        })
                    }
                    _ => return Err(invalid()),
                };
                if version == 1 {
                    cfg.max_version = Some(TlsVersion::Tls12);
                }
                Self::Shadow {
                    tls: TlsLayer::new(&cfg).map_err(|_| invalid())?,
                    version,
                    password: Zeroizing::new(o.password),
                    strict: o.strict_mode.unwrap_or(false),
                }
            }
            "restls"
                if !shadow_only
                    && o.alpn.is_none()
                    && o.username.is_none()
                    && !o.password.is_empty() =>
            {
                let mut hint = o.version_hint.ok_or_else(invalid)?.to_ascii_lowercase();
                if !matches!(hint.as_str(), "tls12" | "tls13") {
                    return Err(invalid());
                }
                if o.force_tls12 == Some(true) {
                    hint = "tls12".into()
                }
                if let Some(s) = o.restls_script.as_deref() {
                    if s.is_empty() || s.len() > 4096 {
                        return Err(invalid());
                    }
                    restls::check_record_script(s).map_err(|_| invalid())?;
                }
                Self::Restls(RestlsConfig {
                    server_name: o.host,
                    password: o.password,
                    record_script: if snell {
                        Some(snell_script(o.restls_script.as_deref()))
                    } else {
                        o.restls_script
                    },
                    version_hint: hint,
                    skip_cert_verify: skip,
                    verify_name: o.name_cert_verify,
                    cert_pin: pin,
                    additional_roots: roots,
                })
            }
            "jls"
                if !shadow_only
                    && !restls_only
                    && !o.password.is_empty()
                    && pin.is_none()
                    && o.skip_cert_verify.is_none()
                    && o.name_cert_verify.is_none() =>
            {
                Self::Jls(JlsConfig {
                    server_name: o.host,
                    username: o.username.filter(|u| !u.is_empty()).ok_or_else(invalid)?,
                    password: o.password,
                    alpn: o.alpn.unwrap_or_default(),
                    additional_roots: roots,
                })
            }
            _ => return Err(invalid()),
        };
        Ok(Arc::new(layer))
    }
    pub async fn open(&self, stream: BoxStream) -> io::Result<BoxStream> {
        if let Self::Verified(v) = self {
            return v.open(stream).await;
        }
        let stream = flight::Exclusive::new(stream);
        let stream = match self {
            Self::Verified(_) => unreachable!(),
            Self::Shadow {
                tls,
                version,
                password,
                strict,
            } => {
                if *version == 3 {
                    let (io, handoff) = flight::Flight::new(stream);
                    let result =
                        shadow_tls::dial(Box::new(io), tls, *version, password.as_bytes(), *strict)
                            .await;
                    if result.is_ok() {
                        handoff.store(true, std::sync::atomic::Ordering::Release);
                    }
                    result
                } else {
                    shadow_tls::dial(
                        Box::new(stream),
                        tls,
                        *version,
                        password.as_bytes(),
                        *strict,
                    )
                    .await
                }
            }
            Self::Restls(cfg) => restls::dial(stream, cfg).await,
            Self::Jls(cfg) => jls::dial(stream, cfg).await,
        }
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "outer transport handshake failed",
            )
        })?;
        Ok(Box::new(stream))
    }
}

// ShadowTLS v3 changes protocols when the relay authenticates. The TLS
// backend can still have terminal cover records queued at that point.
// Sending them to the cover can close the relay before the first Snell/SS
// record. Commit each client flight before reading its server response.
// Only the successful ShadowTLS dial can transfer ownership to the data
// stream. Its writes go straight to the socket and never enter this queue.
mod flight {
    use std::{
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, ready},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    // The outer transport requires Sync. The inner stream is Send and
    // accessed exclusively through &mut, so get_mut never takes a lock.
    pub(super) struct Exclusive(std::sync::Mutex<super::BoxStream>);
    impl Exclusive {
        pub(super) fn new(stream: super::BoxStream) -> Self {
            Self(std::sync::Mutex::new(stream))
        }
        fn io(self: Pin<&mut Self>) -> Pin<&mut super::BoxStream> {
            Pin::new(self.get_mut().0.get_mut().expect("exclusive stream"))
        }
    }
    impl AsyncRead for Exclusive {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.io().poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Exclusive {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.io().poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.io().poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.io().poll_shutdown(cx)
        }
    }

    pub(super) struct Flight<S> {
        socket: S,
        handoff: Option<Arc<AtomicBool>>,
        staged: Vec<u8>,
        sent: usize,
    }
    impl<S> Flight<S> {
        pub fn new(socket: S) -> (Self, Arc<AtomicBool>) {
            let handoff = Arc::new(AtomicBool::new(false));
            (
                Self {
                    socket,
                    staged: Vec::new(),
                    sent: 0,
                    handoff: Some(handoff.clone()),
                },
                handoff,
            )
        }
        fn negotiating(&mut self) -> io::Result<bool> {
            let Some(flag) = &self.handoff else {
                return Ok(false);
            };
            if !flag.load(Ordering::Acquire) {
                return Ok(true);
            }
            if self.sent != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.handoff = None;
            self.staged = Vec::new();
            Ok(false)
        }
    }
    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Flight<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.negotiating()? {
                while this.sent < this.staged.len() {
                    let n = ready!(
                        Pin::new(&mut this.socket).poll_write(cx, &this.staged[this.sent..])
                    )?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    this.sent += n;
                }
                this.sent = 0;
                this.staged.clear();
                ready!(Pin::new(&mut this.socket).poll_flush(cx))?;
            }
            Pin::new(&mut this.socket).poll_read(cx, buf)
        }
    }
    impl<S: AsyncWrite + Unpin> AsyncWrite for Flight<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.negotiating()? {
                if buf.len() > 131072 - self.staged.len() {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                self.staged.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            Pin::new(&mut self.socket).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.negotiating()? {
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut self.socket).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.socket).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn short_writes_and_handoff_preserve_stream_boundaries() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (socket, mut peer) = tokio::io::duplex(3);
        let (mut stream, flag) = Flight::new(socket);
        let server = async {
            let mut buf = [0; 8];
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"greeting");
            peer.write_u8(5).await.unwrap();
            peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"app-data");
        };
        let client = async {
            stream.write_all(b"greeting").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 5);
            stream.write_all(b"terminal cover records").await.unwrap();
            flag.store(true, Ordering::Release);
            stream.write_all(b"app-data").await.unwrap();
            stream.flush().await.unwrap();
        };
        tokio::join!(server, client);
    }
}

// Snell sends the salt and first reply separately. With the default
// Restls listener, waiting for another Read between those writes stalls UDP
// and races the TCP reader. Ask for both padding responses while the peer
// is still reading the initial command. Preserve its size and later steps.
fn snell_script(input: Option<&str>) -> String {
    let script = input
        .unwrap_or("250?100<1,350~100<1,600~100,300~200,300~100")
        .replace(' ', "");
    let script = script.trim_start_matches(',');
    let (first, tail) = script.split_at(script.find(',').unwrap_or(script.len()));
    let (target, count) = first.split_once('<').unwrap_or((first, "0"));
    if count.parse::<u8>().unwrap_or(0) >= 2 {
        script.to_string()
    } else {
        format!("{target}<2{tail}")
    }
}

#[test]
fn snell_only_changes_the_initial_response_count() {
    assert!(snell_script(None).starts_with("250?100<2,"));
    assert_eq!(snell_script(Some(" 300~40,400,600")), "300~40<2,400,600");
    assert_eq!(snell_script(Some("256<5,512<1")), "256<5,512<1");
}

#[test]
fn rejects_incomplete_or_mixed_options() {
    use serde_json::json;
    for (kind, options) in [
        (
            "restls",
            json!({"password":"test","version-hint":"tls13","restls-script":"!"}),
        ),
        ("restls", json!({"password":"test","version-hint":"tls11"})),
        ("shadow-tls", json!({"version":3})),
        (
            "shadow-tls",
            json!({"version":3,"password":"pw","private-key":"incomplete"}),
        ),
        ("shadow-tls", json!({"password":"test","version":4})),
        ("shadow-tls", json!({"password":"test","fingerprint":"bad"})),
        (
            "jls",
            json!({"password":"test","username":"test","version":3}),
        ),
        ("jls", json!({"password":"test"})),
    ] {
        let mut doc = options;
        doc["host"] = "peer.invalid".into();
        assert!(Outer::parse(kind, doc, None).is_err());
    }
}
