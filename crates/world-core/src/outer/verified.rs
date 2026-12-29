//! ShadowTLS v3 with an authenticated TLS cover. The session ID must be
//! finalized *before* rustls hashes ClientHello. Both certificate validation
//! and CertificateVerify/Finished then apply to this very connection.
use super::{BoxStream, Options, invalid};
use hy_rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error,
    ProtocolVersion, RootCertStore, SignatureScheme,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
        Resumption, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
};
use ring::hmac::{self, Context, Key};
use sha2::{Digest, Sha256};
use std::{fmt, io, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

pub(crate) struct Config {
    tls: Arc<ClientConfig>,
    host: ServerName<'static>,
    password: Zeroizing<String>,
    strict: bool,
}

#[derive(Debug)]
struct Cover {
    trust: Arc<WebPkiServerVerifier>,
    pin: Option<[u8; 32]>,
    check_chain: bool,
    name: Option<ServerName<'static>>,
}

impl ServerCertVerifier for Cover {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        sni: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(pin) = self.pin {
            if Sha256::digest(leaf.as_ref())[..].ct_eq(&pin).unwrap_u8() != 1 {
                return Err(CertificateError::ApplicationVerificationFailure.into());
            }
        }
        if self.check_chain {
            return self.trust.verify_server_cert(
                leaf,
                chain,
                self.name.as_ref().unwrap_or(sni),
                ocsp,
                now,
            );
        }
        let parsed = ParsedCertificate::try_from(leaf)?;
        if let Some(name) = &self.name {
            verify_server_name(&parsed, name)?;
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.trust.verify_tls12_signature(msg, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.trust.verify_tls13_signature(msg, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust.supported_verify_schemes()
    }
}

struct Hello {
    profile: Option<Arc<dyn ClientHelloCustomizer>>,
    key: Key,
}
impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShadowTLS ClientHello")
    }
}
impl ClientHelloCustomizer for Hello {
    fn build_client_hello_plan(
        &self,
        ctx: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = match &self.profile {
            Some(p) => p
                .build_client_hello_plan(ctx)?
                .unwrap_or_else(ClientHelloPlan::new),
            None => ClientHelloPlan::new(),
        };
        Ok(Some(plan.with_finalizer(Arc::new(Self {
            profile: None,
            key: self.key.clone(),
        }))))
    }
}
impl FinalizesClientHello for Hello {
    fn finalize_client_hello(&self, hello: &mut Vec<u8>) -> Result<(), Error> {
        // v3 uses the last four bytes of the random 32-byte session ID.
        // The hook receives the handshake message without a record header.
        if hello.len() < 71 || hello[0] != 1 || hello[38] != 32 {
            return Err(Error::General("invalid ShadowTLS session ID".into()));
        }
        hello[67..71].fill(0);
        let tag = hmac::sign(&self.key, hello);
        hello[67..71].copy_from_slice(&tag.as_ref()[..4]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finalizer_only_changes_the_session_id_tag() {
        let hello = Hello {
            profile: None,
            key: key("test"),
        };
        for len in [0, 38, 70, 100] {
            let mut input = vec![0; len];
            assert!(hello.finalize_client_hello(&mut input).is_err());
        }
        let mut input = vec![1; 100];
        input[38] = 32;
        let mut expected = input.clone();
        expected[67..71].fill(0);
        let digest = hmac::sign(&hello.key, &expected);
        expected[67..71].copy_from_slice(&digest.as_ref()[..4]);
        hello.finalize_client_hello(&mut input).unwrap();
        assert_eq!(input, expected);
    }
    #[test]
    fn relay_frames_require_correct_direction_order_and_payload() {
        let mut chains = Chains::new("test", &[2; 32]);
        let mut server = chains.recv.clone();
        let mut frame = vec![23, 3, 3, 0, 5, 0, 0, 0, 0, 1];
        let hash = tag(&mut server, &[1]);
        frame[5..9].copy_from_slice(&hash);
        assert!(!verify(&mut chains.send, &frame, true));
        let mut tampered = frame.clone();
        tampered[9] = 2;
        assert!(!verify(&mut chains.recv.clone(), &tampered, true));
        assert!(verify(&mut chains.recv, &frame, true));
        assert!(!verify(&mut chains.recv, &frame, true));
    }
}

fn key(password: &str) -> Key {
    Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes())
}
fn failed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "ShadowTLS v3 authentication failed",
    )
}
impl Config {
    pub(super) fn new(
        o: Options,
        fingerprint: Option<String>,
        pin: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        let mut tls = xray_transport::TlsConnector::system()
            .map_err(|_| invalid())?
            .client_config_for(&xray_transport::TlsClientConfig {
                server_name: o.host.clone(),
                fingerprint,
                alpn: o
                    .alpn
                    .unwrap_or_else(|| vec!["h2".into(), "http/1.1".into()]),
                allow_insecure: false,
                pinned_peer_cert_sha256: vec![],
                verify_peer_cert_by_name: vec![],
            })
            .map_err(|_| invalid())?
            .as_ref()
            .clone();
        let roots = RootCertStore::from_iter(crate::tls::roots(o.ca_str.as_deref())?.roots);
        let trust = WebPkiServerVerifier::builder_with_provider(
            roots.into(),
            tls.crypto_provider().clone(),
        )
        .build()
        .map_err(|_| invalid())?;
        let name = o
            .name_cert_verify
            .map(ServerName::try_from)
            .transpose()
            .map_err(|_| invalid())?;
        tls.dangerous().set_certificate_verifier(Arc::new(Cover {
            trust,
            pin,
            name,
            check_chain: pin.is_none() || o.ca_str.is_some(),
        }));
        match (o.certificate, o.private_key) {
            (None, None) => {}
            (Some(c), Some(k)) => {
                let certs = CertificateDer::pem_slice_iter(c.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| invalid())?;
                let k = Zeroizing::new(k);
                let private = PrivateKeyDer::from_pem_slice(k.as_bytes()).map_err(|_| invalid())?;
                tls.client_auth_cert_resolver =
                    ClientConfig::builder_with_provider(tls.crypto_provider().clone())
                        .with_safe_default_protocol_versions()
                        .map_err(|_| invalid())?
                        .with_root_certificates(RootCertStore::empty())
                        .with_client_auth_cert(certs, private)
                        .map_err(|_| invalid())?
                        .client_auth_cert_resolver;
            }
            _ => return Err(invalid()),
        }
        tls.resumption = Resumption::disabled();
        tls.enable_early_data = false;
        tls.client_hello_customizer = Some(Arc::new(Hello {
            profile: tls.client_hello_customizer.take(),
            key: key(&o.password),
        }));
        Ok(Self {
            tls: Arc::new(tls),
            host: ServerName::try_from(o.host).map_err(|_| invalid())?,
            password: Zeroizing::new(o.password),
            strict: o.strict_mode.unwrap_or(false),
        })
    }
    pub(super) async fn open(&self, mut socket: BoxStream) -> io::Result<BoxStream> {
        let mut session =
            ClientConnection::new(self.tls.clone(), self.host.clone()).map_err(|_| failed())?;
        let mut state = None;
        let mut buf = Vec::new();
        let mut authorized = false;
        loop {
            buf.clear();
            while session.wants_write() {
                session.write_tls(&mut buf)?;
            }
            if !buf.is_empty() {
                socket.write_all(&buf).await?;
                socket.flush().await?;
            }
            if !session.is_handshaking() {
                break;
            }
            if !record(&mut socket, &mut buf).await? {
                return Err(failed());
            }
            match buf[0] {
                22 if state.is_none() && buf.get(5) == Some(&2) => {
                    let random = buf.get(11..43).ok_or_else(failed)?;
                    state = Some(Chains::new(&self.password, random));
                }
                23 => {
                    let chains = state.as_mut().ok_or_else(failed)?;
                    if !verify(&mut chains.cover, &buf, false) {
                        return Err(failed());
                    }
                    for (i, b) in buf[9..].iter_mut().enumerate() {
                        *b ^= chains.mask[i % 32];
                    }
                    buf.drain(5..9);
                    let len = (buf.len() - 5) as u16;
                    buf[3..5].copy_from_slice(&len.to_be_bytes());
                    authorized = true;
                }
                _ => {}
            }
            let mut input = buf.as_slice();
            while !input.is_empty() {
                if session.read_tls(&mut input)? == 0 {
                    return Err(failed());
                }
                session.process_new_packets().map_err(|_| failed())?;
            }
        }
        let tls13 = session.protocol_version() == Some(ProtocolVersion::TLSv1_3);
        if (self.strict && !tls13)
            || (tls13 && !authorized)
            || session
                .peer_certificates()
                .is_none_or(|certs| certs.is_empty())
        {
            return Err(failed());
        }
        let chains = state.ok_or_else(failed)?;
        Ok(crate::obfs::bridge(move |pipe| {
            chains.forward(socket, pipe)
        }))
    }
}

async fn record<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.resize(5, 0);
    if reader.read(&mut buf[..1]).await? == 0 {
        return Ok(false);
    }
    reader.read_exact(&mut buf[1..5]).await?;
    let n = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if n > 18432 + 4 {
        return Err(failed());
    }
    buf.resize(5 + n, 0);
    reader.read_exact(&mut buf[5..]).await?;
    Ok(true)
}

struct Chains {
    mask: Zeroizing<[u8; 32]>,
    cover: Context,
    send: Context,
    recv: Context,
}

fn tag(chain: &mut Context, body: &[u8]) -> [u8; 4] {
    chain.update(body);
    chain.clone().sign().as_ref()[..4].try_into().unwrap()
}
fn verify(chain: &mut Context, record: &[u8], data: bool) -> bool {
    if record.len() < 9 || record[..3] != [23, 3, 3] {
        return false;
    }
    let expected = tag(chain, &record[9..]);
    if expected.ct_eq(&record[5..9]).unwrap_u8() != 1 {
        return false;
    }
    if data {
        chain.update(&expected)
    }
    true
}
impl Chains {
    fn new(password: &str, random: &[u8]) -> Self {
        let mut cover = Context::with_key(&key(password));
        cover.update(random);
        let mut send = cover.clone();
        send.update(b"C");
        let mut recv = cover.clone();
        recv.update(b"S");
        let mask = Zeroizing::new(
            Sha256::new()
                .chain_update(password.as_bytes())
                .chain_update(random)
                .finalize()
                .into(),
        );
        Self {
            mask,
            cover,
            send,
            recv,
        }
    }
    async fn forward(self, socket: BoxStream, pipe: crate::obfs::Pipe) -> io::Result<()> {
        let Self {
            mut cover,
            mut send,
            mut recv,
            ..
        } = self;
        let (mut rx, mut tx) = tokio::io::split(socket);
        let (mut input, mut output) = tokio::io::split(pipe);
        let up = async {
            let mut buf = vec![0; 16384 + 9];
            buf[..3].copy_from_slice(&[23, 3, 3]);
            loop {
                let n = input.read(&mut buf[9..]).await?;
                if n == 0 {
                    return tx.shutdown().await;
                }
                let mac = tag(&mut send, &buf[9..9 + n]);
                send.update(&mac);
                buf[3..5].copy_from_slice(&((n + 4) as u16).to_be_bytes());
                buf[5..9].copy_from_slice(&mac);
                tx.write_all(&buf[..9 + n]).await?;
                tx.flush().await?;
            }
        };
        let down = async {
            let mut buf = Vec::new();
            let mut tickets = true;
            while record(&mut rx, &mut buf).await? {
                // Authenticated post-handshake tickets can precede the
                // first data record. Never re-enter this state after it.
                if tickets && verify(&mut cover, &buf, false) {
                    continue;
                }
                tickets = false;
                if !verify(&mut recv, &buf, true) {
                    return Err(failed());
                }
                output.write_all(&buf[9..]).await?;
            }
            output.shutdown().await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }
}
