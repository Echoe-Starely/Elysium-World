use std::io::{self, ErrorKind};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use crate::{BoxStream, socks::Target};
mod certificate;
pub(crate) use certificate::Policy as CertificatePolicy;

pub(crate) struct TrojanFront {
    pub(crate) peer: crate::dns::provider_hosts::Endpoint,
    server_name: ServerName<'static>,
    connector: TlsConnector,
    auth: [u8; 56],
    carrier: crate::carrier::Carrier,
}

impl TrojanFront {
    #[cfg(test)]
    pub(crate) fn tls_name_for_test(&self) -> std::borrow::Cow<'_, str> {
        self.server_name.to_str()
    }
    pub(crate) fn new(
        server: String,
        server_name: String,
        password: String,
        ca_pem: Option<String>,
        policy: CertificatePolicy,
    ) -> io::Result<Self> {
        Self::configured(
            server,
            server_name,
            password,
            ca_pem,
            policy,
            Default::default(),
            Vec::new(),
        )
    }
    pub(crate) fn configured(
        server: String,
        server_name: String,
        password: String,
        ca_pem: Option<String>,
        policy: CertificatePolicy,
        carrier: crate::carrier::Carrier,
        alpn: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let peer = server.parse::<Target>()?.to_string();
        let name = if server_name.is_empty() {
            peer.rsplit_once(':')
                .expect("validated address with port")
                .0
                .trim_matches(['[', ']'])
        } else {
            &server_name
        };
        let server_name = ServerName::try_from(name.to_owned()).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "invalid Trojan front TLS server name",
            )
        })?;
        if password.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "empty Trojan front credential",
            ));
        }
        let mut config = policy.client_config(ca_pem.as_deref())?;
        config.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(config));
        let digest = Sha224::digest(password.as_bytes());
        let mut auth = [0u8; 56];
        let hex = b"0123456789abcdef";
        for (pair, byte) in auth.chunks_exact_mut(2).zip(digest) {
            pair[0] = hex[usize::from(byte >> 4)];
            pair[1] = hex[usize::from(byte & 15)];
        }
        Ok(Self {
            peer: peer.into(),
            server_name,
            connector,
            auth,
            carrier,
        })
    }

    pub(crate) async fn open(&self, target: &Target) -> io::Result<BoxStream> {
        self.open_command(target, 1).await
    }

    pub(crate) async fn open_datagrams(&self, target: &Target) -> io::Result<BoxStream> {
        self.open_command(target, 3).await
    }

    async fn open_command(&self, target: &Target, command: u8) -> io::Result<BoxStream> {
        crate::timing::front_reuse(false);
        crate::timing::stage("front-dns");
        let peers = self.peer.resolve().await?;
        let tls = self
            .peer
            .stream(peers, Some((&self.connector, &self.server_name)))
            .await?;
        let mut stream = self.carrier.open(tls).await?;
        crate::timing::stage("trojan-command");
        let mut request = Vec::with_capacity(self.auth.len() + 2 + 1 + 257 + 4);
        request.extend_from_slice(&self.auth);
        request.extend_from_slice(b"\r\n");
        request.push(command);
        target.append_address(&mut request);
        request.extend_from_slice(b"\r\n");
        // Standard Trojan has no CONNECT acknowledgement. Send the complete command even for
        // protocols whose first application bytes come from the destination (e.g. SMTP).
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(stream)
    }
}
