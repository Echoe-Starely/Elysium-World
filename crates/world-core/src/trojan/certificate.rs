use std::{io, sync::Arc};

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor, verify_server_name,
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};
#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Policy {
    Strict,
    Skip,
    Fingerprint([u8; 32]),
}

impl Policy {
    pub(crate) fn from_options(
        skip: bool,
        ca: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Option<Self> {
        let Some(text) = fingerprint else {
            return Some(if skip && ca.is_none() {
                Self::Skip
            } else {
                Self::Strict
            });
        };
        let mut digest = [0u8; 32];
        let bytes = text.as_bytes();
        let stride = match bytes.len() {
            64 => 2,
            95 => 3,
            _ => return None,
        };
        for (i, pair) in bytes.chunks(stride).enumerate() {
            if pair.len() == 3 && pair[2] != b':' {
                return None;
            }
            if !pair[..2].iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            digest[i] = u8::from_str_radix(std::str::from_utf8(&pair[..2]).ok()?, 16).ok()?;
        }
        Some(Self::Fingerprint(digest))
    }

    pub(crate) fn client_config(self, ca: Option<&str>) -> io::Result<ClientConfig> {
        if matches!(self, Self::Strict) {
            return crate::tls::client_config(ca);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let explicit_ca = ca
            .map(|pem| {
                WebPkiServerVerifier::builder_with_provider(
                    crate::tls::roots(Some(pem))?.into(),
                    provider.clone(),
                )
                .build()
                .map_err(io::Error::other)
            })
            .transpose()?;
        let verifier = TrojanVerifier {
            pin: match self {
                Self::Fingerprint(pin) => Some(pin),
                _ => None,
            },
            explicit_ca,
            algorithms: provider.signature_verification_algorithms,
        };
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        // Always examine the current peer cert with these node-scoped policies.
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Ok(config)
    }
}

#[derive(Debug)]
struct TrojanVerifier {
    pin: Option<[u8; 32]>,
    explicit_ca: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for TrojanVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let parsed = ParsedCertificate::try_from(leaf)?;
        if let Some(ca) = &self.explicit_ca {
            ca.verify_server_cert(leaf, chain, name, ocsp, now)?;
        }
        if let Some(pin) = self.pin {
            let matches = |cert: &CertificateDer<'_>| Sha256::digest(cert.as_ref())[..] == pin;
            if !matches(leaf) {
                let signer = chain
                    .iter()
                    .find(|cert| matches(cert))
                    .ok_or(CertificateError::ApplicationVerificationFailure)?;
                let mut roots = RootCertStore::empty();
                roots.add(signer.clone())?;
                verify_server_cert_signed_by_trust_anchor(
                    &parsed,
                    &roots,
                    chain,
                    now,
                    self.algorithms.all,
                )?;
                verify_server_name(&parsed, name)?;
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    // Disabling chain validation or pinning the certificate never authorizes
    // a peer that cannot sign the handshake using the certified public key.
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
