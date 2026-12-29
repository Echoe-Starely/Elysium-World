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

fn roots(pem: Option<&str>) -> io::Result<RootCertStore> {
    Ok(RootCertStore::from_iter(crate::tls::roots(pem)?.roots))
}

pub(super) fn build(policy: Policy, ca: Option<&str>) -> io::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if matches!(policy, Policy::Strict) {
        return Ok(ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots(ca)?)
            .with_no_client_auth());
    }
    let explicit_ca = ca
        .map(|pem| {
            WebPkiServerVerifier::builder_with_provider(roots(Some(pem))?.into(), provider.clone())
                .build()
                .map_err(io::Error::other)
        })
        .transpose()?;
    let verifier = TrojanVerifier {
        pin: match policy {
            Policy::Fingerprint(pin) => Some(pin),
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
