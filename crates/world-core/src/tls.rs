use std::io::{self, ErrorKind};
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

pub(crate) fn roots(pem: Option<&str>) -> io::Result<RootCertStore> {
    let Some(pem) = pem else {
        return Ok(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ));
    };
    let mut store = RootCertStore::empty();
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        store
            .add(
                cert.map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, "invalid CA certificate")
                })?,
            )
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid CA certificate"))?;
    }
    if store.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "empty CA certificate file",
        ));
    }
    Ok(store)
}

pub(crate) fn client_config(pem: Option<&str>) -> io::Result<ClientConfig> {
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots(pem)?)
            .with_no_client_auth(),
    )
}
