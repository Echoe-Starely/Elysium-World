use super::*;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[test]
fn only_complete_sha256_fingerprints_are_accepted() {
    let hex = "A5".repeat(32);
    let colon = vec!["a5"; 32].join(":");
    for value in [&hex, &colon] {
        assert!(
            matches!(Policy::from_options(true, None, Some(value)), Some(Policy::Fingerprint(v)) if v == [0xa5;32])
        );
    }
    for value in [
        "",
        "xx",
        &hex[..63],
        &colon[1..],
        &colon.replace(':', "-"),
        &"ZZ".repeat(32),
    ] {
        assert!(Policy::from_options(true, None, Some(value)).is_none());
    }
}

#[test]
fn pinning_an_issuer_requires_its_signature_chain_and_subject_name() {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let leaf_params = CertificateParams::new(vec!["wd.fixture".into()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let signed = leaf_params.signed_by(&key, &ca).unwrap();
    let unrelated = leaf_params.self_signed(&key).unwrap();
    let verifier = TrojanVerifier {
        pin: Some(Sha256::digest(ca.der().as_ref()).into()),
        explicit_ca: None,
        algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
    };
    let verify = |cert: &CertificateDer<'_>, name: &'static str| {
        verifier.verify_server_cert(
            cert,
            std::slice::from_ref(ca.der()),
            &name.try_into().unwrap(),
            &[],
            UnixTime::now(),
        )
    };
    assert!(verify(signed.der(), "wd.fixture").is_ok());
    assert!(verify(signed.der(), "other.fixture").is_err());
    assert!(verify(unrelated.der(), "wd.fixture").is_err());
}

#[tokio::test]
async fn skip_still_requires_possession_of_the_certificate_private_key() {
    let identity = rcgen::generate_simple_self_signed(vec!["wd.fixture".into()]).unwrap();
    let other_key = KeyPair::generate().unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (key, valid) in [(&identity.signing_key, true), (&other_key, false)] {
            let signing = provider
                .key_provider
                .load_private_key(PrivatePkcs8KeyDer::from(key.serialize_der()).into())
                .unwrap();
            let keypair =
                rustls::sign::CertifiedKey::new(vec![identity.cert.der().clone()], signing);
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(keypair)));
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let connector = TlsConnector::from(Arc::new(Policy::Skip.client_config(None).unwrap()));
            let (client, server) = tokio::io::duplex(32768);
            let (client, server) = tokio::join!(
                connector.connect(ServerName::try_from("wd.fixture").unwrap(), client),
                acceptor.accept(server)
            );
            assert_eq!(client.is_ok(), valid);
            assert_eq!(server.is_ok(), valid);
        }
    }
}
