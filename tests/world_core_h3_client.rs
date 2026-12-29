use bytes::Buf;
use hy_quinn as quinn;
use hy_rustls as rustls;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [peer, host, ca, expected] = args.as_slice() else {
        return Err("expected peer-address server-name ca.pem expected-file".into());
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(ca)?)?;
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(cfg);
        let start = Instant::now();
        let connection = tokio::time::timeout(
            Duration::from_secs(3),
            endpoint.connect(peer.parse()?, host)?,
        )
        .await??;
        let handshake_ms = start.elapsed().as_millis();
        let (mut driver, mut h3) = h3::client::new(h3_quinn::Connection::new(connection)).await?;
        let task = tokio::spawn(async move { driver.wait_idle().await });
        let request = http::Request::get(format!("https://{host}/index.html")).body(())?;
        let mut stream = h3.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        assert_eq!(response.status(), 200);
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            let n = chunk.remaining();
            body.extend_from_slice(&chunk.copy_to_bytes(n));
        }
        assert_eq!(body, std::fs::read(expected)?);
        println!(
            "H3_RESPONSE status=200 bytes={} handshake_ms={} elapsed_ms={}",
            body.len(),
            handshake_ms,
            start.elapsed().as_millis()
        );
        task.abort();
        Ok(())
    })
}
