//! HTTP/3-only endpoint for the isolated browser fixture. The TCP endpoint reads the same files.
use std::io;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use hy_quinn as quinn;
use hy_rustls as rustls;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [address, cert, key, root] = args.as_slice() else {
        return Err("expected address cert.pem key.pem fixture-directory".into());
    };
    let chain = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = quinn::Endpoint::server(config, address.parse()?)?;
    let root = Arc::new(Path::new(root).to_owned());
    while let Some(incoming) = endpoint.accept().await {
        let root = Arc::clone(&root);
        tokio::spawn(async move {
            let connection = incoming.await?;
            println!("QUIC {}", connection.remote_address());
            let mut server =
                h3::server::Connection::new(h3_quinn::Connection::new(connection)).await?;
            while let Some(request) = server.accept().await? {
                let root = Arc::clone(&root);
                tokio::spawn(async move {
                    let (req, mut stream) = request.resolve_request().await?;
                    let filename = req.uri().path().trim_start_matches('/');
                    let mime = match filename {
                        "index.html" | "warm.html" => "text/html",
                        "hero.svg" => "image/svg+xml",
                        "screen.css" => "text/css",
                        _ => return Ok(()),
                    };
                    let payload = tokio::fs::read(root.join(filename))
                        .await
                        .map_err(io::Error::other)?;
                    let response = http::Response::builder()
                        .header("content-type", mime)
                        .header("cache-control", "no-store")
                        .header("alt-svc", "h3=\":443\"; ma=3600")
                        .header("content-length", payload.len())
                        .body(())?;
                    stream.send_response(response).await?;
                    stream.send_data(Bytes::from(payload)).await?;
                    stream.finish().await?;
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                });
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });
    }
    Ok(())
}
