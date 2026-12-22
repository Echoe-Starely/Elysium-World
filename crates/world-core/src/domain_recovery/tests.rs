use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn pair() -> (TcpStream, TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (sender, receiver) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (sender.unwrap(), receiver.unwrap().0)
}

fn hello_with_padding() -> Vec<u8> {
    // Large ALPN list forces the first record to span multiple peek buffers.
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = (0..30)
        .map(|n| format!("protocol-{n:0200}").into_bytes())
        .collect();
    let mut c =
        rustls::ClientConnection::new(config.into(), "Case.Example.org".try_into().unwrap())
            .unwrap();
    let mut data = Vec::new();
    c.write_tls(&mut data).unwrap();
    assert!(data.len() > 4096);
    data
}

#[tokio::test]
async fn peeking_never_consumes_handshake_or_following_bytes() {
    let (mut tx, mut rx) = pair().await;
    let mut bytes = hello_with_padding();
    bytes.extend([20, 3, 3, 0, 1, 1]);
    let send = async {
        tx.write_all(&bytes[..3]).await.unwrap();
        sleep(Duration::from_millis(15)).await;
        tx.write_all(&bytes[3..]).await.unwrap();
        tx.shutdown().await.unwrap();
    };
    let (_, result) = tokio::join!(send, candidate(&rx, Instant::now() + INSPECTION_BUDGET));
    assert_eq!(result.as_deref(), Some("case.example.org"));
    let mut received = Vec::new();
    rx.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, bytes);
}

#[tokio::test]
async fn silent_or_truncated_hello_respects_the_existing_connection_deadline() {
    let (mut tx, mut rx) = pair().await;
    for prefix in [&[][..], &[22, 3, 3, 0, 42][..]] {
        tx.write_all(prefix).await.unwrap();
        let deadline = Instant::now() + Duration::from_millis(30);
        let result = timeout_at(
            deadline + Duration::from_millis(500),
            candidate(&rx, deadline),
        )
        .await
        .unwrap();
        assert_eq!(result, None);
        assert!(Instant::now() >= deadline);
        let mut received = vec![0; prefix.len()];
        rx.read_exact(&mut received).await.unwrap();
        assert_eq!(received, prefix);
    }
}

#[tokio::test]
async fn ordinary_ips_and_invalid_synthetic_targets_do_not_wait_for_data() {
    let (_tx, rx) = pair().await;
    let deadline = Instant::now() + INSPECTION_BUDGET;
    let ordinary = Target::new("192.0.2.1", 8443).unwrap();
    let synthetic = Target::new("198.18.0.1", 8443).unwrap();
    timeout_at(deadline - Duration::from_millis(500), async {
        for kind in [Ingress::Socks, Ingress::Transparent] {
            let result = restore(&rx, kind, None, ordinary.clone(), deadline)
                .await
                .unwrap();
            assert_eq!(result, ordinary);
            let error = restore(&rx, kind, None, synthetic.clone(), deadline)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    })
    .await
    .unwrap();
}
