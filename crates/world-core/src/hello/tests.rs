use super::{Inspection::*, MAX_RECORDS, inspect};
use rustls::{ClientConfig, ClientConnection, RootCertStore, version};

fn record(data: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 3, 3];
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

#[test]
fn real_tls12_and_tls13_only_yield_a_name_after_the_entire_hello() {
    for protocol in [&version::TLS12, &version::TLS13] {
        let config =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_protocol_versions(&[protocol])
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        let mut client =
            ClientConnection::new(config.into(), "EDGE.Example.org".try_into().unwrap()).unwrap();
        let mut data = Vec::new();
        client.write_tls(&mut data).unwrap();
        for n in 0..data.len() {
            assert_eq!(inspect(&data[..n]), NeedMore);
        }
        let target = Name("edge.example.org".into());
        assert_eq!(inspect(&data), target);

        let hello = &data[5..];
        let mut pieces = record(&hello[..2]);
        pieces.extend(record(&hello[2..50]));
        pieces.extend(record(&hello[50..]));
        assert_eq!(inspect(&pieces[..pieces.len() - 1]), NeedMore);
        pieces.extend([20, 3, 3, 0, 1, 1]); // already buffered CCS
        assert_eq!(inspect(&pieces), target);
    }
}

fn vector(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
    out.extend(bytes);
    out
}

fn hello(names: &[&[u8]], twice: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0; 32]); // random
    body.extend([0, 0, 2, 0xc0, 0x2f, 1, 0]); // session ID, suites, compression
    let mut extensions = vec![0, 13, 0, 4, 0, 2, 4, 1]; // signature algorithms
    if !names.is_empty() {
        let mut list = Vec::new();
        for name in names {
            list.push(0);
            list.extend(vector(name));
        }
        for _ in 0..=usize::from(twice) {
            extensions.extend([0, 0]);
            extensions.extend(vector(&vector(&list)));
        }
    }
    body.extend(vector(&extensions));
    let mut msg = vec![1, 0];
    msg.extend(vector(&body));
    record(&msg)
}

#[test]
fn absent_duplicate_and_malformed_names_never_supply_a_candidate() {
    let good = b"WWW.Example.org";
    assert_eq!(
        inspect(&hello(&[good], false)),
        Name("www.example.org".into())
    );
    assert_eq!(inspect(&hello(&[], false)), Unavailable);
    assert_eq!(inspect(&hello(&[good], true)), Unavailable);
    assert_eq!(inspect(&hello(&[good, b"other.org"], false)), Unavailable);
    for host in [
        b"".as_slice(),
        b"192.0.2.12",
        b"2001:db8::1",
        b"127.1",
        b"2130706433",
        b"0x7f.0x01",
        b"bad..example.org",
        b"bad\x00.example.org",
        b"bad\xff.example.org",
        b"_name.example.org",
        b"-name.example.org",
        b"localhost",
        b"unit.localhost",
        b"unit.local",
        b"home.arpa",
    ] {
        assert_eq!(inspect(&hello(&[host], false)), Unavailable, "{host:?}");
    }
}

#[test]
fn malformed_framing_and_excessive_fragmentation_are_bounded() {
    assert_eq!(inspect(b"G"), Unavailable);
    assert_eq!(inspect(&[22, 3, 3, 0, 0]), Unavailable);
    assert_eq!(inspect(&[22, 3, 3, 64, 1]), Unavailable);
    assert_eq!(inspect(&record(&[1, 0, 255, 255, 3, 3])), Unavailable);
    let wire = hello(&[b"valid.example.org"], false);
    for (offset, bad) in [(0, 23), (1, 4), (5, 2), (6, 1), (9, 0)] {
        let mut malformed = wire.clone();
        malformed[offset] = bad;
        assert_eq!(inspect(&malformed), Unavailable, "offset {offset}");
    }
    let split: Vec<u8> = wire[5..]
        .chunks(1)
        .take(MAX_RECORDS)
        .flat_map(record)
        .collect();
    assert_eq!(inspect(&split), Unavailable);
}
