use super::*;
use rustls::{ClientConfig, RootCertStore, quic::ClientConnection};

fn header(version: u32, first: u8, dst: &[u8], src: &[u8]) -> Vec<u8> {
    let mut data = vec![first];
    data.extend(version.to_be_bytes());
    for id in [dst, src] {
        data.push(id.len() as u8);
        data.extend(id);
    }
    data
}

#[test]
fn client_only_adopts_server_ids_from_its_own_version_and_return_path() {
    for (v, initial, retry) in [(1, 0xc0, 0xf0), (0x6b3343cf, 0xd0, 0xc0)] {
        for client in [&b"client"[..], b""] {
            let mut data = header(v, initial, b"original", client);
            data.resize(1200, 0);
            let id = Identity::parse(&data).unwrap();
            assert_eq!(id.attempt(), b"original");
            assert!(!id.answered());
            let next = header(v, initial, b"new", client);
            assert!(id.matches(&data));
            assert!(!id.matches(&next));
            id.observe_reply(&header(v, initial, b"other", b"new"));
            id.observe_reply(&header(v ^ 1, initial, client, b"new"));
            id.observe_reply(&header(v, 0xe0, client, b"new"));
            id.observe_reply(&header(v, initial & !0x80, client, b"new"));
            id.observe_reply(&data[..6]);
            assert!(!id.answered());
            assert!(!id.matches(&next));
            id.observe_reply(&header(v, retry, client, b"retry-id"));
            assert!(id.answered());
            assert_eq!(id.attempt(), b"original");
            assert!(id.matches(&header(v, initial, b"retry-id", client)));
            assert!(!id.matches(&next));
            id.observe_reply(&header(v, initial & !0x40, client, b"new"));
            assert!(id.matches(&next));
            assert!(id.matches(&data));
            id.observe_reply(&header(v, initial, client, b"replacement"));
            assert!(!id.matches(&header(v, initial, b"replacement", client)));
            assert!(!id.matches(&header(v, initial, b"new", b"another")));
            assert!(!id.matches(&header(v ^ 1, initial, b"new", client)));
            assert!(id.matches(&next));

            let without_retry = Identity::parse(&data).unwrap();
            without_retry.observe_reply(&header(v, initial, client, b"server"));
            assert!(without_retry.answered());
            assert_eq!(without_retry.attempt(), b"original");
        }
    }
}

fn hello_bytes() -> Vec<u8> {
    client_hello(Version::V1, &[], true)
}

fn client_hello(version: Version, protocols: &[&[u8]], sni: bool) -> Vec<u8> {
    let mut config =
        ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_sni = sni;
    let mut session = ClientConnection::new(
        config.into(),
        version,
        "Video.Example.org".try_into().unwrap(),
        vec![1, 1, 10],
    )
    .unwrap();
    let mut bytes = Vec::new();
    session.write_hs(&mut bytes);
    bytes
}

fn varint(i: usize) -> [u8; 2] {
    assert!(i < 16384);
    (i as u16 | 0x4000).to_be_bytes()
}
fn fragment(off: usize, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 1, 6];
    frame.extend(varint(off));
    frame.extend(varint(data.len()));
    frame.extend(data);
    frame
}

// Client-side interop using rustls, without a socket or a certificate.
fn initial_packet(version: Version, number: u8, mut payload: Vec<u8>) -> Vec<u8> {
    let mut data = match version {
        Version::V1 => header(1, 0xc0, b"original", b"test-client"),
        Version::V2 => header(0x6b3343cf, 0xd0, b"original", b"test-client"),
        _ => unreachable!(),
    };
    let keys = TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap()
        .keys(b"original", Side::Client, version)
        .local;
    data.push(0);
    let tag_len = keys.packet.tag_len();
    payload.resize(1200 - data.len() - 3 - tag_len, 0);
    data.extend(varint(1 + payload.len() + tag_len));
    let start = data.len();
    data.push(number);
    let tag = keys
        .packet
        .encrypt_in_place(number.into(), &data, &mut payload)
        .unwrap();
    let (prefix, pn) = data.split_at_mut(start);
    keys.header
        .encrypt_in_place(
            &payload[3..3 + keys.header.sample_len()],
            &mut prefix[0],
            pn,
        )
        .unwrap();
    data.extend(payload);
    data.extend(tag.as_ref());
    data
}

#[test]
fn only_an_exclusive_h3_offer_qualifies_independently_of_sni() {
    let offers: &[(&[&[u8]], bool)] = &[
        (&[b"h3"], true),
        (&[], false),
        (&[b"h2"], false),
        (&[b"doq"], false),
        (&[b"h3-29"], false),
        (&[b"H3"], false),
        (&[b"h3", b"doq"], false),
        (&[b"doq", b"h3"], false),
        (&[b"h3", b"h3"], false),
    ];
    for version in [Version::V1, Version::V2] {
        for &(protocols, expected) in offers {
            for sni in [true, false] {
                let hello = client_hello(version, protocols, sni);
                let packet = initial_packet(version, 0, fragment(0, &hello));
                let mut observer = Initial::default();
                let name = if sni {
                    Inspection::Name("video.example.org".into())
                } else {
                    Inspection::Unavailable
                };
                assert_eq!(observer.inspect(&packet), name);
                assert_eq!(observer.http3(), expected, "ALPN {protocols:?}, SNI {sni}");
            }
        }
    }
}

#[test]
fn h3_requires_a_complete_valid_hello_and_does_not_survive_a_parse_error() {
    for version in [Version::V1, Version::V2] {
        let hello = client_hello(version, &[b"h3"], true);
        let first = initial_packet(version, 0, fragment(0, &hello[..60]));
        let last = initial_packet(version, 1, fragment(60, &hello[60..]));
        let mut observer = Initial::default();
        assert!(!observer.http3());
        assert_eq!(observer.inspect(&first), Inspection::NeedMore);
        assert!(!observer.http3());
        let expected = Inspection::Name("video.example.org".into());
        assert_eq!(observer.inspect(&last), expected);
        assert!(observer.http3());
        assert_eq!(observer.inspect(&last[..1199]), Inspection::Unavailable);
        assert!(!observer.http3());

        let mut coalesced = [first, last].concat();
        let mut combined = Initial::default();
        assert_eq!(combined.inspect(&coalesced), expected);
        assert!(combined.http3());
        coalesced[700] ^= 1;
        assert_eq!(combined.inspect(&coalesced), Inspection::Unavailable);
        assert!(!combined.http3());

        let mut malformed = hello;
        malformed[4] = 0;
        let packet = initial_packet(version, 2, fragment(0, &malformed));
        let mut invalid = Initial::default();
        assert_eq!(invalid.inspect(&packet), Inspection::Unavailable);
        assert!(!invalid.http3());
    }
}

#[test]
fn v1_and_v2_preserve_complete_split_and_coalesced_client_flights() {
    let hello = hello_bytes();
    for version in [Version::V1, Version::V2] {
        let expected = Inspection::Name("video.example.org".into());
        let mut packet = initial_packet(version, 0, fragment(0, &hello));
        assert_eq!(Initial::default().inspect(&packet), expected);
        packet[700] ^= 1;
        assert_eq!(Initial::default().inspect(&packet), Inspection::Unavailable);

        let a = initial_packet(version, 1, fragment(0, &hello[..60]));
        let b = initial_packet(version, 2, fragment(60, &hello[60..]));
        let mut inspect = Initial::default();
        assert_eq!(inspect.inspect(&a), Inspection::NeedMore);
        assert_eq!(inspect.inspect(&b), expected);
        let combined = [a, b].concat();
        assert_eq!(Initial::default().inspect(&combined), expected);
        assert_eq!(
            Initial::default().inspect(&combined[..2300]),
            Inspection::Unavailable
        );
    }
}

#[test]
fn complete_hello_required_even_with_overlapping_out_of_order_fragments() {
    let hello = hello_bytes();
    let mut s = Initial::default();
    let tail = fragment(60, &hello[60..]);
    assert_eq!(s.frames(&tail), Some(Inspection::NeedMore));
    assert_eq!(s.frames(&tail), Some(Inspection::NeedMore));
    assert_eq!(
        s.frames(&fragment(0, &hello[..59])),
        Some(Inspection::NeedMore)
    );
    assert_eq!(
        s.frames(&fragment(58, &hello[58..65])),
        Some(Inspection::Name("video.example.org".into()))
    );
}

#[test]
fn invalid_frames_and_conflicting_fragments_fail_closed() {
    let mut s = Initial::default();
    assert_eq!(s.frames(&fragment(0, &[1, 0])), Some(Inspection::NeedMore));
    assert_eq!(s.frames(&fragment(1, &[1, 0])), None);
    assert_eq!(Initial::default().frames(&fragment(16383, &[1, 0])), None);
    assert_eq!(Initial::default().frames(&[6, 0, 64]), None);
    assert_eq!(Initial::default().frames(&[6, 0, 0]), None);
    assert_eq!(Initial::default().frames(&[8, 0, 0]), None);
    assert_eq!(Initial::default().frames(&[0; 1200]), None);
    let mut too_many = vec![1; MAX_FRAMES];
    too_many.extend(fragment(0, &hello_bytes()));
    assert_eq!(Initial::default().frames(&too_many), None);
}

#[test]
fn partial_or_unauthenticated_initial_never_provides_a_name() {
    let mut packet = header(1, 0xc0, b"original", b"");
    packet.push(0);
    packet.extend(varint(1200 - packet.len() - 2));
    packet.resize(1200, 0);
    for n in 0..=packet.len() {
        assert_eq!(
            Initial::default().inspect(&packet[..n]),
            Inspection::Unavailable
        );
    }
    packet[5] = 255;
    assert!(Identity::parse(&packet).is_none());
    assert_eq!(Initial::default().inspect(&packet), Inspection::Unavailable);
    assert_eq!(
        Initial::default().inspect(&vec![0xc0; MAX_PACKET + 1]),
        Inspection::Unavailable
    );
}
