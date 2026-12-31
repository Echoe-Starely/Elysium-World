use super::*;
use crate::socks::Target;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

#[path = "map_recovery_tests.rs"]
mod map_recovery_tests;

#[path = "failover_tests.rs"]
mod failover_tests;

#[path = "udp_recheck_tests.rs"]
mod udp_recheck_tests;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("world-dns-{:016x}", rand::random::<u64>()));
        let make = fs::DirBuilder::new();
        #[cfg(unix)]
        let make = {
            use std::os::unix::fs::DirBuilderExt;
            let mut make = make;
            make.mode(0o700);
            make
        };
        make.create(&dir).unwrap();
        Self(dir)
    }
    fn ledger(&self) -> PathBuf {
        self.0.join("map")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.ledger());
        let _ = fs::remove_file(self.0.join("map.namespace"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn question(name: &str, kind: u16) -> Vec<u8> {
    let mut packet = vec![0x1f, 0xfe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}
fn dns_target(ip: IpAddr) -> Target {
    Target::new(&ip.to_string(), 443).unwrap()
}

#[tokio::test]
async fn doh_uses_the_configured_bootstrap_checks_certificate_and_reads_http2_dns() {
    use super::upstream::{Bootstrap, Server, exchange};
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{RData, Record, RecordType, rdata::A},
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = rcgen::generate_simple_self_signed(vec!["doh.fixture".into()]).unwrap();
    let root = reqwest::Certificate::from_der(tls.cert.der()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(tls.signing_key.serialize_der());
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![tls.cert.der().clone()], key.into())
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let server = tokio::spawn(async move {
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let (client, _) = listener.accept().await.unwrap();
        assert!(tls.accept(client).await.is_err());
        let (client, _) = listener.accept().await.unwrap();
        let tls = tls.accept(client).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let (request, mut sender) = h2.accept().await.unwrap().unwrap();
        let driver = tokio::spawn(async move { while h2.accept().await.is_some() {} });
        assert_eq!(request.method(), "POST");
        assert_eq!(request.uri().path(), "/dns-query");
        let mut body = request.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            data.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        let mut msg = Message::from_vec(&data).unwrap();
        let host = msg.query().unwrap().name().clone();
        msg.set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(
                host,
                10,
                RData::A(A([192, 0, 2, 9].into())),
            ));
        let response = http::Response::builder()
            .header("content-type", "application/dns-message")
            .body(())
            .unwrap();
        let mut stream = sender.send_response(response, false).unwrap();
        stream
            .send_data(bytes::Bytes::from(msg.to_vec().unwrap()), true)
            .unwrap();
        drop(stream);
        drop(sender);
        drop(body);
        driver
    });
    let (bootstrap, calls, udp) = upstream([127, 0, 0, 1]).await;
    let plain = Server::parse(&bootstrap).unwrap();
    let https = [Server::parse(&format!("https://doh.fixture:{port}/dns-query")).unwrap()];
    let build = || {
        reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(Bootstrap(vec![plain.clone()], false)))
    };
    let msg = || super::upstream::question("example.test", RecordType::A).unwrap();
    assert!(
        exchange(&https, Some(&build().build().unwrap()), msg(), false)
            .await
            .is_err()
    );
    let client = build().add_root_certificate(root).build().unwrap();
    let response = exchange(&https, Some(&client), msg(), false).await.unwrap();
    assert_eq!(
        super::upstream::addresses(&response)[0].to_string(),
        "192.0.2.9"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    drop(client);
    server.await.unwrap().abort();
    udp.abort();
}

#[tokio::test(start_paused = true)]
async fn a_silent_ipv6_resolver_does_not_delay_a_working_ipv4_front() {
    use hickory_proto::{
        op::MessageType,
        rr::{RData, Record, RecordType, rdata::A},
    };
    let mut msg = super::upstream::question("front.test", RecordType::A).unwrap();
    let name = msg.query().unwrap().name().clone();
    msg.set_message_type(MessageType::Response)
        .add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A([192, 0, 2, 6].into())),
        ));
    let start = tokio::time::Instant::now();
    let ips = super::upstream::families(async { Ok(msg) }, std::future::pending(), true).await;
    assert_eq!(ips[0].to_string(), "192.0.2.6");
    assert_eq!(start.elapsed(), Duration::from_millis(100));
}

#[test]
fn policy_dns_keeps_a_safe_family_when_the_other_family_is_temporary() {
    use hickory_proto::{
        op::{MessageType, ResponseCode},
        rr::{RData, Record, RecordType, rdata::A},
    };

    let mut a = super::upstream::question("partial.test", RecordType::A).unwrap();
    let name = a.query().unwrap().name().clone();
    a.set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError)
        .add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A([203, 0, 113, 7].into())),
        ));
    let addresses = super::policy::merge_family_results(
        [Ok(a.clone()), Err(std::io::ErrorKind::TimedOut.into())],
        true,
    )
    .unwrap();
    assert_eq!(addresses, ["203.0.113.7".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(
        super::policy::validate_policy_addresses(addresses).unwrap(),
        ["203.0.113.7".parse::<std::net::IpAddr>().unwrap()]
    );
    let not_found = super::policy::merge_family_results(
        [Ok(a), Err(std::io::ErrorKind::NotFound.into())],
        true,
    )
    .unwrap();
    assert_eq!(not_found, ["203.0.113.7".parse::<std::net::IpAddr>().unwrap()]);
}

#[test]
fn policy_dns_validates_and_keeps_large_dual_stack_answers_in_order() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let expected: Vec<_> = (1..=25)
        .map(|host| IpAddr::V4(Ipv4Addr::new(203, 0, 113, host)))
        .chain((1..=15).map(|host| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host))))
        .collect();
    let mut addresses = expected.clone();
    addresses.insert(1, "::ffff:203.0.113.1".parse().unwrap());
    assert_eq!(
        super::policy::validate_policy_addresses(addresses.clone()).unwrap(),
        expected
    );

    addresses.push(Ipv4Addr::LOCALHOST.into());
    assert_eq!(
        super::policy::validate_policy_addresses(addresses)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[test]
fn policy_dns_does_not_downgrade_nxdomain_or_an_unsafe_family() {
    use hickory_proto::{
        op::{MessageType, ResponseCode},
        rr::{RData, Record, RecordType, rdata::A},
    };

    let mut a = super::upstream::question("negative.test", RecordType::A).unwrap();
    a.set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NXDomain);
    let result = super::policy::merge_family_results(
        [Ok(a), Err(std::io::ErrorKind::TimedOut.into())],
        true,
    );
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);

    let mut unsafe_a = super::upstream::question("unsafe.test", RecordType::A).unwrap();
    let name = unsafe_a.query().unwrap().name().clone();
    unsafe_a
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError)
        .add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A([127, 0, 0, 1].into())),
        ));
    let addresses = super::policy::merge_family_results(
        [Ok(unsafe_a), Err(std::io::ErrorKind::TimedOut.into())],
        true,
    )
    .unwrap();
    assert_eq!(
        super::policy::validate_policy_addresses(addresses)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn partial_family_timeout_preserves_other_family_but_servfail_does_not() {
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    };
    use serde_json::json;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
            let mut reply = Message::from_vec(&packet[..n]).unwrap();
            let query = reply.query().unwrap();
            let name = query.name().clone();
            let qtype = query.query_type();
            reply.set_message_type(MessageType::Response);
            match (name.to_ascii().as_str(), qtype) {
                ("aaaa-only.test.", RecordType::A) => continue,
                (_, RecordType::A) => {
                    reply.add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::A(A([203, 0, 113, 7].into())),
                    ));
                }
                ("aaaa-only.test.", RecordType::AAAA) => {
                    reply.add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::AAAA(AAAA("2001:db8::7".parse().unwrap())),
                    ));
                }
                ("nx.test.", RecordType::AAAA) => {
                    reply.set_response_code(ResponseCode::NXDomain);
                }
                ("servfail.test." | "recovered.test.", RecordType::AAAA) => {
                    reply.set_response_code(ResponseCode::ServFail);
                }
                _ => continue,
            }
            socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback_endpoint = fallback.local_addr().unwrap().to_string();
    let fallback_server = tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (n, peer) = fallback.recv_from(&mut packet).await.unwrap();
            let mut reply = Message::from_vec(&packet[..n]).unwrap();
            let q = reply.query().unwrap();
            if q.query_type() == RecordType::AAAA && q.name().to_ascii() == "recovered.test." {
                let name = q.name().clone();
                reply
                    .set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::AAAA(AAAA("2001:db8::8".parse().unwrap())),
                    ));
                fallback.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        }
    });
    let dir = Dir::new();
    let doc = json!({"ipv6": true, "dns": {
        "enable": true, "ipv6": true, "nameserver": [endpoint],
        "fallback": [fallback_endpoint], "fallback-lazy-query": true, "use-system-hosts": false
    }});
    let resources = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    let policy = Policy::parse(&doc, &resources).unwrap().unwrap();
    let target = "aaaa-only.test:443".parse().unwrap();
    let budget = Duration::from_millis(1500);
    let (v4, v6, servfail, nx, complete, recovered) = timeout(
        budget,
        super::policy::with_dial_budget(budget, async {
            tokio::join!(
                policy.route_addresses("a-only.test"),
                policy.resolve(Purpose::Direct, &target),
                policy.route_addresses("servfail.test"),
                policy.route_addresses("nx.test"),
                policy.complete_addresses(Purpose::Front, "a-only.test"),
                policy.route_addresses("recovered.test"),
            )
        }),
    )
    .await
    .expect("family lookup consumed the whole dial budget");
    server.abort();
    fallback_server.abort();
    assert_eq!(v4.unwrap(), ["203.0.113.7".parse::<IpAddr>().unwrap()]);
    assert_eq!(v6.unwrap(), ["[2001:db8::7]:443".parse::<SocketAddr>().unwrap()]);
    assert_eq!(servfail.unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(nx.unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(complete.unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(
        recovered.unwrap(),
        [
            "203.0.113.7".parse::<IpAddr>().unwrap(),
            "2001:db8::8".parse().unwrap()
        ]
    );
}

#[tokio::test]
async fn exchange_via_chain_prefers_the_scoped_chain_and_falls_back_to_direct() {
    use super::{ChainDial, scope_chain, upstream::Server};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Chain {
        calls: Arc<AtomicUsize>,
    }
    impl ChainDial for Chain {
        fn open(
            &self,
            _target: &Target,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<crate::BoxStream>> + Send>>
        {
            let calls = self.calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::new(
                    std::io::ErrorKind::HostUnreachable,
                    "chain refused",
                ))
            })
        }
    }
    let server = Server::parse("tls://127.0.0.1:9").unwrap();
    let q = hickory_proto::op::Message::from_vec(&question("fallback.example", 1)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    // A scoped chain carries the query and its own error is reported.
    let error = scope_chain(
        Some(Arc::new(Chain {
            calls: calls.clone(),
        })),
        super::upstream::exchange(&[server.clone()], None, q.clone(), true),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::HostUnreachable);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Without a scoped chain the direct connection is attempted instead.
    let error = super::upstream::exchange(&[server], None, q, true)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn direct_resolution_applies_policy_destination_checks_to_explicit_domains() {
    use serde_json::json;

    let (server, _, task) = upstream([203, 0, 113, 7]).await;
    let dir = Dir::new();
    let doc = json!({
        "ipv6": false,
        "dns": {
            "enable": true,
            "ipv6": false,
            "nameserver": [server],
            "use-hosts": true,
            "use-system-hosts": false
        },
        "hosts": {
            "public.example": "203.0.113.7",
            "private.example": "127.0.0.1"
        }
    });
    let resources = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    let policy = super::policy::Policy::parse(&doc, &resources).unwrap().unwrap();
    let public = policy
        .resolve(
            super::policy::Purpose::Direct,
            &"public.example:443".parse().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public[0].to_string(), "203.0.113.7:443");
    let error = policy
        .resolve(
            super::policy::Purpose::Direct,
            &"private.example:443".parse().unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    task.abort();
}

async fn upstream(
    address: [u8; 4],
) -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    upstream_addresses(vec![address]).await
}

async fn upstream_addresses(
    addresses: Vec<[u8; 4]>,
) -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{RData, Record, RecordType, rdata::A},
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = count.clone();
    let task = tokio::spawn(async move {
        let mut packet = [0u8; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
            let mut m = Message::from_vec(&packet[..n]).unwrap();
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let q = m.query().unwrap().clone();
            m.set_message_type(MessageType::Response)
                .set_recursion_available(true);
            if q.query_type() == RecordType::A {
                for address in &addresses {
                    m.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A((*address).into()))));
                }
            }
            socket.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    (endpoint, count, task)
}

#[tokio::test]
async fn retired_desktop_alias_never_authorizes_an_entry_point() {
    use crate::{profile::Profile, runtime::{Mode, Snapshot}};
    use std::collections::BTreeMap;
    let client: IpAddr = "192.0.2.140".parse().unwrap();
    let raw = Target::new("8.8.8.8", 9443).unwrap();
    let (server, _, task) = upstream_addresses(vec![[8, 8, 8, 8]]).await;
    let dir = Dir::new();
    let doc = serde_json::json!({
        "dns":{"enable":true,"ipv6":false,"use-hosts":true,"use-system-hosts":false,
               "nameserver":[server],"proxy-server-nameserver":[server]},
        "hosts":{"front.example":"edge.example"},
        "proxies":[{"name":"F","type":"trojan","server":"front.example","port":9443,"password":"fixture"}],
        "elysium-desktop-fronts":[{"node":"F","type":"trojan","server":"front.example","port":9443,"client":client,"alias":"edge.example"}],
        "rules":["MATCH,REJECT"]
    });
    fs::write(dir.0.join("profile.json"), serde_json::to_vec(&doc).unwrap()).unwrap();
    let inputs = Profile::read_inputs("profile.json",&dir.0,false,&BTreeMap::new()).await.unwrap();
    let (_,profile) = Profile::compile(inputs,&BTreeMap::new(),"profile.json",&dir.0, None).await.unwrap();
    let mut snapshot = Snapshot::Managed{id:"local".into(),generation:1,mode:Mode::Rule,profile,override_route:None,global_mode_issue:None};
    assert!(snapshot.verified_desktop_alias(client,&raw,&raw).await.is_none());
    assert!(snapshot.desktop_front(client,&raw,raw.ip(),false).is_none());
    if let Snapshot::Managed{mode,..}=&mut snapshot { *mode=Mode::Global; }
    assert!(snapshot.verified_desktop_alias(client,&raw,&raw).await.is_none());
    task.abort();
}
#[tokio::test]
async fn retired_desktop_fronts_keep_fake_ip_and_real_dns_but_never_route() {
    use crate::{profile::Profile, runtime::{Mode, Snapshot}};
    use hickory_proto::op::Message;
    use serde_json::json;
    use std::collections::BTreeMap;

    let (server, _, task) = upstream([203, 0, 113, 7]).await;
    let dir = Dir::new();
    let client: IpAddr = "192.0.2.31".parse().unwrap();
    let other: IpAddr = "192.0.2.32".parse().unwrap();
    let mut doc = json!({
        "dns":{"enable":true,"enhanced-mode":"fake-ip","fake-ip-filter":["real.example","other.example"],"nameserver":[server]},
        "proxies":[],"elysium-desktop-fronts":[],
        "rules":["MATCH,REJECT"]
    });
    for (n, domain) in [("front1","fake.example"), ("front2","real.example")] {
        doc["proxies"].as_array_mut().unwrap().push(json!({
            "name":n,"type":"trojan","server":domain,"port":443,"password":"fixture"}));
        doc["elysium-desktop-fronts"].as_array_mut().unwrap().push(json!({
            "client":client,"node":n,"type":"trojan","server":domain,"port":443}));
    }
    let path = dir.0.join("profile.json");
    fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    let inputs = Profile::read_inputs("profile.json", &dir.0, false, &BTreeMap::new()).await.unwrap();
    let (_, profile) = Profile::compile(inputs, &BTreeMap::new(), "profile.json", &dir.0, None).await.unwrap();
    fs::remove_file(path).unwrap();
    let mut snapshot = Snapshot::Managed { id:"local".into(), generation:1, mode:Mode::Rule, profile, override_route:None, global_mode_issue:None };
    let policy = snapshot.dns().unwrap();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let query = |domain: &str| {
        let ask = question(domain, 1);
        let map = map.clone();
        let policy = policy.clone();
        async move {
            let bytes = wire::managed_answer(&map, &ask, false, Some(&policy), Some(client)).await.unwrap();
            super::upstream::addresses(&Message::from_vec(&bytes).unwrap())[0]
        }
    };
    for (domain, fake) in [("fake.example",true),("real.example",false)] {
        let ip = query(domain).await;
        assert_eq!(is_fake(ip), fake);
        let raw = Target::new(&ip.to_string(), 443).unwrap();
        let restored = restore(Some(&map), raw).unwrap();
        let scoped = real_target(Some(&policy), client, restored.clone()).unwrap();
        assert_eq!(scoped.domain(), Some(domain));
        assert!(snapshot.desktop_front(client, &scoped, restored.ip(), false).is_none());
        let untrusted = real_target(Some(&policy), other, restored.clone()).unwrap();
        assert!(snapshot.desktop_front(other, &untrusted, restored.ip(), false).is_none());
        if !fake {
            assert!(untrusted.domain().is_none());
            assert_eq!(query("other.example").await, ip);
            assert!(real_target(Some(&policy), client, restored).is_err());
        }
    }
    if let Snapshot::Managed { mode, .. } = &mut snapshot { *mode = Mode::Global; }
    assert!(snapshot.desktop_front(client, &"fake.example:443".parse().unwrap(), None,false).is_none());
    task.abort();
}

#[tokio::test]
async fn provider_alias_uses_parent_front_dns_cache_and_rejects_private_replies() {
    use std::sync::atomic::Ordering;
    for (answer, allowed) in [([8, 8, 8, 8], true), ([127, 0, 0, 1], false), ([198, 18, 0, 7], false)] {
        let (primary, primary_calls, main_server) = upstream([1, 1, 1, 1]).await;
        let (front, front_calls, front_server) = upstream(answer).await;
        let doc = serde_json::json!({"ipv6":false,"dns":{"use-system-hosts":false,
            "nameserver":[primary], "proxy-server-nameserver":[front],"use-hosts":true}});
        let assets = crate::profile::resources::Resources::load(&doc, std::path::Path::new(".")).unwrap();
        let policy = Policy::parse(&doc, &assets).unwrap().unwrap();
        let endpoint = "front.invalid:8443".to_owned();
        let mut endpoint = provider_hosts::Endpoint::from(endpoint);
        endpoint.binding = Some(provider_hosts::Binding::Alias("only-front.example".into()));
        scope(Some(policy), async {
            for _ in 0..2 {
                let result = endpoint.resolve().await;
                if allowed {
                    assert_eq!(result.unwrap()[0].to_string(), "8.8.8.8:8443");
                } else {
                    assert!(result.is_err());
                }
            }
            assert_eq!(primary_calls.load(Ordering::SeqCst),0);
            assert_eq!(front_calls.load(Ordering::SeqCst),1);
            let ordinary = resolve(Purpose::Direct,&"front.invalid:443".parse().unwrap()).await.unwrap();
            assert_eq!(ordinary[0].to_string(),"1.1.1.1:443");
        }).await;
        main_server.abort();
        front_server.abort();
    }
}

#[tokio::test]
async fn migrated_dns_separates_fake_client_direct_and_front_with_fallback_and_cache() {
    use hickory_proto::{op::Message, rr::RecordType};
    use serde_json::json;
    use std::sync::atomic::Ordering;
    let (primary, main_calls, a) = upstream([240, 0, 0, 3]).await;
    let (backup, backup_calls, b) = upstream([203, 0, 113, 7]).await;
    let (policy_server, policy_calls, c) = upstream([192, 0, 2, 2]).await;
    let (front, front_calls, d) = upstream([192, 0, 2, 3]).await;
    let dir = Dir::new();
    let doc = json!({"ipv6":false,"dns":{
        "enable":true,"enhanced-mode":"fake-ip","fake-ip-filter":["*.test","time.*.example","+.devices.example"],
        "nameserver":[primary],"default-nameserver":[front],"proxy-server-nameserver":[front],
        "direct-nameserver":[primary],"direct-nameserver-follow-policy":true,"nameserver-policy":{"special.test":[policy_server]},
        "fallback":[backup],"fallback-filter":{"ipcidr":["240.0.0.0/4"]},"cache-algorithm":"arc","use-system-hosts":false
    }});
    let assets = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    let policy = Policy::parse(&doc, &assets).unwrap().unwrap();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let client = "192.0.2.250".parse().unwrap();
    let query = |name: &str, kind| {
        let bytes = question(name, kind);
        let map = map.clone();
        let policy = policy.clone();
        async move {
            Message::from_vec(
                &wire::managed_answer(&map, &bytes, false, Some(&policy), Some(client))
                    .await
                    .unwrap(),
            )
            .unwrap()
        }
    };
    assert!(is_fake(
        super::upstream::addresses(&query("first.example", 1).await)[0]
    ));
    assert!(query("first.example", 28).await.answers().is_empty());
    assert_eq!(main_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        super::upstream::addresses(&query("Special.Test", 1).await)[0].to_string(),
        "192.0.2.2"
    );
    assert_eq!(policy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backup_calls.load(Ordering::SeqCst), 0);
    let ip = super::upstream::addresses(&query("time.x.example", 1).await)[0];
    assert_eq!(ip.to_string(), "203.0.113.7");
    query("time.x.example", 1).await;
    assert_eq!(
        (
            main_calls.load(Ordering::SeqCst),
            backup_calls.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert_eq!(
        policy.real_target(client, dns_target(ip)).unwrap().domain(),
        Some("time.x.example")
    );
    assert_eq!(
        policy
            .real_target("192.0.2.251".parse().unwrap(), dns_target(ip))
            .unwrap()
            .ip(),
        Some(ip)
    );
    query("devices.example", 1).await;
    assert!(policy.real_target(client, dns_target(ip)).is_err());
    let t: Target = "special.test:443".parse().unwrap();
    assert_eq!(
        scope(
            Some(policy.clone()),
            crate::config::front_addresses("special.test:443")
        )
        .await
        .unwrap()[0]
            .to_string(),
        "192.0.2.3:443"
    );
    assert_eq!(front_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        policy.resolve(Purpose::Direct, &t).await.unwrap()[0].to_string(),
        "192.0.2.2:443"
    );
    assert_eq!(
        super::upstream::addresses(
            &policy
                .lookup(Purpose::Direct, "ordinary.test", RecordType::A)
                .await
                .unwrap()
        )[0]
        .to_string(),
        "240.0.0.3"
    );
    for task in [a, b, c, d] {
        task.abort();
    }
}

#[tokio::test]
async fn subscription_hosts_follow_aliases_and_front_uses_the_declared_local_dns_policy() {
    use super::upstream::addresses;
    use hickory_proto::rr::RecordType;
    use std::sync::atomic::Ordering;
    let (primary, requests, server) = upstream([192, 0, 2, 7]).await;
    let dir = Dir::new();
    let mut doc = serde_json::json!({"dns":{"enable":true,"listen":"127.0.0.1:7874",
        "fake-ip-range":"198.18.0.0/15","nameserver":[primary],
        "proxy-server-nameserver":["udp://127.0.0.1:7874"],"use-system-hosts":false},
        "hosts":{"alias.example":"Mid.Example.","mid.example":"upstream.example"}});
    let resources = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    let p = Policy::parse(&doc, &resources).unwrap().unwrap();
    assert!(p.real_answer("alias.example"));
    let cname = p
        .lookup(Purpose::Client, "alias.example", RecordType::CNAME)
        .await
        .unwrap();
    assert_eq!(cname.answers().len(), 2);
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    let reply = p
        .lookup(Purpose::Front, "alias.example", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.query().unwrap().name().to_ascii(), "alias.example.");
    assert_eq!(reply.answers().len(), 3);
    assert_eq!(addresses(&reply), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    doc["hosts"]["mid.example"] = "alias.example".into();
    assert!(Policy::parse(&doc, &resources).is_err());
    doc["hosts"] = serde_json::json!({});
    doc["dns"]["nameserver"] = serde_json::json!(["127.0.0.1:7874"]);
    assert!(Policy::parse(&doc, &resources).is_err());
    doc["dns"]["nameserver"] = serde_json::json!(["https://doh.example/dns-query"]);
    assert!(Policy::parse(&doc, &resources).is_err());
    server.abort();
}

#[tokio::test]
async fn numeric_dot_checks_ip_certificate_and_exchanges_length_framed_dns() {
    use super::upstream::{Server, exchange};
    use hickory_proto::{op::MessageType, rr::RecordType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(cert.cert.der());
    let pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n");
    let trusted = Arc::new(crate::tls::client_config(Some(&pem)).unwrap());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    let task = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (client, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(client).await.is_err());
        let (client, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(client).await.unwrap();
        let len = stream.read_u16().await.unwrap();
        let mut bytes = vec![0; usize::from(len)];
        stream.read_exact(&mut bytes).await.unwrap();
        let mut msg = hickory_proto::op::Message::from_vec(&bytes).unwrap();
        let name = msg.query().unwrap().name().clone();
        msg.set_message_type(MessageType::Response).add_answer(
            hickory_proto::rr::Record::from_rdata(
                name,
                60,
                hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 8].into())),
            ),
        );
        let wire = msg.to_vec().unwrap();
        stream.write_u16(wire.len() as u16).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let q = super::upstream::question("fixture.example", RecordType::A).unwrap();
    let target = Server::parse(&format!("tls://{addr}")).unwrap();
    assert!(exchange(&[target], None, q.clone(), false).await.is_err());
    let verified = Server::tls(addr, trusted.into());
    let reply = exchange(&[verified], None, q, false).await.unwrap();
    assert_eq!(
        super::upstream::addresses(&reply),
        ["192.0.2.8".parse::<IpAddr>().unwrap()]
    );
    task.await.unwrap();
}

#[tokio::test]
async fn r1224_cached_addresses_never_reach_a_new_native_destination() {
    let dir = Dir::new();
    let old: IpAddr = "198.18.0.1".parse().unwrap();
    let native: IpAddr = "198.19.0.1".parse().unwrap();
    let map = FakeIp::open_for_migration(&dir.ledger(), true).unwrap();
    assert_eq!(map.address("new.test".into(), false).await.unwrap(), native);
    assert!(restore(Some(&map), dns_target(old)).is_err());
    assert_eq!(
        restore(Some(&map), dns_target(native)).unwrap().domain(),
        Some("new.test")
    );
    drop(map);
    let reopened = FakeIp::open_for_migration(&dir.ledger(), true).unwrap();
    assert!(restore(Some(&reopened), dns_target(native)).is_err());
    assert_ne!(
        reopened.address("later.test".into(), false).await.unwrap(),
        native
    );
    assert_eq!(
        reopened.address("new.test".into(), false).await.unwrap(),
        native
    );
}

#[tokio::test]
async fn persisted_slots_cannot_be_reassigned_after_restart_and_are_scoped_to_the_name() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let a = map.address("one.test".into(), false).await.unwrap();
    let a6 = map.address("one.test".into(), true).await.unwrap();
    for addr in [a, a6] {
        assert_eq!(
            restore(Some(&map), dns_target(addr)).unwrap().to_string(),
            "one.test:443"
        );
        assert!(restore(None, dns_target(addr)).is_err());
    }
    assert!(FakeIp::open(&dir.ledger()).is_err());
    drop(map);
    let old_bytes = fs::read(dir.ledger()).unwrap();
    assert!(!old_bytes.windows(8).any(|w| w == b"one.test"));
    let reopened = FakeIp::open(&dir.ledger()).unwrap();
    assert!(restore(Some(&reopened), dns_target(a)).is_err());
    let other = reopened.address("two.test".into(), false).await.unwrap();
    assert_ne!(a, other);
    assert!(restore(Some(&reopened), dns_target(a6)).is_err());
    assert_eq!(reopened.address("one.test".into(), false).await.unwrap(), a);
    assert_eq!(
        restore(Some(&reopened), dns_target(a6))
            .unwrap()
            .to_string(),
        "one.test:443"
    );
    for unknown in [
        "198.18.0.0",
        "198.19.255.255",
        "fdfe:dcba:9876::ffff:ffff",
        "::ffff:198.19.255.1",
    ] {
        assert!(restore(Some(&reopened), dns_target(unknown.parse().unwrap())).is_err());
    }
    let literal = dns_target("2001:db8::1".parse().unwrap());
    assert_eq!(restore(None, literal.clone()).unwrap(), literal);
    drop(reopened);
    fs::remove_file(dir.ledger()).unwrap();
    assert!(FakeIp::open(&dir.ledger()).is_err()); // namespace marker survived
}

#[tokio::test]
async fn damaged_state_rejected_and_concurrent_a_aaaa_allocate_one_slot() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let (a, aaaa) = tokio::join!(
        map.address("race.test".into(), false),
        map.address("race.test".into(), true)
    );
    for addr in [a.unwrap(), aaaa.unwrap()] {
        assert_eq!(
            restore(Some(&map), dns_target(addr)).unwrap().to_string(),
            "race.test:443"
        );
    }
    drop(map);
    let mut record = fs::read(dir.ledger()).unwrap();
    assert_eq!(record.len(), 24 + 40);
    *record.last_mut().unwrap() ^= 1;
    fs::write(dir.ledger(), &record).unwrap();
    assert!(FakeIp::open(&dir.ledger()).is_err());
    record.pop();
    fs::write(dir.ledger(), &record).unwrap();
    assert!(FakeIp::open(&dir.ledger()).is_err());
    // A complete trailing-record loss leaves a syntactically valid file.
    // The second, durable high-water mark prevents reissuing the lost slot.
    fs::write(dir.ledger(), &record[..24]).unwrap();
    assert!(FakeIp::open(&dir.ledger()).is_err());
}

#[tokio::test]
async fn replies_preserve_case_handle_edns_and_withhold_https_address_hints() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let mut request = question("FirsT.ExAmpLe", 1);
    request[11] = 1;
    let end = request.len();
    // OPT with DNSSEC desired and a padding option. Synthesized answers cannot assert AD.
    request.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 5, 0, 12, 0, 1, 0]);
    let answer = wire::answer(&map, &request).await.unwrap();
    assert_eq!(&answer[12..end], &request[12..end]);
    assert_eq!(answer[7], 1);
    assert_eq!(answer[3] & 0x20, 0);
    assert_eq!(answer[11], 1);
    assert_eq!(&answer[end + 12..end + 16], &[198, 18, 0, 1]);
    let lower = wire::answer(&map, &question("first.example", 28))
        .await
        .unwrap();
    let ip = IpAddr::from(<[u8; 16]>::try_from(&lower[lower.len() - 16..]).unwrap());
    assert_eq!(
        restore(Some(&map), dns_target(ip)).unwrap().to_string(),
        "first.example:443"
    );
    for kind in [64, 65] {
        let packet = question("first.example", kind);
        let answer = wire::answer(&map, &packet).await.unwrap();
        assert_eq!(answer.len(), packet.len());
        assert_eq!(answer[3] & 15, 0);
        assert_eq!(answer[7], 0);
    }
    request[end + 6] = 1;
    let badvers = wire::answer(&map, &request).await.unwrap();
    assert_eq!(badvers[7], 0);
    assert_eq!(badvers[end + 5], 1);
    let end = request.len();
    request[end - 3] = 20; // invalidate the nested option length
    assert_eq!(wire::answer(&map, &request).await.unwrap()[3] & 15, 1);
    for kind in [15, 16, 255, 252] {
        assert_eq!(
            wire::answer(&map, &question("first.example", kind))
                .await
                .unwrap()[3]
                & 15,
            5
        );
    }
    let mut short = question("x.test", 1);
    short[12] = 0xc0;
    assert_eq!(wire::answer(&map, &short).await.unwrap()[3] & 15, 1);
    short[2] |= 128;
    assert!(wire::answer(&map, &short).await.is_none());
}

#[tokio::test]
async fn socket_serves_udp_and_multiple_length_prefixed_tcp_queries() {
    let dir = Dir::new();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let listener = Listener::bind(ip.parse().unwrap()).await.unwrap();
        let addr = listener.tcp.local_addr().unwrap();
        let job = tokio::spawn(listener.serve(map.clone()));
        let client = UdpSocket::bind(ip).await.unwrap();
        client
            .send_to(&question("brOWser.test", 1), addr)
            .await
            .unwrap();
        let mut buf = [0; 512];
        let (len, peer) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, addr);
        assert_eq!(&buf[len - 4..len], &[198, 18, 0, 1]);
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        for kind in [65, 28] {
            let request = question("browser.test", kind);
            tcp.write_u16(request.len() as u16).await.unwrap();
            tcp.write_all(&request).await.unwrap();
            let size = tcp.read_u16().await.unwrap() as usize;
            tcp.read_exact(&mut buf[..size]).await.unwrap();
            assert_eq!(buf[3] & 15, 0);
            assert_eq!(buf[7], u8::from(kind == 28));
        }
        job.abort();
        let _ = job.await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn protected_socket_mark_is_inherited_by_accepted_tcp_clients() {
    use socket2::SockRef;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = match Listener::bind_protected(address.parse().unwrap(), None).await {
            Ok(sock) => sock,
            // An ordinary developer account cannot set SO_MARK. The isolated guest runs as root.
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return,
            Err(e) => panic!("protected DNS socket: {e}"),
        };
        let addr = listener.tcp.local_addr().unwrap();
        assert_eq!(SockRef::from(&listener.tcp).mark().unwrap(), 0x0200_0000);
        assert_eq!(SockRef::from(&*listener.udp).mark().unwrap(), 0x0200_0000);
        let (peer, client) = tokio::join!(listener.tcp.accept(), TcpStream::connect(addr));
        let (peer, _) = peer.unwrap();
        let _client = client.unwrap();
        assert_eq!(SockRef::from(&peer).mark().unwrap(), 0x0200_0000);
    }
}

#[tokio::test]
async fn shared_cdn_ip_allows_matching_routes_and_rejects_conflicting_routes() {
    use crate::{
        profile::{ProcessOrigin, Profile},
        runtime::{Mode, Snapshot},
    };
    use hickory_proto::op::Message;
    use serde_json::json;
    use std::collections::BTreeMap;

    let (server, _, task) = upstream([203, 0, 113, 10]).await;
    let dir = Dir::new();
    let client: IpAddr = "192.0.2.41".parse().unwrap();
    let doc = json!({
        "dns": {
            "enable": true,
            "enhanced-mode": "fake-ip",
            "fake-ip-filter": ["cdn-a.test", "cdn-b.test", "cdn-c.test"],
            "nameserver": [server],
            "use-system-hosts": false
        },
        "proxies": [{"name": "P1", "type": "trojan", "server": "203.0.113.50", "port": 443, "password": "fixture"}],
        "rules": [
            "DOMAIN,cdn-a.test,DIRECT",
            "DOMAIN,cdn-b.test,DIRECT",
            "DOMAIN,cdn-c.test,REJECT",
            "MATCH,DIRECT"
        ]
    });
    let path = dir.0.join("profile.json");
    fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    let inputs = Profile::read_inputs("profile.json", &dir.0, false, &BTreeMap::new())
        .await
        .unwrap();
    let (_, profile) = Profile::compile(inputs, &BTreeMap::new(), "profile.json", &dir.0, None)
        .await
        .unwrap();
    fs::remove_file(path).unwrap();
    let snapshot = Snapshot::Managed {
        id: "local".into(),
        generation: 1,
        mode: Mode::Rule,
        profile,
        override_route: None,
        global_mode_issue: None,
    };
    let policy = snapshot.dns().unwrap();
    let map = FakeIp::open(&dir.ledger()).unwrap();
    let query = |domain: &str| {
        let ask = question(domain, 1);
        let map = map.clone();
        let policy = policy.clone();
        async move {
            let bytes = wire::managed_answer(&map, &ask, false, Some(&policy), Some(client))
                .await
                .unwrap();
            super::upstream::addresses(&Message::from_vec(&bytes).unwrap())[0]
        }
    };
    let ip = query("cdn-a.test").await;
    assert_eq!(query("cdn-b.test").await, ip);
    let raw = Target::new(&ip.to_string(), 443).unwrap();
    let restored = restore(Some(&map), raw.clone()).unwrap();
    assert!(real_target(Some(&policy), client, restored.clone()).is_err());
    let RealLookup::Ambiguous(candidates) =
        real_candidates(Some(&policy), client, restored.clone()).unwrap()
    else {
        panic!("expected shared real DNS candidates");
    };
    assert_eq!(candidates.len(), 2);
    let (route, policy_name, _, _) = snapshot
        .decide_or_resolve_shared(&candidates, restored.ip(), ProcessOrigin::Unattributed)
        .expect("agreeing CDN routes should succeed");
    assert_eq!(policy_name, "DIRECT");
    assert!(matches!(route, crate::profile::Route::Direct));

    assert_eq!(query("cdn-c.test").await, ip);
    let RealLookup::Ambiguous(conflicting) =
        real_candidates(Some(&policy), client, restored.clone()).unwrap()
    else {
        panic!("expected conflicting shared candidates");
    };
    assert_eq!(conflicting.len(), 3);
    assert!(
        snapshot
            .decide_or_resolve_shared(&conflicting, restored.ip(), ProcessOrigin::Unattributed)
            .is_none()
    );
    task.abort();
}

#[tokio::test]
async fn nodata_primary_survives_fallback_failure_and_silent_ipv6_caps_tail_wait() {
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{RData, Record, RecordType, rdata::A},
    };
    use serde_json::json;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let primary_endpoint = socket.local_addr().unwrap().to_string();
    let primary_task = tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
            let mut reply = Message::from_vec(&packet[..n]).unwrap();
            let query = reply.query().unwrap();
            let name = query.name().clone();
            let qtype = query.query_type();
            reply
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError);
            match (name.to_ascii().as_str(), qtype) {
                (_, RecordType::A) => {
                    reply.add_answer(Record::from_rdata(
                        name,
                        60,
                        RData::A(A([203, 0, 113, 7].into())),
                    ));
                }
                ("silent-v6.test.", RecordType::AAAA) => continue,
                ("v4only.test.", RecordType::AAAA) => {}
                ("nx-v6.test.", RecordType::AAAA) => {
                    reply.set_response_code(ResponseCode::NXDomain);
                }
                ("servfail-v6.test.", RecordType::AAAA) => {
                    reply.set_response_code(ResponseCode::ServFail);
                }
                _ => continue,
            }
            socket.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback_endpoint = fallback.local_addr().unwrap().to_string();
    let dir = Dir::new();
    let doc = json!({
        "ipv6": true,
        "dns": {
            "enable": true,
            "ipv6": true,
            "nameserver": [primary_endpoint],
            "fallback": [fallback_endpoint],
            "fallback-lazy-query": true,
            "use-system-hosts": false
        }
    });
    let resources = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    let policy = Policy::parse(&doc, &resources).unwrap().unwrap();

    let nodata = super::policy::with_dial_budget(
        Duration::from_millis(500),
        policy.lookup(Purpose::Client, "v4only.test", RecordType::AAAA),
    )
    .await
    .expect("NoError empty primary should survive silent fallback timeout");
    assert_eq!(nodata.response_code(), ResponseCode::NoError);
    assert!(super::upstream::addresses(&nodata).is_empty());

    let ips = timeout(
        Duration::from_millis(2000),
        super::policy::with_dial_budget(
            Duration::from_secs(6),
            policy.route_addresses("silent-v6.test"),
        ),
    )
    .await
    .expect("silent IPv6 should not consume the 3s query deadline")
    .expect("IPv4 answer should succeed");
    assert_eq!(ips, ["203.0.113.7".parse::<IpAddr>().unwrap()]);

    for domain in ["nx-v6.test", "servfail-v6.test"] {
        timeout(
            Duration::from_millis(2000),
            super::policy::with_dial_budget(Duration::from_secs(6), policy.route_addresses(domain)),
        )
        .await
        .expect("tail budget should fire well before 3s")
        .expect_err("definitive primary negative/servfail on AAAA must survive silent fallback");
    }

    primary_task.abort();
}
