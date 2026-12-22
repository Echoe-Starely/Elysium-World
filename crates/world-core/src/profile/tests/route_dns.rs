use super::*;
use crate::runtime::{Mode, Snapshot};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;

#[tokio::test]
#[ignore = "requires WORLD_WD_BOOT prepared offline with the original WD profile and release GeoIP data"]
async fn original_wd_geoip_then_final_classifies_a_previously_unlisted_name() {
    let boot = std::path::PathBuf::from(std::env::var_os("WORLD_WD_BOOT").unwrap());
    let root = boot.parent().unwrap();
    let cfg: Value = serde_json::from_slice(&std::fs::read(&boot).unwrap()).unwrap();
    let id = cfg["active"].as_str().unwrap();
    let source = cfg["profiles"][id].as_str().unwrap();
    let inputs = Profile::read_inputs(source, root, true, &BTreeMap::new())
        .await
        .unwrap();
    let (_, profile) = Profile::compile(inputs, &BTreeMap::new(), source, root, None)
        .await
        .unwrap();
    assert_eq!(profile.graph.rules.len(), 4282);
    let snapshot = Snapshot::Managed {
        id: id.into(),
        generation: 1,
        profile,
        mode: Mode::Rule,
        override_route: None,
        global_mode_issue: None,
    };
    let target = Target::new("wd-route-isolation-test.invalid", 443).unwrap();
    let origin = ProcessOrigin::LanClient;
    assert!(snapshot.decide_or_resolve(&target, None, origin).is_none());
    let inspect = |ip: &str| {
        snapshot
            .resolved_policy_route(&target, &[ip.parse().unwrap()], origin)
            .unwrap()
            .0
    };
    assert_eq!(inspect("223.5.5.5"), "DIRECT");
    assert_eq!(inspect("1.1.1.1"), "Final");
    assert!(
        snapshot
            .resolved_policy_route(
                &target,
                &["223.5.5.5".parse().unwrap(), "1.1.1.1".parse().unwrap()],
                origin
            )
            .is_none()
    );
}

#[tokio::test]
async fn active_resolver_only_runs_at_a_resolving_rule_and_all_answers_must_agree() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = udp.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let requests = count.clone();
    let fixture = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            requests.fetch_add(1, Ordering::Relaxed);
            let mut msg = Message::from_vec(&buf[..len]).unwrap();
            let query = msg.query().unwrap().clone();
            let name = query.name().to_string();
            msg.set_message_type(MessageType::Response);
            let answer = match (name.as_str(), query.query_type()) {
                ("nxdomain.example.", _) => {
                    msg.set_response_code(ResponseCode::NXDomain);
                    None
                }
                ("mixed.example.", RecordType::AAAA) => Some(RData::AAAA(AAAA(
                    "2001:db8::7".parse::<Ipv6Addr>().unwrap(),
                ))),
                ("failed-family.example.", RecordType::AAAA) => {
                    msg.set_response_code(ResponseCode::ServFail);
                    None
                }
                ("binding.example.", RecordType::A) => Some(RData::A(A([127, 0, 0, 1].into()))),
                ("fake.example.", RecordType::A) => Some(RData::A(A([198, 19, 0, 1].into()))),
                ("outside.example.", RecordType::A) => Some(RData::A(A([198, 51, 100, 19].into()))),
                ("blocked.example.", RecordType::A) => Some(RData::A(A([192, 0, 2, 8].into()))),
                (_, RecordType::A) => Some(RData::A(A([192, 0, 2, 7].into()))),
                _ => None,
            };
            if let Some(data) = answer {
                msg.add_answer(Record::from_rdata(query.name().clone(), 0, data));
            }
            udp.send_to(&msg.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    let mut doc = sample();
    doc["dns"] = json!({"ipv6":true,"nameserver":[endpoint],"use-system-hosts":false});
    doc["rules"] = json!([
        "DOMAIN,known.example,Proxies",
        "IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
        "IP-CIDR,192.0.2.8/32,REJECT",
        "IP-CIDR,192.0.2.0/24,DIRECT",
        "MATCH,Proxies"
    ]);
    let snapshot = Snapshot::Managed {
        id: "test".into(),
        generation: 1,
        profile: compile(&doc, &BTreeMap::new()).unwrap(),
        mode: Mode::Rule,
        override_route: None,
        global_mode_issue: None,
    };
    let origin = ProcessOrigin::LanClient;
    let explicit = Target::new("known.example", 443).unwrap();
    assert_eq!(
        snapshot
            .decide_or_resolve(&explicit, None, origin)
            .unwrap()
            .1,
        "Proxies"
    );
    let literal = Target::new("192.0.2.7", 443).unwrap();
    assert_eq!(
        snapshot
            .decide_or_resolve(&literal, literal.ip(), origin)
            .unwrap()
            .1,
        "REJECT"
    );
    assert_eq!(count.load(Ordering::Relaxed), 0);
    for (name, policy, ip) in [
        ("inside.example", "DIRECT", "192.0.2.7"),
        ("outside.example", "Proxies", "198.51.100.19"),
        ("blocked.example", "REJECT", "192.0.2.8"),
    ] {
        let target = Target::new(name, 443).unwrap();
        assert!(snapshot.decide_or_resolve(&target, None, origin).is_none());
        let resolved = snapshot.resolve_route(&target, origin).await.unwrap();
        assert_eq!(resolved.policy, policy);
        assert_eq!(matches!(resolved.route, Route::Reject), policy == "REJECT");
        assert_eq!(resolved.pinned.ip(), Some(ip.parse::<IpAddr>().unwrap()));
        assert_eq!(
            snapshot
                .resolved_policy_route(&target, &resolved.addresses, origin)
                .unwrap()
                .0,
            policy
        );
    }
    for (name, denied) in [
        ("mixed.example", true),
        ("binding.example", true),
        ("fake.example", true),
        ("nxdomain.example", false),
        ("failed-family.example", false),
    ] {
        let target = Target::new(name, 443).unwrap();
        let error = snapshot.resolve_route(&target, origin).await.err().unwrap();
        assert_eq!(
            error.kind() == std::io::ErrorKind::PermissionDenied,
            denied,
            "{name}"
        );
    }
    doc["rules"] = json!(["IP-CIDR,192.0.2.0/24,REJECT,no-resolve", "MATCH,Proxies"]);
    let no_lookup = compile(&doc, &BTreeMap::new()).unwrap();
    assert_eq!(
        no_lookup
            .decide_or_resolve(&explicit, None, origin)
            .unwrap()
            .0,
        "Proxies"
    );
    assert_eq!(count.load(Ordering::Relaxed), 16);
    fixture.abort();
}
