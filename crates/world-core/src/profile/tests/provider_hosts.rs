use super::*;
use crate::dns::{Purpose, provider_hosts::Binding};

fn graph(parent_hosts: Value, child_hosts: Value) -> io::Result<Graph> {
    let parent = json!({
        "hosts":parent_hosts,"dns":{"nameserver":["127.0.0.1"],"use-system-hosts":false},
        "proxy-providers":{"One":{"type":"http","url":"https://one.invalid"},
                          "Two":{"type":"http","url":"https://two.invalid"}},
        "proxies":[{"name":"Exit","type":"socks5","server":"landing.invalid","port":1080,"dialer-proxy":"Front"}],
        "proxy-groups":[{"name":"Front","type":"select","use":["One","Two"]}],"rules":["MATCH,Front"]
    });
    let node = |name| {
        json!({"name":name,"type":"trojan","server":"front.invalid","port":2443,
        "password":"fixture","sni":"identity.invalid","skip-cert-verify":true})
    };
    let data = BTreeMap::from([
        (
            "One".to_owned(),
            json!({"proxies":[node("First")],"hosts":child_hosts}).to_string(),
        ),
        (
            "Two".to_owned(),
            json!({"proxies":[node("Second")],"hosts":{"front.invalid":"1.1.1.1"}}).to_string(),
        ),
    ]);
    let catalog = Catalog::parse_for_routing(&serde_json::to_vec(&parent)?, &data)
        .map_err(io::Error::other)?;
    Graph::compile(catalog)
}

#[tokio::test]
async fn provider_hosts_bind_only_the_owning_front_and_preserve_port_tls_name_and_parent_hosts() {
    let child = json!({"FRONT.INVALID.":"Mapped.INVALID.","mapped.invalid":["8.8.4.4","8.8.8.8"],
        "landing.invalid":"127.0.0.1","site.invalid":"127.0.0.1"});
    let g = graph(
        json!({"landing.invalid":"9.9.9.9","site.invalid":"1.0.0.1"}),
        child.clone(),
    )
    .unwrap();
    let node = |name| match &g.nodes[name] {
        nodes::Node::Front(n) => n,
        _ => panic!(),
    };
    assert_eq!(
        node("First").binding,
        Some(Binding::Addresses(vec![
            "8.8.4.4".parse().unwrap(),
            "8.8.8.8".parse().unwrap()
        ]))
    );
    assert_eq!(
        node("Second").binding,
        Some(Binding::Addresses(vec!["1.1.1.1".parse().unwrap()]))
    );
    assert!(g.public_nodes["First"]["desktopFront"]["address"].is_null());
    assert_eq!(
        g.public_nodes["Second"]["desktopFront"]["address"],
        "1.1.1.1"
    );
    assert_eq!(
        g.public_nodes["First"]["desktopFront"]["server"],
        "front.invalid"
    );
    let peers = crate::dns::scope(g.dns.clone(), async {
        let mut front = nodes::Node::parse(
            &json!({"type":"trojan","server":"front.invalid","port":2443,
            "sni":"identity.invalid","password":"fixture"}),
        )
        .unwrap();
        let nodes::Node::Front(ref mut spec) = front else {
            panic!()
        };
        spec.binding = node("First").binding.clone();
        let transport = spec.transport().unwrap();
        let Front::Trojan(transport) = transport.as_ref() else {
            panic!()
        };
        assert_eq!(transport.tls_name_for_test(), "identity.invalid");
        transport.peer.resolve().await.unwrap()
    })
    .await;
    assert_eq!(
        peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["8.8.4.4:2443", "8.8.8.8:2443"]
    );
    let policy = g.dns.as_ref().unwrap();
    assert!(!policy.has_exact_host("front.invalid"));
    assert_eq!(
        policy
            .resolve(Purpose::Direct, &"site.invalid:443".parse().unwrap())
            .await
            .unwrap()[0]
            .to_string(),
        "1.0.0.1:443"
    );
    let nodes::Node::Landing { landing, .. } = &g.nodes["Exit"] else {
        panic!()
    };
    assert_eq!(landing.address.to_string(), "landing.invalid:1080");
    let parent = graph(json!({"front.invalid":"9.9.9.9"}), child.clone()).unwrap();
    assert!(matches!(&parent.nodes["First"],nodes::Node::Front(n) if n.binding.is_none()));
    for name in ["First", "Second"] {
        assert_eq!(
            parent.public_nodes[name]["desktopFront"]["address"],
            "9.9.9.9"
        );
    }
    let middle = graph(json!({"mapped.invalid":"9.9.9.9"}), child).unwrap();
    assert_eq!(
        middle.public_nodes["First"]["desktopFront"]["address"],
        "9.9.9.9"
    );
}

#[test]
fn reachable_invalid_hosts_are_refused_and_unrelated_hosts_never_change_routing() {
    for value in [
        json!("127.0.0.1"),
        json!("::ffff:127.0.0.1"),
        json!("198.18.0.7"),
        json!("fd00::1"),
        json!("front.invalid"),
        json!("localhost"),
        json!(["8.8.8.8", "10.0.0.7"]),
        json!([]),
    ] {
        assert!(graph(json!({}), json!({"front.invalid":value})).is_err());
    }
    let a = graph(
        json!({}),
        json!({"front.invalid":"origin.example","extra.example":"127.0.0.1"}),
    )
    .unwrap();
    let b = graph(
        json!({}),
        json!({"front.invalid":"ORIGIN.EXAMPLE.","extra.example":"127.0.0.8"}),
    )
    .unwrap();
    let c = graph(json!({}), json!({"front.invalid":"replacement.example"})).unwrap();
    assert_eq!(a.fingerprint, b.fingerprint);
    assert_ne!(a.fingerprint, c.fingerprint);
    assert_eq!(
        a.public_nodes["First"]["desktopFront"]["alias"],
        "origin.example"
    );
    assert!(a.public_nodes["First"]["desktopFront"]["address"].is_null());
    assert!(
        graph(
            json!({}),
            json!({"front.invalid":"intermediate.example","intermediate.example":"FRONT.INVALID."})
        )
        .is_err()
    );
}
