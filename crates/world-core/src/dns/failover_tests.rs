use super::{Dir, Policy, upstream};
use crate::dns::verification::Failure;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
};
use serde_json::{Value, json};
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, time::Instant};

const ADDRESS: [u8; 4] = [93, 184, 216, 34];

fn policy(dns: Value) -> Arc<Policy> {
    let dir = Dir::new();
    let doc = json!({"ipv6": true, "dns": dns});
    let resources = crate::profile::resources::Resources::load(&doc, &dir.0).unwrap();
    Policy::parse(&doc, &resources).unwrap().unwrap()
}

async fn verify(policy: &Policy, name: &str) -> io::Result<Vec<IpAddr>> {
    policy
        .verify_addresses(
            name,
            ADDRESS.into(),
            Instant::now() + Duration::from_millis(750),
        )
        .await
}

// Respond only to A. A missing AAAA must leave time for a late A containing
// the original IP, without making a fast usable A wait the full budget.
async fn v4_server(delay: u64) -> (String, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut m = Message::from_vec(&buf[..n]).unwrap();
            let q = m.query().unwrap().clone();
            if q.query_type() != RecordType::A {
                continue;
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
            m.set_message_type(MessageType::Response)
                .add_answer(Record::from_rdata(
                    q.name().clone(),
                    30,
                    RData::A(A(ADDRESS.into())),
                ));
            socket.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    (address, task)
}

#[tokio::test]
async fn slow_primary_can_win_over_fast_wrong_fallback_and_ordinary_budget_stays_short() {
    let (main, a) = v4_server(455).await;
    let (other, _, b) = upstream([93, 184, 216, 35]).await;
    let p = policy(json!({"nameserver":[main], "fallback":[other], "ipv6":false}));
    assert_eq!(
        verify(&p, "slow.test").await.unwrap(),
        [IpAddr::from(ADDRESS)]
    );
    let result = crate::dns::policy::with_dial_budget(
        Duration::from_millis(300),
        p.route_addresses("ordinary.test"),
    )
    .await
    .unwrap();
    assert_eq!(result, [IpAddr::from([93, 184, 216, 35])]);
    a.abort();
    b.abort();
}

#[tokio::test]
async fn dual_stack_silent_tail_has_a_bound_and_lazy_primary_keeps_its_original_window() {
    let (main, a) = v4_server(5).await;
    let p = policy(json!({"nameserver":[main], "ipv6":true}));
    let start = Instant::now();
    assert_eq!(
        verify(&p, "tail.test").await.unwrap(),
        [IpAddr::from(ADDRESS)]
    );
    assert!(start.elapsed() < Duration::from_millis(620));
    a.abort();

    let (main, a) = v4_server(350).await;
    let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = policy(
        json!({"nameserver":[main], "fallback":[backup.local_addr().unwrap().to_string()],
        "fallback-lazy-query":true,"ipv6":false}),
    );
    assert_eq!(
        verify(&p, "lazy.test").await.unwrap(),
        [IpAddr::from(ADDRESS)]
    );
    assert_eq!(p.upstream_status()["fallback"][0]["successes"], 0);
    a.abort();
}

#[tokio::test]
async fn unreachable_primary_is_suspended_even_when_fallback_has_an_answer() {
    let main = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (backup, _, task) = upstream(ADDRESS).await;
    let p = policy(
        json!({"nameserver":[main.local_addr().unwrap().to_string()], "fallback":[backup],"ipv6":false}),
    );
    for name in ["first.test", "second.test", "third.test"] {
        assert_eq!(verify(&p, name).await.unwrap(), [IpAddr::from(ADDRESS)]);
    }
    let status = p.upstream_status();
    assert_eq!(status["primary"][0]["timeouts"], 2);
    assert_eq!(status["primary"][0]["skipped"], 1);
    assert_eq!(status["fallback"][0]["successes"], 3);
    assert_eq!(status["primary"][0]["state"], "cooldown");
    task.abort();
}

#[tokio::test]
async fn failure_reason_must_follow_selected_pool_even_if_the_other_pool_is_healthy() {
    let (main, main_calls, task) = upstream(ADDRESS).await;
    let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = policy(
        json!({"nameserver":[main],"fallback":[backup.local_addr().unwrap().to_string()],
        "ipv6":false, "fallback-filter":{"domain":["forced.test"],"ipcidr":["93.184.216.34/32"]}}),
    );
    for (name, reason, selection) in [
        ("forced.test", "query-timeout", "fallback-domain"),
        ("filtered.test", "query-timeout", "fallback-filtered"),
        ("forced.test", "cooldown", "fallback-domain"),
    ] {
        let e = verify(&p, name).await.unwrap_err();
        let detail = serde_json::to_value(Failure::classify(&e)).unwrap();
        assert_eq!(
            detail,
            json!({"family":"ipv4","selection":selection,"reason":reason})
        );
    }
    assert_eq!(main_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let text = p.upstream_status().to_string();
    assert!(!text.contains("127.0.0.1"));
    assert!(!text.contains("forced.test"));
    task.abort();
}

#[tokio::test]
async fn negative_malformed_and_unsafe_answers_do_not_disable_an_upstream() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = policy(json!({"nameserver":[socket.local_addr().unwrap().to_string()], "ipv6":false}));
    let task = tokio::spawn(async move {
        let mut buf = [0; 512];
        for code in [
            ResponseCode::NXDomain,
            ResponseCode::ServFail,
            ResponseCode::Refused,
            ResponseCode::NoError,
            ResponseCode::NoError,
        ] {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut m = Message::from_vec(&buf[..n]).unwrap();
            m.set_message_type(MessageType::Response)
                .set_response_code(code);
            let name = m.query().unwrap().name().clone();
            if name.to_ascii() == "private.test." {
                m.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A([10, 0, 0, 1].into())),
                ));
            }
            socket.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    for (host, reason) in [
        ("nx.test", "nxdomain"),
        ("serv.test", "server-failure"),
        ("refused.test", "server-refused"),
        ("empty.test", "no-address"),
        ("private.test", "unsafe-address"),
    ] {
        let e = verify(&p, host).await.unwrap_err();
        let detail = serde_json::to_value(Failure::classify(&e)).unwrap();
        assert_eq!(detail["reason"], reason);
    }
    task.await.unwrap();
    assert_eq!(p.upstream_status()["primary"][0]["consecutiveFailures"], 0);
}
