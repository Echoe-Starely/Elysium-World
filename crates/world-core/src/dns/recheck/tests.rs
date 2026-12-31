use super::*;
use hickory_proto::{
    op::MessageType,
    rr::{
        Name, Record,
        rdata::{A, AAAA, CNAME},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn reply(q: &Message, answers: Vec<Record>) -> Message {
    let mut m = q.clone();
    m.set_message_type(MessageType::Response)
        .add_answers(answers);
    m
}

fn alias(owner: &str, target: &str, ttl: u32) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).unwrap(),
        ttl,
        RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
    )
}

fn addr(owner: &str, ip: [u8; 4]) -> Record {
    Record::from_rdata(Name::from_ascii(owner).unwrap(), 45, RData::A(A(ip.into())))
}

#[test]
fn exact_terminal_address_and_shortest_ttl_only() {
    let q = question("a.test", RecordType::A).unwrap();
    for ttl in [0, 2, 3600] {
        let wire = reply(
            &q,
            vec![
                addr("b.test.", [8, 8, 4, 4]),
                alias("a.test.", "b.test.", ttl),
            ],
        )
        .to_vec()
        .unwrap();
        assert_eq!(
            proof(&q, &wire, [8, 8, 4, 4].into()).unwrap(),
            Some(Duration::from_secs(ttl.min(45).into()))
        );
        assert_eq!(proof(&q, &wire, [8, 8, 4, 5].into()).unwrap(), None);
    }
    let q = question("a.test", RecordType::AAAA).unwrap();
    let ip = "2001:4860:4860::8888".parse().unwrap();
    let rr = Record::from_rdata(q.query().unwrap().name().clone(), 4, RData::AAAA(AAAA(ip)));
    assert_eq!(
        proof(&q, &reply(&q, vec![rr]).to_vec().unwrap(), IpAddr::V6(ip)).unwrap(),
        Some(Duration::from_secs(4))
    );
}

#[test]
fn never_accept_forged_or_mixed_answers() {
    let q = question("a.test", RecordType::A).unwrap();
    let ip = [8, 8, 4, 4];
    let good = addr("a.test.", ip);
    let mut wrong_id = reply(&q, vec![good.clone()]);
    wrong_id.set_id(q.id().wrapping_add(1));
    let mut truncated = reply(&q, vec![good.clone()]);
    truncated.set_truncated(true);
    let mut wrong_question = question("b.test", RecordType::A).unwrap();
    wrong_question.set_id(q.id());
    let mut wrong_class = good.clone();
    wrong_class.set_dns_class(DNSClass::CH);
    for m in [
        wrong_id,
        truncated,
        reply(&wrong_question, vec![addr("b.test.", ip)]),
        reply(&q, vec![wrong_class]),
        reply(&q, vec![addr("b.test.", ip)]),
        reply(&q, vec![good.clone(), addr("a.test.", [10, 0, 0, 8])]),
        reply(&q, vec![good, alias("a.test.", "b.test.", 3)]),
        reply(
            &q,
            vec![
                alias("a.test.", "b.test.", 3),
                alias("a.test.", "c.test.", 3),
                addr("b.test.", ip),
            ],
        ),
        reply(
            &q,
            vec![
                alias("a.test.", "b.test.", 3),
                alias("b.test.", "a.test.", 3),
            ],
        ),
    ] {
        assert!(proof(&q, &m.to_vec().unwrap(), ip.into()).is_err());
    }
    let mut nx = reply(&q, vec![]);
    nx.set_response_code(ResponseCode::NXDomain);
    assert_eq!(proof(&q, &nx.to_vec().unwrap(), ip.into()).unwrap(), None);
}

async fn exchange(response: &[u8]) -> io::Result<Vec<u8>> {
    let q = question("a.test", RecordType::A).unwrap();
    let (client, mut server) = tokio::io::duplex(131072);
    let serve = async {
        let mut buf = Vec::new();
        let wire = q.to_vec().unwrap();
        while !buf.ends_with(&wire) {
            assert_ne!(server.read_buf(&mut buf).await.unwrap(), 0);
        }
        let head = std::str::from_utf8(&buf[..buf.len() - wire.len()])
            .unwrap()
            .to_ascii_lowercase();
        assert!(head.starts_with("post /dns-query http/1.1\r\n"));
        assert!(head.contains("\r\nhost: dns.google\r\n"));
        assert!(head.contains("\r\ncontent-type: application/dns-message\r\n"));
        server.write_all(response).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let (answer, ()) = tokio::join!(post(client, &q), serve);
    answer
}

#[tokio::test]
async fn bounded_post_does_not_follow_redirects() {
    let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n";
    assert_eq!(
        exchange(format!("{ok}Content-Length: 3\r\n\r\nabc").as_bytes())
            .await
            .unwrap(),
        b"abc"
    );
    for raw in [
        "HTTP/1.1 302 Found\r\nLocation: https://other.test/\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n".to_owned(),
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_owned(),
        format!("{ok}Content-Type: application/dns-message\r\n\r\n"),
        format!("{ok}Content-Length: 65536\r\n\r\n"),
        format!("{ok}Transfer-Encoding: chunked\r\n\r\n10000\r\n{}\r\n0\r\n\r\n","a".repeat(65536)),
        format!("{ok}X-Fill: {}\r\n\r\n","a".repeat(18000)),
        format!("{ok}{}\r\n","X-A: a\r\n".repeat(64)),
    ] {
        assert!(exchange(raw.as_bytes()).await.is_err());
    }
}

#[tokio::test]
async fn direct_route_is_never_used() {
    let resolver = Target::new(HOST, 443).unwrap();
    assert_eq!(
        google(&Route::Direct, &resolver, "a.test", [8, 8, 4, 4].into())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
