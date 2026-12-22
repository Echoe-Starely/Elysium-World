use super::*;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;

fn mrs_frame(behavior: u8, body: &[u8]) -> Vec<u8> {
    let mut raw = b"MRS\x01".to_vec();
    raw.push(behavior);
    raw.extend(1u64.to_be_bytes());
    raw.extend(0u64.to_be_bytes());
    raw.push(1);
    raw.extend(body);
    compress_to_vec(&raw[..], CompressionLevel::Uncompressed)
}
fn domain_pattern(pattern: &[u8]) -> Resource {
    let size = pattern.len();
    assert!(size < 31);
    let mut body = Vec::new();
    let shape = (0..size).fold(1u64 << (2 * size), |v, i| v | 1 << (2 * i + 1));
    for n in [1, 1 << size, 1, shape, size as u64] {
        body.extend(n.to_be_bytes());
    }
    body.extend(pattern.iter().rev());
    let mut budget = 1 << 20;
    mrs::parse(&mrs_frame(0, &body), &json!("domain"), &mut budget).unwrap()
}
#[test]
fn encoded_domain_patterns_keep_label_boundaries() {
    let exact = domain_pattern(b"example.com");
    assert!(exact.matches_domain("EXAMPLE.COM."));
    assert!(!exact.matches_domain("www.example.com"));
    let star = domain_pattern(b"*.example.com");
    assert!(star.matches_domain("www.example.com"));
    assert!(!star.matches_domain("a.b.example.com"));
    assert!(!star.matches_domain("notexample.com"));
    let suffix = domain_pattern(b"+.example.com");
    assert!(suffix.matches_domain("a.b.example.com"));
    assert!(!suffix.matches_domain("fakeexample.com"));
}
#[test]
fn ip_mrs_preserves_ipv4_mapped_prefix_and_rejects_truncation() {
    let mut body = 1u64.to_be_bytes().to_vec();
    for ip in ["192.0.2.0", "192.0.2.255"] {
        body.extend(
            ip.parse::<std::net::Ipv4Addr>()
                .unwrap()
                .to_ipv6_mapped()
                .octets(),
        )
    }
    let mut budget = 1 << 20;
    let frame = mrs_frame(1, &body);
    let set = mrs::parse(&frame, &json!("ipcidr"), &mut budget).unwrap();
    assert!(set.matches_ip("192.0.2.33".parse().unwrap()));
    assert!(!set.matches_ip("192.0.3.1".parse().unwrap()));
    assert!(mrs::parse(&frame[..frame.len() - 1], &json!("ipcidr"), &mut budget).is_err());
}
// Supplied by release QA only; normal tests use the public wire vectors above.
#[test]
fn installed_geo_and_reference_mrs() {
    let Ok(root) = std::env::var("WORLD_RULE_TEST_FILES") else {
        return;
    };
    let root = Path::new(&root);
    let doc = json!({"dns":{"nameserver-policy":{"geosite:cn,private":["192.0.2.1"]},
        "fallback-filter":{"geosite":["gfw"],"geoip":true,"geoip-code":"CN"}},
        "rules":["RULE-SET,reference,DIRECT"],"rule-providers":{"reference":{"type":"file","format":"mrs","behavior":"domain","path":"cn.mrs"}},
        "elysium-geosite-file":"GeoSite.dat","elysium-geoip-file":"GeoIP.dat"});
    let resources = Resources::load(&doc, root).unwrap();
    assert!(
        resources
            .get("GEOSITE", "CN")
            .unwrap()
            .matches_domain("www.baidu.com")
    );
    assert!(
        resources
            .get("GEOSITE", "PRIVATE")
            .unwrap()
            .matches_domain("localhost")
    );
    assert!(
        resources
            .get("GEOSITE", "GFW")
            .unwrap()
            .matches_domain("www.youtube.com")
    );
    let ips = resources.get("GEOIP", "CN").unwrap();
    assert!(ips.matches_ip("114.114.114.114".parse().unwrap()));
    assert!(!ips.matches_ip("8.8.8.8".parse().unwrap()));
    assert!(resources.get("RULE-SET", "reference").is_ok());
}

#[test]
fn classical_text_keeps_exact_suffix_and_mixed_ip_rules() {
    let rules = b"# fixture\nDOMAIN,example.net\nDOMAIN-SUFFIX,example.org\nDOMAIN-KEYWORD,service\nIP-CIDR,192.0.2.0/24,no-resolve\nIP-CIDR6,2001:db8::/32\n";
    let set = Resource::Classical(classical::TextSet::parse(rules).unwrap());
    assert!(set.is_ip() && set.has_domains() && set.needs_dns());
    assert!(set.matches_domain("www.Example.org.") && set.matches_domain("service.test"));
    assert!(!set.matches_domain("www.example.net") && !set.matches_domain("fakeexample.org"));
    assert!(set.matches_ip("192.0.2.31".parse().unwrap()));
    assert!(set.matches_ip("2001:db8::77".parse().unwrap()));
    assert!(!set.matches_ip("2001:db9::77".parse().unwrap()));
    assert!(classical::TextSet::parse(b"DOMAIN-SUFFIX,valid.test\nUNKNOWN,payload").is_err());
    assert!(classical::TextSet::parse(b"DOMAIN,example.net,policy").is_err());
}
