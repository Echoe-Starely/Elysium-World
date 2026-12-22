use super::invalid;
use ipnet::IpNet;
use std::{collections::HashSet, io, net::IpAddr};

#[derive(Default)]
pub(super) struct TextSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    ips: Vec<(u128, u128)>,
    pub(super) needs_dns: bool,
}
fn ip_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().into(),
        IpAddr::V6(ip) => ip.into(),
    }
}
impl TextSet {
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut set = Self::default();
        let input =
            std::str::from_utf8(bytes).map_err(|_| invalid("invalid classical rule encoding"))?;
        for (i, line) in input.trim_start_matches('\u{feff}').lines().enumerate() {
            if i >= 500_000 || line.len() > 2048 {
                return Err(invalid("classical rule limit exceeded"));
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
                continue;
            }
            let mut parts = line.split(',').map(str::trim);
            let kind = parts.next().unwrap();
            let value = parts
                .next()
                .ok_or_else(|| invalid("missing classical rule value"))?;
            let option = parts.next();
            if parts.next().is_some() {
                return Err(invalid("invalid classical rule arguments"));
            }
            match kind {
                "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" if option.is_none() => {
                    let value = value.trim_end_matches('.').to_ascii_lowercase();
                    if value.is_empty()
                        || value.len() > 253
                        || value.bytes().any(|c| !c.is_ascii_graphic())
                    {
                        return Err(invalid("invalid classical domain"));
                    }
                    if kind != "DOMAIN-KEYWORD"
                        && value.split('.').any(|label| {
                            label.is_empty()
                                || label.len() > 63
                                || !label
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        })
                    {
                        return Err(invalid("invalid classical domain label"));
                    }
                    match kind {
                        "DOMAIN" => {
                            set.exact.insert(value);
                        }
                        "DOMAIN-SUFFIX" => {
                            set.suffix.insert(value);
                        }
                        _ => set.keywords.push(value),
                    }
                }
                "IP-CIDR" | "IP-CIDR6" if matches!(option, None | Some("no-resolve")) => {
                    let net: IpNet = value
                        .parse()
                        .map_err(|_| invalid("invalid classical network"))?;
                    if net.addr().is_ipv6() != (kind == "IP-CIDR6") {
                        return Err(invalid("classical address family mismatch"));
                    }
                    set.ips
                        .push((ip_key(net.network()), ip_key(net.broadcast())));
                    set.needs_dns |= option.is_none();
                }
                _ => return Err(invalid("unsupported classical rule")),
            }
        }
        set.ips.sort_unstable();
        let mut ranges: Vec<(u128, u128)> = Vec::new();
        for (a, b) in set.ips {
            if let Some(last) = ranges.last_mut().filter(|r| a <= r.1.saturating_add(1)) {
                last.1 = last.1.max(b)
            } else {
                ranges.push((a, b))
            }
        }
        set.ips = ranges;
        if set.keywords.len() > 4096 {
            return Err(invalid("classical keyword limit exceeded"));
        }
        Ok(set)
    }
    pub(super) fn has_domains(&self) -> bool {
        !self.exact.is_empty() || !self.suffix.is_empty() || !self.keywords.is_empty()
    }
    pub(super) fn has_ips(&self) -> bool {
        !self.ips.is_empty()
    }
    pub(super) fn matches_domain(&self, name: &str) -> bool {
        if self.exact.contains(name) || self.keywords.iter().any(|k| name.contains(k)) {
            return true;
        }
        let mut part = name;
        loop {
            if self.suffix.contains(part) {
                return true;
            }
            match part.split_once('.') {
                Some((_, next)) => part = next,
                None => return false,
            }
        }
    }
    pub(super) fn matches_ip(&self, ip: IpAddr) -> bool {
        let k = ip_key(ip);
        let i = self.ips.partition_point(|r| r.0 <= k);
        i > 0 && self.ips[i - 1].1 >= k
    }
}
