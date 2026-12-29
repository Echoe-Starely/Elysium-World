use super::resources::{Resource, Resources};
use std::{io, sync::Arc};

use ipnet::IpNet;
use serde_json::Value;

use super::invalid;
use crate::socks::Target;

pub(super) enum Matcher {
    All,
    Rematch(Vec<String>),
    Domain(String),
    Suffix(String),
    Keyword(String),
    ProcessName,
    Cidr(IpNet, bool),
    Resource(Arc<Resource>, bool),
}
pub(super) struct Rule {
    pub matcher: Matcher,
    pub policy: String,
}
pub(super) enum Match {
    Yes,
    Address,
    No,
    Unknown,
    UnknownProcess,
    NeedsAddress,
}

impl Matcher {
    pub(super) fn may_resolve(&self) -> bool {
        matches!(self, Self::Cidr(_, false))
            || matches!(self, Self::Resource(set, false) if set.needs_dns())
    }

    pub fn test(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: super::ProcessOrigin,
    ) -> Match {
        let matched = match self {
            Self::All => true,
            Self::Rematch(_) => false, // handled by the profile's current rematch context
            Self::ProcessName => {
                return match source {
                    super::ProcessOrigin::LanClient => Match::No,
                    super::ProcessOrigin::Unattributed | super::ProcessOrigin::Transparent(_) => {
                        Match::UnknownProcess
                    }
                };
            }
            Self::Resource(rule, skip_dns) => {
                if target
                    .domain()
                    .is_some_and(|name| rule.matches_domain(name))
                {
                    true
                } else if address.is_some_and(|ip| rule.matches_ip(ip)) {
                    return Match::Address;
                } else if target.domain().is_none() && rule.has_domains() {
                    return Match::Unknown;
                } else if address.is_none() && !skip_dns && rule.needs_dns() {
                    return Match::NeedsAddress;
                } else {
                    false
                }
            }
            Self::Cidr(net, no_resolve) => match address {
                Some(ip) if net.contains(&ip) => return Match::Address,
                Some(_) => false,
                None if *no_resolve => false,
                None => return Match::NeedsAddress,
            },
            domain_matcher => {
                let Some(domain) = target.domain() else {
                    return Match::Unknown;
                };
                let domain = domain.trim_end_matches('.');
                match domain_matcher {
                    Self::Domain(value) => domain.eq_ignore_ascii_case(value),
                    Self::Suffix(value) => {
                        domain.eq_ignore_ascii_case(value)
                            || domain.len() > value.len()
                                && domain.as_bytes()[domain.len() - value.len() - 1] == b'.'
                                && domain.as_bytes()[domain.len() - value.len()..]
                                    .eq_ignore_ascii_case(value.as_bytes())
                    }
                    Self::Keyword(value) => domain
                        .as_bytes()
                        .windows(value.len())
                        .any(|s| s.eq_ignore_ascii_case(value.as_bytes())),
                    _ => unreachable!(),
                }
            }
        };
        if matched { Match::Yes } else { Match::No }
    }
}

pub(super) fn compile(doc: &Value, resources: &Resources) -> io::Result<Vec<Rule>> {
    let Some(raw) = doc.get("rules") else {
        if doc
            .get("proxy-groups")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
        {
            return Ok(vec![Rule {
                matcher: Matcher::All,
                policy: "Proxies".into(),
            }]);
        }
        return Err(invalid("policy groups require explicit routing rules"));
    };
    let list = raw
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= 100_000)
        .ok_or_else(|| invalid("invalid routing rule list"))?;
    let mut rules = Vec::with_capacity(list.len());
    for (i, item) in list.iter().enumerate() {
        let text = item
            .as_str()
            .ok_or_else(|| invalid("invalid routing rule"))?;
        if text.len() > 1024 {
            return Err(invalid("invalid routing rule"));
        }
        let parts: Vec<_> = text.split(',').map(str::trim).collect();
        let (matcher, policy) = match parts.as_slice() {
            ["MATCH", policy] if i + 1 == list.len() => (Matcher::All, *policy),
            ["REMATCH-NAME", labels, policy] if !labels.is_empty() => {
                (Matcher::Rematch(labels.split('/').map(str::to_string).collect()), *policy)
            }
            ["PROCESS-NAME", process, policy]
                if !process.is_empty()
                    && process.len() <= 255
                    && !process.chars().any(char::is_control) =>
            {
                (Matcher::ProcessName, *policy)
            }
            [kind @ ("GEOIP" | "GEOSITE" | "RULE-SET"), name, policy]
            | [
                kind @ ("GEOIP" | "GEOSITE" | "RULE-SET"),
                name,
                policy,
                "no-resolve",
            ] => {
                let resource = resources.get(kind, name)?;
                if parts.len() == 4 && !resource.is_ip() {
                    return Err(invalid("no-resolve requires an IP resource"));
                }
                (Matcher::Resource(resource, parts.len() == 4), *policy)
            }
            [
                kind @ ("DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD"),
                value,
                policy,
            ] => {
                let value = value.trim_end_matches('.');
                if value.is_empty()
                    || value.len() > 253
                    || !value.is_ascii()
                    || value.bytes().any(|b| b <= 32 || b == 127)
                {
                    return Err(invalid("invalid domain rule"));
                }
                if *kind != "DOMAIN-KEYWORD" && Target::new(value, 1)?.domain().is_none() {
                    return Err(invalid("domain rule requires a valid host name"));
                }
                let matcher = match *kind {
                    "DOMAIN" => Matcher::Domain(value.into()),
                    "DOMAIN-SUFFIX" => Matcher::Suffix(value.into()),
                    _ => Matcher::Keyword(value.into()),
                };
                (matcher, *policy)
            }
            [kind @ ("IP-CIDR" | "IP-CIDR6"), network, policy]
            | [
                kind @ ("IP-CIDR" | "IP-CIDR6"),
                network,
                policy,
                "no-resolve",
            ] => {
                let net = network
                    .parse::<IpNet>()
                    .map_err(|_| invalid("invalid IP network rule"))?;
                if (*kind == "IP-CIDR6") != net.addr().is_ipv6() {
                    return Err(invalid("IP address family disagrees with rule"));
                }
                (Matcher::Cidr(net, parts.len() == 4), *policy)
            }
            _ => return Err(invalid("unsupported routing rule or option")),
        };
        if policy.is_empty() {
            return Err(invalid("missing routing policy"));
        }
        rules.push(Rule {
            matcher,
            policy: policy.into(),
        });
    }
    Ok(rules)
}
