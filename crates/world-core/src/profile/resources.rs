//! Read local, already materialized rule resources for one configuration snapshot.
mod classical;
mod geo;
mod mrs;
#[cfg(test)]
mod tests;

use super::invalid;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_FILE: usize = 32 << 20;
const MAX_TOTAL: usize = 96 << 20;

pub(crate) enum Resource {
    Domains(mrs::Domains),
    GeoDomains(geo::Domains),
    Classical(classical::TextSet),
    Addresses(Vec<(u128, u128)>, bool),
}

impl Resource {
    pub fn is_ip(&self) -> bool {
        matches!(self, Self::Addresses(..)) || matches!(self, Self::Classical(set) if set.has_ips())
    }
    pub fn has_domains(&self) -> bool {
        match self {
            Self::Addresses(..) => false,
            Self::Classical(s) => s.has_domains(),
            _ => true,
        }
    }
    pub fn needs_dns(&self) -> bool {
        match self {
            Self::Addresses(..) => true,
            Self::Classical(s) => s.needs_dns,
            _ => false,
        }
    }
    pub fn matches_domain(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        match self {
            Self::Classical(set) => set.matches_domain(&name),
            Self::Domains(trie) => trie.matches(&name),
            Self::GeoDomains(set) => set.matches(&name),
            Self::Addresses(..) => false,
        }
    }
    pub fn matches_ip(&self, address: IpAddr) -> bool {
        if let Self::Classical(set) = self {
            return set.matches_ip(address);
        }
        let Self::Addresses(ranges, invert) = self else {
            return false;
        };
        let key = match address {
            IpAddr::V4(v) => u128::from(v.to_ipv6_mapped()),
            IpAddr::V6(v) => u128::from(v),
        };
        let i = ranges.partition_point(|r| r.0 <= key);
        (i > 0 && ranges[i - 1].1 >= key) ^ invert
    }
}
pub(crate) struct Resources {
    entries: BTreeMap<(String, String), Arc<Resource>>,
    digest: [u8; 32],
}
impl Resources {
    pub fn get(&self, kind: &str, key: &str) -> io::Result<Arc<Resource>> {
        self.entries
            .get(&(kind.into(), normalize(kind, key)))
            .cloned()
            .ok_or_else(|| invalid("unknown or unavailable rule resource"))
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.digest
    }
    pub fn load(doc: &Value, base: &Path) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        let mut digest = Sha256::new();
        let mut budget = MAX_TOTAL;
        let mut names = BTreeMap::<String, BTreeSet<String>>::new();
        for line in doc["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let mut parts = line.split(',').map(str::trim);
            if let (Some(kind @ ("GEOSITE" | "GEOIP" | "RULE-SET")), Some(name)) =
                (parts.next(), parts.next())
            {
                names
                    .entry(kind.into())
                    .or_default()
                    .insert(normalize(kind, name));
            }
        }
        let dns = &doc["dns"];
        if let Some(policy) = dns["nameserver-policy"].as_object() {
            for key in policy.keys() {
                if let Some((prefix, list)) = key.split_once(':') {
                    let kind = if prefix.eq_ignore_ascii_case("geosite") {
                        "GEOSITE"
                    } else if prefix.eq_ignore_ascii_case("rule-set") {
                        "RULE-SET"
                    } else {
                        continue;
                    };
                    for name in list.split(',').map(str::trim) {
                        names
                            .entry(kind.into())
                            .or_default()
                            .insert(normalize(kind, name));
                    }
                }
            }
        }
        let filter = &dns["fallback-filter"];
        for name in filter["geosite"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            names
                .entry("GEOSITE".into())
                .or_default()
                .insert(normalize("GEOSITE", name));
        }
        if filter["geoip"] == true {
            let code = filter["geoip-code"].as_str().unwrap_or("CN");
            names
                .entry("GEOIP".into())
                .or_default()
                .insert(normalize("GEOIP", code));
        }
        for (kind, selected) in names {
            if kind == "RULE-SET" {
                if selected.len() > 128 {
                    return Err(invalid("too many rule sets"));
                }
                for name in selected {
                    let definition = &doc["rule-providers"][&name];
                    if definition["type"] != "file" {
                        return Err(invalid("rule set must be a materialized file"));
                    }
                    let bytes = read_local(&definition["path"], base, None, &mut budget)?;
                    digest.update(Sha256::digest(&bytes));
                    let data = match (
                        definition["format"].as_str(),
                        definition["behavior"].as_str(),
                    ) {
                        (Some("mrs"), _) => {
                            mrs::parse(&bytes, &definition["behavior"], &mut budget)?
                        }
                        (Some("text"), Some("classical")) => {
                            Resource::Classical(classical::TextSet::parse(&bytes)?)
                        }
                        _ => return Err(invalid("unsupported rule resource format")),
                    };
                    entries.insert((kind.clone(), name), Arc::new(data));
                }
            } else {
                let (field, allowed) = if kind == "GEOIP" {
                    ("elysium-geoip-file", "/usr/lib/elysium/world/GeoIP.dat")
                } else {
                    ("elysium-geosite-file", "/usr/lib/elysium/world/GeoSite.dat")
                };
                let bytes = read_local(&doc[field], base, Some(allowed), &mut budget)?;
                digest.update(Sha256::digest(&bytes));
                for (name, data) in geo::sets(&bytes, &selected, kind == "GEOIP")? {
                    entries.insert((kind.clone(), name), Arc::new(data));
                }
            }
        }
        Ok(Self {
            entries,
            digest: digest.finalize().into(),
        })
    }
}
fn normalize(kind: &str, name: &str) -> String {
    if kind == "RULE-SET" {
        name.into()
    } else {
        name.to_ascii_uppercase()
    }
}
fn read_local(
    value: &Value,
    base: &Path,
    allowed: Option<&str>,
    budget: &mut usize,
) -> io::Result<Vec<u8>> {
    let path = value
        .as_str()
        .ok_or_else(|| invalid("rule resource file is missing"))?;
    let root = base.canonicalize()?;
    let path = root.join(path).canonicalize()?;
    if !path.starts_with(&root) && allowed.map(PathBuf::from).as_deref() != Some(path.as_path()) {
        return Err(invalid("rule file is outside its profile"));
    }
    let file = File::open(&path)?;
    let stat = file.metadata()?;
    if !stat.is_file() {
        return Err(invalid("expected a regular rule resource file"));
    }
    let limit = MAX_FILE.min(*budget);
    if stat.len() > limit as u64 {
        return Err(invalid("rule file exceeds size budget"));
    }
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(invalid("rule file exceeds size budget"));
    }
    *budget -= data.len();
    Ok(data)
}
