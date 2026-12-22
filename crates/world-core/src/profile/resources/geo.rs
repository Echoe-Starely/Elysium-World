use super::{Resource, invalid};
use regex::{RegexSet, RegexSetBuilder};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Other,
}
struct Proto<'a>(&'a [u8]);

impl<'a> Proto<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (s, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("truncated geo record"))?;
        self.0 = tail;
        Ok(s)
    }
    fn varint(&mut self) -> io::Result<u64> {
        let mut v = 0;
        for shift in (0..70).step_by(7) {
            let x = self.take(1)?[0];
            if shift == 63 && x > 1 {
                break;
            }
            v |= u64::from(x & 127) << shift;
            if x < 128 {
                return Ok(v);
            }
        }
        Err(invalid("invalid geo varint"))
    }
    fn next(&mut self) -> io::Result<Option<(u64, Field<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        if key >> 3 == 0 {
            return Err(invalid("invalid geo field"));
        }
        let field = match key & 7 {
            0 => Field::Int(self.varint()?),
            1 => {
                self.take(8)?;
                Field::Other
            }
            2 => {
                let len = usize::try_from(self.varint()?)
                    .map_err(|_| invalid("invalid geo field size"))?;
                Field::Bytes(self.take(len)?)
            }
            5 => {
                self.take(4)?;
                Field::Other
            }
            _ => return Err(invalid("unsupported geo wire type")),
        };
        Ok(Some((key >> 3, field)))
    }
}
pub(crate) struct Domains {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    regex: RegexSet,
}
impl Domains {
    pub(super) fn matches(&self, domain: &str) -> bool {
        if self.exact.contains(domain)
            || self.regex.is_match(domain)
            || self.keywords.iter().any(|k| domain.contains(k))
        {
            return true;
        }
        let mut part = domain;
        loop {
            if self.suffix.contains(part) {
                return true;
            }
            match part.split_once('.') {
                Some((_, rest)) => part = rest,
                None => return false,
            }
        }
    }
}
fn domain_record(row: &[u8]) -> io::Result<(u64, &str)> {
    let mut p = Proto(row);
    let mut kind = 0;
    let mut value = None;
    while let Some((id, field)) = p.next()? {
        match (id, field) {
            (1, Field::Int(i)) => kind = i,
            (2, Field::Bytes(s)) => value = std::str::from_utf8(s).ok(),
            _ => {}
        }
    }
    Ok((
        kind,
        value
            .filter(|s| !s.is_empty() && s.len() <= 8192)
            .ok_or_else(|| invalid("invalid geo domain"))?,
    ))
}
fn ip_record(row: &[u8]) -> io::Result<(u128, u128)> {
    let mut p = Proto(row);
    let mut ip = &[][..];
    let mut prefix = 0;
    while let Some((id, field)) = p.next()? {
        match (id, field) {
            (1, Field::Bytes(x)) => ip = x,
            (2, Field::Int(n)) => prefix = n,
            _ => {}
        }
    }
    let (key, bits) = match ip.len() {
        4 => (
            u128::from(Ipv4Addr::from(<[u8; 4]>::try_from(ip).unwrap()).to_ipv6_mapped()),
            32,
        ),
        16 => (
            u128::from(Ipv6Addr::from(<[u8; 16]>::try_from(ip).unwrap())),
            128,
        ),
        _ => return Err(invalid("invalid geo IP address")),
    };
    if prefix > bits {
        return Err(invalid("invalid geo network length"));
    }
    let mask = u128::MAX.checked_shl((bits - prefix) as u32).unwrap_or(0);
    Ok((key & mask, key | !mask))
}
fn group(raw: &[u8], ips: bool) -> io::Result<Resource> {
    let mut exact = HashSet::new();
    let mut suffix = HashSet::new();
    let mut keywords = Vec::new();
    let mut patterns = Vec::new();
    let mut ranges = Vec::new();
    let mut inverse = false;
    let mut total = 0usize;
    let mut p = Proto(raw);
    while let Some((id, field)) = p.next()? {
        match (id, field) {
            (2, Field::Bytes(row)) => {
                total += 1;
                if total > 500_000 {
                    return Err(invalid("geo group too large"));
                }
                if ips {
                    ranges.push(ip_record(row)?)
                } else {
                    let (kind, value) = domain_record(row)?;
                    match kind {
                        0 => keywords.push(value.to_ascii_lowercase()),
                        1 => patterns.push(value.to_owned()),
                        2 => {
                            suffix.insert(value.to_ascii_lowercase());
                        }
                        3 => {
                            exact.insert(value.to_ascii_lowercase());
                        }
                        _ => return Err(invalid("unsupported geo match type")),
                    }
                }
            }
            (3, Field::Int(v)) if ips => inverse = v != 0,
            _ => {}
        }
    }
    if ips {
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut().filter(|x| start <= x.1.saturating_add(1)) {
                last.1 = last.1.max(end)
            } else {
                merged.push((start, end))
            }
        }
        Ok(Resource::Addresses(merged, inverse))
    } else {
        if patterns.len() > 4096 || keywords.len() > 4096 {
            return Err(invalid("too many complex geo domain rules"));
        }
        let regex = RegexSetBuilder::new(patterns)
            .size_limit(8 << 20)
            .build()
            .map_err(|_| invalid("unsupported geosite regular expression"))?;
        Ok(Resource::GeoDomains(Domains {
            exact,
            suffix,
            keywords,
            regex,
        }))
    }
}
pub(super) fn sets(
    raw: &[u8],
    selected: &BTreeSet<String>,
    ips: bool,
) -> io::Result<BTreeMap<String, Resource>> {
    let mut found = BTreeMap::new();
    let mut p = Proto(raw);
    while let Some((id, field)) = p.next()? {
        if id != 1 {
            continue;
        }
        let Field::Bytes(record) = field else {
            return Err(invalid("invalid geo category"));
        };
        let mut q = Proto(record);
        let mut name = None;
        while let Some((key, field)) = q.next()? {
            if let (1, Field::Bytes(value)) = (key, field) {
                name = std::str::from_utf8(value).ok().map(str::to_ascii_uppercase);
                break;
            }
        }
        if let Some(name) = name.filter(|s| selected.contains(s)) {
            if found.contains_key(&name) {
                return Err(invalid("duplicate geo category"));
            }
            found.insert(name, group(record, ips)?);
        }
    }
    if found.len() != selected.len() {
        return Err(invalid("referenced geo category unavailable"));
    }
    Ok(found)
}
