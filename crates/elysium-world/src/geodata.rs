//! Project only requested protobuf records; preserve their original wire bytes.
//! Domain types/regex/attributes and IP reverse-match semantics stay with Mihomo.
use serde_json::Value;
use std::collections::BTreeSet;
pub const MAX_DOWNLOAD_BYTES: usize = 24 * 1024 * 1024;
pub const SITE_KEY: &str = ".world-geosite";
pub const IP_KEY: &str = ".world-geoip";
pub const SITE_URL: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat";
pub const IP_URL: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat";

pub fn categories(document: &Value, kind: &str) -> Result<BTreeSet<String>, &'static str> {
    let name = match kind {
        "geosite" => "GEOSITE",
        "geoip" => "GEOIP",
        _ => return Err("invalid geographic kind"),
    };
    let mut result = BTreeSet::new();
    if let Some(rules) = document.get("rules") {
        for rule in rules
            .as_array()
            .filter(|r| r.len() <= 10_000)
            .ok_or("invalid rules")?
        {
            let parts = rule
                .as_str()
                .ok_or("invalid rule")?
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>();
            if parts.first().copied() != Some(name) {
                continue;
            }
            if !(parts.len() == 3
                || kind == "geoip" && parts.len() == 4 && parts[3] == "no-resolve")
            {
                return Err("invalid geographic rule");
            }
            let category = parts[1];
            if category.is_empty()
                || category.len() > 96
                || !category
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-!@".contains(&c))
                || category.starts_with(['!', '@', '.'])
                || category.ends_with('@')
                || category.matches('@').count() > 1
                || kind == "geoip" && category.contains('@')
            {
                return Err("unsupported geographic category");
            }
            result.insert(
                category
                    .split('@')
                    .next()
                    .ok_or("invalid category")?
                    .to_ascii_uppercase(),
            );
        }
    }
    if result.len() > 128 {
        return Err("geographic category budget");
    }
    // This fixed core verifies every dat file by loading CN, even for a different requested category.
    if !result.is_empty() {
        if document.get("geox-url").is_some() {
            return Err("custom geographic sources are not supported");
        }
        result.insert("CN".into());
    }
    Ok(result)
}
fn varint(bytes: &[u8], position: &mut usize) -> Result<u64, &'static str> {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*position).ok_or("truncated geodata")?;
        *position += 1;
        if shift == 63 && byte > 1 {
            return Err("invalid geodata varint");
        }
        value |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    Err("invalid geodata varint")
}
fn field<'a>(bytes: &'a [u8], position: &mut usize) -> Result<(u64, &'a [u8]), &'static str> {
    let tag = varint(bytes, position)?;
    if tag >> 3 == 0 {
        return Err("invalid geodata tag");
    }
    let data = match tag & 7 {
        0 => {
            let start = *position;
            varint(bytes, position)?;
            &bytes[start..*position]
        }
        wire @ (1 | 2 | 5) => {
            let length = match wire {
                1 => 8,
                5 => 4,
                _ => usize::try_from(varint(bytes, position)?).map_err(|_| "geodata length")?,
            };
            let end = position
                .checked_add(length)
                .filter(|end| *end <= bytes.len())
                .ok_or("truncated geodata")?;
            let data = &bytes[*position..end];
            *position = end;
            data
        }
        _ => return Err("unsupported geodata wire"),
    };
    Ok((tag, data))
}
pub fn project(document: &Value, kind: &str, bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err("geodata download budget");
    }
    let wanted = categories(document, kind)?;
    if wanted.is_empty() {
        return Err("unrequested geodata");
    }
    let mut found = BTreeSet::new();
    let mut result = Vec::new();
    let mut position = 0usize;
    let mut count = 0usize;
    while position < bytes.len() {
        let start = position;
        let (tag, record) = field(bytes, &mut position)?;
        if tag != 10 {
            continue;
        }
        count += 1;
        if count > 100_000 {
            return Err("geodata record budget");
        }
        let mut offset = 0;
        let mut country = None;
        while offset < record.len() {
            let (tag, value) = field(record, &mut offset)?;
            if tag == 10 {
                if country.is_some() {
                    return Err("ambiguous geodata record");
                }
                country = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| "invalid geodata category")?
                        .to_ascii_uppercase(),
                );
            }
        }
        let name = country.ok_or("missing geodata category")?;
        if wanted.contains(&name) {
            if !found.insert(name) {
                return Err("duplicate geodata category");
            }
            result.extend_from_slice(&bytes[start..position]);
            if result.len() > crate::rule_resources::MAX_SINGLE_BYTES {
                return Err("selected geodata budget");
            }
        }
    }
    if found != wanted {
        return Err("geographic category missing");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(name: &str) -> Vec<u8> {
        let mut row = vec![10, name.len() as u8 + 4, 10, name.len() as u8];
        row.extend(name.as_bytes());
        row.extend([24, 1]);
        row
    }
    #[test]
    fn geographic_projection_retains_exact_records_and_rejects_missing_or_corrupt() {
        let document =
            serde_json::json!({"rules":["GEOSITE,cn@ads,DIRECT","GEOIP,CN,DIRECT,no-resolve"]});
        let cn = row("CN");
        let mut full = row("US");
        full.extend(&cn);
        assert_eq!(project(&document, "geosite", &full).unwrap(), cn);
        assert_eq!(project(&document, "geoip", &full).unwrap(), cn);
        assert!(project(&document, "geoip", &row("US")).is_err());
        assert!(project(&document, "geoip", &[10, 255, 255, 255]).is_err());
        let mut duplicate = cn.clone();
        duplicate.extend(cn);
        assert!(project(&document, "geoip", &duplicate).is_err());
        for category in ["../CN", "https://evil", "!CN", "cn@@ads", ""] {
            assert!(
                categories(
                    &serde_json::json!({"rules":[format!("GEOSITE,{category},DIRECT")]}),
                    "geosite"
                )
                .is_err()
            );
        }
    }
}
