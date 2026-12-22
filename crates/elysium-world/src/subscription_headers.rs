//! Bounded private subscription request headers. Values are never public diagnostics.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub fn headers(value: Option<&Value>) -> Result<BTreeMap<String, Vec<String>>, &'static str> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let fields = value
        .as_object()
        .filter(|v| v.len() <= 32)
        .ok_or("invalid subscription headers")?;
    let mut result = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut bytes = 0usize;
    for (name, value) in fields {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !names.insert(name.to_ascii_lowercase())
            || [
                "content-length",
                "transfer-encoding",
                "connection",
                "trailer",
                "te",
                "upgrade",
            ]
            .contains(&name.to_ascii_lowercase().as_str())
        {
            return Err("invalid subscription header name");
        }
        let values = match value {
            Value::String(text) => vec![text.clone()],
            Value::Array(list) if !list.is_empty() && list.len() <= 8 => list
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or("invalid subscription header value")
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("invalid subscription header value"),
        };
        if name.eq_ignore_ascii_case("User-Agent") && (values.len() != 1 || values[0].len() > 512) {
            return Err("invalid User-Agent");
        }
        for text in &values {
            bytes = bytes.saturating_add(name.len()).saturating_add(text.len());
            if text.is_empty()
                || text.len() > 4096
                || text.chars().any(char::is_control)
                || bytes > 16 * 1024
            {
                return Err("invalid subscription header value");
            }
        }
        result.insert(name.clone(), values);
    }
    Ok(result)
}

pub fn user_agent(value: Option<&Value>) -> Result<Option<String>, &'static str> {
    Ok(headers(value)?
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("User-Agent"))
        .map(|(_, values)| values[0].clone()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn user_agent_accepts_scalar_or_single_list_and_rejects_header_injection() {
        for value in [
            json!({"User-Agent":"clash.meta"}),
            json!({"user-agent":["clash.meta"]}),
        ] {
            assert_eq!(user_agent(Some(&value)).unwrap(), Some("clash.meta".into()));
        }
        for value in [
            json!({"User-Agent":"x\r\nAuthorization: y"}),
            json!({"User-Agent":["one","two"]}),
            json!({"User-Agent":"x".repeat(513)}),
            json!({"User-Agent":null}),
        ] {
            assert!(user_agent(Some(&value)).is_err());
        }
    }
    #[test]
    fn private_authorization_and_extension_headers_are_preserved_without_request_framing_injection()
    {
        let value = json!({"User-Agent":["mihomo/1.19.34"],"Authorization":["Bearer fixture"],"X-Device-Id":"fixture"});
        let parsed = headers(Some(&value)).unwrap();
        assert_eq!(parsed["Authorization"], vec!["Bearer fixture"]);
        assert_eq!(parsed["X-Device-Id"], vec!["fixture"]);
        assert_eq!(
            user_agent(Some(&value)).unwrap(),
            Some("mihomo/1.19.34".into())
        );
        for value in [
            json!({"X-Test":"a\r\nInjected: value"}),
            json!({"Bad:Name":"x"}),
            json!({"Content-Length":"1"}),
            json!({"Transfer-Encoding":"chunked"}),
            json!({"authorization":"one","Authorization":"two"}),
            json!({"Authorization":[]}),
        ] {
            assert!(headers(Some(&value)).is_err());
        }
    }
}
