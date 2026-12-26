//! Carry the preset's selected local exit through an edit, before core validation.
use super::*;

const EXITS: &str = "落地ip";

// Only the built-in preset owns this ordered, closed list of chained outbounds.
// Never infer a replacement in an arbitrary YAML selector or a remote provider.
pub(super) fn preset<'a>(id: &str, doc: &'a Map<String, Value>) -> Option<&'a [Value]> {
    if id != "Elysium" {
        return None;
    }
    let nodes = doc.get("proxies")?.as_array()?;
    let groups = doc.get("proxy-groups")?.as_array()?;
    let selector = |name: &str| {
        groups
            .iter()
            .find(|g| g["name"] == name && g["type"] == "select")
    };
    selector("Proxies")?;
    if selector("全部")?["proxies"] != json!(["Proxies", EXITS, "DIRECT"]) {
        return None;
    }
    let exits = selector(EXITS)?;
    let names = exits["proxies"].as_array()?;
    if exits.get("use").is_some() || names.is_empty() || nodes.len() != names.len() {
        return None;
    }
    nodes
        .iter()
        .zip(names)
        .all(|(p, name)| {
            name.is_string()
                && p["name"] == *name
                && p["dialer-proxy"] == "Proxies"
                && matches!(p["type"].as_str(), Some("socks5" | "http"))
        })
        .then_some(nodes)
}

fn same_endpoint(a: &Value, b: &Value) -> bool {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
        return false;
    };
    a.len() == b.len() && a.iter().all(|(k, v)| k == "name" || b.get(k) == Some(v))
}

fn renamed<'a>(old: &[Value], new: &'a [Value], selected: &str) -> Option<&'a str> {
    let known = |list: &[Value], name: &str| list.iter().any(|p| p["name"] == name);
    if known(new, selected) {
        return None;
    }
    let row = old.iter().position(|p| p["name"] == selected)?;
    // An unchanged, unique endpoint also survives insertion or reordering.
    let mut matches = new.iter().filter(|p| same_endpoint(&old[row], p));
    if let Some(node) = matches.next()
        && matches.next().is_none()
        && !known(old, node["name"].as_str()?)
    {
        return node["name"].as_str();
    }
    // The form can change the address and credentials in the same edit. Match
    // unmatched rows in form order, without stealing an existing node's name.
    if old.len() != new.len() {
        return None;
    }
    let previous: std::collections::BTreeSet<_> =
        old.iter().filter_map(|p| p["name"].as_str()).collect();
    let current: std::collections::BTreeSet<_> =
        new.iter().filter_map(|p| p["name"].as_str()).collect();
    let index = old[..row]
        .iter()
        .filter(|p| !current.contains(p["name"].as_str().unwrap()))
        .count();
    new.iter()
        .filter_map(|p| p["name"].as_str())
        .filter(|name| !previous.contains(name))
        .nth(index)
}

pub(super) fn migrate(old: &[Value], new: &[Value], choices: &mut BTreeMap<String, String>) {
    for group in [EXITS, "GLOBAL"] {
        if let Some(selected) = choices.get_mut(group)
            && let Some(name) = renamed(old, new, selected)
        {
            *selected = name.to_owned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, port: u16) -> Value {
        json!({"name":name, "type":"socks5", "dialer-proxy":"Proxies",
               "server":"example.invalid", "port":port, "udp":false})
    }

    #[test]
    fn edited_exit_follows_endpoint_or_edited_row_only() {
        let a = node("First", 1);
        let b = node("Second", 2);
        let before = [a.clone(), b.clone()];
        let after = [node("新名称", 2), a.clone(), node("Extra", 3)];
        let mut choices = BTreeMap::from([
            (EXITS.to_owned(), "Second".to_owned()),
            ("GLOBAL".to_owned(), "Second".to_owned()),
            ("Provider".to_owned(), "Second".to_owned()),
        ]);
        migrate(&before, &after, &mut choices);
        assert_eq!(choices[EXITS], "新名称");
        assert_eq!(choices["GLOBAL"], "新名称");
        assert_eq!(choices["Provider"], "Second");
        assert_eq!(
            renamed(&before, &[node("Other", 4), node("B", 5)], "Second"),
            Some("B")
        );
        assert_eq!(renamed(&before, &[b.clone(), node("B", 5)], "Second"), None);
        assert_eq!(renamed(&before, &[a], "Second"), None);
        assert_eq!(renamed(&before, &after, "Unrelated"), None);
    }

    #[test]
    fn duplicate_endpoints_use_form_order() {
        let old = [node("a", 1), node("b", 1)];
        let new = [node("c", 1), node("d", 1)];
        assert_eq!(renamed(&old, &new, "b"), Some("d"));
    }

    #[test]
    fn foreign_and_open_selectors_are_not_migrated() {
        let mut doc = json!({"proxies":[node("a", 1)], "proxy-groups":[
            {"name":"Proxies","type":"select","proxies":["Front"]},
            {"name":EXITS,"type":"select","proxies":["a"]},
            {"name":"全部","type":"select","proxies":["Proxies", EXITS, "DIRECT"]}
        ]});
        assert!(preset("Elysium", doc.as_object().unwrap()).is_some());
        assert!(preset("other", doc.as_object().unwrap()).is_none());
        doc["proxy-groups"][1]["use"] = json!(["Provider"]);
        assert!(preset("Elysium", doc.as_object().unwrap()).is_none());
    }
}
