use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_BATCH: usize = 16;
const CONCURRENCY: usize = 4;
const CONCURRENT_BATCHES: usize = 2;
static MEASURING: AtomicUsize = AtomicUsize::new(0);

struct MeasurePermit<'a>(&'a AtomicUsize);

impl<'a> MeasurePermit<'a> {
    fn acquire(active_batches: &'a AtomicUsize) -> io::Result<Self> {
        active_batches
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < CONCURRENT_BATCHES).then_some(active + 1)
            })
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "World delay is busy"))?;
        Ok(Self(active_batches))
    }
}

impl Drop for MeasurePermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

#[derive(Clone, Copy)]
struct Node<'a> {
    data: &'a Value,
    provider: Option<&'a str>,
}

pub(super) struct Catalog<'a> {
    proxies: &'a Value,
    groups: &'a [Value],
    providers: HashMap<&'a str, Vec<Node<'a>>>,
    declared: HashMap<&'a str, &'a Value>,
}

impl<'a> Catalog<'a> {
    pub(super) fn new(proxies: &'a Value, providers: &'a Value, summary: &'a Value) -> Self {
        let mut by_name: HashMap<&str, Vec<Node<'a>>> = HashMap::new();
        for (provider, data) in providers["providers"].as_object().into_iter().flatten() {
            // Inline members occur in the global node map and have no source provider.
            if data["vehicleType"] == "Compatible" {
                continue;
            }
            for proxy in data["proxies"].as_array().into_iter().flatten() {
                if let Some(name) = proxy["name"].as_str() {
                    by_name.entry(name).or_default().push(Node {
                        data: proxy,
                        provider: Some(provider),
                    });
                }
            }
        }
        let groups = summary["groups"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let declared = groups
            .iter()
            .filter_map(|group| Some((group["name"].as_str()?, group)))
            .collect();
        Self {
            proxies: &proxies["proxies"],
            groups,
            providers: by_name,
            declared,
        }
    }

    fn resolve(&self, group: Option<&str>, name: &str) -> Option<Node<'a>> {
        let native = self.proxies.get(name).map(|data| Node {
            data,
            provider: None,
        });
        let matches = self
            .providers
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let Some(group) = group else {
            return native.or_else(|| match matches {
                [only] => Some(*only),
                _ => None,
            });
        };
        if let Some(declaration) = self.declared.get(group) {
            // The core puts explicit proxies first, followed by providers in "use" order.
            if native.is_some() && strings(&declaration["members"]).any(|member| member == name) {
                return native;
            }
            for provider in strings(&declaration["providers"]) {
                if let Some(node) = matches.iter().find(|node| node.provider == Some(provider)) {
                    return Some(*node);
                }
            }
        }
        match (native, matches) {
            (Some(node), []) => Some(node),
            (None, [only]) => Some(*only),
            // Ambiguous names must not resolve to an unrelated proxy instance.
            _ => None,
        }
    }

    fn required_front_unavailable(&self, name: &str, mut data: &'a Value) -> bool {
        let mut name = name;
        let mut requires_proxy = false;
        let mut visited = HashSet::new();
        while visited.insert((name, requires_proxy)) {
            if data["supported"] == false || (requires_proxy && matches!(data["type"].as_str(), Some("Direct" | "Compatible" | "Reject"))) {
                return true;
            }
            if let Some(front) = data["dialer-proxy"].as_str().filter(|front| !front.is_empty()) {
                let Some(front_data) = self.proxies.get(front) else { return true };
                requires_proxy = front != "DIRECT";
                name = front;
                data = front_data;
                continue;
            }
            let mut members = strings(&data["all"]);
            let only = members.next().filter(|_| members.next().is_none());
            // Load-balancing groups omit `now`; a single member is decisive.
            let Some(selected) = data["now"].as_str().or(only) else {
                return false;
            };
            let Some(member) = self.resolve(Some(name), selected) else {
                return false;
            };
            name = selected;
            data = member.data;
        }
        false
    }

    fn details(&self, group: &str, name: &str) -> Value {
        let node = self.resolve(Some(group), name);
        let data = node.map_or(&Value::Null, |node| node.data);
        // Only publish known capability codes. A subscription or a malformed
        // controller reply must never turn raw configuration into a UI message.
        let reason = if node.is_none() {
            Some("node_unresolved")
        } else if data["supported"] == false {
            Some(match data["unsupportedReason"].as_str() {
                Some(code @ ("tls_client_fingerprint" | "tls_skip_verify" | "tls_certificate_fingerprint" | "tls_alpn"
                    | "unsupported_protocol" | "unsupported_transport" | "unsupported_transport_options"
                    | "unsupported_vless_options" | "vless_reality_options" | "vless_flow_options"
                    | "unsupported_anytls_options" | "unsupported_landing_tls" | "front_requires_tls"
                    | "unsupported_obfuscation" | "tcp_fast_open" | "multipath_tcp" | "node_ip_version")) => code,
                _ => "unsupported_node_options",
            })
        } else if self.required_front_unavailable(name, data) {
            Some("required_front_unavailable")
        } else {
            None
        };
        let unavailable = reason.is_some();
        let history: Vec<_> = (!unavailable)
            .then_some(data["history"].as_array())
            .flatten()
            .into_iter()
            .flatten()
            .filter_map(|record| {
                let time = record["time"].as_str()?;
                let delay = record["delay"].as_u64()?;
                Some(json!({"time":time,"delay":delay}))
            })
            .collect();
        let latest = history.last().and_then(|entry| entry["delay"].as_u64());
        let status = match (unavailable, latest) {
            (true, _) => "unavailable",
            (_, None) => "untested",
            (_, Some(0)) => "failed",
            _ => "ok",
        };
        let mut details = json!({"name":name,"type":data["type"].as_str().unwrap_or("unknown"),
            "provider":node.and_then(|n|n.provider), "udp":data["udp"].as_bool(),"alive":data["alive"].as_bool(),
            "history":history,"status":status,"unsupportedReason":reason,"supported":data["supported"].as_bool(),"delay":latest.filter(|d|*d>0)});
        let front = &data["desktopFront"];
        if !unavailable
            && let Some(kind @ ("trojan" | "anytls" | "vless" | "hysteria2")) = front["type"].as_str()
            && let Some(server) = front["server"].as_str().filter(|s| s.len() <= 253 && valid_name(s))
            && let Some(port) = front["port"].as_u64().filter(|p| (1..=65535).contains(p))
        {
            details["desktopFront"] = json!({"type":kind,"server":server,"port":port});
            if let Some(address) = front["address"].as_str().and_then(|value| value.parse::<std::net::IpAddr>().ok()) {
                details["desktopFront"]["address"] = json!(address);
            } else if kind == "trojan"
                && let Some(alias) = front["alias"].as_str().filter(|alias| {
                    !alias.is_empty() && alias.len() <= 253 && alias.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
                })
            {
                details["desktopFront"]["alias"] = json!(alias);
            }
        }
        details
    }

    fn selected_member(&self, group: &str, data: &'a Value) -> Option<(&'a str, Node<'a>)> {
        let name = data["now"].as_str()?;
        if !strings(&data["all"]).any(|member| member == name) {
            return None;
        }
        let declaration = self.declared.get(group);
        let explicit = declaration.is_some_and(|d| strings(&d["members"]).any(|m| m == name));
        // An empty group can fall back to the name of a real proxy.
        if !explicit && data["emptyFallback"] == name && strings(&data["all"]).count() == 1 {
            return None;
        }
        if let Some(declaration) = declaration {
            let sources = &declaration["providers"];
            let candidates = self.providers.get(name).into_iter().flatten()
                .filter(|node| strings(sources).any(|p| Some(p) == node.provider))
                .count() + usize::from(explicit && self.proxies.get(name).is_some());
            // The member name cannot distinguish filtered same-name adapters
            // or stand in for a missing provider snapshot.
            if candidates > 1 || (candidates == 0 && strings(sources).next().is_some()) {
                return None;
            }
        }
        Some((name, self.resolve(Some(group), name)?))
    }

    /// Walk from the exit back to its entry. Selector names do not add hops.
    fn selected_hops<'s>(&'s self, mut name: &'s str) -> Option<Vec<&'s str>> {
        let mut node = Node { data: self.proxies.get(name)?, provider: None };
        let mut requires_proxy = false;
        let mut visited = HashSet::new();
        let mut hops = Vec::new();
        loop {
            if !valid_name(name) || !visited.insert((name, node.provider)) {
                return None;
            }
            let data = node.data;
            match data["type"].as_str()? {
                "Selector" => {
                    (name, node) = self.selected_member(name, data)?;
                    continue;
                }
                "Direct" if !requires_proxy && data["dialer-proxy"].as_str().unwrap_or("").is_empty() => break,
                "Shadowsocks" | "ShadowsocksR" | "Snell" | "Socks5" | "Http" | "Vmess"
                | "Vless" | "Trojan" | "Hysteria" | "Hysteria2" | "WireGuard" | "Tuic"
                | "Ssh" | "Mieru" | "AnyTLS" | "Sudoku" | "Masque" | "TrustTunnel"
                | "ShadowQuic" | "Naive" | "OpenVPN" | "Tailscale" | "ZeroTier" | "EasyTier" | "GostRelay" => {}
                // Dynamic groups and non-forwarding adapters have no stable physical hop.
                _ => return None,
            }
            hops.push(name);
            if hops.len() > 2048 {
                return None;
            }
            let front = match data.get("dialer-proxy") {
                None => break,
                Some(value) => value.as_str()?,
            };
            if front.is_empty() {
                break;
            }
            requires_proxy = front != "DIRECT";
            // A named dialer references the global node map.
            name = front;
            node = Node { data: self.proxies.get(front)?, provider: None };
        }
        hops.reverse();
        (hops.len() > 1).then_some(hops)
    }

    pub(super) fn groups(&self, filter: Option<&str>, offset: usize, limit: usize) -> Value {
        let mut seen = HashSet::new();
        let declarations = self
            .groups
            .iter()
            .filter_map(|group| group["name"].as_str());
        let runtime = self
            .proxies
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, _)| name.as_str());
        let groups: Vec<_> = declarations
            .chain(runtime)
            .filter(|name| seen.insert(*name))
            .filter(|name| filter.is_none_or(|filter| filter == *name))
            .filter(|name| self.proxies[*name]["all"].is_array())
            .collect();
        let total = groups.len();
        let page: Vec<_> = groups.into_iter().skip(offset).take(limit).map(|name|{
            let group = &self.proxies[name];
            let targets: Vec<_> = strings(&group["all"]).map(|target|self.details(name,target)).collect();
            let members: Vec<_> = strings(&group["all"]).map(|item|json!({"id":item,"name":item,"kind":"node"})).collect();
            let mut item = json!({"id":name,"name":name,"type":group["type"],"selected":group["now"],"now":group["now"],
                "total":targets.len(),"members":members,"all":targets});
            if let Some(hops) = self.selected_hops(name) {
                item["selectedHops"] = json!(hops);
            }
            item
        }).collect();
        json!({"schemaVersion":1,"groups":page,"offset":offset,"limit":limit,"total":total})
    }

    fn can_probe(&self, group: Option<&str>, name: &str) -> bool {
        group.is_none_or(|g|strings(&self.proxies[g]["all"]).any(|n|n==name))
            && self.resolve(group,name).is_some_and(|n|n.data["supported"]!=false && !self.required_front_unavailable(name,n.data))
    }
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.chars().count() <= 512
        && !name.chars().any(char::is_control)
}

#[derive(Clone, Copy)]
struct Probe<'a> {
    socket: &'a Path,
}
impl Probe<'_> {
    fn measure(self, target:&str, eligible:bool) -> Value {
        let measured=eligible.then(||native_request_at(self.socket,&json!({"op":"probepair","name":target})));
        let (status, delay) = match measured {
            Some(Ok(ref response)) if response["status"] == "ok" && response["delay"].as_u64().is_some_and(|v| v > 0) => {
                ("ok", response["delay"].as_u64())
            }
            Some(Ok(ref response)) if response["status"] == "timeout" => ("timeout", None),
            Some(Err(ref error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                ("timeout", None)
            }
            Some(Err(ref error)) if error.kind() == io::ErrorKind::ConnectionAborted => {
                ("failed", None)
            }
            Some(Ok(_)) => ("failed", None),
            _ => ("unavailable", None),
        };
        let reply = measured.as_ref().and_then(|r| r.as_ref().ok());
        let reused = reply.and_then(|r| r["reusedDelay"].as_u64()).filter(|v| *v > 0 && delay.is_some());
        let hops = reply.and_then(|r| r["hops"].as_array()).filter(|nodes|
            (1..=2).contains(&nodes.len()) && nodes.iter().all(|n| n.as_str().is_some_and(valid_name)));
        json!({"name":target,"status":status,"delay":delay,"reusedDelay":reused,"hops":hops})
    }

    fn batch(
        self,
        catalog: &Catalog<'_>,
        group: Option<&str>,
        targets: &[String],
        allowed: impl Fn() -> bool,
    ) -> io::Result<Value> {
        let mut results = Vec::with_capacity(targets.len());
        for batch in targets.chunks(CONCURRENCY) {
            if !allowed() {
                return Err(refused("World delay authorization expired"));
            }
            std::thread::scope(|scope| -> io::Result<()> {
                let workers: Vec<_> = batch
                    .iter()
                    .map(|name| {
                        let path = catalog.can_probe(group, name);
                        scope.spawn(move || self.measure(name, path))
                    })
                    .collect();
                for worker in workers {
                    results.push(
                        worker
                            .join()
                            .map_err(|_| io::Error::other("World delay worker stopped"))?,
                    );
                }
                Ok(())
            })?;
        }
        let delay = (results.len() == 1)
            .then(|| results[0]["delay"].as_u64())
            .flatten();
        Ok(json!({"group":group,"results":results,"delay":delay}))
    }
}

pub fn world_measure_targets(
    group: Option<&str>,
    targets: &[String],
    allowed: impl Fn() -> bool,
) -> io::Result<Value> {
    let unique: HashSet<_> = targets.iter().collect();
    if targets.is_empty()
        || targets.len() > MAX_BATCH
        || targets.len() != unique.len()
        || targets.iter().any(|n| !valid_name(n))
        || group.is_some_and(|g| !valid_name(g))
        || (group.is_none() && targets.len() != 1)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid World delay targets",
        ));
    }
    if !allowed() {
        return Err(refused("World delay authorization expired"));
    }
    let _permit = MeasurePermit::acquire(&MEASURING)?;
    let summary = active_summary(&read_state()?)?;
    let (proxies,providers) = node_catalog(&native_status()?);
    let catalog = Catalog::new(&proxies, &providers, &summary);
    Probe {
        socket: Path::new(SOCKET),
    }
    .batch(&catalog, group, targets, allowed)
}

#[cfg(test)]
#[path = "world_native_nodes_tests.rs"]
mod tests;
