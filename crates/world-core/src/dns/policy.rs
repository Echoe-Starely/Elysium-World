use super::upstream::{
    Bootstrap, QUERY_DEADLINE, Server, addresses, exchange, invalid, question, temporary_dns_error,
};
use super::verification::Failure;
use crate::profile::resources::{Resource, Resources};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME},
    },
};
use ipnet::IpNet;
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::time::Instant as TokioInstant;

tokio::task_local! { static DIAL_DEADLINE: TokioInstant; }
#[path = "udp_recheck.rs"]
pub(crate) mod udp_recheck;
tokio::task_local! { static PRIMARY_PREFERENCE: udp_recheck::Trace; }

pub(crate) fn with_dial_budget<F: Future>(
    remaining: Duration,
    work: F,
) -> impl Future<Output = F::Output> {
    let deadline = TokioInstant::now() + remaining;
    let deadline = DIAL_DEADLINE
        .try_with(|parent| deadline.min(*parent))
        .unwrap_or(deadline);
    DIAL_DEADLINE.scope(deadline, work)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Filters {
    geoip: bool,
    geoip_code: Option<String>,
    geosite: Vec<String>,
    ipcidr: Vec<IpNet>,
    domain: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct Config {
    enable: Option<bool>,
    listen: Option<SocketAddr>,
    ipv6: Option<bool>,
    cache_algorithm: Option<String>,
    prefer_h3: bool,
    enhanced_mode: Option<String>,
    fake_ip_range: Option<String>,
    fake_ip_filter: Vec<String>,
    fake_ip_filter_mode: Option<String>,
    use_hosts: Option<bool>,
    use_system_hosts: Option<bool>,
    default_nameserver: Vec<String>,
    nameserver: Vec<String>,
    proxy_server_nameserver: Vec<String>,
    direct_nameserver: Vec<String>,
    direct_nameserver_follow_policy: bool,
    nameserver_policy: BTreeMap<String, Value>,
    fallback: Vec<String>,
    fallback_filter: Filters,
    fallback_lazy_query: bool,
    fallback_through_proxy: bool,
    #[serde(default = "default_tcp_google_doh_domains")]
    tcp_google_doh_domains: Vec<String>,
}
fn default_tcp_google_doh_domains() -> Vec<String> {
    vec!["i.pximg.net".into()]
}
enum Pattern {
    Suffix(String),
    Labels(Vec<String>),
    Geo(Vec<Arc<Resource>>),
}
impl Pattern {
    fn new(s: &str, resources: &Resources) -> io::Result<Self> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        if let Some(list) = s.strip_prefix("geosite:") {
            let sets = list
                .split(',')
                .map(|n| resources.get("GEOSITE", n))
                .collect::<io::Result<_>>()?;
            return Ok(Self::Geo(sets));
        }
        let clean = s.strip_prefix("+.").unwrap_or(&s);
        if clean.is_empty()
            || clean.len() > 253
            || clean.split('.').any(|l| {
                l != "*"
                    && (l.is_empty()
                        || l.len() > 63
                        || !l
                            .bytes()
                            .all(|v| v.is_ascii_alphanumeric() || v == b'-' || v == b'_'))
            })
        {
            return Err(invalid("unsupported DNS domain pattern"));
        }
        if clean != s {
            if clean.contains('*') {
                return Err(invalid("unsupported DNS suffix glob"));
            }
            return Ok(Self::Suffix(clean.into()));
        }
        Ok(Self::Labels(clean.split('.').map(str::to_owned).collect()))
    }
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Suffix(s) => name == s || name.strip_suffix(s).is_some_and(|p| p.ends_with('.')),
            Self::Labels(labels) => {
                let mut parts = name.split('.');
                labels
                    .iter()
                    .all(|label| parts.next().is_some_and(|p| label == "*" || p == label))
                    && parts.next().is_none()
            }
            Self::Geo(resources) => resources.iter().any(|r| r.matches_domain(name)),
        }
    }
}
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) enum Purpose {
    Client,
    Front,
    Direct,
}
pub(crate) struct Policy {
    pub(crate) use_hosts: bool,
    pub ipv6: bool,
    pub front_ipv6: bool,
    whitelist: bool,
    exemptions: Vec<Pattern>,
    hosts: BTreeMap<String, Vec<IpAddr>>,
    aliases: BTreeMap<String, String>,
    rules: Vec<(Pattern, Vec<Server>)>,
    main: Vec<Server>,
    bootstrap: Vec<Server>,
    direct: Vec<Server>,
    direct_policy: bool,
    front: Vec<Server>,
    fallback: Vec<Server>,
    lazy_fallback: bool,
    fallback_through_proxy: bool,
    fallback_domain: Vec<Pattern>,
    country: Option<Arc<Resource>>,
    ipcidr: Vec<IpNet>,
    http: Client,
    cache: Mutex<super::cache::Cache>,
    real: Mutex<HashMap<(IpAddr, IpAddr), RealEntry>>,
    route_queries: tokio::sync::Semaphore,
    tcp_google_doh_domains: Vec<String>,
    pub(crate) tcp_proof: crate::domain_recovery::ProofCache,
    udp_proofs: udp_recheck::Proofs,
}
struct RealEntry {
    names: Vec<(String, Instant)>,
    overflow_until: Option<Instant>,
}
pub(crate) enum RealLookup {
    Target(crate::socks::Target),
    Ambiguous(Vec<crate::socks::Target>),
}
fn servers(list: &[String]) -> io::Result<Vec<Server>> {
    if list.len() > 8 {
        return Err(invalid("too many DNS servers in a pool"));
    }
    list.iter().map(|s| Server::parse(s)).collect()
}
pub(crate) fn system_hosts() -> BTreeMap<String, Vec<IpAddr>> {
    let mut hosts = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string("/etc/hosts") {
        for line in text.lines() {
            let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
            if let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                for name in parts {
                    hosts
                        .entry(name.trim_end_matches('.').to_ascii_lowercase())
                        .or_insert_with(Vec::new)
                        .push(ip);
                }
            }
        }
    }
    hosts
}

impl Policy {
    pub(crate) fn parse(doc: &Value, resources: &Resources) -> io::Result<Option<Arc<Self>>> {
        let ipv6 = doc
            .get("ipv6")
            .map(|v| {
                v.as_bool()
                    .ok_or_else(|| invalid("invalid IP family option"))
            })
            .transpose()?
            .unwrap_or(true);
        let Some(value) = doc.get("dns") else {
            if !ipv6 || doc.get("hosts").is_some() {
                return Err(invalid("IP family and hosts settings require a DNS policy"));
            }
            return Ok(None);
        };
        let cfg: Config = serde_json::from_value(value.clone())
            .map_err(|_| invalid("unsupported or invalid DNS policy setting"))?;
        if cfg.fake_ip_range.as_deref().is_some_and(|s| {
            !matches!(
                s,
                "198.18.0.1/16" | "198.18.0.0/16" | "198.18.0.0/15" | "198.18.0.1/15"
            )
        }) {
            return Err(invalid("unsupported DNS fake IP range"));
        }
        if cfg.enable == Some(false)
            || cfg.enhanced_mode.as_deref().is_some_and(|s| s != "fake-ip")
            || cfg.prefer_h3
            || cfg
                .cache_algorithm
                .as_deref()
                .is_some_and(|s| s != "arc" && s != "lru")
            || cfg
                .fake_ip_filter_mode
                .as_deref()
                .is_some_and(|s| s != "whitelist" && s != "blacklist")
        {
            return Err(invalid("unsupported DNS mode, address range or transport"));
        }
        let main = servers(&cfg.nameserver)?;
        // An IP-addressed upstream can resolve a named DoH server without
        // asking the system resolver, preserving its declared transport.
        let bootstrap = if cfg.default_nameserver.is_empty() {
            main.iter().filter(|s| !s.is_https()).cloned().collect()
        } else {
            servers(&cfg.default_nameserver)?
        };
        let self_listener = |s: &Server| {
            matches!(s.plain_addr(), Some(addr) if addr.ip().is_loopback()
            && cfg.listen.is_some_and(|local| local == *addr || (local.ip().is_unspecified() && local.is_ipv4() == addr.is_ipv4() && local.port()==addr.port())))
        };
        if main.is_empty() {
            return Err(invalid("DNS policy requires at least one nameserver"));
        }
        if bootstrap.is_empty() || bootstrap.iter().any(Server::is_https) {
            return Err(invalid("DNS policy requires numeric bootstrap resolvers"));
        }
        let check_external = |pool: &[Server]| {
            if pool.iter().any(&self_listener) {
                Err(invalid("recursive DNS upstream references own listener"))
            } else {
                Ok(())
            }
        };
        check_external(&main)?;
        check_external(&bootstrap)?;
        let fallback = servers(&cfg.fallback)?;
        let direct = servers(&cfg.direct_nameserver)?;
        check_external(&fallback)?;
        check_external(&direct)?;
        let parse_patterns = |list: &[String]| {
            list.iter()
                .map(|s| Pattern::new(s, resources))
                .collect::<io::Result<Vec<_>>>()
        };
        let mut rules = Vec::new();
        for (key, value) in &cfg.nameserver_policy {
            let strings = if let Some(s) = value.as_str() {
                vec![s.to_owned()]
            } else {
                serde_json::from_value::<Vec<String>>(value.clone())
                    .map_err(|_| invalid("invalid DNS domain nameservers"))?
            };
            let pool = servers(&strings)?;
            check_external(&pool)?;
            if pool.is_empty() {
                return Err(invalid("empty DNS domain nameservers"));
            }
            rules.push((Pattern::new(key, resources)?, pool));
        }
        let mut fallback_domain = parse_patterns(&cfg.fallback_filter.domain)?;
        let mut geos = Vec::new();
        for name in &cfg.fallback_filter.geosite {
            geos.push(resources.get("GEOSITE", name)?)
        }
        if !geos.is_empty() {
            fallback_domain.push(Pattern::Geo(geos))
        }
        let country = cfg
            .fallback_filter
            .geoip
            .then(|| {
                resources.get(
                    "GEOIP",
                    cfg.fallback_filter.geoip_code.as_deref().unwrap_or("CN"),
                )
            })
            .transpose()?;
        let mut hosts = if cfg.use_system_hosts.unwrap_or(true) {
            system_hosts()
        } else {
            BTreeMap::new()
        };
        let mut aliases = BTreeMap::new();
        if cfg.use_hosts.unwrap_or(true)
            && let Some(raw) = doc.get("hosts")
        {
            for (name, value) in raw
                .as_object()
                .ok_or_else(|| invalid("invalid hosts policy"))?
            {
                crate::socks::Target::new(name, 1)?;
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                let list = if let Some(s) = value.as_str() {
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        vec![ip]
                    } else {
                        let target = crate::socks::Target::new(s, 1)?;
                        let alias = target
                            .domain()
                            .ok_or_else(|| invalid("invalid hosts alias"))?;
                        aliases.insert(
                            name.clone(),
                            alias.trim_end_matches('.').to_ascii_lowercase(),
                        );
                        hosts.remove(&name);
                        continue;
                    }
                } else {
                    serde_json::from_value::<Vec<IpAddr>>(value.clone())
                        .map_err(|_| invalid("invalid hosts addresses"))?
                };
                if list.iter().any(|ip| super::is_fake(*ip)) {
                    return Err(invalid("hosts reference a reserved fake IP"));
                }
                hosts.insert(name, list);
            }
        }
        for key in aliases.keys() {
            let mut name = key;
            for _ in 0..16 {
                let Some(next) = aliases.get(name) else { break };
                name = next;
            }
            if aliases.contains_key(name) {
                return Err(invalid("cyclic or excessive DNS hosts aliases"));
            }
        }
        let dns_ipv6 = ipv6 && cfg.ipv6.unwrap_or(false);
        // Exact names only. An empty list disables independent verification.
        let mut tcp_google_doh_domains = cfg.tcp_google_doh_domains;
        if tcp_google_doh_domains.len() > 32 {
            return Err(invalid("too many TCP verification domains"));
        }
        for name in &mut tcp_google_doh_domains {
            name.make_ascii_lowercase();
            if name.ends_with('.')
                || !crate::hello::routable_name(name)
                || crate::Target::new(name, 443)?.domain().is_none()
                || name == "dns.google"
            {
                return Err(invalid("invalid TCP verification domain"));
            }
        }
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(Bootstrap(bootstrap.clone(), ipv6)))
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| invalid("DNS over HTTPS unavailable"))?;
        let mut front = servers(&cfg.proxy_server_nameserver)?;
        if front.len() == 1 && self_listener(&front[0]) {
            // Clash profiles sometimes point front lookups at their own DNS
            // listener. Apply that policy in process at the native LAN endpoint.
            front.clear();
        } else if front.iter().any(&self_listener) {
            return Err(invalid("mixed self-referential front DNS pool"));
        }
        Ok(Some(Arc::new(Self {
            use_hosts: cfg.use_hosts.unwrap_or(true),
            ipv6: dns_ipv6,
            front_ipv6: ipv6,
            hosts,
            aliases,
            rules,
            main,
            bootstrap,
            direct,
            direct_policy: cfg.direct_nameserver_follow_policy,
            front,
            fallback,
            lazy_fallback: cfg.fallback_lazy_query,
            fallback_through_proxy: cfg.fallback_through_proxy,
            fallback_domain,
            country,
            ipcidr: cfg.fallback_filter.ipcidr,
            http,
            exemptions: parse_patterns(&cfg.fake_ip_filter)?,
            whitelist: cfg.fake_ip_filter_mode.as_deref() == Some("whitelist"),
            cache: Mutex::new(super::cache::Cache::new(
                cfg.cache_algorithm.as_deref() == Some("arc"),
            )),
            real: Mutex::default(),
            route_queries: tokio::sync::Semaphore::new(64),
            tcp_google_doh_domains,
            tcp_proof: Default::default(),
            udp_proofs: Default::default(),
        })))
    }
    pub(crate) fn tcp_recheck_domain(&self, name: &str) -> Option<usize> {
        let index = self.tcp_google_doh_domains.iter().position(|s| s == name)?;
        // Explicit DNS bindings and per-domain resolvers remain authoritative.
        if self.real_answer(name)
            || self.has_exact_host("dns.google")
            || self.rules.iter().any(|(rule, _)| rule.matches(name))
        {
            return None;
        }
        Some(index)
    }
    pub(crate) fn has_exact_host(&self, name: &str) -> bool {
        self.hosts.contains_key(name) || self.aliases.contains_key(name)
    }
    pub(crate) fn canonical_host<'a>(&'a self, mut name: &'a str) -> &'a str {
        while let Some(alias) = self.aliases.get(name) {
            name = alias;
        }
        name
    }
    pub(crate) fn static_front_ips(&self, name: &str) -> Option<&[IpAddr]> {
        self.hosts.get(self.canonical_host(name)).map(Vec::as_slice)
    }
    pub fn real_answer(&self, name: &str) -> bool {
        self.hosts.contains_key(name)
            || self.aliases.contains_key(name)
            || (self.exemptions.iter().any(|p| p.matches(name)) ^ self.whitelist)
    }
    pub fn remember(&self, client: IpAddr, name: &str, msg: &mut Message) -> io::Result<()> {
        let mut real = self.real.lock().expect("DNS reverse map poisoned");
        let now = Instant::now();
        let ips = addresses(msg);
        if ips.is_empty() {
            return Ok(());
        }
        if ips.iter().any(|ip| super::is_fake(*ip)) {
            return Err(invalid("DNS server returned reserved fake address"));
        }
        if real.len() + ips.len() > 8192 {
            real.retain(|_, entry| {
                entry.names.iter().any(|(_, until)| *until > now)
                    || entry.overflow_until.is_some_and(|until| until > now)
            });
            if real.len() + ips.len() > 8192 {
                return Err(invalid("real DNS address map is full"));
            }
        }
        for r in msg.answers_mut() {
            r.set_ttl(r.ttl().min(300));
        }
        let ttl = msg.answers().iter().map(|r| r.ttl()).max().unwrap_or(0);
        // Retain the mapping briefly after a TTL of zero for the user's ensuing connection.
        let until = now + Duration::from_secs(u64::from(ttl.max(2)));
        for ip in ips {
            let entry = real.entry((client, ip)).or_insert_with(|| RealEntry {
                names: Vec::new(),
                overflow_until: None,
            });
            entry.names.retain(|(_, expires)| *expires > now);
            if entry.overflow_until.is_some_and(|expires| expires <= now) {
                entry.overflow_until = None;
            }
            if let Some((_, expires)) = entry
                .names
                .iter_mut()
                .find(|(existing, _)| existing == name)
            {
                *expires = (*expires).max(until);
            } else if entry.names.len() < 16 {
                entry.names.push((name.to_owned(), until));
            } else {
                entry.overflow_until = Some(
                    entry
                        .overflow_until
                        .map_or(until, |expires| expires.max(until)),
                );
            }
        }
        Ok(())
    }
    pub fn real_target(
        &self,
        client: IpAddr,
        target: crate::socks::Target,
    ) -> io::Result<crate::socks::Target> {
        match self.real_candidates(client, target)? {
            RealLookup::Target(target) => Ok(target),
            RealLookup::Ambiguous(_) => Err(invalid("ambiguous real DNS target")),
        }
    }
    pub(crate) fn real_candidates(
        &self,
        client: IpAddr,
        target: crate::socks::Target,
    ) -> io::Result<RealLookup> {
        let Some(ip) = target.ip() else {
            return Ok(RealLookup::Target(target));
        };
        let now = Instant::now();
        let map = self.real.lock().expect("DNS reverse map poisoned");
        let Some(entry) = map.get(&(client, ip)) else {
            return Ok(RealLookup::Target(target));
        };
        if entry.overflow_until.is_some_and(|until| until > now) {
            return Err(invalid("ambiguous real DNS target"));
        }
        let mut live = entry
            .names
            .iter()
            .filter(|(_, until)| *until > now)
            .map(|(name, _)| name.as_str());
        let Some(first) = live.next() else {
            return Ok(RealLookup::Target(target));
        };
        let Some(second) = live.next() else {
            return Ok(RealLookup::Target(crate::socks::Target::new(
                first,
                target.port(),
            )?));
        };
        let mut candidates = Vec::with_capacity(entry.names.len());
        candidates.push(crate::socks::Target::new(first, target.port())?);
        candidates.push(crate::socks::Target::new(second, target.port())?);
        for name in live {
            candidates.push(crate::socks::Target::new(name, target.port())?);
        }
        Ok(RealLookup::Ambiguous(candidates))
    }
    pub(crate) fn upstream_status(&self) -> Value {
        // Configuration order is the identifier. Cap rule details independently
        // of the number of patterns and never expose the names they match.
        fn rows(pool: &[Server]) -> Vec<Value> {
            pool.iter().map(Server::health_snapshot).collect()
        }
        let rules: Vec<_> = self.rules.iter().take(8).map(|(_, p)| rows(p)).collect();
        serde_json::json!({
            "primary": rows(&self.main), "fallback": rows(&self.fallback),
            "direct": rows(&self.direct), "front": rows(&self.front),
            "bootstrap": rows(&self.bootstrap), "rules": rules,
            "rulePoolsOmitted": self.rules.len().saturating_sub(8)
        })
    }

    async fn ask(&self, servers: &[Server], q: &Message, via_chain: bool) -> io::Result<Message> {
        exchange(servers, Some(&self.http), q.clone(), via_chain).await
    }
    async fn lookup_remote(
        &self,
        p: Purpose,
        name: &str,
        q: &Message,
        recheck: Option<&mut udp_recheck::Evidence>,
    ) -> io::Result<Message> {
        let kind = q.query().expect("constructed DNS question").query_type();
        let selected = |result: io::Result<Message>, path| {
            result.map_err(|e| Failure::selected(e, path, kind))
        };
        if p == Purpose::Front && !self.front.is_empty() {
            return selected(self.ask(&self.front, q, false).await, "front");
        }
        if (p != Purpose::Direct || self.direct_policy || self.direct.is_empty())
            && let Some((_, pool)) = self.rules.iter().find(|(r, _)| r.matches(name))
        {
            return selected(self.ask(pool, q, false).await, "nameserver-policy");
        }
        if p == Purpose::Direct && !self.direct.is_empty() {
            return selected(self.ask(&self.direct, q, false).await, "direct");
        }
        if self.fallback.is_empty()
            || !matches!(
                q.query().map(|q| q.query_type()),
                Some(RecordType::A | RecordType::AAAA)
            )
        {
            return selected(self.ask(&self.main, q, false).await, "primary");
        }
        let (siblings, selection) = match recheck {
            Some(e) => (Some(&mut e.remaining), Some(&mut e.selection)),
            None => (None, None),
        };
        if self.fallback_domain.iter().any(|r| r.matches(name)) {
            return selected(self.ask_backup(q, siblings).await, "fallback-domain");
        }
        let now = TokioInstant::now();
        let remaining = QUERY_DEADLINE
            .try_with(|d| d.saturating_duration_since(now))
            .ok();
        let preference = PRIMARY_PREFERENCE.try_with(|v| v.preference).ok();
        let (notify, cutoff) = if !self.lazy_fallback && preference.is_some() {
            let (tx, rx) = tokio::sync::watch::channel(None);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let primary = async {
            let ask = super::upstream::exchange_with_preference(
                &self.main,
                Some(&self.http),
                q.clone(),
                false,
                cutoff,
                None,
            );
            if self.lazy_fallback
                && !self.fallback.iter().all(Server::cooling_down)
                && let (Some(left), Some((priority, _))) = (remaining, preference)
            {
                // Use the extra UDP verification time for a sequential retry.
                // Ordinary lookups keep their original primary deadline.
                let end = (priority + Duration::from_millis(25)).min(now + left);
                QUERY_DEADLINE.scope(end, ask).await
            } else {
                ask.await
            }
        };
        let backup = self.ask_backup(q, siblings);
        tokio::pin!(primary, backup);
        let (primary, ready) =
            if self.lazy_fallback || self.fallback.iter().all(Server::cooling_down) {
                (primary.await, None)
            } else {
                // Avoid speculative fallback traffic for fast primary replies. A
                // filtered answer or a failed primary starts fallback immediately.
                let delay =
                    Duration::from_millis(40).min(remaining.unwrap_or(Duration::from_secs(4)) / 8);
                tokio::select! {
                    biased;
                    p = &mut primary => (p, None),
                    _ = tokio::time::sleep(delay) => tokio::select! {
                        p = &mut primary => (p, None),
                        f = &mut backup => {
                            // Do not turn a previously timely backup into a 700 ms
                            // wait when the primary is silent. Only a usable answer
                            // can shorten the extra verification window.
                            if let (Some((until, ip)), Some(tx)) = (preference, notify)
                                && usable_for_verification(&f, ip, kind)
                            {
                                let _ = tx.send(Some(until));
                            }
                            (primary.await, Some(f))
                        },
                    }
                }
            };
        if let Ok(response) = &primary {
            let ips = addresses(response);
            if !ips.is_empty()
                && ips.iter().all(|&ip| {
                    !self.ipcidr.iter().any(|n| n.contains(&ip))
                        && self.country.as_ref().is_none_or(|r| r.matches_ip(ip))
                })
            {
                // A matching primary still returns immediately. For a UDP
                // address miss, retain an already completed fallback privately.
                // Never substitute it for the ordinary DNS answer.
                if p == Purpose::Client && preference.is_some() {
                    udp_recheck::primary(self, kind, response, ready);
                }
                return primary;
            }
        }
        let backup = if let Some(r) = ready { r } else { backup.await };
        let empty_primary = matches!(
            &primary,
            Ok(reply) if reply.response_code() == ResponseCode::NoError && addresses(reply).is_empty()
        );
        let definitive_primary = match &primary {
            Ok(reply) => {
                reply.response_code() != ResponseCode::NoError || addresses(reply).is_empty()
            }
            Err(error) => !temporary_dns_error(error),
        };
        if (definitive_primary && backup.as_ref().err().is_some_and(temporary_dns_error))
            || (empty_primary && backup.is_err())
        {
            return selected(primary, "primary");
        }
        let path = match &primary {
            Err(_) => "fallback-primary-error",
            Ok(reply) if addresses(reply).is_empty() => "fallback-primary-empty",
            _ => "fallback-filtered",
        };
        if let Some(selection) = selection {
            selection.record(&primary);
        }
        selected(backup, path)
    }
    pub async fn lookup(&self, p: Purpose, name: &str, kind: RecordType) -> io::Result<Message> {
        let original = name;
        let mut name = name;
        let mut aliases = Vec::new();
        while let Some(next) = self.aliases.get(name) {
            let fqdn = |s: &str| {
                Name::from_ascii(format!("{s}.")).map_err(|_| invalid("invalid hosts alias name"))
            };
            aliases.push(Record::from_rdata(
                fqdn(name)?,
                60,
                RData::CNAME(CNAME(fqdn(next)?)),
            ));
            name = next;
        }
        if aliases.is_empty() {
            return self.lookup_name(p, name, kind).await;
        }
        let mut q = question(original, kind)?;
        if kind == RecordType::CNAME {
            q.set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .add_answers(aliases);
            return Ok(q);
        }
        let mut reply = self.lookup_name(p, name, kind).await?;
        *reply.queries_mut() = q.take_queries();
        aliases.append(reply.answers_mut());
        *reply.answers_mut() = aliases;
        reply.set_authentic_data(false);
        Ok(reply)
    }
    async fn lookup_name(&self, p: Purpose, name: &str, kind: RecordType) -> io::Result<Message> {
        let mut q = question(name, kind)?;
        if let Some(ips) = self.hosts.get(name) {
            let host = q.query().unwrap().name().clone();
            q.set_message_type(MessageType::Response)
                .set_recursion_available(true);
            for ip in ips {
                let data = match (ip, kind) {
                    (IpAddr::V4(a), RecordType::A) => RData::A(A(*a)),
                    (IpAddr::V6(a), RecordType::AAAA) => RData::AAAA(AAAA(*a)),
                    _ => continue,
                };
                q.add_answer(Record::from_rdata(host.clone(), 60, data));
            }
            return Ok(q);
        }
        let key = (p, name.to_owned(), kind);
        let cached = self
            .cache
            .lock()
            .expect("DNS cache poisoned")
            .get(&key, Instant::now());
        // Never hold the shared cache lock across UDP peer validation.
        if let Some(m) = cached {
            if p == Purpose::Client {
                udp_recheck::cache_hit(kind, &m);
            }
            return Ok(m);
        }
        let m = self.lookup_remote(p, name, &q, None).await?;
        if m.response_code() == ResponseCode::NoError
            && let Some(ttl) = m
                .answers()
                .iter()
                .map(|r| r.ttl())
                .min()
                .filter(|ttl| *ttl > 0)
        {
            self.cache.lock().expect("DNS cache poisoned").insert(
                key,
                m.clone(),
                ttl.min(3600),
                Instant::now(),
            );
        }
        Ok(m)
    }
    pub(crate) async fn route_addresses(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        self.checked_addresses(Purpose::Client, name, true, self.ipv6, None)
            .await
    }
    pub(crate) async fn verify_addresses(
        &self,
        name: &str,
        expected: IpAddr,
        end: TokioInstant,
    ) -> io::Result<Vec<IpAddr>> {
        // Verification already has a dedicated deadline. The caller dials the
        // original IP afterwards, so there is no dial to fund from this slice.
        let left = end.saturating_duration_since(TokioInstant::now());
        let query_end = end - Duration::from_millis(50).min(left / 10);
        PRIMARY_PREFERENCE
            .scope(udp_recheck::Trace::new(end - left / 2, expected), async {
                let mut ips = self
                    .checked_addresses(Purpose::Client, name, true, self.ipv6, Some(query_end))
                    .await?;
                if !ips.contains(&expected)
                    && self
                        .confirm_udp(
                            &name.trim_end_matches('.').to_ascii_lowercase(),
                            expected,
                            &ips,
                            query_end,
                        )
                        .await
                {
                    // Used only for the caller's exact-IP membership test.
                    // The primary RRset, cache and reverse map stay untouched.
                    ips.push(expected);
                }
                Ok(ips)
            })
            .await
    }
    pub(crate) async fn complete_addresses(
        &self,
        purpose: Purpose,
        name: &str,
    ) -> io::Result<Vec<IpAddr>> {
        self.checked_addresses(purpose, name, false, self.ipv6, None)
            .await
    }
    async fn checked_addresses(
        &self,
        purpose: Purpose,
        name: &str,
        allow_partial: bool,
        use_ipv6: bool,
        verification: Option<TokioInstant>,
    ) -> io::Result<Vec<IpAddr>> {
        let tail = |reply: &io::Result<Message>| {
            let normal = TokioInstant::now() + Duration::from_millis(800);
            PRIMARY_PREFERENCE
                .try_with(|trace| {
                    let (priority, ip) = trace.preference;
                    // Keep the old tail bound only after proving the original IP.
                    // A fast answer for the wrong address family must not shorten it.
                    if reply.as_ref().is_ok_and(|m| addresses(m).contains(&ip)) {
                        priority.min(normal)
                    } else {
                        normal
                    }
                })
                .unwrap_or(normal)
        };
        let _permit = self
            .route_queries
            .try_acquire()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, Failure::local("query-busy")))?;
        let (tail_tx, tail_rx) = tokio::sync::watch::channel(None);
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let resolve = super::upstream::TAIL_DEADLINE.scope(tail_rx, async {
            let v4 = self.lookup(purpose, &name, RecordType::A);
            let addresses = if use_ipv6 {
                let v6 = self.lookup(purpose, &name, RecordType::AAAA);
                if allow_partial {
                    tokio::pin!(v4, v6);
                    let (v4, v6) = tokio::select! {
                        r4 = &mut v4 => {
                            if has_usable_addresses(&r4) {
                                // Cap silent AAAA wait inside upstream queries without dropping primary NXDomain/ServFail.
                                let _ = tail_tx.send(Some(tail(&r4)));
                            }
                            (r4, v6.await)
                        }
                        r6 = &mut v6 => {
                            if has_usable_addresses(&r6) {
                                let _ = tail_tx.send(Some(tail(&r6)));
                            }
                            (v4.await, r6)
                        }
                    };
                    merge_family_results([v4, v6], allow_partial)?
                } else {
                    let (v4, v6) = tokio::join!(v4, v6);
                    merge_family_results([v4, v6], allow_partial)?
                }
            } else {
                merge_family_results([v4.await], allow_partial)?
            };
            validate_policy_addresses(addresses)
        });
        if let Some(end) = verification {
            let end = DIAL_DEADLINE.try_with(|d| end.min(*d)).unwrap_or(end);
            QUERY_DEADLINE.scope(end, resolve).await
        } else if let Ok(deadline) = DIAL_DEADLINE.try_with(|&deadline| deadline) {
            let now = TokioInstant::now();
            // Use one budget for both families and resolver pools. Reserve the
            // rest of the caller's deadline for opening the selected path.
            QUERY_DEADLINE
                .scope(now + deadline.saturating_duration_since(now) / 2, resolve)
                .await
        } else {
            resolve.await
        }
    }

    pub async fn resolve(
        &self,
        p: Purpose,
        target: &crate::socks::Target,
    ) -> io::Result<Vec<SocketAddr>> {
        let ips = if let Some(ip) = target.ip() {
            validate_policy_addresses(vec![ip])?
        } else {
            let name = target
                .domain()
                .unwrap()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            // Only a hostname needs the multi-resolver DNS future. Avoid
            // reserving its workspace in every literal-IP dial.
            Box::pin(self.checked_addresses(p, &name, true, self.ipv6 && self.front_ipv6, None))
                .await?
        };
        let peers = ips
            .into_iter()
            .filter(|ip| !super::is_fake(*ip) && (self.front_ipv6 || ip.is_ipv4()))
            .map(|ip| SocketAddr::new(ip, target.port()))
            .collect::<Vec<_>>();
        if peers.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(peers)
    }
}

// A public domain resolved to make a routing decision must not gain access to
// the router or LAN through an unexpected private, link-local or special reply.
pub(crate) fn safe_policy_destination(ip: IpAddr) -> bool {
    !super::is_fake(ip)
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => {
                !ip.is_private()
                    && !ip.is_link_local()
                    && !ip.is_broadcast()
                    && ip.octets()[0] != 0
                    && ip.octets()[0] < 240
                    && !(ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
            }
            IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
        }
}

fn has_usable_addresses(result: &io::Result<Message>) -> bool {
    result
        .as_ref()
        .ok()
        .and_then(|reply| response_addresses(reply).ok())
        .filter(|ips| !ips.is_empty())
        .and_then(|ips| validate_policy_addresses(ips).ok())
        .is_some()
}

fn usable_for_verification(
    result: &io::Result<Message>,
    expected: IpAddr,
    kind: RecordType,
) -> bool {
    has_usable_addresses(result)
        && (expected.is_ipv4() != (kind == RecordType::A)
            || result
                .as_ref()
                .is_ok_and(|reply| addresses(reply).contains(&expected)))
}

fn response_addresses(message: &Message) -> io::Result<Vec<IpAddr>> {
    match message.response_code() {
        ResponseCode::NoError => Ok(addresses(message)
            .into_iter()
            .map(|ip| ip.to_canonical())
            .collect()),
        ResponseCode::NXDomain => Err(io::Error::new(
            io::ErrorKind::NotFound,
            Failure::local("nxdomain"),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS server rejected the query",
        )),
    }
}

// Preserve a usable family on transport failure, but never downgrade an
// explicit negative or malformed DNS response into a partial answer.
pub(crate) fn merge_family_results(
    results: impl IntoIterator<Item = io::Result<Message>>,
    allow_partial: bool,
) -> io::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    let mut temporary = None;
    for result in results {
        match result {
            Ok(message) => {
                addresses.extend(response_addresses(&message)?);
            }
            Err(error) if allow_partial && temporary_dns_error(&error) => {
                temporary.get_or_insert(error);
            }
            Err(error) => {
                return Err(error);
            }
        };
    }
    if addresses.is_empty() {
        return Err(temporary.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, Failure::local("no-address"))
        }));
    }
    Ok(addresses)
}

// Route decisions and direct dials must apply the same destination checks.
pub(crate) fn validate_policy_addresses(addresses: Vec<IpAddr>) -> io::Result<Vec<IpAddr>> {
    let mut result = Vec::with_capacity(addresses.len());
    let mut seen = HashSet::with_capacity(addresses.len());
    for ip in addresses {
        let ip = ip.to_canonical();
        if !safe_policy_destination(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                Failure::local("unsafe-address"),
            ));
        }
        if seen.insert(ip) {
            result.push(ip);
        }
    }
    if result.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    #[cfg(target_os = "linux")]
    if overlaps_local_link(&result)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            Failure::local("local-address"),
        ));
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
pub(crate) fn overlaps_local_link(addresses: &[IpAddr]) -> io::Result<bool> {
    use nix::sys::socket::SockaddrStorage;
    fn ip(addr: SockaddrStorage) -> Option<IpAddr> {
        addr.as_sockaddr_in()
            .map(|a| IpAddr::V4(a.ip()))
            .or_else(|| addr.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
    }
    for iface in nix::ifaddrs::getifaddrs()? {
        let Some(local) = iface.address.and_then(ip) else {
            continue;
        };
        let network = iface
            .netmask
            .and_then(ip)
            .filter(|mask| !mask.is_unspecified())
            .and_then(|mask| ipnet::IpNet::with_netmask(local, mask).ok());
        if addresses
            .iter()
            .any(|a| *a == local || network.is_some_and(|n| n.contains(a)))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
