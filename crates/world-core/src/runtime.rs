use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::diagnostics::RejectReason;
use crate::profile::Inputs;
use crate::profile::{Profile, Route};
use crate::socks::Target;
use sha2::{Digest, Sha256};

mod connections;
mod health;
mod provider_refresh;
pub(crate) use connections::{Connections, Registration as ConnectionRegistration};
pub(crate) use provider_refresh::management_result as provider_refresh_result;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    #[default]
    Rule,
    Direct,
    Global,
}

type Choices = BTreeMap<String, String>;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub listen: SocketAddr,
    #[serde(default)]
    pub flow_capacity: crate::capacity::CapacityConfig,
    #[serde(default)]
    pub transparent_listen: Vec<SocketAddr>,
    #[serde(default)]
    pub transparent_udp: bool,
    #[serde(default)]
    pub dns_listen: Vec<SocketAddr>,
    pub dns_ipv6_interface: Option<String>,
    pub fake_ip_state: Option<PathBuf>,
    #[serde(default)]
    pub reserve_r1224_fakeip_range: bool,
    pub quic_initial_timeout_ms: Option<u64>,
    pub control_socket: PathBuf,
    pub policy_state_file: Option<PathBuf>,
    landing_preconnect: Option<bool>,
    #[serde(default)]
    initial_provider_paths: BTreeMap<String, PathBuf>,
    #[serde(default)]
    initial_selections: Choices,
    #[serde(default)]
    initial_mode: Mode,
    global_policy: Option<String>,
    profiles: BTreeMap<String, String>,
    active: String,
    connect_timeout_ms: Option<u64>,
    switch_probe: Option<String>,
}

impl Settings {
    pub fn validate(&self) -> io::Result<()> {
        if !self.listen.ip().is_loopback()
            || !self.control_socket.is_absolute()
            || self.policy_state_file.as_ref().is_some_and(|p| {
                !p.is_absolute()
                    || p == &self.control_socket
                    || self.fake_ip_state.as_ref() == Some(p)
            })
            || self
                .initial_provider_paths
                .values()
                .any(|p| !p.is_absolute())
            || self.profiles.is_empty()
            || self.profiles.len() > 64
            || !self.profiles.contains_key(&self.active)
            || self.profiles.iter().any(|(id, src)| {
                id.trim().is_empty()
                    || id.len() > 128
                    || id.chars().any(char::is_control)
                    || src.trim().is_empty()
            })
        {
            return Err(invalid(
                "invalid managed listener, socket or profile registry",
            ));
        }
        if !(100..=60_000).contains(&self.connect_timeout_ms.unwrap_or(12_000)) {
            return Err(invalid("invalid connect_timeout_ms"));
        }
        if let Some(first) = self.transparent_listen.first() {
            let port = first.port();
            if self.transparent_listen.len() != 2
                || port == 0
                || !self
                    .transparent_listen
                    .contains(&SocketAddr::from(([127, 0, 0, 1], port)))
                || !self
                    .transparent_listen
                    .contains(&SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)))
            {
                return Err(invalid(
                    "transparent ingress requires both loopback families on the same fixed port",
                ));
            }
        }
        if let Some(target) = self.switch_probe.as_deref() {
            target.parse::<Target>()?;
        }
        if self.transparent_udp && self.transparent_listen.is_empty() {
            return Err(invalid("transparent UDP requires transparent listeners"));
        }
        if self
            .fake_ip_state
            .as_ref()
            .is_some_and(|p| !p.is_absolute() || self.dns_listen.is_empty())
        {
            return Err(invalid(
                "fake_ip_state requires DNS and an absolute private path",
            ));
        }
        if let Some(lan) = &self.dns_ipv6_interface {
            if lan.is_empty()
                || lan.len() > 15
                || lan == "lo"
                || lan.starts_with('-')
                || !lan
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || self.dns_listen.iter().filter(|addr| addr.is_ipv6()).count() != 1
                || !self
                    .dns_listen
                    .iter()
                    .any(|addr| addr.is_ipv6() && addr.ip().is_unspecified())
            {
                return Err(invalid(
                    "IPv6 DNS requires a single interface-bound listener",
                ));
            }
        }
        if self.dns_listen.len() > 8
            || self.dns_listen.iter().enumerate().any(|(index, addr)| {
                (addr.ip().is_unspecified()
                    && (addr.is_ipv4() || self.dns_ipv6_interface.is_none()))
                    || addr.ip().is_multicast()
                    || matches!(addr.port(), 0 | 53)
                    || self.dns_listen[..index].contains(addr)
                    || addr.port() == self.listen.port()
                    || matches!(addr.ip(),std::net::IpAddr::V4(ip) if ip.is_broadcast())
                    || crate::dns::is_fake(addr.ip())
                    || self.dns_listen[0].port() != addr.port()
                    || self
                        .transparent_listen
                        .iter()
                        .any(|ingress| ingress.port() == addr.port())
            })
        {
            return Err(invalid(
                "DNS requires local addresses or a LAN-scoped IPv6 listener on a dedicated port",
            ));
        }
        if self
            .quic_initial_timeout_ms
            .is_some_and(|ms| !(200..=10_000).contains(&ms))
        {
            return Err(invalid("invalid QUIC initial response budget"));
        }
        Ok(())
    }
}

pub(crate) enum Snapshot {
    Static(Route),
    Managed {
        id: String,
        generation: u64,
        profile: Profile,
        mode: Mode,
        override_route: Option<(String, Route)>,
        global_mode_issue: Option<crate::profile::GlobalOutboundError>,
    },
}

struct ProxyChainDial {
    front: Arc<crate::config::Front>,
    landing: Arc<crate::config::Landing>,
    dns: Option<Arc<crate::dns::Policy>>,
}

impl crate::dns::ChainDial for ProxyChainDial {
    fn open(
        &self,
        target: &crate::socks::Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<crate::BoxStream>> + Send>>
    {
        let front = self.front.clone();
        let dns = self.dns.clone();
        let address = self.landing.address.clone();
        let credentials = self.landing.credentials.clone();
        let socks5 = matches!(
            self.landing.protocol,
            crate::config::LandingProtocol::Socks5
        );
        let target = target.clone();
        Box::pin(async move {
            // Resolver workers do not inherit task-local state. Keep the
            // snapshot's front resolver without recursively reusing the chain.
            let mut stream = crate::dns::scope(dns, front.open(&address)).await?;
            if !socks5 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "DNS chain requires a SOCKS5 landing",
                ));
            }
            let credentials = credentials.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
            crate::socks::connect_with_greeting(
                &mut stream,
                &target,
                credentials,
                crate::socks::MethodGreeting::Fresh,
            )
            .await?;
            Ok(stream)
        })
    }
}

pub(crate) struct ResolvedRoute {
    pub route: Route,
    pub policy: String,
    pub chain: Vec<String>,
    pub pinned: Target,
    pub addresses: Vec<std::net::IpAddr>,
    pub reason: RejectReason,
}

impl Snapshot {
    pub fn diagnostic_path(&self, route: &Route, chain: &[String]) -> crate::path_events::Path {
        match self {
            Self::Managed { id, profile, .. } => profile.diagnostic_path(id, route, chain),
            Self::Static(_) => crate::path_events::Path::from_route(Some(route)),
        }
    }
    pub fn desktop_front(&self, client: std::net::IpAddr, target: &Target, address: Option<std::net::IpAddr>, udp: bool) -> Option<(&Route, String, Vec<String>, RejectReason)> {
        let Self::Managed { profile, mode: Mode::Rule, .. } = self else { return None };
        let node = profile.desktop_front(client, target, address, udp)?;
        Some((&Route::DesktopFront, "DIRECT".into(), vec![node.into(), "DIRECT".into()], RejectReason::Rule))
    }
    pub async fn verified_desktop_alias(
        &self, client: std::net::IpAddr, target: &Target, attribution: &Target,
    ) -> Option<(&Route, String, Vec<String>, RejectReason)> {
        let Self::Managed { profile, mode: Mode::Rule, .. } = self else { return None; };
        let (node, alias) = profile.desktop_alias(client, target)?;
        let matches_alias = |observed: &Target| observed == target
            || observed.domain().is_some_and(|name| name.trim_end_matches('.').eq_ignore_ascii_case(alias));
        if !matches_alias(attribution) { return None; }
        let dns = profile.dns()?;
        // A successful lookup for one family is insufficient if the other enabled
        // family timed out. Only the exact original address can be authorized.
        let addresses = dns.complete_addresses(crate::dns::Purpose::Front, alias).await.ok()?;
        if addresses.as_slice() != [target.ip()?]
            || crate::dns::provider_hosts::check_public_peers(&addresses).is_err()
            || !matches_alias(&dns.real_target(client, target.clone()).ok()?)
        {
            return None;
        }
        Some((&Route::DesktopFront, "DIRECT".into(), vec![node.into(), "DIRECT".into()], RejectReason::Rule))
    }
    pub fn dns(&self) -> Option<Arc<crate::dns::Policy>> {
        match self {
            Self::Static(_) => None,
            Self::Managed { profile, .. } => profile.dns(),
        }
    }

    /// The selected front and landing for the default proxy path. DNS queries
    /// configured to ride the chain use this pair; without a SOCKS5 landing or
    /// a proxy decision the callers keep their direct transports.
    pub fn proxy_chain(&self) -> Option<Arc<dyn crate::dns::ChainDial>> {
        let Self::Managed { profile, override_route, .. } = self else {
            return None;
        };
        let route = match override_route {
            Some((_, route)) => route,
            None => {
                let probe = Target::new("dns-chain.invalid", 853).ok()?;
                profile.decision_details(&probe, None, crate::profile::ProcessOrigin::Unattributed).1
            }
        };
        let Route::Proxy {
            front,
            landing: Some(landing),
            ..
        } = route
        else {
            return None;
        };
        Some(Arc::new(ProxyChainDial {
            front: front.clone(),
            landing: landing.clone(),
            dns: profile.dns(),
        }))
    }

    pub(crate) fn private_direct_peer(
        &self, route: &Route, target: &Target, policy_target: &Target, source: crate::profile::ProcessOrigin,
    ) -> Option<std::net::IpAddr> {
        let Self::Managed { profile, override_route: None, .. } = self else { return None };
        // DNS attribution is not an authorization to dial a local address.
        if !matches!(route, Route::Direct) || target != policy_target {
            return None;
        }
        let ip = target.ip()?;
        if !profile.explicitly_routes_private_ip(target, source) {
            return None;
        }
        crate::private_peer::check(ip).ok()?;
        Some(ip)
    }
    pub fn standby(&self) -> Option<Arc<crate::preconnect::Standby>> {
        match self {
            Self::Static(_) => None,
            Self::Managed { profile, .. } => profile.standby(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn udp_rejections(&self) -> Option<&Arc<crate::udp_route::RejectCache>> {
        match self {
            Self::Static(_) => None,
            Self::Managed { profile, .. } => Some(&profile.udp_rejections),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn policy_route(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: crate::profile::ProcessOrigin,
    ) -> (&str, &Route) {
        let (policy, route, _) = self.policy_route_details(target, address, source);
        (policy, route)
    }

    fn policy_route_details(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: crate::profile::ProcessOrigin,
    ) -> (&str, &Route, RejectReason) {
        match self {
            Self::Static(route) => ("fixed", route, RejectReason::Rule),
            Self::Managed {
                profile,
                override_route,
                ..
            } => override_route
                .as_ref()
                .map(|(name, route)| (name.as_str(), route, RejectReason::ModeOverride))
                .unwrap_or_else(|| profile.decision_details(target, address, source)),
        }
    }
    pub fn decision(
        &self,
        target: &Target,
        address: Option<std::net::IpAddr>,
        source: crate::profile::ProcessOrigin,
    ) -> (&Route, String, Vec<String>, RejectReason) {
        let (policy, route, reason) = self.policy_route_details(target, address, source);
        let chain = match self {
            Self::Managed { profile, .. } => profile.chain(policy),
            Self::Static(_) => Vec::new(),
        };
        (route, policy.to_owned(), chain, reason)
    }
    pub fn decide_or_resolve(
        &self, target: &Target, address: Option<std::net::IpAddr>, source: crate::profile::ProcessOrigin,
    ) -> Option<(&Route, String, Vec<String>, RejectReason)> {
        match self {
            Self::Managed {profile, override_route:None, ..} => {
                let (policy, route, reason) = profile.decide_or_resolve(target, address, source)?;
                Some((route, policy.to_owned(), profile.chain(policy), reason))
            }
            _ => Some(self.decision(target,address,source))
        }
    }
    pub fn decide_or_resolve_shared(
        &self,
        candidates: &[Target],
        address: Option<std::net::IpAddr>,
        source: crate::profile::ProcessOrigin,
    ) -> Option<(&Route, String, Vec<String>, RejectReason)> {
        let (first, rest) = candidates.split_first()?;
        let selected = self.decide_or_resolve(first, address, source)?;
        for candidate in rest {
            let other = self.decide_or_resolve(candidate, address, source)?;
            if !selected.0.same(other.0)
                || (selected.1 != other.1
                    && !(matches!(selected.0, Route::Direct) && matches!(other.0, Route::Direct)))
            {
                return None;
            }
        }
        Some(selected)
    }
    #[cfg(any(target_os = "linux", test))]
    pub fn resolved_policy_route(
        &self, target: &Target, addresses: &[std::net::IpAddr], source: crate::profile::ProcessOrigin,
    ) -> Option<(&str, &Route)> {
        self.resolved_policy_route_with_reason(target, addresses, source)
            .map(|(policy, route, _)| (policy, route))
    }

    fn resolved_policy_route_with_reason(
        &self, target: &Target, addresses: &[std::net::IpAddr], source: crate::profile::ProcessOrigin,
    ) -> Option<(&str, &Route, RejectReason)> {
        let Self::Managed {profile,override_route,..} = self else { return None };
        if let Some((name, route)) = override_route {
            return Some((name, route, RejectReason::ModeOverride))
        }
        let source = source.resolve();
        let (&first, others) = addresses.split_first()?;
        let mut selected=profile.resolved_route(target,first,source);
        for &ip in others {
            let other=profile.resolved_route(target,ip,source);
            if selected.0 != other.0 || !selected.1.same(other.1) {
                return None;
            }
            if selected.2 != other.2 {
                selected.2 = RejectReason::Mixed;
            }
        }
        Some(selected)
    }
    pub async fn resolve_route(
        &self, target: &Target, source: crate::profile::ProcessOrigin,
    ) -> io::Result<ResolvedRoute> {
        let Self::Managed {profile,override_route:None,..} = self else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let dns = profile.dns().ok_or(io::ErrorKind::NotFound)?;
        let name = target.domain().ok_or(io::ErrorKind::InvalidInput)?;
        let addresses = dns.route_addresses(name).await?;
        let (policy,route,reason)=self.resolved_policy_route_with_reason(target,&addresses,source).ok_or(io::ErrorKind::PermissionDenied)?;
        // A selected REJECT is a policy decision too. Return it so ingress can
        // distinguish it from conflicting DNS answers or a failed lookup.
        let pinned = Target::new(&addresses[0].to_string(),target.port())?;
        Ok(ResolvedRoute {
            route:route.clone(),policy:policy.to_owned(),chain:profile.chain(policy),pinned,addresses,reason,
        })
    }
    #[cfg(test)]
    pub fn route(&self, target: &Target) -> &Route {
        self.decision(target, target.ip(), crate::profile::ProcessOrigin::Unattributed).0
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    active: String,
    generation: u64,
    choices: BTreeMap<String, Choices>,
    #[serde(default)]
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached: Option<CacheKey>,
    #[serde(default)]
    fingerprint: Option<[u8; 32]>,
}

impl Saved {
    fn load(settings: &Settings, state_file: &Path) -> io::Result<Self> {
        let file = match File::open(state_file) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    active: settings.active.clone(),
                    generation: 0,
                    choices: BTreeMap::from([(
                        settings.active.clone(),
                        settings.initial_selections.clone(),
                    )]),
                    mode: settings.initial_mode,
                    cached: None,
                    fingerprint: None,
                });
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(STATE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > STATE_LIMIT {
            return Err(invalid("saved state too large"));
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid saved policy state"))
    }

    fn source<'a>(&self, settings: &'a Settings) -> io::Result<&'a str> {
        settings
            .profiles
            .get(&self.active)
            .map(String::as_str)
            .ok_or_else(|| invalid("saved profile no longer registered"))
    }

    async fn startup_inputs(
        &self,
        source: &str,
        settings: &Settings,
        base: &Path,
        state_file: &Path,
        offline: bool,
    ) -> io::Result<(Inputs, bool)> {
        let source_hash: [u8; 32] = Sha256::digest(source.as_bytes()).into();
        if let Some(key) = self.cached.as_ref().filter(|key| key.source == source_hash) {
            return Ok((read_inputs_cache(state_file, key)?, true));
        }
        Ok((
            Profile::read_inputs(source, base, offline, &settings.initial_provider_paths).await?,
            false,
        ))
    }
}

fn policy_path(settings: &Settings) -> PathBuf {
    settings.policy_state_file.clone().unwrap_or_else(|| {
        let mut name = settings.control_socket.as_os_str().to_owned();
        name.push(".state.json");
        PathBuf::from(name)
    })
}

#[derive(Clone, Serialize, Deserialize)]
struct CacheKey {
    source: [u8; 32],
    contents: [u8; 32],
}

fn cached_path(state: &Path, key: &CacheKey) -> PathBuf {
    let suffix: String = key.contents.iter().map(|b| format!("{b:02x}")).collect();
    let mut name = state.as_os_str().to_owned();
    name.push(format!(".{suffix}.snapshot"));
    PathBuf::from(name)
}

fn override_for(
    mode: Mode,
    profile: &Profile,
    settings: &Settings,
) -> Result<Option<(String, Route)>, crate::profile::GlobalOutboundError> {
    match mode {
        Mode::Rule => Ok(None),
        Mode::Direct => Ok(Some(("DIRECT".into(), Route::Direct))),
        Mode::Global => profile
            .selected_global_outbound(settings.global_policy.as_deref())
            .map(Some),
    }
}

struct Manager {
    settings: Settings,
    base: PathBuf,
    state_file: PathBuf,
    _policy_lock: Option<File>,
    probe: Option<Target>,
    // Serialize candidates while the data path keeps using the published snapshot.
    saved: Mutex<Saved>,
}

pub(crate) struct Runtime {
    pub flow_capacity: crate::capacity::FlowCapacity,
    current: RwLock<Arc<Snapshot>>,
    generations: tokio::sync::watch::Sender<u64>,
    manager: Option<Manager>,
    pub budget: Duration,
    pub connections: Connections,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Operation {
    Status,
    Select { group: String, member: String },
    Apply { id: String },
    Refresh,
    RefreshProviders,
    Mode { mode: Mode },
    Preconnect { profile: String, instance: String, enabled: bool },
    Probe { name: String },
    ProbePair { name: String },
    Connections,
}

impl Runtime {
    pub async fn check(settings: Settings, base: &Path) -> io::Result<()> {
        let state_file = policy_path(&settings);
        let saved = Saved::load(&settings, &state_file)?;
        let source = saved.source(&settings)?;
        let (inputs, _) = saved
            .startup_inputs(source, &settings, base, &state_file, true)
            .await?;
        let empty = Choices::new();
        Profile::compile(
            inputs,
            saved.choices.get(&saved.active).unwrap_or(&empty),
            source,
            base,
            settings.landing_preconnect,
        )
        .await?;
        // Boot can recover an older saved global mode to rule. A live mode
        // change still validates the route before publishing any state.
        Ok(())
    }

    pub async fn refresh_inactive(settings: Settings, base: &Path) -> io::Result<Value> {
        let state_file = settings
            .policy_state_file
            .as_ref()
            .ok_or_else(|| invalid("persistent policy state required"))?;
        let _lock = lock_state(state_file)?;
        let mut saved = Saved::load(&settings, state_file)?;
        let source = saved.source(&settings)?;
        let (inputs, profile, issues) =
            provider_refresh::candidate(&saved, &saved.active, source, base, state_file, settings.landing_preconnect).await?;
        override_for(saved.mode, &profile, &settings)?;
        let source_hash: [u8; 32] = Sha256::digest(source.as_bytes()).into();
        let same_source = saved
            .cached
            .as_ref()
            .is_none_or(|k| k.source == source_hash);
        let changed = !same_source || saved.fingerprint != Some(profile.fingerprint());
        if changed {
            saved.generation = saved
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("generation overflow"))?;
            saved
                .choices
                .insert(saved.active.clone(), profile.selections().clone());
            saved.fingerprint = Some(profile.fingerprint());
            let previous =
                std::mem::replace(&mut saved.cached, save_inputs(state_file, source, &inputs)?);
            persist(state_file, &saved)?;
            remove_stale_cache(state_file, previous.as_ref(), saved.cached.as_ref());
        }
        Ok(
            json!({"active":saved.active,"generation":saved.generation,"changed":changed,"providerErrors":issues}),
        )
    }

    pub fn fixed(config: crate::config::Config) -> Self {
        let route = Route::Proxy {
            front: Arc::new(config.front),
            landing: config.landing.map(Arc::new),
            udp: false,
        };
        Self {
            current: RwLock::new(Arc::new(Snapshot::Static(route))),
            flow_capacity: config.flow_capacity.resolve(),
            generations: tokio::sync::watch::channel(0).0,
            manager: None,
            budget: config.timeout,
            connections: Connections::default(),
        }
    }

    pub async fn managed(settings: Settings, base: PathBuf) -> io::Result<Self> {
        let budget = Duration::from_millis(settings.connect_timeout_ms.unwrap_or(12_000));
        let probe = settings
            .switch_probe
            .as_deref()
            .map(str::parse)
            .transpose()?;
        let state_file = policy_path(&settings);
        let policy_lock = if settings.policy_state_file.is_some() {
            Some(lock_state(&state_file)?)
        } else {
            None
        };
        let mut saved = Saved::load(&settings, &state_file)?;
        let source = saved.source(&settings)?;
        let (inputs, restored) = saved
            .startup_inputs(source, &settings, &base, &state_file, false)
            .await?;
        let (inputs, profile) = Profile::compile(
            inputs,
            saved.choices.entry(saved.active.clone()).or_default(),
            source,
            &base,
            settings.landing_preconnect,
        )
        .await?;
        let (override_route, global_mode_issue) = match override_for(saved.mode, &profile, &settings) {
            Ok(route) => (route, None),
            Err(issue) => {
                saved.mode = Mode::Rule;
                (None, Some(issue))
            }
        };
        let previous = saved.cached.clone();
        if !restored {
            saved.cached = save_inputs(&state_file, source, &inputs)?;
        }
        saved.fingerprint = Some(profile.fingerprint());
        saved
            .choices
            .insert(saved.active.clone(), profile.selections().clone());
        saved.generation = saved
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("generation overflow"))?;
        persist(&state_file, &saved)?;
        remove_stale_cache(&state_file, previous.as_ref(), saved.cached.as_ref());
        let snapshot = Snapshot::Managed {
            id: saved.active.clone(),
            generation: saved.generation,
            profile,
            mode: saved.mode,
            override_route,
            global_mode_issue,
        };
        Ok(Self {
            current: RwLock::new(Arc::new(snapshot)),
            flow_capacity: settings.flow_capacity.resolve(),
            generations: tokio::sync::watch::channel(saved.generation).0,
            manager: Some(Manager {
                settings,
                base,
                state_file,
                _policy_lock: policy_lock,
                probe,
                saved: Mutex::new(saved),
            }),
            budget,
            connections: Connections::default(),
        })
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.current.read().expect("snapshot lock poisoned"))
    }

    #[cfg(target_os = "linux")]
    pub fn generations(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generations.subscribe()
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            dead_code,
            reason = "the management socket ships on Linux; host tests call this entry directly"
        )
    )]
    pub async fn change(&self, operation: Operation) -> io::Result<Value> {
        if matches!(operation, Operation::RefreshProviders) {
            return provider_refresh_result(self.change_inner(Operation::Refresh).await);
        }
        self.change_inner(operation).await
    }

    async fn change_inner(&self, operation: Operation) -> io::Result<Value> {
        let manager = self
            .manager
            .as_ref()
            .ok_or_else(|| invalid("managed profile required"))?;
        if matches!(
            operation,
            Operation::Status | Operation::Probe { .. } | Operation::ProbePair { .. } | Operation::Connections
        ) {
            let current = self.snapshot();
            let Snapshot::Managed {
                id,
                generation,
                profile,
                mode,
                global_mode_issue,
                ..
            } = current.as_ref()
            else {
                unreachable!()
            };
            return match operation {
                Operation::Connections => Ok(json!({"connections":self.connections.list()})),
                Operation::ProbePair { name } => {
                    let route = profile.named(&name)?;
                    let hops: Vec<_> = profile.chain(&name).into_iter().rev()
                        .filter(|item| !profile.groups().contains_key(item))
                        .collect();
                    let result = crate::dns::scope(profile.dns(), crate::probe::https_pair(
                        &route, self.budget.min(Duration::from_secs(8)),
                    )).await;
                    let (status, delay, reused) = match result {
                        Ok((first, second)) => ("ok", Some(first), second),
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => ("timeout", None, None),
                        Err(_) => ("failed", None, None),
                    };
                    Ok(json!({"status":status,"delay":delay,"reusedDelay":reused,"hops":hops}))
                }
                Operation::Probe { name } => {
                    let route = profile.named(&name)?;
                    let delay = timeout(
                        self.budget,
                        crate::dns::scope(profile.dns(), crate::probe::https(&route)),
                    )
                    .await??;
                    Ok(json!({"delay":delay}))
                }
                _ => {
                    let diagnostics = crate::diagnostics::status(
                        profile.standby().as_deref(), &self.flow_capacity, profile.dns().as_deref(),
                    );
                    #[cfg(target_os = "linux")]
                    let diagnostics = {
                        let mut result = diagnostics;
                        result["proxyQuic"] = profile.proxy_quic.status();
                        result
                    };
                    Ok(json!({"active":id,"generation":generation,"profiles":manager.settings.profiles.keys().collect::<Vec<_>>(),"groups":profile.groups(),"groupTypes":profile.group_types(),"selections":profile.selections(),"mode":mode,"nodes":profile.nodes(),"rules":profile.rules(),"rulesTotal":profile.rule_count(),
                        "diagnosticNodeIds":profile.diagnostic_node_ids(id), "globalModeIssue":global_mode_issue.map(|issue| issue.code()),
                        "diagnostics":diagnostics}))
                }
            };
        }
        let mut saved = manager.saved.lock().await;
        let current = self.snapshot();
        let Snapshot::Managed {
            id,
            generation,
            profile,
            mode,
            global_mode_issue,
            ..
        } = current.as_ref()
        else {
            unreachable!()
        };
        if let Operation::Preconnect { profile: expected, instance, enabled } = &operation {
            if id != expected || instance != crate::diagnostics::instance() {
                return Err(invalid("preconnect target changed"));
            }
            let changed = profile.set_preconnect(*enabled);
            return Ok(json!({"active":id,"instance":instance,"generation":generation,"enabled":enabled,"changed":changed}));
        }
        let next_id = match &operation {
            Operation::Apply { id } => id.clone(),
            _ => id.clone(),
        };
        let source = manager
            .settings
            .profiles
            .get(&next_id)
            .ok_or_else(|| invalid("unregistered profile"))?;
        let next_mode = match &operation {
            Operation::Mode { mode } => *mode,
            _ => *mode,
        };
        let mut replacement_inputs = None;
        let mut provider_errors = BTreeMap::new();
        let candidate = match operation {
            Operation::Select { group, member } => profile.select(&group, &member)?,
            Operation::Mode { .. } => profile.with_selections()?,
            Operation::Refresh => {
                let (inputs, result, issues) = provider_refresh::candidate(
                    &saved,
                    &next_id,
                    source,
                    &manager.base,
                    &manager.state_file,
                    profile.preconnect_override(),
                )
                .await?;
                provider_errors = issues;
                replacement_inputs = Some(inputs);
                result
            }
            Operation::Apply { .. } => {
                let empty = Choices::new();
                let inputs =
                    Profile::read_inputs(source, &manager.base, false, &BTreeMap::new()).await?;
                let (inputs, result) = Profile::compile(
                    inputs,
                    saved.choices.get(&next_id).unwrap_or(&empty),
                    source,
                    &manager.base,
                    if *id == next_id { profile.preconnect_override() } else { manager.settings.landing_preconnect },
                )
                .await?;
                replacement_inputs = Some(inputs);
                result
            }
            Operation::Status
            | Operation::Preconnect { .. }
            | Operation::Probe { .. }
            | Operation::ProbePair { .. }
            | Operation::Connections
            | Operation::RefreshProviders => unreachable!(),
        };
        if *id == next_id
            && profile.fingerprint() == candidate.fingerprint()
            && profile.selections() == candidate.selections()
            && *mode == next_mode
        {
            return Ok(
                json!({"active":id,"generation":generation,"changed":false,"providerErrors":provider_errors}),
            );
        }
        // Optional operator-provided test destination; never probe on an explicit DIRECT route.
        let override_route = override_for(next_mode, &candidate, &manager.settings)?;
        if let Some(target) = &manager.probe {
            let route = override_route
                .as_ref()
                .map(|v| &v.1)
                .unwrap_or_else(|| candidate.route(target));
            if !matches!(route, Route::Proxy { .. }) {
                return Err(invalid("candidate probe route must use a front"));
            }
            timeout(
                self.budget,
                crate::dns::scope(candidate.dns(), crate::open_route(route, target)),
            )
            .await?
            .map_err(|_| {
                io::Error::other("candidate connection failed; previous policy retained")
            })?;
        }
        let generation = generation
            .checked_add(1)
            .ok_or_else(|| invalid("generation overflow"))?;
        let mut choices = saved.choices.clone();
        choices.insert(next_id.clone(), candidate.selections().clone());
        let next = Saved {
            active: next_id.clone(),
            generation,
            choices,
            mode: next_mode,
            fingerprint: Some(candidate.fingerprint()),
            cached: match &replacement_inputs {
                Some(inputs) => save_inputs(&manager.state_file, source, inputs)?,
                None => saved.cached.clone(),
            },
        };
        persist(&manager.state_file, &next)?;
        let mut current = self.current.write().expect("snapshot lock poisoned");
        if let Some(standby) = current.standby() {
            standby.retire();
        }
        *current = Arc::new(Snapshot::Managed {
            id: next_id.clone(),
            generation,
            profile: candidate,
            mode: next_mode,
            override_route,
            global_mode_issue: if *mode == next_mode && *id == next_id {
                *global_mode_issue
            } else {
                None
            },
        });
        self.generations.send_replace(generation);
        remove_stale_cache(
            &manager.state_file,
            saved.cached.as_ref(),
            next.cached.as_ref(),
        );
        *saved = next;
        Ok(
            json!({"active":next_id,"generation":generation,"changed":true,"providerErrors":provider_errors}),
        )
    }
}

const STATE_LIMIT: usize = 2 * 1024 * 1024;
const INPUT_LIMIT: usize = elysium_world::subscription::MAX_INPUT_BYTES * 6 + 64 * 1024;

fn remove_stale_cache(state: &Path, old: Option<&CacheKey>, new: Option<&CacheKey>) {
    if let Some(old) = old
        && !new.is_some_and(|new| new.contents == old.contents)
    {
        let _ = fs::remove_file(cached_path(state, old));
    }
}

fn lock_state(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = fs::symlink_metadata(
            path.parent()
                .ok_or_else(|| invalid("missing policy state directory"))?,
        )?;
        if !dir.is_dir() || dir.uid() != unsafe { libc::geteuid() } || dir.mode() & 0o077 != 0 {
            return Err(invalid("policy state directory must be owner-only"));
        }
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options.open(name)?;
    lock.try_lock()
        .map_err(|_| io::Error::other("policy state is in use"))?;
    Ok(lock)
}
fn read_inputs_cache(state: &Path, key: &CacheKey) -> io::Result<Inputs> {
    let mut data = Vec::new();
    File::open(cached_path(state, key))?
        .take(INPUT_LIMIT as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > INPUT_LIMIT || Sha256::digest(&data)[..] != key.contents {
        return Err(invalid("damaged subscription snapshot"));
    }
    serde_json::from_slice(&data).map_err(|_| invalid("invalid subscription snapshot"))
}
fn save_inputs(state: &Path, source: &str, inputs: &Inputs) -> io::Result<Option<CacheKey>> {
    if !inputs.has_remote_providers()
        && !source.starts_with("https://")
        && !source.starts_with("http://")
    {
        return Ok(None);
    }
    let data = serde_json::to_vec(inputs)?;
    if data.len() > INPUT_LIMIT {
        return Err(invalid("subscription snapshot too large"));
    }
    let key = CacheKey {
        source: Sha256::digest(source.as_bytes()).into(),
        contents: Sha256::digest(&data).into(),
    };
    write_atomic(&cached_path(state, &key), &data)?;
    Ok(Some(key))
}

fn persist(path: &Path, saved: &Saved) -> io::Result<()> {
    let json = serde_json::to_vec(saved)?;
    if json.len() > STATE_LIMIT {
        return Err(invalid("saved state too large"));
    }
    write_atomic(path, &json)
}
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    // The control socket's exclusive lock owns both names inside a private directory.
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && File::open(parent).and_then(|f| f.sync_all()).is_err()
    {
        // Rename already committed. Publish the matching in-memory version in this process.
        eprintln!("policy state renamed; directory sync failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
