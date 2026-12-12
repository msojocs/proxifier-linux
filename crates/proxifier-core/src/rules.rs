use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use globset::{GlobBuilder, GlobMatcher};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use proxifier_common::FastAction;
use thiserror::Error;

use crate::config::{
    InterfaceUnavailableBehavior, ProfileConfig, RuleAction, RuleConfig, RuleProtocol,
};
use crate::proxy::EffectiveInterface;

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        source: globset::Error,
    },
    #[error("invalid host specification '{0}'")]
    InvalidHost(String),
    #[error("invalid port specification '{0}'")]
    InvalidPort(String),
    #[error("invalid UID specification '{0}'")]
    InvalidUid(String),
}

/// Connection attributes evaluated against compiled proxification rules.
#[derive(Debug, Clone)]
pub struct MatchContext<'a> {
    /// Executable basename (e.g. `curl`).
    pub app_name: &'a str,
    /// Full executable path if resolved from `/proc/<pid>/exe` (e.g. `/usr/bin/curl`).
    pub exe_path: Option<&'a str>,
    /// Target destination IP address.
    pub dst_ip: IpAddr,
    /// Optional resolved or sniffed target hostname (e.g. `example.com`).
    pub dst_host: Option<&'a str>,
    /// Target destination port.
    pub dst_port: u16,
    /// Transport protocol (`Tcp` or `Udp`).
    pub protocol: RuleProtocol,
    /// Optional Linux user ID of the originating process.
    pub uid: Option<u32>,
    /// Optional Linux cgroup v2 path of the originating process (from `/proc/<pid>/cgroup`).
    pub cgroup_path: Option<&'a str>,
    /// Optional container ID extracted from the cgroup path (Docker / containerd / Podman / LXC).
    pub container_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_name: String,
    pub action: RuleAction,
    pub interface: EffectiveInterface,
}

pub fn network_interface_is_available(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(Path::new("/sys/class/net").join(name).join("flags"))
    else {
        return false;
    };
    let flags = raw.trim();
    let flags = flags.strip_prefix("0x").unwrap_or(flags);
    u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & 0x1 != 0)
}

/// Safe kernel fast-path offload entries compiled from leading IP-only rules,
/// unshadowed exact-comm process rules, and smart default-Direct cover sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelOffloadPlan {
    pub v4_cidrs: Vec<(Ipv4Net, FastAction)>,
    pub v6_cidrs: Vec<(Ipv6Net, FastAction)>,
    /// Lowercase NUL-padded kernel `comm` (`<= 15` bytes) -> `FastAction` entries.
    pub comm_policies: Vec<([u8; 16], FastAction)>,
    /// When true and `default_fast_action` is `DirectWithStats`, foreign network namespace
    /// sockets (e.g. Docker containers) are still routed to userspace for rule evaluation.
    pub force_inspect_containers: bool,
    /// Global default action for the kernel when no fast rule matches.
    pub default_fast_action: FastAction,
}

#[derive(Debug)]
enum AppPattern {
    ExactName(String),
    ExactPath(String),
    Glob {
        matcher: GlobMatcher,
        match_full_path: bool,
    },
}

impl AppPattern {
    fn parse(raw: &str) -> Result<Self, RuleError> {
        let s = raw.trim();
        let has_wildcard = s.contains('*') || s.contains('?') || s.contains('[');
        let has_slash = s.contains('/');
        if !has_wildcard {
            if has_slash {
                Ok(Self::ExactPath(s.to_string()))
            } else {
                Ok(Self::ExactName(s.to_ascii_lowercase()))
            }
        } else {
            let matcher = GlobBuilder::new(s)
                .case_insensitive(!has_slash)
                .build()
                .map_err(|source| RuleError::InvalidGlob {
                    pattern: s.to_string(),
                    source,
                })?
                .compile_matcher();
            Ok(Self::Glob {
                matcher,
                match_full_path: has_slash,
            })
        }
    }

    fn matches(&self, app_name: &str, exe_path: Option<&str>) -> bool {
        match self {
            Self::ExactName(name) => {
                if app_name.eq_ignore_ascii_case(name) {
                    return true;
                }
                if let Some(p) = exe_path
                    && let Some(base) = Path::new(p).file_name().and_then(|f| f.to_str())
                {
                    return base.eq_ignore_ascii_case(name);
                }
                false
            }
            Self::ExactPath(path) => exe_path.is_some_and(|p| p == path),
            Self::Glob {
                matcher,
                match_full_path,
            } => {
                if *match_full_path {
                    exe_path.is_some_and(|p| matcher.is_match(p))
                } else {
                    if matcher.is_match(app_name) {
                        return true;
                    }
                    exe_path
                        .and_then(|p| Path::new(p).file_name().and_then(|f| f.to_str()))
                        .is_some_and(|base| matcher.is_match(base))
                }
            }
        }
    }
}

#[derive(Debug)]
enum HostPattern {
    Ip(IpAddr),
    Cidr(IpNet),
    IpRangeV4(u32, u32),
    IpRangeV6(u128, u128),
    DomainExact(String),
    DomainWildcard(GlobMatcher),
}

impl HostPattern {
    fn parse(raw: &str) -> Result<Self, RuleError> {
        let s = raw.trim().trim_end_matches('.');
        if s.is_empty() {
            return Err(RuleError::InvalidHost(raw.to_string()));
        }

        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }

        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Self::Cidr(net));
        }

        // IP range: "192.168.1.1-192.168.1.254"
        if let Some((start_s, end_s)) = s.split_once('-')
            && let (Ok(start), Ok(end)) = (
                start_s.trim().parse::<IpAddr>(),
                end_s.trim().parse::<IpAddr>(),
            )
        {
            match (start, end) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    let lo = u32::from(a);
                    let hi = u32::from(b);
                    if lo <= hi {
                        return Ok(Self::IpRangeV4(lo, hi));
                    }
                    return Err(RuleError::InvalidHost(raw.to_string()));
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    let lo = u128::from(a);
                    let hi = u128::from(b);
                    if lo <= hi {
                        return Ok(Self::IpRangeV6(lo, hi));
                    }
                    return Err(RuleError::InvalidHost(raw.to_string()));
                }
                _ => return Err(RuleError::InvalidHost(raw.to_string())),
            }
        }

        let lower = s.to_ascii_lowercase();
        if lower.contains('*') || lower.contains('?') {
            let matcher = GlobBuilder::new(&lower)
                .case_insensitive(true)
                .build()
                .map_err(|source| RuleError::InvalidGlob {
                    pattern: raw.to_string(),
                    source,
                })?
                .compile_matcher();
            Ok(Self::DomainWildcard(matcher))
        } else {
            Ok(Self::DomainExact(lower))
        }
    }

    fn matches(&self, dst_ip: IpAddr, dst_host: Option<&str>) -> bool {
        let normalized_ip = normalize_ip(dst_ip);
        match self {
            Self::Ip(ip) => normalize_ip(*ip) == normalized_ip,
            Self::Cidr(net) => net.contains(&normalized_ip),
            Self::IpRangeV4(lo, hi) => match normalized_ip {
                IpAddr::V4(v4) => {
                    let n = u32::from(v4);
                    n >= *lo && n <= *hi
                }
                IpAddr::V6(_) => false,
            },
            Self::IpRangeV6(lo, hi) => match normalized_ip {
                IpAddr::V6(v6) => {
                    let n = u128::from(v6);
                    n >= *lo && n <= *hi
                }
                IpAddr::V4(_) => false,
            },
            Self::DomainExact(domain) => dst_host
                .map(|h| h.trim_end_matches('.'))
                .is_some_and(|h| h.eq_ignore_ascii_case(domain)),
            Self::DomainWildcard(matcher) => dst_host
                .map(|h| h.trim_end_matches('.'))
                .is_some_and(|h| matcher.is_match(h)),
        }
    }

    fn as_cidr(&self) -> Option<IpNet> {
        match self {
            Self::Ip(IpAddr::V4(v4)) => Some(IpNet::V4(Ipv4Net::new(*v4, 32).ok()?)),
            Self::Ip(IpAddr::V6(v6)) => Some(IpNet::V6(Ipv6Net::new(*v6, 128).ok()?)),
            Self::Cidr(net) => Some(*net),
            _ => None,
        }
    }

    fn is_domain_pattern(&self) -> bool {
        matches!(self, Self::DomainExact(_) | Self::DomainWildcard(_))
    }
}

#[derive(Debug, Clone, Copy)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn parse_list(specs: &[String]) -> Result<Vec<Self>, RuleError> {
        let mut ranges = Vec::new();
        for spec in specs {
            for token in spec.split([';', ',']) {
                let t = token.trim();
                if t.is_empty() {
                    continue;
                }
                if let Some((a, b)) = t.split_once('-') {
                    let start: u16 = a
                        .trim()
                        .parse()
                        .map_err(|_| RuleError::InvalidPort(t.to_string()))?;
                    let end: u16 = b
                        .trim()
                        .parse()
                        .map_err(|_| RuleError::InvalidPort(t.to_string()))?;
                    if start > end {
                        return Err(RuleError::InvalidPort(t.to_string()));
                    }
                    ranges.push(Self { start, end });
                } else {
                    let p: u16 = t
                        .parse()
                        .map_err(|_| RuleError::InvalidPort(t.to_string()))?;
                    ranges.push(Self { start: p, end: p });
                }
            }
        }
        Ok(ranges)
    }

    #[inline]
    fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Debug, Clone, Copy)]
struct UidRange {
    start: u32,
    end: u32,
}

impl UidRange {
    fn parse_list(specs: &[String]) -> Result<Vec<Self>, RuleError> {
        let mut ranges = Vec::new();
        for spec in specs {
            for token in spec.split([';', ',']) {
                let t = token.trim();
                if t.is_empty() {
                    continue;
                }
                if let Some((a, b)) = t.split_once('-') {
                    let start: u32 = a
                        .trim()
                        .parse()
                        .map_err(|_| RuleError::InvalidUid(t.to_string()))?;
                    let end: u32 = b
                        .trim()
                        .parse()
                        .map_err(|_| RuleError::InvalidUid(t.to_string()))?;
                    if start > end {
                        return Err(RuleError::InvalidUid(t.to_string()));
                    }
                    ranges.push(Self { start, end });
                } else {
                    let uid: u32 = t
                        .parse()
                        .map_err(|_| RuleError::InvalidUid(t.to_string()))?;
                    ranges.push(Self {
                        start: uid,
                        end: uid,
                    });
                }
            }
        }
        Ok(ranges)
    }

    #[inline]
    fn contains(&self, uid: u32) -> bool {
        uid >= self.start && uid <= self.end
    }
}

#[derive(Debug)]
enum TextPattern {
    Exact(String),
    Prefix(String),
    Glob(GlobMatcher),
}

impl TextPattern {
    fn parse(raw: &str, prefix_match_if_plain: bool) -> Result<Self, RuleError> {
        let s = raw.trim();
        if s.contains('*') || s.contains('?') || s.contains('[') {
            let matcher = GlobBuilder::new(s)
                .case_insensitive(false)
                .build()
                .map_err(|source| RuleError::InvalidGlob {
                    pattern: s.to_string(),
                    source,
                })?
                .compile_matcher();
            Ok(Self::Glob(matcher))
        } else if prefix_match_if_plain {
            Ok(Self::Prefix(s.to_ascii_lowercase()))
        } else {
            Ok(Self::Exact(s.to_string()))
        }
    }

    fn matches(&self, val: &str) -> bool {
        match self {
            Self::Exact(exact) => val == exact || val.starts_with(&format!("{exact}/")),
            Self::Prefix(prefix) => val.to_ascii_lowercase().starts_with(prefix),
            Self::Glob(matcher) => matcher.is_match(val),
        }
    }

    fn raw_str(&self) -> &str {
        match self {
            Self::Exact(s) | Self::Prefix(s) => s.as_str(),
            Self::Glob(m) => m.glob().glob(),
        }
    }
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    enabled: bool,
    apps: Vec<AppPattern>,
    hosts: Vec<HostPattern>,
    ports: Vec<PortRange>,
    protocols: Vec<RuleProtocol>,
    uids: Vec<UidRange>,
    cgroups: Vec<TextPattern>,
    container_ids: Vec<TextPattern>,
    action: RuleAction,
    interface: Option<String>,
    interface_unavailable: InterfaceUnavailableBehavior,
}

impl CompiledRule {
    fn compile(cfg: &RuleConfig) -> Result<Self, RuleError> {
        let apps = cfg
            .applications
            .iter()
            .flat_map(|s| s.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(AppPattern::parse)
            .collect::<Result<Vec<_>, _>>()?;

        let hosts = cfg
            .target_hosts
            .iter()
            .flat_map(|s| s.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(HostPattern::parse)
            .collect::<Result<Vec<_>, _>>()?;

        let ports = PortRange::parse_list(&cfg.target_ports)?;
        let uids = UidRange::parse_list(&cfg.uids)?;
        let cgroups = cfg
            .cgroups
            .iter()
            .flat_map(|s| s.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| TextPattern::parse(s, false))
            .collect::<Result<Vec<_>, _>>()?;
        let container_ids = cfg
            .container_ids
            .iter()
            .flat_map(|s| s.split(';'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| TextPattern::parse(s, true))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            name: cfg.name.clone(),
            enabled: cfg.enabled,
            apps,
            hosts,
            ports,
            protocols: cfg.protocols.clone(),
            uids,
            cgroups,
            container_ids,
            action: cfg.action.clone(),
            interface: cfg.interface.clone(),
            interface_unavailable: cfg.interface_unavailable,
        })
    }

    fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.protocols.is_empty() && !self.protocols.contains(&ctx.protocol) {
            return false;
        }
        if !self.uids.is_empty()
            && !ctx
                .uid
                .is_some_and(|u| self.uids.iter().any(|r| r.contains(u)))
        {
            return false;
        }
        if !self.cgroups.is_empty()
            && !ctx
                .cgroup_path
                .is_some_and(|cg| self.cgroups.iter().any(|p| p.matches(cg)))
        {
            return false;
        }
        if !self.container_ids.is_empty()
            && !ctx
                .container_id
                .is_some_and(|cid| self.container_ids.iter().any(|p| p.matches(cid)))
        {
            return false;
        }
        if !self.apps.is_empty()
            && !self.apps.iter().any(|p| p.matches(ctx.app_name, ctx.exe_path))
        {
            return false;
        }
        if !self.hosts.is_empty()
            && !self
                .hosts
                .iter()
                .any(|p| p.matches(ctx.dst_ip, ctx.dst_host))
        {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|r| r.contains(ctx.dst_port)) {
            return false;
        }
        true
    }
}

#[derive(Debug)]
pub struct CompiledRuleSet {
    rules: Vec<CompiledRule>,
    default_action: RuleAction,
    has_domain_rules: bool,
}

impl CompiledRuleSet {
    pub fn compile(profile: &ProfileConfig) -> Result<Self, RuleError> {
        let rules = profile
            .rules
            .iter()
            .map(CompiledRule::compile)
            .collect::<Result<Vec<_>, _>>()?;
        let has_domain_rules = rules
            .iter()
            .any(|r| r.enabled && r.hosts.iter().any(HostPattern::is_domain_pattern));
        Ok(Self {
            rules,
            default_action: profile.default_action.clone(),
            has_domain_rules,
        })
    }

    /// Returns true if any enabled rule matches on domain names (useful for deciding
    /// whether protocol sniffing can affect rule outcome).
    pub fn has_domain_rules(&self) -> bool {
        self.has_domain_rules
    }

    /// Evaluates rules strictly top-to-bottom (first match wins), with a built-in
    /// loopback protection guard unless explicitly overridden.
    pub fn evaluate(&self, ctx: &MatchContext<'_>) -> RuleMatch {
        self.evaluate_with(ctx, network_interface_is_available)
    }

    pub fn evaluate_with(
        &self,
        ctx: &MatchContext<'_>,
        interface_available: impl Fn(&str) -> bool,
    ) -> RuleMatch {
        if is_loopback(ctx.dst_ip) {
            return RuleMatch {
                rule_name: "Localhost (Built-in)".to_string(),
                action: RuleAction::Direct,
                interface: EffectiveInterface::Inherit,
            };
        }

        for rule in &self.rules {
            if !rule.matches(ctx) {
                continue;
            }
            let interface = match rule.interface.as_deref() {
                None => EffectiveInterface::Inherit,
                Some(name) if interface_available(name) => {
                    EffectiveInterface::Bind(name.to_string())
                }
                Some(_) => match rule.interface_unavailable {
                    InterfaceUnavailableBehavior::UseSystemDefault => {
                        EffectiveInterface::SystemDefault
                    }
                    InterfaceUnavailableBehavior::IgnoreRule => continue,
                },
            };
            return RuleMatch {
                rule_name: rule.name.clone(),
                action: rule.action.clone(),
                interface,
            };
        }

        RuleMatch {
            rule_name: "Default".to_string(),
            action: self.default_action.clone(),
            interface: EffectiveInterface::Inherit,
        }
    }

    /// Compiles a semantically sound kernel fast-path offload plan without DNS-backed
    /// smart default-Direct acceleration.
    pub fn build_kernel_offload_plan(&self) -> KernelOffloadPlan {
        self.build_kernel_offload_plan_for_profile(false, None, None)
    }

    /// Compiles a semantically sound kernel fast-path offload plan for a profile.
    ///
    /// - Leading enabled rules that depend *solely* on IP/CIDR targets and map to `Direct` or
    ///   `Block` are pushed to eBPF `LpmTrie`.
    /// - Unshadowed exact-comm (`<= 15` bytes) `Direct`/`Block` rules are pushed to
    ///   `COMM_FAST_POLICY`.
    /// - When `default_action == Direct` and every non-Direct rule can be soundly covered in
    ///   kernel space (via `COMM_FAST_POLICY`, `FAST_CIDR`, `force_inspect_containers`, and
    ///   `DNS -> INTERCEPT_IPS` when `dns_enabled == true`), sets `default_fast_action` to
    ///   `DirectWithStats` so **all** unmatched/Direct apps (such as RustDesk P2P) pass straight
    ///   through the kernel untouched with zero-copy stats — no manual Direct rule needed.
    pub fn build_kernel_offload_plan_for_profile(
        &self,
        dns_enabled: bool,
        fake_ip_v4: Option<Ipv4Net>,
        fake_ip_v6: Option<Ipv6Net>,
    ) -> KernelOffloadPlan {
        let mut plan = KernelOffloadPlan {
            v4_cidrs: Vec::new(),
            v6_cidrs: Vec::new(),
            comm_policies: Vec::new(),
            force_inspect_containers: false,
            default_fast_action: FastAction::InspectInUserspace,
        };

        let mut all_rules_offloaded = true;
        let mut cidr_prefix_end = 0usize;

        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                cidr_prefix_end = idx + 1;
                continue;
            }
            let fast_action = match rule.action {
                RuleAction::Direct => FastAction::DirectWithStats,
                RuleAction::Block => FastAction::Block,
                RuleAction::Proxy { .. } | RuleAction::Chain { .. } => {
                    all_rules_offloaded = false;
                    break;
                }
            };

            if !rule.apps.is_empty()
                || !rule.ports.is_empty()
                || !rule.protocols.is_empty()
                || !rule.uids.is_empty()
                || !rule.cgroups.is_empty()
                || !rule.container_ids.is_empty()
                || rule.interface.is_some()
                || rule.hosts.is_empty()
            {
                all_rules_offloaded = false;
                break;
            }

            let mut rule_cidrs = Vec::with_capacity(rule.hosts.len());
            let mut all_cidr = true;
            for h in &rule.hosts {
                if let Some(net) = h.as_cidr() {
                    rule_cidrs.push(net);
                } else {
                    all_cidr = false;
                    break;
                }
            }

            if !all_cidr {
                all_rules_offloaded = false;
                break;
            }

            for net in rule_cidrs {
                match net {
                    IpNet::V4(v4) => plan.v4_cidrs.push((v4, fast_action)),
                    IpNet::V6(v6) => plan.v6_cidrs.push((v6, fast_action)),
                }
            }
            cidr_prefix_end = idx + 1;
        }

        // Collect unshadowed exact-comm process rules (`Direct` / `Block` only, no destination,
        // port, protocol, uid, cgroup, container_id, or outbound interface constraints).
        let mut seen_comms: HashSet<[u8; 16]> = HashSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let fast_action = match rule.action {
                RuleAction::Direct => FastAction::DirectWithStats,
                RuleAction::Block => FastAction::Block,
                RuleAction::Proxy { .. } | RuleAction::Chain { .. } => continue,
            };
            if rule.apps.is_empty()
                || !rule.hosts.is_empty()
                || !rule.ports.is_empty()
                || !rule.protocols.is_empty()
                || !rule.uids.is_empty()
                || !rule.cgroups.is_empty()
                || !rule.container_ids.is_empty()
                || rule.interface.is_some()
            {
                continue;
            }

            for app in &rule.apps {
                let AppPattern::ExactName(name) = app else {
                    continue;
                };
                let bytes = name.as_bytes();
                if bytes.is_empty() || bytes.len() > 15 {
                    continue;
                }
                let mut key = [0u8; 16];
                key[..bytes.len()].copy_from_slice(bytes);
                if seen_comms.contains(&key) {
                    continue;
                }

                // Verify no earlier enabled rule outside the offloaded CIDR prefix can match
                // this process name with a different action or interface.
                let shadowed = self.rules[cidr_prefix_end..idx].iter().any(|earlier| {
                    if !earlier.enabled {
                        return false;
                    }
                    // If the earlier rule restricts apps and none match `name`, it cannot shadow.
                    if !earlier.apps.is_empty()
                        && !earlier.apps.iter().any(|p| p.matches(name, None))
                    {
                        return false;
                    }
                    // If the earlier rule has the exact same fast action and no custom interface,
                    // it doesn't conflict either.
                    let same_action = matches!(
                        (&earlier.action, fast_action),
                        (RuleAction::Direct, FastAction::DirectWithStats)
                            | (RuleAction::Block, FastAction::Block)
                    ) && earlier.interface.is_none();
                    !same_action
                });

                if !shadowed {
                    seen_comms.insert(key);
                    plan.comm_policies.push((key, fast_action));
                }
            }
        }

        if all_rules_offloaded {
            plan.default_fast_action = match self.default_action {
                RuleAction::Direct => FastAction::DirectWithStats,
                RuleAction::Block => FastAction::Block,
                RuleAction::Proxy { .. } | RuleAction::Chain { .. } => FastAction::RedirectProxy,
            };
            return plan;
        }

        // Smart Default-Direct Kernel Fast-Path:
        // If `default_action == Direct`, built-in DNS is enabled, and every remaining non-Direct
        // rule can be soundly covered by kernel selectors (`COMM_FAST_POLICY`, `FAST_CIDR`,
        // `force_inspect_containers`, and `DNS -> INTERCEPT_IPS`), keep all other traffic natively
        // in kernel (`DirectWithStats`).
        if self.default_action == RuleAction::Direct && dns_enabled {
            let mut can_default_direct = true;
            let mut need_inspect_containers = false;
            let mut extra_comms: Vec<[u8; 16]> = Vec::new();
            let mut extra_v4_cidrs: Vec<Ipv4Net> = Vec::new();
            let mut extra_v6_cidrs: Vec<Ipv6Net> = Vec::new();

            for rule in &self.rules[cidr_prefix_end..] {
                if !rule.enabled {
                    continue;
                }
                if rule.action == RuleAction::Direct && rule.interface.is_none() {
                    continue;
                }

                // 1. App-scoped rule: soundly over-approximate exact names and exact paths by
                //    their 15-byte kernel `comm` (lowercase) in `COMM_FAST_POLICY`.
                if !rule.apps.is_empty() {
                    let mut all_comm_coverable = true;
                    for app in &rule.apps {
                        let comm_candidate: Option<String> = match app {
                            AppPattern::ExactName(name) if !name.is_empty() => {
                                Some(name.to_ascii_lowercase())
                            }
                            AppPattern::ExactPath(path) => Path::new(path)
                                .file_name()
                                .and_then(|f| f.to_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_ascii_lowercase()),
                            _ => None,
                        };
                        if let Some(name) = comm_candidate {
                            let bytes = name.as_bytes();
                            let len = bytes.len().min(15);
                            let mut key = [0u8; 16];
                            key[..len].copy_from_slice(&bytes[..len]);
                            extra_comms.push(key);
                        } else {
                            all_comm_coverable = false;
                            break;
                        }
                    }
                    if !all_comm_coverable {
                        can_default_direct = false;
                        break;
                    }
                    continue;
                }

                // 2. Container / container-cgroup rule: cover via `force_inspect_containers`
                //    (plus `dockerd` comm if the cgroup filter references docker).
                if !rule.container_ids.is_empty() {
                    need_inspect_containers = true;
                    continue;
                }
                if !rule.cgroups.is_empty() {
                    let all_container_cgroups = rule.cgroups.iter().all(|p| {
                        let s = p.raw_str().to_ascii_lowercase();
                        s.contains("docker")
                            || s.contains("containerd")
                            || s.contains("podman")
                            || s.contains("libpod")
                            || s.contains("crio")
                            || s.contains("kubepods")
                    });
                    if !all_container_cgroups {
                        can_default_direct = false;
                        break;
                    }
                    need_inspect_containers = true;
                    if rule
                        .cgroups
                        .iter()
                        .any(|p| p.raw_str().to_ascii_lowercase().contains("docker"))
                    {
                        let mut key = [0u8; 16];
                        key[..7].copy_from_slice(b"dockerd");
                        extra_comms.push(key);
                    }
                    continue;
                }

                // 3. Host-scoped rule (no uids): cover IP/CIDR via `FAST_CIDR` and domains via
                //    `DNS -> INTERCEPT_IPS` (requires built-in DNS to be enabled).
                if !rule.hosts.is_empty() && rule.uids.is_empty() {
                    let mut hosts_ok = true;
                    for h in &rule.hosts {
                        if let Some(net) = h.as_cidr() {
                            match net {
                                IpNet::V4(v4) => extra_v4_cidrs.push(v4),
                                IpNet::V6(v6) => extra_v6_cidrs.push(v6),
                            }
                        } else if h.is_domain_pattern() {
                            if !dns_enabled {
                                hosts_ok = false;
                                break;
                            }
                        } else {
                            // IP ranges cannot be represented in LPM trie without splitting.
                            hosts_ok = false;
                            break;
                        }
                    }
                    if !hosts_ok {
                        can_default_direct = false;
                        break;
                    }
                    continue;
                }

                // Any other rule (e.g. port-only, protocol-only, uid-only, or match-all Proxy)
                // requires userspace inspection by default.
                can_default_direct = false;
                break;
            }

            if can_default_direct {
                plan.default_fast_action = FastAction::DirectWithStats;
                plan.force_inspect_containers = need_inspect_containers;

                for key in extra_comms {
                    if seen_comms.insert(key) {
                        plan.comm_policies
                            .push((key, FastAction::InspectInUserspace));
                    }
                }

                // Always inspect Fake-IP pools so Fake-IPs never leak directly out to the wire.
                if let Some(v4) = fake_ip_v4
                    && !plan.v4_cidrs.iter().any(|(existing, _)| existing.contains(&v4))
                {
                    plan.v4_cidrs.push((v4, FastAction::InspectInUserspace));
                }
                if let Some(v6) = fake_ip_v6
                    && !plan.v6_cidrs.iter().any(|(existing, _)| existing.contains(&v6))
                {
                    plan.v6_cidrs.push((v6, FastAction::InspectInUserspace));
                }

                for v4 in extra_v4_cidrs {
                    if !plan.v4_cidrs.iter().any(|(existing, _)| existing.contains(&v4)) {
                        plan.v4_cidrs.push((v4, FastAction::InspectInUserspace));
                    }
                }
                for v6 in extra_v6_cidrs {
                    if !plan.v6_cidrs.iter().any(|(existing, _)| existing.contains(&v6)) {
                        plan.v6_cidrs.push((v6, FastAction::InspectInUserspace));
                    }
                }
            }
        }

        plan
    }

    /// Returns `true` if any enabled non-Direct (or custom-interface) rule contains a domain
    /// pattern matching `domain`. Used by the built-in DNS server to dynamically populate
    /// `INTERCEPT_IPS_V4/V6` in eBPF before replying to the client.
    pub fn domain_may_need_userspace(&self, domain: &str) -> bool {
        let dummy_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if rule.action == RuleAction::Direct && rule.interface.is_none() {
                continue;
            }
            if rule
                .hosts
                .iter()
                .any(|h| h.is_domain_pattern() && h.matches(dummy_ip, Some(domain)))
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` if a DNS query for `domain` (optionally attributed to a process) could
    /// potentially match a `Proxy` or `Chain` rule (or `Proxy`/`Chain` default action), meaning
    /// Fake-IP resolution is meaningful if local DNS is unavailable.
    ///
    /// When this returns `false`, returning a Fake-IP would only force a Direct connection
    /// through userspace (breaking P2P hole-punching and blackholing non-intercepted UDP).
    pub fn dns_query_may_use_proxy(
        &self,
        domain: &str,
        app_name: Option<&str>,
        exe_path: Option<&str>,
        uid: Option<u32>,
        cgroup_path: Option<&str>,
        container_id: Option<&str>,
    ) -> bool {
        if matches!(
            self.default_action,
            RuleAction::Proxy { .. } | RuleAction::Chain { .. }
        ) {
            return true;
        }
        let dummy_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if !matches!(
                rule.action,
                RuleAction::Proxy { .. } | RuleAction::Chain { .. }
            ) {
                continue;
            }
            if !rule.apps.is_empty()
                && let Some(app) = app_name
                && !rule.apps.iter().any(|p| p.matches(app, exe_path))
            {
                continue;
            }
            if !rule.uids.is_empty()
                && let Some(u) = uid
                && !rule.uids.iter().any(|r| r.contains(u))
            {
                continue;
            }
            if !rule.cgroups.is_empty()
                && let Some(cg) = cgroup_path
                && !rule.cgroups.iter().any(|p| p.matches(cg))
            {
                continue;
            }
            if !rule.container_ids.is_empty()
                && app_name.is_some()
                && !container_id
                    .is_some_and(|cid| rule.container_ids.iter().any(|p| p.matches(cid)))
            {
                continue;
            }
            if !rule.hosts.is_empty()
                && !rule
                    .hosts
                    .iter()
                    .any(|h| h.is_domain_pattern() && h.matches(dummy_ip, Some(domain)))
            {
                continue;
            }
            return true;
        }
        false
    }

    /// Evaluates whether a specific process (identified by `app_name`, `exe_path`, `uid`,
    /// `cgroup_path`, and `container_id`) unconditionally maps to a kernel fast-path action
    /// (`DirectWithStats` or `Block`) regardless of destination host, port, or protocol.
    ///
    /// Used by `proxifierd` to populate `PID_FAST_POLICY` dynamically for processes matched by
    /// full-path globs, cgroups, container IDs, or a `Direct` default action.
    pub fn evaluate_process_fast_action(
        &self,
        app_name: &str,
        exe_path: Option<&str>,
        uid: Option<u32>,
        cgroup_path: Option<&str>,
        container_id: Option<&str>,
    ) -> Option<FastAction> {
        // Leading IP-only CIDR rules are already evaluated in eBPF `FAST_CIDR_V4/V6`
        // BEFORE `PID_FAST_POLICY`, so they cannot conflict with a per-PID fast action.
        let mut start_idx = 0usize;
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                start_idx = idx + 1;
                continue;
            }
            let is_cidr_offloadable = matches!(rule.action, RuleAction::Direct | RuleAction::Block)
                && rule.apps.is_empty()
                && rule.ports.is_empty()
                && rule.protocols.is_empty()
                && rule.uids.is_empty()
                && rule.cgroups.is_empty()
                && rule.container_ids.is_empty()
                && rule.interface.is_none()
                && !rule.hosts.is_empty()
                && rule.hosts.iter().all(|h| h.as_cidr().is_some());
            if is_cidr_offloadable {
                start_idx = idx + 1;
            } else {
                break;
            }
        }

        for rule in &self.rules[start_idx..] {
            if !rule.enabled {
                continue;
            }
            if !rule.apps.is_empty()
                && !rule.apps.iter().any(|p| p.matches(app_name, exe_path))
            {
                continue;
            }
            if !rule.uids.is_empty()
                && !uid.is_some_and(|u| rule.uids.iter().any(|r| r.contains(u)))
            {
                continue;
            }
            if !rule.cgroups.is_empty()
                && !cgroup_path
                    .is_some_and(|cg| rule.cgroups.iter().any(|p| p.matches(cg)))
            {
                continue;
            }
            if !rule.container_ids.is_empty()
                && !container_id
                    .is_some_and(|cid| rule.container_ids.iter().any(|p| p.matches(cid)))
            {
                continue;
            }

            // This rule CAN match this process. If it has destination/port/protocol filters
            // or a custom outbound interface, we cannot decide solely by PID in kernel space.
            if !rule.hosts.is_empty()
                || !rule.ports.is_empty()
                || !rule.protocols.is_empty()
                || rule.interface.is_some()
            {
                return None;
            }

            return match rule.action {
                RuleAction::Direct => Some(FastAction::DirectWithStats),
                RuleAction::Block => Some(FastAction::Block),
                RuleAction::Proxy { .. } | RuleAction::Chain { .. } => None,
            };
        }

        match self.default_action {
            RuleAction::Direct => Some(FastAction::DirectWithStats),
            RuleAction::Block => Some(FastAction::Block),
            RuleAction::Proxy { .. } | RuleAction::Chain { .. } => None,
        }
    }
}

#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

#[inline]
pub fn is_loopback(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4 == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v6) => v6.is_loopback() || v6 == Ipv6Addr::UNSPECIFIED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> ProfileConfig {
        ProfileConfig::from_toml_str(
            r#"
name = "Test"

[[proxies]]
id = "s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[chains]]
id = "c1"
chain_type = "redundancy"
members = [{ proxy_id = "s5" }]

[[rules]]
name = "LAN Direct"
target_hosts = ["10.0.0.0/8", "192.168.0.0/16"]
action = { type = "direct" }

[[rules]]
name = "Block Telemetry IP"
target_hosts = ["203.0.113.1-203.0.113.10"]
action = { type = "block" }

[[rules]]
name = "UDP QUIC via Chain"
protocols = ["udp"]
target_ports = ["443"]
action = { type = "chain", chain_id = "c1" }

[[rules]]
name = "Curl HTTPS via SOCKS5"
applications = ["curl", "/usr/local/bin/my-*"]
target_ports = ["443; 8443", "9000-9010"]
action = { type = "proxy", proxy_id = "s5" }

[[rules]]
name = "Example domain via SOCKS5"
target_hosts = ["*.example.com"]
action = { type = "proxy", proxy_id = "s5" }

[default_action]
type = "direct"
"#,
        )
        .unwrap()
    }

    #[test]
    fn evaluates_top_to_bottom_rules_including_protocol_and_chain() {
        let compiled = CompiledRuleSet::compile(&sample_profile()).unwrap();
        assert!(compiled.has_domain_rules());

        // UDP 443 hits chain rule
        let m = compiled.evaluate(&MatchContext {
            app_name: "chrome",
            exe_path: Some("/usr/bin/chrome"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
            protocol: RuleProtocol::Udp,
            uid: Some(1000),
            cgroup_path: None,
            container_id: None,
        });
        assert_eq!(m.rule_name, "UDP QUIC via Chain");
        assert_eq!(m.interface, EffectiveInterface::Inherit);
        assert_eq!(
            m.action,
            RuleAction::Chain {
                chain_id: "c1".into()
            }
        );

        // TCP 443 skips UDP rule and hits Curl rule
        let m = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: Some("/usr/bin/curl"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
            protocol: RuleProtocol::Tcp,
            uid: Some(1000),
            cgroup_path: None,
            container_id: None,
        });
        assert_eq!(m.rule_name, "Curl HTTPS via SOCKS5");

        // Domain wildcard match
        let m = compiled.evaluate(&MatchContext {
            app_name: "firefox",
            exe_path: Some("/usr/bin/firefox"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: Some("api.example.com"),
            dst_port: 80,
            protocol: RuleProtocol::Tcp,
            uid: Some(1000),
            cgroup_path: None,
            container_id: None,
        });
        assert_eq!(m.rule_name, "Example domain via SOCKS5");
    }

    #[test]
    fn evaluates_uid_cgroup_and_container_rules() {
        let profile = ProfileConfig::from_toml_str(
            r#"
name = "ContainerAndUid"

[[proxies]]
id = "s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[rules]]
name = "Docker Container Direct"
container_ids = ["deadbeef1234"]
action = { type = "direct" }

[[rules]]
name = "Podman Cgroup via Proxy"
cgroups = ["*/libpod-*.scope"]
action = { type = "proxy", proxy_id = "s5" }

[[rules]]
name = "UID Range Block"
uids = ["2000-2500", "3000"]
action = { type = "block" }

[default_action]
type = "direct"
"#,
        )
        .unwrap();

        let compiled = CompiledRuleSet::compile(&profile).unwrap();
        // Kernel offload must stop at the first rule because it filters by container_id
        assert_eq!(compiled.build_kernel_offload_plan().v4_cidrs.len(), 0);

        let m1 = compiled.evaluate(&MatchContext {
            app_name: "node",
            exe_path: None,
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
            protocol: RuleProtocol::Tcp,
            uid: Some(0),
            cgroup_path: Some("/system.slice/docker-deadbeef1234567890.scope"),
            container_id: Some("deadbeef1234567890"),
        });
        assert_eq!(m1.rule_name, "Docker Container Direct");

        let m2 = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: None,
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
            protocol: RuleProtocol::Tcp,
            uid: Some(1000),
            cgroup_path: Some("/user.slice/user-1000.slice/libpod-abcdef012345.scope"),
            container_id: Some("abcdef012345"),
        });
        assert_eq!(m2.rule_name, "Podman Cgroup via Proxy");

        let m3 = compiled.evaluate(&MatchContext {
            app_name: "wget",
            exe_path: None,
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 80,
            protocol: RuleProtocol::Tcp,
            uid: Some(2042),
            cgroup_path: None,
            container_id: None,
        });
        assert_eq!(m3.rule_name, "UID Range Block");
        assert_eq!(m3.action, RuleAction::Block);
    }

    fn any_context() -> MatchContext<'static> {
        MatchContext {
            app_name: "curl",
            exe_path: None,
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
            protocol: RuleProtocol::Tcp,
            uid: Some(1000),
            cgroup_path: None,
            container_id: None,
        }
    }

    #[test]
    fn evaluates_interface_binding_and_system_default_fallback() {
        let profile = ProfileConfig::from_toml_str(
            r#"
[[rules]]
name = "VPN Block"
interface = "wg0"
action = { type = "block" }
"#,
        )
        .unwrap();
        let compiled = CompiledRuleSet::compile(&profile).unwrap();

        let up = compiled.evaluate_with(&any_context(), |_| true);
        assert_eq!(up.rule_name, "VPN Block");
        assert_eq!(up.action, RuleAction::Block);
        assert_eq!(up.interface, EffectiveInterface::Bind("wg0".into()));

        let down = compiled.evaluate_with(&any_context(), |_| false);
        assert_eq!(down.rule_name, "VPN Block");
        assert_eq!(down.action, RuleAction::Block);
        assert_eq!(down.interface, EffectiveInterface::SystemDefault);
    }

    #[test]
    fn unavailable_interface_can_ignore_rule_and_continue() {
        let mut profile = ProfileConfig::from_toml_str(
            r#"
[[rules]]
name = "VPN Only"
interface = "wg0"
interface_unavailable = "ignore_rule"
action = { type = "block" }

[[rules]]
name = "Next Rule"
action = { type = "direct" }
"#,
        )
        .unwrap();
        let compiled = CompiledRuleSet::compile(&profile).unwrap();

        let down = compiled.evaluate_with(&any_context(), |_| false);
        assert_eq!(down.rule_name, "Next Rule");
        assert_eq!(down.interface, EffectiveInterface::Inherit);
        let up = compiled.evaluate_with(&any_context(), |_| true);
        assert_eq!(up.rule_name, "VPN Only");
        assert_eq!(up.interface, EffectiveInterface::Bind("wg0".into()));

        profile.rules.truncate(1);
        let compiled = CompiledRuleSet::compile(&profile).unwrap();
        let down = compiled.evaluate_with(&any_context(), |_| false);
        assert_eq!(down.rule_name, "Default");
        assert_eq!(down.action, RuleAction::Direct);
        assert_eq!(down.interface, EffectiveInterface::Inherit);
    }

    #[test]
    fn interface_rules_are_not_offloaded_to_kernel() {
        for action in ["direct", "block"] {
            let profile = ProfileConfig::from_toml_str(&format!(
                r#"
[[rules]]
name = "Interface Rule"
target_hosts = ["10.0.0.0/8"]
interface = "wg0"
action = {{ type = "{action}" }}

[[rules]]
name = "Plain CIDR"
target_hosts = ["192.168.0.0/16"]
action = {{ type = "direct" }}
"#
            ))
            .unwrap();
            let compiled = CompiledRuleSet::compile(&profile).unwrap();
            let plan = compiled.build_kernel_offload_plan();
            assert!(plan.v4_cidrs.is_empty());
            assert_eq!(plan.default_fast_action, FastAction::InspectInUserspace);
        }
        assert!(!network_interface_is_available("definitely-missing0"));
    }

    #[test]
    fn offload_plan_stops_at_non_cidr_rule() {
        let compiled = CompiledRuleSet::compile(&sample_profile()).unwrap();
        let plan = compiled.build_kernel_offload_plan();
        assert_eq!(plan.v4_cidrs.len(), 2);
        assert_eq!(plan.default_fast_action, FastAction::InspectInUserspace);
    }

    #[test]
    fn offloads_unshadowed_comm_direct_rules_and_evaluates_process_fast_action() {
        let profile = ProfileConfig::from_toml_str(
            r#"
[[proxies]]
id = "s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[rules]]
name = "LAN Direct"
target_hosts = ["192.168.0.0/16"]
action = { type = "direct" }

[[rules]]
name = "Chrome Proxy"
applications = ["chrome"]
action = { type = "proxy", proxy_id = "s5" }

[[rules]]
name = "RustDesk Direct"
applications = ["rustdesk"]
action = { type = "direct" }

[[rules]]
name = "GitHub Proxy"
target_hosts = ["*.github.com"]
action = { type = "proxy", proxy_id = "s5" }

[[rules]]
name = "Shadowed Direct"
applications = ["qbittorrent"]
action = { type = "direct" }
"#,
        )
        .unwrap();

        let compiled = CompiledRuleSet::compile(&profile).unwrap();
        let plan = compiled.build_kernel_offload_plan();

        let mut rustdesk_key = [0u8; 16];
        rustdesk_key[..8].copy_from_slice(b"rustdesk");
        let mut qbit_key = [0u8; 16];
        qbit_key[..11].copy_from_slice(b"qbittorrent");

        assert!(
            plan.comm_policies
                .contains(&(rustdesk_key, FastAction::DirectWithStats)),
            "rustdesk should be offloaded because Chrome Proxy does not shadow it"
        );
        assert!(
            !plan.comm_policies.iter().any(|(k, _)| k == &qbit_key),
            "qbittorrent is shadowed by any-app GitHub Proxy rule and must not be offloaded"
        );

        assert_eq!(
            compiled.evaluate_process_fast_action("rustdesk", Some("/usr/bin/rustdesk"), Some(1000), None, None),
            Some(FastAction::DirectWithStats)
        );
        assert_eq!(
            compiled.evaluate_process_fast_action("chrome", Some("/usr/bin/chrome"), Some(1000), None, None),
            None
        );
        assert_eq!(
            compiled.evaluate_process_fast_action("qbittorrent", None, Some(1000), None, None),
            None
        );
    }

    #[test]
    fn enables_smart_default_direct_when_dns_and_kernel_selectors_cover_all_proxy_rules() {
        let profile = ProfileConfig::from_toml_str(
            r#"
[[proxies]]
id = "local-socks5"
protocol = "socks5"
address = "127.0.0.1"
port = 7890

[[rules]]
name = "Private LAN Direct"
target_hosts = ["10.0.0.0/8", "192.168.0.0/16"]
action = { type = "direct" }

[[rules]]
name = "google"
target_hosts = ["*google*"]
action = { type = "proxy", proxy_id = "local-socks5" }

[[rules]]
name = "GitHub"
target_hosts = ["github.com", "*.github.com"]
action = { type = "proxy", proxy_id = "local-socks5" }

[[rules]]
name = "Chrome QUIC"
applications = ["chrome", "chromium"]
target_ports = ["443"]
protocols = ["udp"]
action = { type = "proxy", proxy_id = "local-socks5" }

[[rules]]
name = "Curl Exact Path"
applications = ["curl", "/usr/bin/curl"]
target_ports = ["80", "443"]
protocols = ["tcp"]
action = { type = "proxy", proxy_id = "local-socks5" }

[[rules]]
name = "Docker"
cgroups = ["/system.slice/docker-*.scope", "*/libpod-*.scope"]
action = { type = "proxy", proxy_id = "local-socks5" }

[default_action]
type = "direct"
"#,
        )
        .unwrap();

        let compiled = CompiledRuleSet::compile(&profile).unwrap();
        let fake_v4: Ipv4Net = "198.18.0.0/15".parse().unwrap();
        let plan = compiled.build_kernel_offload_plan_for_profile(true, Some(fake_v4), None);

        assert_eq!(plan.default_fast_action, FastAction::DirectWithStats);
        assert!(plan.force_inspect_containers);
        assert!(
            plan.v4_cidrs
                .contains(&(fake_v4, FastAction::InspectInUserspace))
        );

        let mut chrome_key = [0u8; 16];
        chrome_key[..6].copy_from_slice(b"chrome");
        assert!(
            plan.comm_policies
                .contains(&(chrome_key, FastAction::InspectInUserspace))
        );

        assert!(compiled.domain_may_need_userspace("api.github.com"));
        assert!(compiled.domain_may_need_userspace("play.googleapis.com"));
        assert!(!compiled.domain_may_need_userspace("rs-ny.rustdesk.com"));

        // Direct/P2P app resolving non-proxy domain should never receive Fake-IP.
        assert!(!compiled.dns_query_may_use_proxy(
            "rs-ny.rustdesk.com",
            Some("rustdesk"),
            Some("/usr/share/rustdesk/rustdesk"),
            Some(1000),
            Some("/user.slice/user-1000.slice/session-1.scope"),
            None,
        ));
        // Same app resolving a proxy-matched domain still allows Fake-IP fallback.
        assert!(compiled.dns_query_may_use_proxy(
            "api.github.com",
            Some("rustdesk"),
            Some("/usr/share/rustdesk/rustdesk"),
            Some(1000),
            Some("/user.slice/user-1000.slice/session-1.scope"),
            None,
        ));
        // App matched by a proxy rule (curl) allows Fake-IP fallback for any domain.
        assert!(compiled.dns_query_may_use_proxy(
            "example.com",
            Some("curl"),
            Some("/usr/bin/curl"),
            Some(1000),
            Some("/user.slice/user-1000.slice/session-1.scope"),
            None,
        ));

        // Without built-in DNS, domain rules require userspace SNI sniffing so default stays InspectInUserspace.
        let plan_no_dns = compiled.build_kernel_offload_plan_for_profile(false, None, None);
        assert_eq!(
            plan_no_dns.default_fast_action,
            FastAction::InspectInUserspace
        );
    }
}
