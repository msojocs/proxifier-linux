use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use globset::{GlobBuilder, GlobMatcher};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use proxifier_common::FastAction;
use thiserror::Error;

use crate::config::{ProfileConfig, RuleAction, RuleConfig};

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_name: String,
    pub action: RuleAction,
}

/// Safe kernel fast-path offload entries compiled from leading IP-only rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelOffloadPlan {
    pub v4_cidrs: Vec<(Ipv4Net, FastAction)>,
    pub v6_cidrs: Vec<(Ipv6Net, FastAction)>,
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

#[derive(Debug)]
struct CompiledRule {
    name: String,
    enabled: bool,
    apps: Vec<AppPattern>,
    hosts: Vec<HostPattern>,
    ports: Vec<PortRange>,
    action: RuleAction,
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

        Ok(Self {
            name: cfg.name.clone(),
            enabled: cfg.enabled,
            apps,
            hosts,
            ports,
            action: cfg.action.clone(),
        })
    }

    fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        if !self.enabled {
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
}

impl CompiledRuleSet {
    pub fn compile(profile: &ProfileConfig) -> Result<Self, RuleError> {
        let rules = profile
            .rules
            .iter()
            .map(CompiledRule::compile)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            rules,
            default_action: profile.default_action.clone(),
        })
    }

    /// Evaluates rules strictly top-to-bottom (first match wins), with a built-in
    /// loopback protection guard unless explicitly overridden.
    pub fn evaluate(&self, ctx: &MatchContext<'_>) -> RuleMatch {
        if is_loopback(ctx.dst_ip) {
            return RuleMatch {
                rule_name: "Localhost (Built-in)".to_string(),
                action: RuleAction::Direct,
            };
        }

        for rule in &self.rules {
            if rule.matches(ctx) {
                return RuleMatch {
                    rule_name: rule.name.clone(),
                    action: rule.action.clone(),
                };
            }
        }

        RuleMatch {
            rule_name: "Default".to_string(),
            action: self.default_action.clone(),
        }
    }

    /// Compiles a semantically sound kernel fast-path offload plan.
    ///
    /// Leading enabled rules that depend *solely* on IP/CIDR targets (no app or port
    /// filters) and map to `Direct` or `Block` can be safely pushed to eBPF `LpmTrie`.
    /// Once any rule depends on application, port, or hostname, we stop offloading
    /// subsequent CIDR rules so top-to-bottom rule precedence is strictly preserved.
    pub fn build_kernel_offload_plan(&self) -> KernelOffloadPlan {
        let mut plan = KernelOffloadPlan {
            v4_cidrs: Vec::new(),
            v6_cidrs: Vec::new(),
            default_fast_action: FastAction::InspectInUserspace,
        };

        let mut all_rules_offloaded = true;

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            let fast_action = match rule.action {
                RuleAction::Direct => FastAction::DirectWithStats,
                RuleAction::Block => FastAction::Block,
                RuleAction::Proxy { .. } => {
                    all_rules_offloaded = false;
                    break;
                }
            };

            if !rule.apps.is_empty() || !rule.ports.is_empty() || rule.hosts.is_empty() {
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
        }

        // If every enabled rule was safely offloaded to the kernel, we can also
        // apply the default action directly in kernel space when it's Direct or Block!
        if all_rules_offloaded {
            plan.default_fast_action = match self.default_action {
                RuleAction::Direct => FastAction::DirectWithStats,
                RuleAction::Block => FastAction::Block,
                RuleAction::Proxy { .. } => FastAction::RedirectProxy,
            };
        }

        plan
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

[[rules]]
name = "LAN Direct"
target_hosts = ["10.0.0.0/8", "192.168.0.0/16"]
action = { type = "direct" }

[[rules]]
name = "Block Telemetry IP"
target_hosts = ["203.0.113.1-203.0.113.10"]
action = { type = "block" }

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
    fn evaluates_top_to_bottom_rules() {
        let compiled = CompiledRuleSet::compile(&sample_profile()).unwrap();

        // Built-in localhost guard
        let m = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: Some("/usr/bin/curl"),
            dst_ip: "127.0.0.1".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
        });
        assert_eq!(m.action, RuleAction::Direct);

        // LAN CIDR hits rule 1 before curl rule 3
        let m = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: Some("/usr/bin/curl"),
            dst_ip: "10.1.2.3".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
        });
        assert_eq!(m.rule_name, "LAN Direct");
        assert_eq!(m.action, RuleAction::Direct);

        // IP range hits Block rule
        let m = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: Some("/usr/bin/curl"),
            dst_ip: "203.0.113.5".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
        });
        assert_eq!(m.rule_name, "Block Telemetry IP");
        assert_eq!(m.action, RuleAction::Block);

        // Curl on port 9005 hits Proxy rule
        let m = compiled.evaluate(&MatchContext {
            app_name: "curl",
            exe_path: Some("/usr/bin/curl"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 9005,
        });
        assert_eq!(
            m.action,
            RuleAction::Proxy {
                proxy_id: "s5".into()
            }
        );

        // Wildcard path match
        let m = compiled.evaluate(&MatchContext {
            app_name: "my-tool",
            exe_path: Some("/usr/local/bin/my-tool"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: None,
            dst_port: 443,
        });
        assert_eq!(m.rule_name, "Curl HTTPS via SOCKS5");

        // Domain wildcard match
        let m = compiled.evaluate(&MatchContext {
            app_name: "firefox",
            exe_path: Some("/usr/bin/firefox"),
            dst_ip: "93.184.216.34".parse().unwrap(),
            dst_host: Some("api.example.com"),
            dst_port: 80,
        });
        assert_eq!(m.rule_name, "Example domain via SOCKS5");
    }

    #[test]
    fn offload_plan_stops_at_non_cidr_rule() {
        let compiled = CompiledRuleSet::compile(&sample_profile()).unwrap();
        let plan = compiled.build_kernel_offload_plan();
        // Only rule 1 (LAN Direct) is pure CIDR; rule 2 uses IP range -> stops offloading.
        assert_eq!(plan.v4_cidrs.len(), 2);
        assert_eq!(plan.default_fast_action, FastAction::InspectInUserspace);
    }

    #[test]
    fn offload_plan_promotes_default_when_all_rules_offloaded() {
        let profile = ProfileConfig::from_toml_str(
            r#"
[[rules]]
name = "Block Bad Net"
target_hosts = ["198.51.100.0/24"]
action = { type = "block" }

[default_action]
type = "direct"
"#,
        )
        .unwrap();
        let compiled = CompiledRuleSet::compile(&profile).unwrap();
        let plan = compiled.build_kernel_offload_plan();
        assert_eq!(plan.v4_cidrs.len(), 1);
        assert_eq!(plan.v4_cidrs[0].1, FastAction::Block);
        assert_eq!(plan.default_fast_action, FastAction::DirectWithStats);
    }
}
