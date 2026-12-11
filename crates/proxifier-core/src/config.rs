use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default = "default_profile_name")]
    pub name: String,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub proxies: Vec<ProxyServerConfig>,
    #[serde(default)]
    pub chains: Vec<ProxyChainConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub default_action: RuleAction,
}

fn default_profile_name() -> String {
    "Default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// Local IPv4 TCP listener port for redirected traffic.
    #[serde(default = "default_listen_port_v4")]
    pub listen_port_v4: u16,
    /// Local IPv6 TCP listener port for redirected traffic.
    #[serde(default = "default_listen_port_v6")]
    pub listen_port_v6: u16,
    /// Local IPv4 UDP listener port for redirected UDP traffic.
    #[serde(default = "default_udp_listen_port_v4")]
    pub udp_listen_port_v4: u16,
    /// Local IPv6 UDP listener port for redirected UDP traffic.
    #[serde(default = "default_udp_listen_port_v6")]
    pub udp_listen_port_v6: u16,
    /// Local IPv4 built-in DNS listener port (UDP & TCP).
    #[serde(default = "default_dns_listen_port_v4")]
    pub dns_listen_port_v4: u16,
    /// Local IPv6 built-in DNS listener port (UDP & TCP).
    #[serde(default = "default_dns_listen_port_v6")]
    pub dns_listen_port_v6: u16,
    /// Unix Domain Socket path for IPC control & event streaming.
    #[serde(default = "default_ipc_socket_path")]
    pub ipc_socket_path: String,
    /// Cgroup v2 path to attach eBPF programs to.
    #[serde(default = "default_cgroup_path")]
    pub cgroup_path: String,
    /// Whether to intercept non-DNS UDP traffic in kernel space.
    #[serde(default = "default_true")]
    pub intercept_udp: bool,
    /// Whether to peek TLS ClientHello SNI when no Fake-IP hostname is present.
    #[serde(default = "default_true")]
    pub sniff_tls_sni: bool,
    /// Whether to peek plain HTTP Host headers when no Fake-IP hostname is present.
    #[serde(default = "default_true")]
    pub sniff_http_host: bool,
    /// Whether to collect Direct connection stats in kernel space.
    #[serde(default = "default_true")]
    pub track_direct_stats: bool,
    /// Interval in milliseconds for periodic Direct stats RingBuf events.
    #[serde(default = "default_stats_interval_ms")]
    pub stats_report_interval_ms: u64,
    /// Upstream connection timeout in seconds.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Strict Leak Prevention / Kill-Switch (Fail-Close) mode.
    /// Prevents direct fallback on proxy/chain failure and blocks non-proxy leaks.
    #[serde(default)]
    pub leak_prevention: bool,
    /// Allowed Unix group name for IPC mutating operations (`SO_PEERCRED` check).
    #[serde(default = "default_ipc_allowed_group")]
    pub ipc_allowed_group: Option<String>,
    /// Detect infinite connection loops (e.g. local proxy client routed back into itself)
    /// and automatically fall back to Direct to break the loop.
    #[serde(default = "default_true")]
    pub detect_connection_loop: bool,
    /// Detect infinite DNS resolution loops and bypass Fake-IP / break recursive lookups.
    #[serde(default = "default_true")]
    pub detect_dns_loop: bool,
    /// Intercept traffic from containers in isolated bridge network namespaces (e.g. Docker `docker0`)
    /// by redirecting them to the host bridge IPv4 address instead of container loopback.
    #[serde(default = "default_true")]
    pub intercept_containers: bool,
    /// Optional explicit host bridge IPv4 address (e.g. `"172.17.0.1"`) for container interception.
    /// When omitted, `proxifierd` auto-detects `docker0` / `podman0` / `br-*`.
    #[serde(default)]
    pub container_bridge_ip: Option<String>,
}

fn default_listen_port_v4() -> u16 {
    10888
}
fn default_listen_port_v6() -> u16 {
    10889
}
fn default_udp_listen_port_v4() -> u16 {
    10890
}
fn default_udp_listen_port_v6() -> u16 {
    10891
}
fn default_dns_listen_port_v4() -> u16 {
    10853
}
fn default_dns_listen_port_v6() -> u16 {
    10854
}
fn default_ipc_socket_path() -> String {
    "/run/proxifier/daemon.sock".to_string()
}
fn default_cgroup_path() -> String {
    "/sys/fs/cgroup".to_string()
}
fn default_true() -> bool {
    true
}
fn default_stats_interval_ms() -> u64 {
    1000
}
fn default_connect_timeout_secs() -> u64 {
    10
}
fn default_ipc_allowed_group() -> Option<String> {
    Some("proxifier".to_string())
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen_port_v4: default_listen_port_v4(),
            listen_port_v6: default_listen_port_v6(),
            udp_listen_port_v4: default_udp_listen_port_v4(),
            udp_listen_port_v6: default_udp_listen_port_v6(),
            dns_listen_port_v4: default_dns_listen_port_v4(),
            dns_listen_port_v6: default_dns_listen_port_v6(),
            ipc_socket_path: default_ipc_socket_path(),
            cgroup_path: default_cgroup_path(),
            intercept_udp: true,
            sniff_tls_sni: true,
            sniff_http_host: true,
            track_direct_stats: true,
            stats_report_interval_ms: default_stats_interval_ms(),
            connect_timeout_secs: default_connect_timeout_secs(),
            leak_prevention: false,
            ipc_allowed_group: default_ipc_allowed_group(),
            detect_connection_loop: true,
            detect_dns_loop: true,
            intercept_containers: true,
            container_bridge_ip: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Resolve hostnames through proxy using local Fake-IP mapping.
    Proxy,
    /// Resolve hostnames via local upstream DNS while caching IP -> Domain.
    Local,
    /// Use local DNS when reachable; automatically switch to Fake-IP proxy mode if unavailable.
    #[default]
    Auto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Enable kernel DNS (:53 / 127.0.0.53) interception into built-in DNS engine.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Hostname resolution mode.
    #[serde(default)]
    pub mode: DnsMode,
    /// IPv4 Fake-IP pool CIDR (RFC 2544 benchmark block recommended).
    #[serde(default = "default_fake_ip_v4")]
    pub fake_ip_v4_cidr: String,
    /// IPv6 Fake-IP pool CIDR.
    #[serde(default = "default_fake_ip_v6")]
    pub fake_ip_v6_cidr: String,
    /// DNS response TTL in seconds for Fake-IP answers.
    #[serde(default = "default_fake_ip_ttl")]
    pub fake_ip_ttl_secs: u32,
    /// Upstream DNS servers (`ip:port`) used for local resolution & exclusion list queries.
    #[serde(default = "default_upstream_dns")]
    pub upstream_servers: Vec<String>,
    /// Wildcard exclusion list always resolved locally (e.g. `*.local`, `localhost`).
    #[serde(default = "default_dns_exclusions")]
    pub exclusion_list: Vec<String>,
    /// Exclude single-label hostnames (no dots, e.g. `my-nas`) from proxy DNS.
    #[serde(default = "default_true")]
    pub exclude_simple_hostnames: bool,
    /// Interval (seconds) for probing local DNS availability in `Auto` mode.
    #[serde(default = "default_auto_check_interval")]
    pub auto_check_interval_secs: u64,
}

fn default_fake_ip_v4() -> String {
    "198.18.0.0/15".to_string()
}
fn default_fake_ip_v6() -> String {
    "fc00:dead::/48".to_string()
}
fn default_fake_ip_ttl() -> u32 {
    15
}
fn default_upstream_dns() -> Vec<String> {
    vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()]
}
fn default_dns_exclusions() -> Vec<String> {
    vec![
        "localhost".to_string(),
        "*.local".to_string(),
        "*.lan".to_string(),
        "*.localdomain".to_string(),
    ]
}
fn default_auto_check_interval() -> u64 {
    30
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: DnsMode::Auto,
            fake_ip_v4_cidr: default_fake_ip_v4(),
            fake_ip_v6_cidr: default_fake_ip_v6(),
            fake_ip_ttl_secs: default_fake_ip_ttl(),
            upstream_servers: default_upstream_dns(),
            exclusion_list: default_dns_exclusions(),
            exclude_simple_hostnames: true,
            auto_check_interval_secs: default_auto_check_interval(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Socks5,
    Socks4,
    Socks4a,
    HttpConnect,
}

impl ProxyProtocol {
    /// Human-readable protocol label used in UI and logs.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Socks5 => "SOCKS5",
            Self::Socks4 => "SOCKS4",
            Self::Socks4a => "SOCKS4A",
            Self::HttpConnect => "HTTPS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyAuthConfig {
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Optional reference ID into the secure credential store (Secret Service / 0600 keystore).
    #[serde(default)]
    pub credential_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyServerConfig {
    pub id: String,
    pub protocol: ProxyProtocol,
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub auth: Option<ProxyAuthConfig>,
    #[serde(default)]
    pub label: Option<String>,
    /// Optional outbound network interface override for `SO_BINDTODEVICE`.
    #[serde(default)]
    pub interface: Option<String>,
}

impl ProxyServerConfig {
    /// Returns the socket address if `address` is a literal IP address.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.address
            .parse()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Formats this proxy as `"{PROTOCOL} {address}:{port}"`, e.g. `"SOCKS5 127.0.0.1:7890"`.
    pub fn display_label(&self) -> String {
        format!(
            "{} {}:{}",
            self.protocol.display_name(),
            self.address,
            self.port
        )
    }

    /// Formats this proxy as a rule action label: `"Proxy: {PROTOCOL} {address}:{port}"`.
    pub fn action_label(&self) -> String {
        format!("Proxy: {}", self.display_label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyChainType {
    /// Sequential multi-hop tunnel: Client -> A -> B -> ... -> Target.
    Simple,
    /// Active-passive failover: tries primary first, fails over on timeout/error.
    Redundancy,
    /// Distributes connections across healthy members via weighted round-robin.
    LoadBalancing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChainMember {
    pub proxy_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Relative weight used by `LoadBalancing` chains (defaults to 1).
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChainConfig {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    pub chain_type: ProxyChainType,
    pub members: Vec<ProxyChainMember>,
    /// Per-proxy connection timeout in seconds (overrides daemon default when set).
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    /// Background health recheck interval in seconds for failed proxies (0 = disabled).
    #[serde(default = "default_recheck_interval")]
    pub recheck_interval_secs: u64,
    /// For `Redundancy` / `LoadBalancing`: connect directly if every proxy in the chain fails.
    #[serde(default)]
    pub fallback_direct: bool,
}

fn default_recheck_interval() -> u64 {
    30
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Direct,
    Block,
    Proxy {
        proxy_id: String,
    },
    Chain {
        chain_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceUnavailableBehavior {
    #[default]
    UseSystemDefault,
    IgnoreRule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Executable names, full paths, or glob patterns (empty = Any).
    #[serde(default)]
    pub applications: Vec<String>,
    /// Target hostnames, wildcards (`*.example.com`), IPs, CIDRs, or IP ranges `a-b` (empty = Any).
    #[serde(default)]
    pub target_hosts: Vec<String>,
    /// Target ports: single (`443`), semicolon/comma separated, or ranges (`1000-2000`) (empty = Any).
    #[serde(default)]
    pub target_ports: Vec<String>,
    /// Transport protocols (`tcp`, `udp`; empty = Any).
    #[serde(default)]
    pub protocols: Vec<RuleProtocol>,
    /// Linux user IDs or UID ranges (e.g. `"1000"`, `"1000-2000"`; empty = Any).
    #[serde(default)]
    pub uids: Vec<String>,
    /// Cgroup v2 path patterns (exact or glob, e.g. `"/system.slice/docker-*.scope"`; empty = Any).
    #[serde(default)]
    pub cgroups: Vec<String>,
    /// Container ID patterns (prefix or glob, e.g. `"a1b2c3*"`; empty = Any).
    #[serde(default)]
    pub container_ids: Vec<String>,
    /// Optional per-rule outbound interface (`SO_BINDTODEVICE`).
    #[serde(default)]
    pub interface: Option<String>,
    /// Behavior when the selected interface is missing or administratively down.
    #[serde(default)]
    pub interface_unavailable: InterfaceUnavailableBehavior,
    pub action: RuleAction,
}

impl ProfileConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.dns.fake_ip_v4_cidr.parse::<Ipv4Net>().map_err(|_| {
            ConfigError::Validation(format!(
                "invalid dns.fake_ip_v4_cidr '{}'",
                self.dns.fake_ip_v4_cidr
            ))
        })?;
        self.dns.fake_ip_v6_cidr.parse::<Ipv6Net>().map_err(|_| {
            ConfigError::Validation(format!(
                "invalid dns.fake_ip_v6_cidr '{}'",
                self.dns.fake_ip_v6_cidr
            ))
        })?;

        let mut proxy_ids = HashSet::new();
        for p in &self.proxies {
            if p.id.trim().is_empty() {
                return Err(ConfigError::Validation("proxy id cannot be empty".into()));
            }
            if !proxy_ids.insert(p.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate proxy id: {}",
                    p.id
                )));
            }
            if p.address.trim().is_empty() || p.port == 0 {
                return Err(ConfigError::Validation(format!(
                    "proxy '{}' has invalid address or port",
                    p.id
                )));
            }
        }

        let mut chain_ids = HashSet::new();
        for c in &self.chains {
            if c.id.trim().is_empty() {
                return Err(ConfigError::Validation("chain id cannot be empty".into()));
            }
            if !chain_ids.insert(c.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate chain id: {}",
                    c.id
                )));
            }
            if c.members.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "chain '{}' must have at least one member",
                    c.id
                )));
            }
            for m in &c.members {
                if !proxy_ids.contains(m.proxy_id.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "chain '{}' references unknown proxy_id '{}'",
                        c.id, m.proxy_id
                    )));
                }
            }
        }

        let check_action = |action: &RuleAction, ctx: &str| -> Result<(), ConfigError> {
            match action {
                RuleAction::Proxy { proxy_id } if !proxy_ids.contains(proxy_id.as_str()) => {
                    return Err(ConfigError::Validation(format!(
                        "{ctx} references unknown proxy_id '{proxy_id}'"
                    )));
                }
                RuleAction::Chain { chain_id } if !chain_ids.contains(chain_id.as_str()) => {
                    return Err(ConfigError::Validation(format!(
                        "{ctx} references unknown chain_id '{chain_id}'"
                    )));
                }
                _ => {}
            }
            Ok(())
        };

        check_action(&self.default_action, "default_action")?;
        for rule in &self.rules {
            check_action(&rule.action, &format!("rule '{}'", rule.name))?;
            if let Some(interface) = &rule.interface {
                let valid = !interface.is_empty()
                    && interface.len() <= 15
                    && interface == interface.trim()
                    && interface != "."
                    && interface != ".."
                    && !interface
                        .chars()
                        .any(|c| c == '/' || c == '\0' || c.is_whitespace());
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' has invalid interface name '{}'",
                        rule.name, interface
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn find_proxy(&self, id: &str) -> Option<&ProxyServerConfig> {
        self.proxies.iter().find(|p| p.id == id)
    }

    pub fn find_chain(&self, id: &str) -> Option<&ProxyChainConfig> {
        self.chains.iter().find(|c| c.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_profile_with_chains_and_dns() {
        let raw = r#"
name = "Work"

[daemon]
listen_port_v4 = 10888
listen_port_v6 = 10889

[dns]
enabled = true
mode = "proxy"
fake_ip_v4_cidr = "198.18.0.0/15"
exclusion_list = ["*.local", "localhost"]

[[proxies]]
id = "hop-1"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[proxies]]
id = "hop-2"
protocol = "http_connect"
address = "127.0.0.1"
port = 8080

[[chains]]
id = "multi-hop"
chain_type = "simple"
members = [
    { proxy_id = "hop-1", enabled = true },
    { proxy_id = "hop-2", enabled = true },
]

[[rules]]
name = "Curl via chain"
applications = ["curl", "/usr/bin/wget"]
target_hosts = ["*.example.com", "10.0.0.0/8"]
target_ports = ["80", "443", "8000-8080"]
protocols = ["tcp"]
action = { type = "chain", chain_id = "multi-hop" }

[default_action]
type = "direct"
"#;
        let cfg = ProfileConfig::from_toml_str(raw).expect("config should parse");
        assert_eq!(cfg.name, "Work");
        assert_eq!(cfg.proxies.len(), 2);
        assert_eq!(cfg.chains.len(), 1);
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.dns.mode, DnsMode::Proxy);
        assert_eq!(cfg.rules[0].interface, None);
        assert_eq!(
            cfg.rules[0].interface_unavailable,
            InterfaceUnavailableBehavior::UseSystemDefault
        );
    }

    #[test]
    fn ignores_removed_global_outbound_interface() {
        let cfg = ProfileConfig::from_toml_str(
            r#"
[daemon]
outbound_interface = "eth0"
"#,
        )
        .unwrap();
        let serialized = toml::to_string_pretty(&cfg).unwrap();
        assert!(!serialized.contains("outbound_interface"));
    }

    #[test]
    fn round_trips_advanced_rule_interface_settings() {
        let raw = r#"
[[rules]]
name = "Work VPN"
interface = "wg0"
interface_unavailable = "ignore_rule"
action = { type = "direct" }
"#;
        let cfg = ProfileConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.rules[0].interface.as_deref(), Some("wg0"));
        assert_eq!(
            cfg.rules[0].interface_unavailable,
            InterfaceUnavailableBehavior::IgnoreRule
        );

        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let reparsed = ProfileConfig::from_toml_str(&serialized).unwrap();
        assert_eq!(reparsed.rules[0].interface.as_deref(), Some("wg0"));
        assert_eq!(
            reparsed.rules[0].interface_unavailable,
            InterfaceUnavailableBehavior::IgnoreRule
        );

        let legacy: RuleConfig = serde_json::from_value(serde_json::json!({
            "name": "Legacy",
            "action": { "type": "direct" }
        }))
        .unwrap();
        assert_eq!(legacy.interface, None);
        assert_eq!(
            legacy.interface_unavailable,
            InterfaceUnavailableBehavior::UseSystemDefault
        );
    }

    #[test]
    fn validates_rule_interface_names_without_requiring_availability() {
        let raw = r#"
[[rules]]
name = "VPN"
interface = "missing0"
action = { type = "direct" }
"#;
        let cfg = ProfileConfig::from_toml_str(raw).unwrap();
        assert!(cfg.validate().is_ok());

        for invalid in [
            "",
            " eth0",
            "eth0 ",
            "eth/0",
            ".",
            "..",
            "abcdefghijklmnop",
            "eth 0",
        ] {
            let mut cfg = cfg.clone();
            cfg.rules[0].interface = Some(invalid.to_string());
            assert!(cfg.validate().is_err(), "accepted interface '{invalid}'");
        }
    }

    #[test]
    fn rejects_unknown_proxy_and_chain_references() {
        let raw = r#"
[[rules]]
name = "Broken"
action = { type = "proxy", proxy_id = "missing" }
"#;
        let err = ProfileConfig::from_toml_str(raw).unwrap_err();
        assert!(err.to_string().contains("unknown proxy_id 'missing'"));

        let raw2 = r#"
[[rules]]
name = "Broken Chain"
action = { type = "chain", chain_id = "no-such-chain" }
"#;
        let err2 = ProfileConfig::from_toml_str(raw2).unwrap_err();
        assert!(err2.to_string().contains("unknown chain_id 'no-such-chain'"));
    }

    #[test]
    fn formats_proxy_display_and_action_labels() {
        let socks5 = ProxyServerConfig {
            id: "proxy-1".into(),
            protocol: ProxyProtocol::Socks5,
            address: "127.0.0.1".into(),
            port: 7890,
            auth: None,
            label: None,
            interface: None,
        };
        assert_eq!(socks5.display_label(), "SOCKS5 127.0.0.1:7890");
        assert_eq!(socks5.action_label(), "Proxy: SOCKS5 127.0.0.1:7890");

        let https = ProxyServerConfig {
            id: "proxy-2".into(),
            protocol: ProxyProtocol::HttpConnect,
            address: "10.0.0.2".into(),
            port: 8080,
            auth: None,
            label: None,
            interface: None,
        };
        assert_eq!(https.display_label(), "HTTPS 10.0.0.2:8080");
        assert_eq!(https.action_label(), "Proxy: HTTPS 10.0.0.2:8080");
    }
}
