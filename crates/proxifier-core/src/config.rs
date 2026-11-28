use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;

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
    pub proxies: Vec<ProxyServerConfig>,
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
    /// Cgroup v2 path to attach eBPF programs to.
    #[serde(default = "default_cgroup_path")]
    pub cgroup_path: String,
    /// Whether to collect Direct connection stats in kernel space.
    #[serde(default = "default_true")]
    pub track_direct_stats: bool,
    /// Interval in milliseconds for periodic Direct stats RingBuf events.
    #[serde(default = "default_stats_interval_ms")]
    pub stats_report_interval_ms: u64,
    /// Upstream connection timeout in seconds.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

fn default_listen_port_v4() -> u16 {
    10888
}
fn default_listen_port_v6() -> u16 {
    10889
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

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen_port_v4: default_listen_port_v4(),
            listen_port_v6: default_listen_port_v6(),
            cgroup_path: default_cgroup_path(),
            track_direct_stats: true,
            stats_report_interval_ms: default_stats_interval_ms(),
            connect_timeout_secs: default_connect_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Socks5,
    HttpConnect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyAuthConfig {
    pub username: String,
    pub password: String,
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
}

impl ProxyServerConfig {
    /// Returns the socket address if `address` is a literal IP address.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.address
            .parse()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }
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

        let check_action = |action: &RuleAction, ctx: &str| -> Result<(), ConfigError> {
            if let RuleAction::Proxy { proxy_id } = action
                && !proxy_ids.contains(proxy_id.as_str())
            {
                return Err(ConfigError::Validation(format!(
                    "{ctx} references unknown proxy_id '{proxy_id}'"
                )));
            }
            Ok(())
        };

        check_action(&self.default_action, "default_action")?;
        for rule in &self.rules {
            check_action(&rule.action, &format!("rule '{}'", rule.name))?;
        }
        Ok(())
    }

    pub fn find_proxy(&self, id: &str) -> Option<&ProxyServerConfig> {
        self.proxies.iter().find(|p| p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_profile() {
        let raw = r#"
name = "Work"

[daemon]
listen_port_v4 = 10888
listen_port_v6 = 10889

[[proxies]]
id = "local-s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[rules]]
name = "Curl via socks5"
applications = ["curl", "/usr/bin/wget"]
target_hosts = ["*.example.com", "10.0.0.0/8"]
target_ports = ["80", "443", "8000-8080"]
action = { type = "proxy", proxy_id = "local-s5" }

[default_action]
type = "direct"
"#;
        let cfg = ProfileConfig::from_toml_str(raw).expect("config should parse");
        assert_eq!(cfg.name, "Work");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.default_action, RuleAction::Direct);
    }

    #[test]
    fn rejects_unknown_proxy_reference() {
        let raw = r#"
[[rules]]
name = "Broken"
action = { type = "proxy", proxy_id = "missing" }
"#;
        let err = ProfileConfig::from_toml_str(raw).unwrap_err();
        assert!(err.to_string().contains("unknown proxy_id 'missing'"));
    }
}
