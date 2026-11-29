use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxifier_common::PROXIFIER_SO_MARK;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::config::{ProfileConfig, ProxyChainConfig, ProxyChainType, ProxyServerConfig};
use crate::proxy::{
    EffectiveInterface, ProxyError, TargetAddr, connect_tcp_with_options,
    dial_via_proxy_with_effective_interface, handshake_over_stream, proxy_endpoint_target,
    resolve_proxy_addr,
};

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("chain '{0}' not found")]
    NotFound(String),
    #[error("chain '{0}' has no enabled proxy members")]
    NoEnabledMembers(String),
    #[error("proxy '{0}' not found in profile")]
    ProxyNotFound(String),
    #[error("all proxies in chain '{chain_id}' failed: {last_error}")]
    AllFailed {
        chain_id: String,
        last_error: String,
    },
    #[error("proxy error: {0}")]
    Proxy(#[from] ProxyError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHealthSnapshot {
    pub proxy_id: String,
    pub healthy: bool,
    #[serde(default)]
    pub checked: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct ProxyHealth {
    healthy: bool,
    checked: bool,
    failed_at: Option<Instant>,
    last_error: Option<String>,
}

impl Default for ProxyHealth {
    fn default() -> Self {
        Self {
            healthy: true,
            checked: false,
            failed_at: None,
            last_error: None,
        }
    }
}

/// Outcome of dialing through a chain, identifying which node(s) carried the stream.
pub struct ChainDialOutcome {
    pub stream: TcpStream,
    /// Human-readable route description (e.g. `"hop1 -> hop2"`, `"backup-s5"`, `"Direct (fallback)"`).
    pub via: String,
}

/// Manages Proxy Chains (`Simple`, `Redundancy`, `LoadBalancing`), proxy failure
/// state, weighted round-robin counters, and periodic background health rechecks.
pub struct ChainManager {
    proxies: HashMap<String, ProxyServerConfig>,
    chains: HashMap<String, ProxyChainConfig>,
    default_timeout: Duration,
    outbound_interface: Option<String>,
    leak_prevention: bool,
    health: Mutex<HashMap<String, ProxyHealth>>,
    rr_counters: HashMap<String, AtomicUsize>,
}

impl ChainManager {
    pub fn from_profile(profile: &ProfileConfig) -> Self {
        let mut proxies = HashMap::with_capacity(profile.proxies.len());
        let mut health = HashMap::with_capacity(profile.proxies.len());
        for p in &profile.proxies {
            proxies.insert(p.id.clone(), p.clone());
            health.insert(p.id.clone(), ProxyHealth::default());
        }

        let mut chains = HashMap::with_capacity(profile.chains.len());
        let mut rr_counters = HashMap::with_capacity(profile.chains.len());
        for c in &profile.chains {
            chains.insert(c.id.clone(), c.clone());
            rr_counters.insert(c.id.clone(), AtomicUsize::new(0));
        }

        Self {
            proxies,
            chains,
            default_timeout: Duration::from_secs(profile.daemon.connect_timeout_secs),
            outbound_interface: profile.daemon.outbound_interface.clone(),
            leak_prevention: profile.daemon.leak_prevention,
            health: Mutex::new(health),
            rr_counters,
        }
    }

    pub fn is_healthy(&self, proxy_id: &str) -> bool {
        self.health
            .lock()
            .expect("health lock poisoned")
            .get(proxy_id)
            .map(|h| h.healthy)
            .unwrap_or(true)
    }

    pub fn mark_failed(&self, proxy_id: &str, err: impl Into<String>) {
        let msg = err.into();
        let mut map = self.health.lock().expect("health lock poisoned");
        let entry = map.entry(proxy_id.to_string()).or_default();
        if entry.healthy {
            warn!(proxy = proxy_id, error = %msg, "marking proxy as [failed]");
        }
        entry.healthy = false;
        entry.checked = true;
        entry.failed_at = Some(Instant::now());
        entry.last_error = Some(msg);
    }

    pub fn mark_healthy(&self, proxy_id: &str) {
        let mut map = self.health.lock().expect("health lock poisoned");
        let entry = map.entry(proxy_id.to_string()).or_default();
        if !entry.healthy {
            info!(proxy = proxy_id, "proxy recovered and restored to healthy pool");
        }
        entry.healthy = true;
        entry.checked = true;
        entry.failed_at = None;
        entry.last_error = None;
    }

    pub fn health_snapshots(&self) -> Vec<ProxyHealthSnapshot> {
        let map = self.health.lock().expect("health lock poisoned");
        map.iter()
            .map(|(id, h)| ProxyHealthSnapshot {
                proxy_id: id.clone(),
                healthy: h.healthy,
                checked: h.checked,
                last_error: h.last_error.clone(),
            })
            .collect()
    }

    /// Dials `target` through the specified chain. `direct_fallback_addr` is used if
    /// `fallback_direct = true` and every proxy in a Redundancy/LoadBalancing chain fails.
    pub async fn dial_chain(
        &self,
        chain_id: &str,
        target: &TargetAddr,
        direct_fallback_addr: Option<SocketAddr>,
        effective_interface: &EffectiveInterface,
    ) -> Result<ChainDialOutcome, ChainError> {
        let chain = self
            .chains
            .get(chain_id)
            .ok_or_else(|| ChainError::NotFound(chain_id.to_string()))?;

        let enabled_members: Vec<_> = chain.members.iter().filter(|m| m.enabled).collect();
        if enabled_members.is_empty() {
            return Err(ChainError::NoEnabledMembers(chain_id.to_string()));
        }

        let per_hop_timeout = chain
            .connect_timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(self.default_timeout);

        match chain.chain_type {
            ProxyChainType::Simple => {
                self.dial_simple_chain(
                    &enabled_members,
                    target,
                    per_hop_timeout,
                    effective_interface,
                )
                .await
            }
            ProxyChainType::Redundancy => {
                self.dial_redundancy_chain(
                    chain,
                    &enabled_members,
                    target,
                    per_hop_timeout,
                    direct_fallback_addr,
                    effective_interface,
                )
                .await
            }
            ProxyChainType::LoadBalancing => {
                self.dial_load_balancing_chain(
                    chain,
                    &enabled_members,
                    target,
                    per_hop_timeout,
                    direct_fallback_addr,
                    effective_interface,
                )
                .await
            }
        }
    }

    async fn dial_simple_chain(
        &self,
        members: &[&crate::config::ProxyChainMember],
        target: &TargetAddr,
        hop_timeout: Duration,
        effective_interface: &EffectiveInterface,
    ) -> Result<ChainDialOutcome, ChainError> {
        let mut hops = Vec::with_capacity(members.len());
        for m in members {
            let p = self
                .proxies
                .get(&m.proxy_id)
                .ok_or_else(|| ChainError::ProxyNotFound(m.proxy_id.clone()))?;
            hops.push(p);
        }

        // Connect to the first hop with anti-loop SO_MARK and optional SO_BINDTODEVICE.
        let first = hops[0];
        let first_addr = resolve_proxy_addr(first).await?;
        let first_iface = effective_interface.resolve(
            first.interface.as_deref(),
            self.outbound_interface.as_deref(),
        );
        let mut stream = connect_tcp_with_options(
            first_addr,
            Some(PROXIFIER_SO_MARK),
            first_iface,
            hop_timeout,
        )
        .await?;

        // Chain intermediate hops: hop[i] tunnels to hop[i+1]
        for i in 0..hops.len() - 1 {
            let next_target = proxy_endpoint_target(hops[i + 1]);
            stream = handshake_over_stream(hops[i], stream, &next_target, hop_timeout).await?;
        }

        // Final hop tunnels to the ultimate destination
        let last = hops[hops.len() - 1];
        let stream = handshake_over_stream(last, stream, target, hop_timeout).await?;

        let via = hops
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>()
            .join(" -> ");
        Ok(ChainDialOutcome { stream, via })
    }

    async fn dial_redundancy_chain(
        &self,
        chain: &ProxyChainConfig,
        members: &[&crate::config::ProxyChainMember],
        target: &TargetAddr,
        hop_timeout: Duration,
        direct_fallback_addr: Option<SocketAddr>,
        effective_interface: &EffectiveInterface,
    ) -> Result<ChainDialOutcome, ChainError> {
        // Order: healthy members first (preserving priority order), then failed members as last resort.
        let mut ordered: Vec<&ProxyServerConfig> = Vec::with_capacity(members.len());
        let mut failed_tail: Vec<&ProxyServerConfig> = Vec::new();

        for m in members {
            let p = self
                .proxies
                .get(&m.proxy_id)
                .ok_or_else(|| ChainError::ProxyNotFound(m.proxy_id.clone()))?;
            if self.is_healthy(&p.id) {
                ordered.push(p);
            } else {
                failed_tail.push(p);
            }
        }
        ordered.extend(failed_tail);

        self.try_ordered_candidates(
            chain,
            &ordered,
            target,
            hop_timeout,
            direct_fallback_addr,
            effective_interface,
        )
        .await
    }

    async fn dial_load_balancing_chain(
        &self,
        chain: &ProxyChainConfig,
        members: &[&crate::config::ProxyChainMember],
        target: &TargetAddr,
        hop_timeout: Duration,
        direct_fallback_addr: Option<SocketAddr>,
        effective_interface: &EffectiveInterface,
    ) -> Result<ChainDialOutcome, ChainError> {
        // Build weighted slot list of healthy members (falling back to all enabled if all failed).
        let mut healthy_slots: Vec<&ProxyServerConfig> = Vec::new();
        let mut all_proxies: Vec<&ProxyServerConfig> = Vec::with_capacity(members.len());

        for m in members {
            let p = self
                .proxies
                .get(&m.proxy_id)
                .ok_or_else(|| ChainError::ProxyNotFound(m.proxy_id.clone()))?;
            all_proxies.push(p);
            if self.is_healthy(&p.id) {
                let w = m.weight.clamp(1, 32);
                for _ in 0..w {
                    healthy_slots.push(p);
                }
            }
        }

        let ordered = if !healthy_slots.is_empty() {
            let counter = self
                .rr_counters
                .get(&chain.id)
                .map(|c| c.fetch_add(1, Ordering::Relaxed))
                .unwrap_or(0);
            let start_idx = counter % healthy_slots.len();
            let chosen = healthy_slots[start_idx];

            // Put chosen primary first, followed by other unique proxies as failover candidates.
            let mut list = vec![chosen];
            for p in &all_proxies {
                if p.id != chosen.id && self.is_healthy(&p.id) {
                    list.push(*p);
                }
            }
            for p in &all_proxies {
                if !self.is_healthy(&p.id) {
                    list.push(*p);
                }
            }
            list
        } else {
            all_proxies
        };

        self.try_ordered_candidates(
            chain,
            &ordered,
            target,
            hop_timeout,
            direct_fallback_addr,
            effective_interface,
        )
        .await
    }

    async fn try_ordered_candidates(
        &self,
        chain: &ProxyChainConfig,
        candidates: &[&ProxyServerConfig],
        target: &TargetAddr,
        hop_timeout: Duration,
        direct_fallback_addr: Option<SocketAddr>,
        effective_interface: &EffectiveInterface,
    ) -> Result<ChainDialOutcome, ChainError> {
        let mut last_error = String::from("no candidates attempted");
        for proxy in candidates {
            match dial_via_proxy_with_effective_interface(
                proxy,
                target,
                self.outbound_interface.as_deref(),
                effective_interface,
                hop_timeout,
            )
            .await
            {
                Ok(stream) => {
                    self.mark_healthy(&proxy.id);
                    return Ok(ChainDialOutcome {
                        stream,
                        via: format!("{} ({})", chain.id, proxy.id),
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    self.mark_failed(&proxy.id, &msg);
                    last_error = msg;
                }
            }
        }

        if chain.fallback_direct && !self.leak_prevention {
            let direct_addr = match (direct_fallback_addr, target) {
                (Some(addr), _) => Some(addr),
                (None, TargetAddr::Socket(addr)) => Some(*addr),
                (None, TargetAddr::Domain(host, port)) => {
                    tokio::net::lookup_host(format!("{host}:{port}"))
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                }
            };
            if let Some(addr) = direct_addr {
                warn!(
                    chain = %chain.id,
                    dst = %addr,
                    "all chain proxies failed; falling back to Direct"
                );
                let stream = connect_tcp_with_options(
                    addr,
                    Some(PROXIFIER_SO_MARK),
                    effective_interface.resolve(None, self.outbound_interface.as_deref()),
                    hop_timeout,
                )
                .await?;
                return Ok(ChainDialOutcome {
                    stream,
                    via: format!("{} (Direct fallback)", chain.id),
                });
            }
        }

        Err(ChainError::AllFailed {
            chain_id: chain.id.clone(),
            last_error,
        })
    }

    /// Spawns a background task that periodically TCP-probes failed proxies and
    /// restores them once reachable again.
    pub fn spawn_recheck_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        // Compute minimum non-zero recheck interval across all chains.
        let min_interval = self
            .chains
            .values()
            .filter(|c| c.recheck_interval_secs > 0)
            .map(|c| c.recheck_interval_secs)
            .min()
            .unwrap_or(30);

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(min_interval.max(1)));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let failed_ids: Vec<String> = {
                    let map = self.health.lock().expect("health lock poisoned");
                    map.iter()
                        .filter(|(_, h)| !h.healthy)
                        .map(|(id, _)| id.clone())
                        .collect()
                };

                for id in failed_ids {
                    let Some(proxy) = self.proxies.get(&id).cloned() else {
                        continue;
                    };
                    if let Ok(addr) = resolve_proxy_addr(&proxy).await
                        && connect_tcp_with_options(
                            addr,
                            Some(PROXIFIER_SO_MARK),
                            proxy
                                .interface
                                .as_deref()
                                .or(self.outbound_interface.as_deref()),
                            Duration::from_secs(5),
                        )
                        .await
                        .is_ok()
                    {
                        self.mark_healthy(&id);
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// Starts a minimal no-auth SOCKS5 proxy that actually forwards to requested IPv4 target.
    async fn spawn_forwarding_socks5() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                    let port = u16::from_be_bytes([req[8], req[9]]);
                    let dst = SocketAddr::from((ip, port));
                    if let Ok(mut up) = TcpStream::connect(dst).await {
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    }
                });
            }
        });
        addr
    }

    /// Starts a minimal HTTP CONNECT proxy that forwards to requested authority.
    async fn spawn_forwarding_http_connect() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(s);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let authority = line.split_whitespace().nth(1).unwrap().to_string();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).await.unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                    }
                    let mut client = reader.into_inner();
                    if let Ok(mut up) = TcpStream::connect(&authority).await {
                        let _ = client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                    }
                });
            }
        });
        addr
    }

    async fn spawn_echo_server(tag: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(tag).await;
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn simple_two_hop_chain_socks5_to_http_connect() {
        let hop1 = spawn_forwarding_socks5().await;
        let hop2 = spawn_forwarding_http_connect().await;
        let target_addr = spawn_echo_server(b"ECHO:").await;

        let profile = ProfileConfig::from_toml_str(&format!(
            r#"
[[proxies]]
id = "hop1"
protocol = "socks5"
address = "127.0.0.1"
port = {}

[[proxies]]
id = "hop2"
protocol = "http_connect"
address = "127.0.0.1"
port = {}

[[chains]]
id = "two-hop"
chain_type = "simple"
members = [
    {{ proxy_id = "hop1", enabled = true }},
    {{ proxy_id = "hop2", enabled = true }},
]
"#,
            hop1.port(),
            hop2.port()
        ))
        .unwrap();

        let mgr = ChainManager::from_profile(&profile);
        let mut out = mgr
            .dial_chain(
                "two-hop",
                &TargetAddr::Socket(target_addr),
                None,
                &EffectiveInterface::Inherit,
            )
            .await
            .unwrap();
        assert_eq!(out.via, "hop1 -> hop2");

        out.stream.write_all(b"chain").await.unwrap();
        let mut resp = [0u8; 10];
        out.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ECHO:chain");
    }

    #[tokio::test]
    async fn redundancy_chain_fails_over_and_supports_direct_fallback() {
        // Reserve a dead port by binding then dropping listener
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let live_s5 = spawn_forwarding_socks5().await;
        let target_addr = spawn_echo_server(b"OK:").await;

        let profile = ProfileConfig::from_toml_str(&format!(
            r#"
[[proxies]]
id = "dead"
protocol = "socks5"
address = "127.0.0.1"
port = {dead_port}

[[proxies]]
id = "backup"
protocol = "socks5"
address = "127.0.0.1"
port = {}

[[chains]]
id = "ha"
chain_type = "redundancy"
connect_timeout_secs = 2
members = [
    {{ proxy_id = "dead", enabled = true }},
    {{ proxy_id = "backup", enabled = true }},
]

[[chains]]
id = "all-dead-fallback"
chain_type = "redundancy"
connect_timeout_secs = 2
fallback_direct = true
members = [
    {{ proxy_id = "dead", enabled = true }},
]
"#,
            live_s5.port()
        ))
        .unwrap();

        let mgr = ChainManager::from_profile(&profile);
        let out = mgr
            .dial_chain(
                "ha",
                &TargetAddr::Socket(target_addr),
                None,
                &EffectiveInterface::Inherit,
            )
            .await
            .unwrap();
        assert_eq!(out.via, "ha (backup)");
        assert!(!mgr.is_healthy("dead"));
        assert!(mgr.is_healthy("backup"));

        // Direct fallback when all proxies fail
        let out2 = mgr
            .dial_chain(
                "all-dead-fallback",
                &TargetAddr::Socket(target_addr),
                Some(target_addr),
                &EffectiveInterface::Inherit,
            )
            .await
            .unwrap();
        assert!(out2.via.contains("Direct fallback"));
    }

    #[tokio::test]
    async fn load_balancing_distributes_across_members() {
        let p1 = spawn_forwarding_socks5().await;
        let p2 = spawn_forwarding_socks5().await;
        let target_addr = spawn_echo_server(b"LB:").await;

        let profile = ProfileConfig::from_toml_str(&format!(
            r#"
[[proxies]]
id = "n1"
protocol = "socks5"
address = "127.0.0.1"
port = {}

[[proxies]]
id = "n2"
protocol = "socks5"
address = "127.0.0.1"
port = {}

[[chains]]
id = "pool"
chain_type = "load_balancing"
members = [
    {{ proxy_id = "n1", weight = 1 }},
    {{ proxy_id = "n2", weight = 1 }},
]
"#,
            p1.port(),
            p2.port()
        ))
        .unwrap();

        let mgr = ChainManager::from_profile(&profile);
        let o1 = mgr
            .dial_chain(
                "pool",
                &TargetAddr::Socket(target_addr),
                None,
                &EffectiveInterface::Inherit,
            )
            .await
            .unwrap();
        let o2 = mgr
            .dial_chain(
                "pool",
                &TargetAddr::Socket(target_addr),
                None,
                &EffectiveInterface::Inherit,
            )
            .await
            .unwrap();
        assert_ne!(o1.via, o2.via);
    }
}
