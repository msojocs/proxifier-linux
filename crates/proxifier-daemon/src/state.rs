use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use proxifier_core::chain::ChainManager;
use proxifier_core::config::ProfileConfig;
use proxifier_core::dns::DnsEngine;
use proxifier_core::rules::CompiledRuleSet;
use proxifier_ipc::{
    ConnectionSnapshot, ConnectionStatus, DaemonEvent, DaemonStatus, LogEntry, TrafficSample,
};
use tokio::sync::{broadcast, oneshot};
use tracing::info;

use crate::ebpf::EbpfRuntime;
use crate::proc_cache::ProcCache;

const MAX_HISTORY_CONNS: usize = 5_000;
const MAX_TRAFFIC_SAMPLES: usize = 180;
const MAX_LOG_ENTRIES: usize = 2_000;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats a byte count in classic Proxifier log style, e.g. `1828 bytes (1.78 KB)`.
pub fn format_proxifier_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{bytes} bytes ({:.2} GB)", b / GB)
    } else if b >= MB {
        format!("{bytes} bytes ({:.2} MB)", b / MB)
    } else if b >= KB {
        format!("{bytes} bytes ({:.2} KB)", b / KB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Formats connection lifetime in classic Proxifier log style, e.g. `<1 sec` or `00:12`.
pub fn format_proxifier_lifetime(elapsed_ms: u64) -> String {
    let secs = elapsed_ms / 1000;
    if secs == 0 {
        "<1 sec".to_string()
    } else if secs < 3600 {
        format!("{:02}:{:02}", secs / 60, secs % 60)
    } else {
        format!(
            "{:02}:{:02}:{:02}",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }
}

/// Formats a proxy server endpoint in classic Proxifier log style, e.g. `127.0.0.1:7890 HTTPS`.
pub fn format_proxy_endpoint(proxy: &proxifier_core::config::ProxyServerConfig) -> String {
    let proto = match proxy.protocol {
        proxifier_core::config::ProxyProtocol::HttpConnect => "HTTPS",
        proxifier_core::config::ProxyProtocol::Socks5 => "SOCKS5",
        proxifier_core::config::ProxyProtocol::Socks4a => "SOCKS4A",
        proxifier_core::config::ProxyProtocol::Socks4 => "SOCKS4",
    };
    format!("{}:{} {proto}", proxy.address, proxy.port)
}

/// Immutable compiled runtime bundle swapped atomically via `ArcSwap` on hot-reload.
pub struct ActiveRuntime {
    pub config_path: PathBuf,
    pub profile: ProfileConfig,
    pub rules: CompiledRuleSet,
    pub chains: Arc<ChainManager>,
    pub dns: Arc<DnsEngine>,
    recheck_task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveRuntime {
    fn drop(&mut self) {
        self.recheck_task.abort();
    }
}

impl ActiveRuntime {
    pub fn build(config_path: PathBuf, profile: ProfileConfig) -> Result<Self> {
        let rules = CompiledRuleSet::compile(&profile).context("failed to compile rules")?;
        let chains = Arc::new(ChainManager::from_profile(&profile));
        let dns = Arc::new(
            DnsEngine::new_with_options(
                profile.dns.clone(),
                profile.daemon.outbound_interface.clone(),
                profile.daemon.leak_prevention,
            )
            .context("failed to init DNS")?,
        );
        let recheck_task = Arc::clone(&chains).spawn_recheck_loop();
        Arc::clone(&dns).spawn_auto_mode_probe();

        Ok(Self {
            config_path,
            profile,
            rules,
            chains,
            dns,
            recheck_task,
        })
    }
}

struct RegistryInner {
    active: HashMap<u64, ConnectionSnapshot>,
    history: VecDeque<ConnectionSnapshot>,
    kill_handles: HashMap<u64, oneshot::Sender<()>>,
    cookie_to_id: HashMap<u64, u64>,
}

/// Thread-safe registry tracking active & recent connections (both userspace-relayed
/// and kernel fast-path Direct/Blocked connections) plus kill triggers.
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    total_count: AtomicU64,
    inner: Mutex<RegistryInner>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            total_count: AtomicU64::new(0),
            inner: Mutex::new(RegistryInner {
                active: HashMap::new(),
                history: VecDeque::with_capacity(256),
                kill_handles: HashMap::new(),
                cookie_to_id: HashMap::new(),
            }),
        }
    }

    pub fn alloc_id(&self) -> u64 {
        self.total_count.fetch_add(1, Ordering::Relaxed);
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn register_active(
        &self,
        snapshot: ConnectionSnapshot,
        kill_tx: Option<oneshot::Sender<()>>,
        sock_cookie: Option<u64>,
    ) {
        let id = snapshot.conn_id;
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        inner.active.insert(id, snapshot);
        if let Some(tx) = kill_tx {
            inner.kill_handles.insert(id, tx);
        }
        if let Some(cookie) = sock_cookie
            && cookie != 0
        {
            inner.cookie_to_id.insert(cookie, id);
        }
    }

    pub fn record_immediate(&self, snapshot: ConnectionSnapshot) {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        if inner.history.len() >= MAX_HISTORY_CONNS {
            inner.history.pop_front();
        }
        inner.history.push_back(snapshot);
    }

    pub fn update_by_cookie(&self, cookie: u64, tx_bytes: u64, rx_bytes: u64) -> Option<u64> {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        let id = *inner.cookie_to_id.get(&cookie)?;
        if let Some(conn) = inner.active.get_mut(&id) {
            conn.tx_bytes = tx_bytes;
            conn.rx_bytes = rx_bytes;
        }
        Some(id)
    }

    pub fn close_by_id(&self, id: u64, tx_bytes: u64, rx_bytes: u64, status: ConnectionStatus) {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        inner.kill_handles.remove(&id);
        if let Some(mut conn) = inner.active.remove(&id) {
            conn.tx_bytes = tx_bytes;
            conn.rx_bytes = rx_bytes;
            conn.status = status;
            if inner.history.len() >= MAX_HISTORY_CONNS {
                inner.history.pop_front();
            }
            inner.history.push_back(conn);
        }
    }

    pub fn close_by_cookie(
        &self,
        cookie: u64,
        tx_bytes: u64,
        rx_bytes: u64,
        status: ConnectionStatus,
    ) -> Option<(u64, u64)> {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        let id = inner.cookie_to_id.remove(&cookie)?;
        inner.kill_handles.remove(&id);
        let mut started_at_ms = now_ms();
        if let Some(mut conn) = inner.active.remove(&id) {
            started_at_ms = conn.started_at_ms;
            conn.tx_bytes = tx_bytes;
            conn.rx_bytes = rx_bytes;
            conn.status = status;
            if inner.history.len() >= MAX_HISTORY_CONNS {
                inner.history.pop_front();
            }
            inner.history.push_back(conn);
        }
        Some((id, started_at_ms))
    }

    pub fn kill(&self, id: u64) -> bool {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        if let Some(tx) = inner.kill_handles.remove(&id) {
            let _ = tx.send(());
            return true;
        }
        false
    }

    pub fn list(&self) -> Vec<ConnectionSnapshot> {
        let inner = self.inner.lock().expect("registry lock poisoned");
        let mut out: Vec<_> = inner.active.values().cloned().collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.conn_id));
        for hist in inner.history.iter().rev().take(200) {
            out.push(hist.clone());
        }
        out
    }

    pub fn counts(&self) -> (usize, u64) {
        let inner = self.inner.lock().expect("registry lock poisoned");
        (inner.active.len(), self.total_count.load(Ordering::Relaxed))
    }

    pub fn prune_direct_connections(&self) {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        let is_direct = |c: &ConnectionSnapshot| c.via == "Direct" || c.via.starts_with("Direct (");
        let removed_ids: Vec<u64> = inner
            .active
            .iter()
            .filter(|(_, c)| is_direct(c))
            .map(|(&id, _)| id)
            .collect();
        for id in &removed_ids {
            inner.active.remove(id);
            inner.kill_handles.remove(id);
        }
        inner
            .cookie_to_id
            .retain(|_, id| !removed_ids.contains(id));
        inner.history.retain(|c| !is_direct(c));
    }
}

pub struct DaemonContext {
    pub active: ArcSwap<ActiveRuntime>,
    pub enabled: AtomicBool,
    pub proc_cache: Arc<ProcCache>,
    pub ebpf: Option<Arc<EbpfRuntime>>,
    pub connections: ConnectionRegistry,
    pub events_tx: broadcast::Sender<DaemonEvent>,
    traffic_history: Mutex<VecDeque<TrafficSample>>,
    logs: Mutex<VecDeque<LogEntry>>,
    total_tx_bytes: AtomicU64,
    total_rx_bytes: AtomicU64,
    total_direct_bytes: AtomicU64,
    total_proxy_bytes: AtomicU64,
}

impl DaemonContext {
    pub fn new(
        initial: ActiveRuntime,
        proc_cache: Arc<ProcCache>,
        ebpf: Option<Arc<EbpfRuntime>>,
    ) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(4096);
        Arc::new(Self {
            active: ArcSwap::from_pointee(initial),
            enabled: AtomicBool::new(true),
            proc_cache,
            ebpf,
            connections: ConnectionRegistry::new(),
            events_tx,
            traffic_history: Mutex::new(VecDeque::with_capacity(MAX_TRAFFIC_SAMPLES)),
            logs: Mutex::new(VecDeque::with_capacity(256)),
            total_tx_bytes: AtomicU64::new(0),
            total_rx_bytes: AtomicU64::new(0),
            total_direct_bytes: AtomicU64::new(0),
            total_proxy_bytes: AtomicU64::new(0),
        })
    }

    pub fn emit(&self, event: DaemonEvent) {
        if let DaemonEvent::Log {
            ref level,
            ref message,
            timestamp_ms,
        } = event
        {
            let mut logs = self.logs.lock().expect("logs lock poisoned");
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(LogEntry {
                timestamp_ms,
                level: level.clone(),
                message: message.clone(),
            });
        }
        let _ = self.events_tx.send(event);
    }

    pub fn push_log(&self, level: &str, message: impl Into<String>) {
        self.emit(DaemonEvent::Log {
            level: level.to_string(),
            message: message.into(),
            timestamp_ms: now_ms(),
        });
    }

    pub fn record_traffic_bytes(&self, tx: u64, rx: u64, is_direct: bool) {
        self.total_tx_bytes.fetch_add(tx, Ordering::Relaxed);
        self.total_rx_bytes.fetch_add(rx, Ordering::Relaxed);
        let sum = tx.saturating_add(rx);
        if is_direct {
            self.total_direct_bytes.fetch_add(sum, Ordering::Relaxed);
        } else {
            self.total_proxy_bytes.fetch_add(sum, Ordering::Relaxed);
        }
    }

    pub fn traffic_history(&self) -> Vec<TrafficSample> {
        self.traffic_history
            .lock()
            .expect("traffic_history lock poisoned")
            .iter()
            .cloned()
            .collect()
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .expect("logs lock poisoned")
            .iter()
            .cloned()
            .collect()
    }

    /// Spawns a 1-second traffic sampler that computes byte rates and broadcasts
    /// `DaemonEvent::TrafficSample` for real-time desktop charts.
    pub fn spawn_traffic_sampler(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut prev_tx = self.total_tx_bytes.load(Ordering::Relaxed);
            let mut prev_rx = self.total_rx_bytes.load(Ordering::Relaxed);
            let mut prev_direct = self.total_direct_bytes.load(Ordering::Relaxed);
            let mut prev_proxy = self.total_proxy_bytes.load(Ordering::Relaxed);

            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let cur_tx = self.total_tx_bytes.load(Ordering::Relaxed);
                let cur_rx = self.total_rx_bytes.load(Ordering::Relaxed);
                let cur_direct = self.total_direct_bytes.load(Ordering::Relaxed);
                let cur_proxy = self.total_proxy_bytes.load(Ordering::Relaxed);

                let (active_connections, _) = self.connections.counts();
                let sample = TrafficSample {
                    timestamp_ms: now_ms(),
                    tx_bps: cur_tx.saturating_sub(prev_tx),
                    rx_bps: cur_rx.saturating_sub(prev_rx),
                    direct_bps: cur_direct.saturating_sub(prev_direct),
                    proxy_bps: cur_proxy.saturating_sub(prev_proxy),
                    active_connections,
                };

                prev_tx = cur_tx;
                prev_rx = cur_rx;
                prev_direct = cur_direct;
                prev_proxy = cur_proxy;

                {
                    let mut hist = self
                        .traffic_history
                        .lock()
                        .expect("traffic_history lock poisoned");
                    if hist.len() >= MAX_TRAFFIC_SAMPLES {
                        hist.pop_front();
                    }
                    hist.push_back(sample.clone());
                }
                self.emit(DaemonEvent::TrafficSample(sample));
            }
        });
    }

    /// Validates, optionally persists to TOML, compiles, and atomically applies an edited profile.
    pub fn apply_profile(&self, profile: ProfileConfig, persist: bool) -> Result<String> {
        profile.validate().context("profile validation failed")?;
        let target_path = self.active.load().config_path.clone();

        if persist {
            let serialized =
                toml::to_string_pretty(&profile).context("failed to serialize profile to TOML")?;
            std::fs::write(&target_path, serialized).with_context(|| {
                format!("failed to persist profile to {}", target_path.display())
            })?;
        }

        let new_runtime = ActiveRuntime::build(target_path.clone(), profile)?;
        let offload = new_runtime.rules.build_kernel_offload_plan();
        let profile_name = new_runtime.profile.name.clone();

        let track_direct = new_runtime.profile.daemon.track_direct_stats;
        if let Some(ebpf) = &self.ebpf {
            let enabled = self.enabled.load(Ordering::SeqCst);
            ebpf.sync_profile_maps(&new_runtime.profile, &offload, enabled)?;
        }

        if !track_direct {
            self.connections.prune_direct_connections();
        }

        self.active.store(Arc::new(new_runtime));
        info!(profile = %profile_name, persist, "profile updated and applied");
        self.push_log(
            "INFO",
            format!("Profile '{profile_name}' updated (persist={persist})"),
        );
        self.emit(DaemonEvent::ProfileReloaded {
            profile_name: profile_name.clone(),
        });
        Ok(profile_name)
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<()> {
        self.enabled.store(enabled, Ordering::SeqCst);
        if let Some(ebpf) = &self.ebpf {
            let rt = self.active.load();
            let offload = rt.rules.build_kernel_offload_plan();
            ebpf.sync_profile_maps(&rt.profile, &offload, enabled)?;
        }
        Ok(())
    }

    pub fn set_leak_prevention(&self, enabled: bool) -> Result<()> {
        let mut profile = self.active.load().profile.clone();
        profile.daemon.leak_prevention = enabled;
        self.apply_profile(profile, false)?;
        Ok(())
    }

    /// Hot-reloads the current profile file (or switches to `new_path`) atomically
    /// without interrupting active connections, syncing eBPF maps in place.
    pub fn reload_profile(&self, new_path: Option<PathBuf>) -> Result<String> {
        let target_path = new_path.unwrap_or_else(|| self.active.load().config_path.clone());
        let profile = ProfileConfig::from_file(&target_path)
            .with_context(|| format!("failed to load profile from {}", target_path.display()))?;
        let new_runtime = ActiveRuntime::build(target_path.clone(), profile)?;
        let offload = new_runtime.rules.build_kernel_offload_plan();
        let profile_name = new_runtime.profile.name.clone();

        let track_direct = new_runtime.profile.daemon.track_direct_stats;
        if let Some(ebpf) = &self.ebpf {
            let enabled = self.enabled.load(Ordering::SeqCst);
            ebpf.sync_profile_maps(&new_runtime.profile, &offload, enabled)?;
        }

        if !track_direct {
            self.connections.prune_direct_connections();
        }

        self.active.store(Arc::new(new_runtime));
        info!(profile = %profile_name, path = %target_path.display(), "profile hot-reloaded");
        self.emit(DaemonEvent::ProfileReloaded {
            profile_name: profile_name.clone(),
        });
        Ok(profile_name)
    }

    pub fn status(&self) -> DaemonStatus {
        let rt = self.active.load();
        let (active_connections, total_connections) = self.connections.counts();
        DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            profile_name: rt.profile.name.clone(),
            config_path: rt.config_path.display().to_string(),
            enabled: self.enabled.load(Ordering::Relaxed),
            leak_prevention: rt.profile.daemon.leak_prevention,
            outbound_interface: rt.profile.daemon.outbound_interface.clone(),
            ebpf_attached: self.ebpf.is_some(),
            dns_enabled: rt.profile.dns.enabled,
            dns_mode: rt.dns.mode(),
            effective_proxy_dns: rt.dns.effective_proxy_dns(),
            active_connections,
            total_connections,
            proxy_count: rt.profile.proxies.len(),
            chain_count: rt.profile.chains.len(),
            rule_count: rt.profile.rules.len(),
        }
    }
}
