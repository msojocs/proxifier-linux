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
use proxifier_ipc::{ConnectionSnapshot, ConnectionStatus, DaemonEvent, DaemonStatus};
use tokio::sync::{broadcast, oneshot};
use tracing::info;

use crate::ebpf::EbpfRuntime;
use crate::proc_cache::ProcCache;

const MAX_HISTORY_CONNS: usize = 5_000;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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
        let dns = Arc::new(DnsEngine::new(profile.dns.clone()).context("failed to init DNS")?);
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
    ) -> Option<u64> {
        let mut inner = self.inner.lock().expect("registry lock poisoned");
        let id = inner.cookie_to_id.remove(&cookie)?;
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
        Some(id)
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
}

pub struct DaemonContext {
    pub active: ArcSwap<ActiveRuntime>,
    pub enabled: AtomicBool,
    pub proc_cache: Arc<ProcCache>,
    pub ebpf: Option<Arc<EbpfRuntime>>,
    pub connections: ConnectionRegistry,
    pub events_tx: broadcast::Sender<DaemonEvent>,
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
        })
    }

    pub fn emit(&self, event: DaemonEvent) {
        let _ = self.events_tx.send(event);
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

    /// Hot-reloads the current profile file (or switches to `new_path`) atomically
    /// without interrupting active connections, syncing eBPF maps in place.
    pub fn reload_profile(&self, new_path: Option<PathBuf>) -> Result<String> {
        let target_path = new_path.unwrap_or_else(|| self.active.load().config_path.clone());
        let profile = ProfileConfig::from_file(&target_path)
            .with_context(|| format!("failed to load profile from {}", target_path.display()))?;
        let new_runtime = ActiveRuntime::build(target_path.clone(), profile)?;
        let offload = new_runtime.rules.build_kernel_offload_plan();
        let profile_name = new_runtime.profile.name.clone();

        if let Some(ebpf) = &self.ebpf {
            let enabled = self.enabled.load(Ordering::SeqCst);
            ebpf.sync_profile_maps(&new_runtime.profile, &offload, enabled)?;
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
