use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::ProxyCheckResult;
use proxifier_core::config::{ProfileConfig, RuleAction};
use proxifier_core::dns::FakeIpEntry;
use proxifier_ipc::{
    ConnectionSnapshot, ConnectionStatus, DaemonEvent, DaemonStatus, LogEntry, TrafficSample,
};

pub const MAX_UI_CONNECTIONS: usize = 5_000;
pub const MAX_UI_TRAFFIC_SAMPLES: usize = 120;
pub const MAX_UI_LOGS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Connections,
    Traffic,
    Rules,
    Proxies,
    Dns,
    Logs,
    Settings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    /// Add a new rule (`None`) or edit an existing rule at `Some(index)`.
    RuleEditor(Option<usize>),
    /// Interactive Rule Simulator dry-run modal.
    RuleSimulator,
    /// Import a Proxifier `.ppx` XML profile modal.
    ImportPpx,
    /// Add a new proxy (`None`) or edit an existing proxy at `Some(index)`.
    ProxyEditor(Option<usize>),
    /// Proxy Checker diagnostics modal.
    ProxyChecker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomDockTab {
    TrafficGraph,
    LiveLogs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStatRow {
    pub app_name: String,
    pub total_conns: u64,
    pub active_conns: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViaStatRow {
    pub via: String,
    pub total_conns: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SimulationOutput {
    pub summary: String,
    pub rule_name: String,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NotificationKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct NotificationItem {
    pub id: u64,
    pub kind: NotificationKind,
    pub message: String,
    pub created_at: Instant,
    pub duration: Duration,
}

/// Complete client-side UI state synchronized from `proxifierd` over UDS IPC.
pub struct UiState {
    pub connected: bool,
    pub socket_path: String,
    pub last_error: Option<String>,
    pub toast: Option<String>,
    pub notifications: Vec<NotificationItem>,
    next_notification_id: u64,
    pub status: Option<DaemonStatus>,
    pub profile: Option<ProfileConfig>,
    pub health: Vec<ProxyHealthSnapshot>,
    pub connections: Vec<ConnectionSnapshot>,
    pub traffic_samples: VecDeque<TrafficSample>,
    pub fake_ip_entries: Vec<FakeIpEntry>,
    pub logs: VecDeque<LogEntry>,
    pub checker_running: bool,
    pub checker_results: Vec<ProxyCheckResult>,
    pub simulation: Option<SimulationOutput>,
}

impl UiState {
    pub fn new(socket_path: String) -> Self {
        Self {
            connected: false,
            socket_path,
            last_error: None,
            toast: None,
            notifications: Vec::new(),
            next_notification_id: 1,
            status: None,
            profile: None,
            health: Vec::new(),
            connections: Vec::new(),
            traffic_samples: VecDeque::with_capacity(MAX_UI_TRAFFIC_SAMPLES),
            fake_ip_entries: Vec::new(),
            logs: VecDeque::with_capacity(256),
            checker_running: false,
            checker_results: Vec::new(),
            simulation: None,
        }
    }

    pub fn push_notification(&mut self, kind: NotificationKind, message: impl Into<String>) {
        let msg = message.into();
        let duration = match kind {
            NotificationKind::Error => Duration::from_secs(6),
            _ => Duration::from_secs(4),
        };
        let id = self.next_notification_id;
        self.next_notification_id = self.next_notification_id.wrapping_add(1);
        self.notifications.push(NotificationItem {
            id,
            kind,
            message: msg,
            created_at: Instant::now(),
            duration,
        });
        if self.notifications.len() > 5 {
            self.notifications.remove(0);
        }
    }

    pub fn dismiss_notification(&mut self, id: u64) {
        self.notifications.retain(|n| n.id != id);
    }

    /// Removes expired notifications and returns `true` if any were pruned.
    pub fn prune_expired_notifications(&mut self) -> bool {
        let before = self.notifications.len();
        self.notifications
            .retain(|n| n.created_at.elapsed() < n.duration);
        self.notifications.len() != before
    }

    pub fn apply_event(&mut self, ev: DaemonEvent) {
        match ev {
            DaemonEvent::ConnectionOpened(snap) => {
                if let Some(existing) = self
                    .connections
                    .iter_mut()
                    .find(|c| c.conn_id == snap.conn_id)
                {
                    *existing = snap;
                } else {
                    self.connections.insert(0, snap);
                    if self.connections.len() > MAX_UI_CONNECTIONS {
                        self.connections.truncate(MAX_UI_CONNECTIONS);
                    }
                }
                self.recompute_active_count();
            }
            DaemonEvent::ConnectionUpdated {
                conn_id,
                tx_bytes,
                rx_bytes,
            } => {
                if let Some(c) = self.connections.iter_mut().find(|c| c.conn_id == conn_id) {
                    c.tx_bytes = tx_bytes;
                    c.rx_bytes = rx_bytes;
                }
            }
            DaemonEvent::ConnectionClosed {
                conn_id,
                tx_bytes,
                rx_bytes,
                status,
            } => {
                if let Some(c) = self.connections.iter_mut().find(|c| c.conn_id == conn_id) {
                    c.tx_bytes = tx_bytes;
                    c.rx_bytes = rx_bytes;
                    c.status = status;
                }
                self.recompute_active_count();
            }
            DaemonEvent::TrafficSample(sample) => {
                if self.traffic_samples.len() >= MAX_UI_TRAFFIC_SAMPLES {
                    self.traffic_samples.pop_front();
                }
                self.traffic_samples.push_back(sample);
            }
            DaemonEvent::ProfileReloaded { profile_name } => {
                let msg = format!("Profile reloaded: {profile_name}");
                self.toast = Some(msg.clone());
                self.push_notification(NotificationKind::Success, msg);
                if let Some(ref mut st) = self.status {
                    st.profile_name = profile_name;
                }
            }
            DaemonEvent::Log {
                level,
                message,
                timestamp_ms,
            } => {
                if self.logs.len() >= MAX_UI_LOGS {
                    self.logs.pop_front();
                }
                self.logs.push_back(LogEntry {
                    timestamp_ms,
                    level,
                    message,
                });
            }
        }
    }

    fn recompute_active_count(&mut self) {
        if let Some(ref mut st) = self.status {
            st.active_connections = self
                .connections
                .iter()
                .filter(|c| c.status == ConnectionStatus::Active)
                .count();
        }
    }

    /// Returns filtered indices into `self.connections` matching search query and active-only flag.
    pub fn filtered_connection_indices(&self, query: &str, active_only: bool) -> Vec<usize> {
        let q = query.trim().to_ascii_lowercase();
        self.connections
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                if active_only && c.status != ConnectionStatus::Active {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                c.app_name.to_ascii_lowercase().contains(&q)
                    || c.dst_ip.to_ascii_lowercase().contains(&q)
                    || c.dst_host
                        .as_deref()
                        .is_some_and(|h| h.to_ascii_lowercase().contains(&q))
                    || c.rule_name.to_ascii_lowercase().contains(&q)
                    || c.via.to_ascii_lowercase().contains(&q)
                    || c.dst_port.to_string().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Aggregates traffic and connection counts grouped by application name.
    pub fn app_statistics(&self) -> Vec<AppStatRow> {
        let mut map: HashMap<String, AppStatRow> = HashMap::new();
        for c in &self.connections {
            let entry = map
                .entry(c.app_name.clone())
                .or_insert_with(|| AppStatRow {
                    app_name: c.app_name.clone(),
                    total_conns: 0,
                    active_conns: 0,
                    tx_bytes: 0,
                    rx_bytes: 0,
                });
            entry.total_conns += 1;
            if c.status == ConnectionStatus::Active {
                entry.active_conns += 1;
            }
            entry.tx_bytes = entry.tx_bytes.saturating_add(c.tx_bytes);
            entry.rx_bytes = entry.rx_bytes.saturating_add(c.rx_bytes);
        }
        let mut rows: Vec<_> = map.into_values().collect();
        rows.sort_by(|a, b| {
            (b.tx_bytes + b.rx_bytes)
                .cmp(&(a.tx_bytes + a.rx_bytes))
                .then_with(|| b.total_conns.cmp(&a.total_conns))
        });
        rows
    }

    /// Aggregates traffic and connection counts grouped by proxy / route (`via`).
    pub fn via_statistics(&self) -> Vec<ViaStatRow> {
        let mut map: HashMap<String, ViaStatRow> = HashMap::new();
        for c in &self.connections {
            let entry = map.entry(c.via.clone()).or_insert_with(|| ViaStatRow {
                via: c.via.clone(),
                total_conns: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            });
            entry.total_conns += 1;
            entry.tx_bytes = entry.tx_bytes.saturating_add(c.tx_bytes);
            entry.rx_bytes = entry.rx_bytes.saturating_add(c.rx_bytes);
        }
        let mut rows: Vec<_> = map.into_values().collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.tx_bytes + a.rx_bytes));
        rows
    }

    pub fn latest_rates(&self) -> (u64, u64) {
        self.traffic_samples
            .back()
            .map(|s| (s.tx_bps, s.rx_bps))
            .unwrap_or((0, 0))
    }

    pub fn is_proxy_healthy(&self, proxy_id: &str) -> Option<bool> {
        self.health
            .iter()
            .find(|h| h.proxy_id == proxy_id)
            .map(|h| h.healthy)
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

/// Scans `/proc` for unique running process names (up to `limit`) for the
/// quick Application Picker in the Rules editor.
pub fn scan_running_apps(limit: usize) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm_path = entry.path().join("comm");
        if let Ok(comm) = std::fs::read_to_string(comm_path) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("kworker") && !trimmed.starts_with("ksoftirqd") {
                names.insert(trimmed.to_string());
            }
        }
    }
    names.into_iter().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxifier_core::config::RuleProtocol;

    fn sample_conn(id: u64, app: &str, host: Option<&str>, via: &str, tx: u64, rx: u64) -> ConnectionSnapshot {
        ConnectionSnapshot {
            conn_id: id,
            pid: 1000 + id as u32,
            app_name: app.into(),
            exe_path: Some(format!("/usr/bin/{app}")),
            protocol: RuleProtocol::Tcp,
            dst_ip: "93.184.216.34".into(),
            dst_host: host.map(str::to_string),
            dst_port: 443,
            rule_name: "Default".into(),
            via: via.into(),
            status: ConnectionStatus::Active,
            tx_bytes: tx,
            rx_bytes: rx,
            started_at_ms: 1000,
            kernel_fast_path: false,
        }
    }

    #[test]
    fn filters_connections_and_aggregates_stats() {
        let mut st = UiState::new("/tmp/test.sock".into());
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            1,
            "firefox",
            Some("github.com"),
            "local-socks5",
            2048,
            8192,
        )));
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            2,
            "curl",
            Some("example.com"),
            "Direct",
            512,
            1024,
        )));
        st.apply_event(DaemonEvent::ConnectionClosed {
            conn_id: 2,
            tx_bytes: 600,
            rx_bytes: 1200,
            status: ConnectionStatus::Closed,
        });

        assert_eq!(st.filtered_connection_indices("github", false), vec![1]);
        assert_eq!(st.filtered_connection_indices("", true).len(), 1);

        let app_stats = st.app_statistics();
        assert_eq!(app_stats[0].app_name, "firefox");
        assert_eq!(app_stats[0].rx_bytes, 8192);
        assert_eq!(app_stats[1].app_name, "curl");
        assert_eq!(app_stats[1].rx_bytes, 1200);

        let via_stats = st.via_statistics();
        assert_eq!(via_stats[0].via, "local-socks5");
    }

    #[test]
    fn formats_byte_units_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_rate(1024), "1.0 KB/s");
    }
}
