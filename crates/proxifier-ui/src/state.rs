use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::ProxyCheckResult;
use proxifier_core::config::{ProfileConfig, RuleAction};
use proxifier_core::dns::FakeIpEntry;
use proxifier_ipc::{
    ConnectionSnapshot, ConnectionStatus, DaemonEvent, DaemonStatus, LogEntry, TrafficSample,
};

use crate::updater::{DownloadProgress, UpdatePreferences};

pub const MAX_UI_CONNECTIONS: usize = 5_000;
pub const MAX_UI_TRAFFIC_SAMPLES: usize = 120;
pub const MAX_UI_LOGS: usize = 2_000;
pub const TERMINAL_CONN_RETENTION: Duration = Duration::from_secs(3);

/// Sidebar tabs, declared in their top-to-bottom sidebar order (the derived
/// `Ord` follows it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NavTab {
    Connections,
    Traffic,
    Rules,
    Proxies,
    Dns,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteProxyMode {
    RemoveRules,
    ReassignAction,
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
    /// Add a new proxy chain (`None`) or edit an existing chain at `Some(index)`.
    ChainEditor(Option<usize>),
    /// Proxy Checker diagnostics modal.
    ProxyChecker,
    /// Confirm deleting a proxy that is currently referenced by rules.
    DeleteProxyConfirm { proxy_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSortCol {
    App,
    Proto,
    Target,
    Rule,
    Via,
    TimeStatus,
    Traffic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomDockTab {
    TrafficGraph,
    LiveLogs,
}

/// Proxifier-style log verbosity level for the Live Logs panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogVerbosity {
    ErrorsOnly,
    Normal,
    Verbose,
    Debug,
}

impl LogVerbosity {
    pub fn matches_level(self, level: &str) -> bool {
        match self {
            Self::ErrorsOnly => level.eq_ignore_ascii_case("error"),
            Self::Normal => {
                level.eq_ignore_ascii_case("error")
                    || level.eq_ignore_ascii_case("warn")
                    || level.eq_ignore_ascii_case("info")
            }
            Self::Verbose => !level.eq_ignore_ascii_case("debug") && !level.eq_ignore_ascii_case("trace"),
            Self::Debug => true,
        }
    }
}

/// Font size presets for the Live Logs panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFontSize {
    Small,
    Medium,
    Large,
}

impl LogFontSize {
    pub fn font_px(self) -> f32 {
        match self {
            Self::Small => 11.0,
            Self::Medium => 12.5,
            Self::Large => 14.5,
        }
    }

    #[allow(dead_code)]
    pub fn row_height_px(self) -> f32 {
        match self {
            Self::Small => 20.0,
            Self::Medium => 23.0,
            Self::Large => 27.0,
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NotificationKind {
    Info,
    Success,
    DownloadComplete(DownloadedUpdate),
    UpdateInstalled,
    Warning,
    Error,
}

/// A log line with its display text (timestamp included) pre-rendered once at
/// insertion time. The UI never re-formats the whole ring buffer on refresh.
#[derive(Debug, Clone)]
pub struct CachedLog {
    /// Monotonic sequence number, unique across clears/resnapshots.
    pub seq: u64,
    pub level: String,
    /// `[MM.DD HH:MM:SS] message`, formatted exactly once.
    pub display: String,
}

impl CachedLog {
    fn new(seq: u64, entry: LogEntry) -> Self {
        let display = format!(
            "{} {}",
            format_log_timestamp(entry.timestamp_ms),
            entry.message
        );
        Self {
            seq,
            level: entry.level,
            display,
        }
    }

    /// Level filters applied by the logs page and the live-log dock.
    pub fn matches(&self, verbosity: LogVerbosity, level_filter: Option<&str>) -> bool {
        verbosity.matches_level(&self.level)
            && level_filter.is_none_or(|lvl| self.level.eq_ignore_ascii_case(lvl))
    }
}

#[derive(Debug, Clone)]
pub struct NotificationItem {
    pub id: u64,
    pub kind: NotificationKind,
    pub message: String,
    pub created_at: Instant,
    pub duration: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonUpdateInfo {
    /// Fingerprint identifying the detected update so dismissing still re-alerts on a newer build.
    pub fingerprint: String,
    pub reason_zh: String,
    pub reason_en: String,
    /// True when updating will install local binaries into systemd paths (`/usr/bin/proxifierd`, `/usr/lib/proxifier/proxifier-ebpf`).
    pub will_install_systemd: bool,
}

/// Metadata for a downloaded application update package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedUpdate {
    pub path: PathBuf,
    pub release_name: String,
    pub asset_name: String,
    pub prerelease: bool,
}

/// Client-side state for application version update checks and background downloads.
#[derive(Debug, Clone, Default)]
pub struct AppUpdateState {
    pub prefs: UpdatePreferences,
    pub checking: bool,
    pub downloading: bool,
    pub downloading_release: Option<(String, bool)>,
    pub download_progress: Option<DownloadProgress>,
    pub downloaded: Option<DownloadedUpdate>,
    pub installing: bool,
    pub installed_release: Option<String>,
    pub download_error: Option<String>,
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
    pub daemon_update: Option<DaemonUpdateInfo>,
    pub dismissed_update_fingerprint: Option<String>,
    pub daemon_updating: bool,
    pub app_update: AppUpdateState,
    pub profile: Option<ProfileConfig>,
    pub health: Vec<ProxyHealthSnapshot>,
    pub connections: Vec<ConnectionSnapshot>,
    conn_remove_after: HashMap<u64, Instant>,
    conn_closed_at_ms: HashMap<u64, u64>,
    closed_app_stats: HashMap<String, (u64, u64, u64)>,
    closed_via_stats: HashMap<String, (u64, u64, u64)>,
    pub traffic_samples: VecDeque<TrafficSample>,
    pub fake_ip_entries: Vec<FakeIpEntry>,
    pub logs: VecDeque<CachedLog>,
    /// Bumped whenever the `logs` buffer is cleared or replaced wholesale, so
    /// views know their rendered text no longer corresponds incrementally.
    log_epoch: u64,
    /// Next sequence number assigned to an appended log line.
    next_log_seq: u64,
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
            daemon_update: None,
            dismissed_update_fingerprint: None,
            daemon_updating: false,
            app_update: AppUpdateState {
                prefs: UpdatePreferences::load(),
                ..AppUpdateState::default()
            },
            profile: None,
            health: Vec::new(),
            connections: Vec::new(),
            conn_remove_after: HashMap::new(),
            conn_closed_at_ms: HashMap::new(),
            closed_app_stats: HashMap::new(),
            closed_via_stats: HashMap::new(),
            traffic_samples: VecDeque::with_capacity(MAX_UI_TRAFFIC_SAMPLES),
            fake_ip_entries: Vec::new(),
            logs: VecDeque::with_capacity(256),
            log_epoch: 0,
            next_log_seq: 0,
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

    pub fn take_notifications(&mut self) -> Vec<NotificationItem> {
        std::mem::take(&mut self.notifications)
    }

    #[allow(dead_code)]
    pub fn dismiss_notification(&mut self, id: u64) {
        self.notifications.retain(|n| n.id != id);
    }

    pub fn visible_daemon_update(&self) -> Option<&DaemonUpdateInfo> {
        let info = self.daemon_update.as_ref()?;
        if self.dismissed_update_fingerprint.as_deref() == Some(info.fingerprint.as_str()) {
            None
        } else {
            Some(info)
        }
    }

    /// Removes expired notifications and returns `true` if any were pruned.
    #[allow(dead_code)]
    pub fn prune_expired_notifications(&mut self) -> bool {
        self.prune_expired_notifications_with_pinned(|_| false)
    }

    /// Removes expired notifications unless `is_pinned(id)` returns `true`.
    pub fn prune_expired_notifications_with_pinned(
        &mut self,
        is_pinned: impl Fn(u64) -> bool,
    ) -> bool {
        let before = self.notifications.len();
        self.notifications
            .retain(|n| is_pinned(n.id) || n.created_at.elapsed() < n.duration);
        self.notifications.len() != before
    }

    pub fn track_direct_stats_enabled(&self) -> bool {
        self.profile
            .as_ref()
            .map(|p| p.daemon.track_direct_stats)
            .unwrap_or(true)
    }

    /// Replaces `self.connections` from a daemon snapshot: closed connections are folded into
    /// cumulative traffic stats instead of staying in the live list, error connections are
    /// scheduled for auto-removal after 3 seconds, and direct connections are dropped when
    /// `track_direct_stats` is disabled.
    pub fn load_connections_snapshot(&mut self, incoming: Vec<ConnectionSnapshot>) {
        let track_direct = self.track_direct_stats_enabled();
        let now = Instant::now();
        self.connections.clear();
        self.conn_remove_after.clear();
        self.conn_closed_at_ms.clear();
        self.closed_app_stats.clear();
        self.closed_via_stats.clear();
        for conn in incoming {
            if !track_direct && is_direct_connection(&conn) {
                continue;
            }
            if conn.status == ConnectionStatus::Closed {
                self.record_closed_stats(&conn.app_name, &conn.via, conn.tx_bytes, conn.rx_bytes);
            } else {
                if conn.status == ConnectionStatus::Error {
                    self.conn_remove_after
                        .insert(conn.conn_id, now + TERMINAL_CONN_RETENTION);
                }
                self.connections.push(conn);
            }
        }
        self.recompute_active_count();
    }

    /// Immediately removes all direct connections and direct stats from UI state.
    pub fn prune_direct_connections(&mut self) {
        self.connections.retain(|c| {
            let keep = !is_direct_connection(c);
            if !keep {
                self.conn_remove_after.remove(&c.conn_id);
                self.conn_closed_at_ms.remove(&c.conn_id);
            }
            keep
        });
        self.closed_via_stats
            .retain(|via, _| !is_direct_via(via));
        self.recompute_active_count();
    }

    /// Removes `Closed` / `Error` connections whose 3-second retention window has elapsed,
    /// folding their bytes into cumulative stats. Returns `true` if any were removed.
    pub fn prune_expired_connections(&mut self) -> bool {
        self.prune_expired_connections_at(Instant::now())
    }

    pub fn prune_expired_connections_at(&mut self, now: Instant) -> bool {
        if self.conn_remove_after.is_empty() {
            return false;
        }
        let track_direct = self.track_direct_stats_enabled();
        let mut removed_any = false;
        let mut i = 0;
        while i < self.connections.len() {
            let conn_id = self.connections[i].conn_id;
            let expired = self
                .conn_remove_after
                .get(&conn_id)
                .is_some_and(|&deadline| now >= deadline);
            if expired {
                let removed = self.connections.remove(i);
                self.conn_remove_after.remove(&conn_id);
                self.conn_closed_at_ms.remove(&conn_id);
                if track_direct || !is_direct_connection(&removed) {
                    self.record_closed_stats(
                        &removed.app_name,
                        &removed.via,
                        removed.tx_bytes,
                        removed.rx_bytes,
                    );
                }
                removed_any = true;
            } else {
                i += 1;
            }
        }
        if removed_any {
            self.recompute_active_count();
        }
        removed_any
    }

    pub fn has_active_connections(&self) -> bool {
        self.connections
            .iter()
            .any(|c| c.status == ConnectionStatus::Active)
    }

    pub fn closed_at_ms(&self, conn_id: u64) -> Option<u64> {
        self.conn_closed_at_ms.get(&conn_id).copied()
    }

    fn record_closed_stats(&mut self, app_name: &str, via: &str, tx_bytes: u64, rx_bytes: u64) {
        let app_entry = self
            .closed_app_stats
            .entry(app_name.to_string())
            .or_insert((0, 0, 0));
        app_entry.0 += 1;
        app_entry.1 = app_entry.1.saturating_add(tx_bytes);
        app_entry.2 = app_entry.2.saturating_add(rx_bytes);

        let via_entry = self
            .closed_via_stats
            .entry(via.to_string())
            .or_insert((0, 0, 0));
        via_entry.0 += 1;
        via_entry.1 = via_entry.1.saturating_add(tx_bytes);
        via_entry.2 = via_entry.2.saturating_add(rx_bytes);
    }

    pub fn apply_event(&mut self, ev: DaemonEvent) {
        match ev {
            DaemonEvent::ConnectionOpened(snap) => {
                if !self.track_direct_stats_enabled() && is_direct_connection(&snap) {
                    return;
                }
                let conn_id = snap.conn_id;
                let terminal = matches!(
                    snap.status,
                    ConnectionStatus::Closed | ConnectionStatus::Error
                );
                if let Some(existing) = self
                    .connections
                    .iter_mut()
                    .find(|c| c.conn_id == conn_id)
                {
                    *existing = snap;
                } else {
                    self.connections.insert(0, snap);
                    if self.connections.len() > MAX_UI_CONNECTIONS {
                        for dropped in self.connections.drain(MAX_UI_CONNECTIONS..) {
                            self.conn_remove_after.remove(&dropped.conn_id);
                            self.conn_closed_at_ms.remove(&dropped.conn_id);
                        }
                    }
                }
                if terminal {
                    self.conn_remove_after
                        .insert(conn_id, Instant::now() + TERMINAL_CONN_RETENTION);
                    self.conn_closed_at_ms.insert(conn_id, current_unix_ms());
                } else {
                    self.conn_remove_after.remove(&conn_id);
                    self.conn_closed_at_ms.remove(&conn_id);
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
                    if matches!(status, ConnectionStatus::Closed | ConnectionStatus::Error) {
                        self.conn_remove_after
                            .insert(conn_id, Instant::now() + TERMINAL_CONN_RETENTION);
                        self.conn_closed_at_ms.insert(conn_id, current_unix_ms());
                    }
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
                self.append_log(LogEntry {
                    timestamp_ms,
                    level,
                    message,
                });
            }
        }
    }

    /// Applies coalesced traffic-counter updates. Entries whose connection is
    /// no longer in the table are ignored.
    pub fn apply_connection_updates(&mut self, updates: &[crate::ipc_bridge::ConnectionUpdate]) {
        if updates.is_empty() {
            return;
        }
        let mut by_id: HashMap<u64, (u64, u64)> = updates
            .iter()
            .map(|u| (u.conn_id, (u.tx_bytes, u.rx_bytes)))
            .collect();
        for conn in &mut self.connections {
            if let Some((tx_bytes, rx_bytes)) = by_id.remove(&conn.conn_id) {
                conn.tx_bytes = tx_bytes;
                conn.rx_bytes = rx_bytes;
                if by_id.is_empty() {
                    break;
                }
            }
        }
    }

    /// Appends one log line, formatting its timestamp/display text once and
    /// evicting the oldest line when the ring buffer is full.
    pub fn append_log(&mut self, entry: LogEntry) {
        if self.logs.len() >= MAX_UI_LOGS {
            self.logs.pop_front();
        }
        let seq = self.next_log_seq;
        self.next_log_seq = self.next_log_seq.wrapping_add(1);
        self.logs.push_back(CachedLog::new(seq, entry));
    }

    /// Replaces the whole log buffer (connect / full snapshot). Log lines are
    /// still formatted exactly once each.
    pub fn replace_logs(&mut self, entries: Vec<LogEntry>) {
        self.logs.clear();
        self.log_epoch = self.log_epoch.wrapping_add(1);
        let skip = entries.len().saturating_sub(MAX_UI_LOGS);
        for entry in entries.into_iter().skip(skip) {
            self.append_log(entry);
        }
    }

    pub fn clear_logs(&mut self) {
        self.logs.clear();
        self.log_epoch = self.log_epoch.wrapping_add(1);
    }

    /// Changes whenever the buffer was cleared or replaced wholesale; an
    /// incremental renderer must rebuild when this differs from its own copy.
    pub fn log_epoch(&self) -> u64 {
        self.log_epoch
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

    /// Returns filtered indices into `self.connections` matching the search query.
    pub fn filtered_connection_indices(&self, query: &str) -> Vec<usize> {
        let q = query.trim().to_ascii_lowercase();
        let track_direct = self.track_direct_stats_enabled();
        self.connections
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                if !track_direct && is_direct_connection(c) {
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

    /// Sorts a slice of indices into `self.connections` by the chosen column and direction.
    pub fn sort_connection_indices(
        &self,
        indices: &mut [usize],
        col: ConnSortCol,
        ascending: bool,
        now_ms: u64,
    ) {
        let status_rank = |s: ConnectionStatus| match s {
            ConnectionStatus::Active => 0u8,
            ConnectionStatus::Blocked => 1,
            ConnectionStatus::Closed => 2,
            ConnectionStatus::Error => 3,
        };
        let elapsed_ms = |c: &ConnectionSnapshot| {
            let end = if c.status == ConnectionStatus::Closed {
                self.closed_at_ms(c.conn_id).unwrap_or(now_ms)
            } else {
                now_ms
            };
            end.saturating_sub(c.started_at_ms)
        };

        indices.sort_by(|&ai, &bi| {
            let a = &self.connections[ai];
            let b = &self.connections[bi];
            let ord = match col {
                ConnSortCol::App => a
                    .app_name
                    .to_ascii_lowercase()
                    .cmp(&b.app_name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
                ConnSortCol::Proto => format!("{:?}", a.protocol).cmp(&format!("{:?}", b.protocol)),
                ConnSortCol::Target => {
                    let ta = a.dst_host.as_deref().unwrap_or(&a.dst_ip).to_ascii_lowercase();
                    let tb = b.dst_host.as_deref().unwrap_or(&b.dst_ip).to_ascii_lowercase();
                    ta.cmp(&tb).then_with(|| a.dst_port.cmp(&b.dst_port))
                }
                ConnSortCol::Rule => a
                    .rule_name
                    .to_ascii_lowercase()
                    .cmp(&b.rule_name.to_ascii_lowercase()),
                ConnSortCol::Via => a
                    .via
                    .to_ascii_lowercase()
                    .cmp(&b.via.to_ascii_lowercase()),
                ConnSortCol::TimeStatus => status_rank(a.status)
                    .cmp(&status_rank(b.status))
                    .then_with(|| elapsed_ms(a).cmp(&elapsed_ms(b))),
                ConnSortCol::Traffic => a
                    .tx_bytes
                    .saturating_add(a.rx_bytes)
                    .cmp(&b.tx_bytes.saturating_add(b.rx_bytes))
                    .then_with(|| a.rx_bytes.cmp(&b.rx_bytes))
                    .then_with(|| a.tx_bytes.cmp(&b.tx_bytes)),
            };
            let ord = if ascending { ord } else { ord.reverse() };
            ord.then_with(|| b.conn_id.cmp(&a.conn_id))
        });
    }

    /// Aggregates traffic and connection counts grouped by application name.
    pub fn app_statistics(&self) -> Vec<AppStatRow> {
        let track_direct = self.track_direct_stats_enabled();
        let mut map: HashMap<String, AppStatRow> = HashMap::new();
        for (app_name, &(conns, tx, rx)) in &self.closed_app_stats {
            map.insert(
                app_name.clone(),
                AppStatRow {
                    app_name: app_name.clone(),
                    total_conns: conns,
                    active_conns: 0,
                    tx_bytes: tx,
                    rx_bytes: rx,
                },
            );
        }
        for c in &self.connections {
            if !track_direct && is_direct_connection(c) {
                continue;
            }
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
        let track_direct = self.track_direct_stats_enabled();
        let mut map: HashMap<String, ViaStatRow> = HashMap::new();
        for (via, &(conns, tx, rx)) in &self.closed_via_stats {
            if !track_direct && is_direct_via(via) {
                continue;
            }
            map.insert(
                via.clone(),
                ViaStatRow {
                    via: via.clone(),
                    total_conns: conns,
                    tx_bytes: tx,
                    rx_bytes: rx,
                },
            );
        }
        for c in &self.connections {
            if !track_direct && is_direct_connection(c) {
                continue;
            }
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
            .find(|h| h.proxy_id == proxy_id && h.checked)
            .map(|h| h.healthy)
    }

    pub fn merge_health_snapshot(&mut self, incoming: Vec<ProxyHealthSnapshot>) {
        let prev: HashMap<String, ProxyHealthSnapshot> = self
            .health
            .drain(..)
            .map(|h| (h.proxy_id.clone(), h))
            .collect();

        for mut entry in incoming {
            if !entry.healthy || entry.last_error.is_some() {
                entry.checked = true;
            } else if !entry.checked
                && let Some(old) = prev.get(&entry.proxy_id)
                && old.checked
            {
                entry.checked = true;
                entry.healthy = old.healthy;
                entry.last_error = old.last_error.clone();
            }
            self.health.push(entry);
        }
    }

    pub fn apply_check_results(&mut self, results: &[ProxyCheckResult]) {
        for r in results {
            if let Some(entry) = self.health.iter_mut().find(|h| h.proxy_id == r.proxy_id) {
                entry.healthy = r.success;
                entry.checked = true;
                entry.last_error = r.error.clone();
            } else {
                self.health.push(ProxyHealthSnapshot {
                    proxy_id: r.proxy_id.clone(),
                    healthy: r.success,
                    checked: true,
                    last_error: r.error.clone(),
                });
            }
        }
    }
}

pub fn is_direct_via(via: &str) -> bool {
    via == "Direct" || via.starts_with("Direct (")
}

pub fn is_direct_connection(conn: &ConnectionSnapshot) -> bool {
    is_direct_via(&conn.via)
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

pub fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats an active connection's elapsed duration as `MM:SS` or `HH:MM:SS`.
pub fn format_connection_duration(started_at_ms: u64, now_ms: u64) -> String {
    let secs = now_ms.saturating_sub(started_at_ms) / 1000;
    if secs < 3600 {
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

/// Formats a millisecond UNIX timestamp in classic Proxifier local time format: `[MM.DD HH:MM:SS]`.
pub fn format_log_timestamp(timestamp_ms: u64) -> String {
    let secs = (timestamp_ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&secs, &mut tm).is_null() };
    if ok {
        format!(
            "[{:02}.{:02} {:02}:{:02}:{:02}]",
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    } else {
        format!("[{timestamp_ms}]")
    }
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

/// Scans `/sys/class/net` for available Linux network interfaces (excluding `lo`), sorted by name.
pub fn scan_network_interfaces() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut ifaces: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|name| !name.is_empty() && name != "lo")
        .collect();
    ifaces.sort();
    ifaces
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
    fn coalesced_connection_updates_patch_known_rows_only() {
        let mut st = UiState::new("/tmp/test.sock".into());
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            1, "curl", None, "Direct", 0, 0,
        )));
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            2, "curl", None, "Direct", 0, 0,
        )));

        st.apply_connection_updates(&[
            crate::ipc_bridge::ConnectionUpdate {
                conn_id: 1,
                tx_bytes: 10,
                rx_bytes: 20,
            },
            // Unknown connections (already closed/pruned) are ignored.
            crate::ipc_bridge::ConnectionUpdate {
                conn_id: 99,
                tx_bytes: 30,
                rx_bytes: 40,
            },
        ]);

        let conn = |id| st.connections.iter().find(|c| c.conn_id == id).unwrap();
        assert_eq!((conn(1).tx_bytes, conn(1).rx_bytes), (10, 20));
        assert_eq!((conn(2).tx_bytes, conn(2).rx_bytes), (0, 0));
        assert!(st.connections.iter().all(|c| c.conn_id != 99));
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

        assert_eq!(st.filtered_connection_indices("github"), vec![1]);
        assert_eq!(st.filtered_connection_indices("").len(), 2);
        // Closed connection stays visible as Closed for 3s before auto-removal
        assert_eq!(st.connections.len(), 2);
        assert_eq!(st.connections[0].conn_id, 2);
        assert_eq!(st.connections[0].status, ConnectionStatus::Closed);

        // Stats should not double-count while waiting for removal
        let app_stats = st.app_statistics();
        assert_eq!(app_stats[0].app_name, "firefox");
        assert_eq!(app_stats[0].rx_bytes, 8192);
        assert_eq!(app_stats[1].app_name, "curl");
        assert_eq!(app_stats[1].rx_bytes, 1200);

        // After 3 seconds, closed connection is pruned and folded into cumulative stats
        assert!(st.prune_expired_connections_at(Instant::now() + TERMINAL_CONN_RETENTION));
        assert_eq!(st.connections.len(), 1);
        assert_eq!(st.connections[0].conn_id, 1);

        let app_stats = st.app_statistics();
        assert_eq!(app_stats[0].app_name, "firefox");
        assert_eq!(app_stats[0].rx_bytes, 8192);
        assert_eq!(app_stats[1].app_name, "curl");
        assert_eq!(app_stats[1].rx_bytes, 1200);

        let via_stats = st.via_statistics();
        assert_eq!(via_stats[0].via, "local-socks5");
    }

    #[test]
    fn error_connections_auto_remove_after_retention() {
        let mut st = UiState::new("/tmp/test.sock".into());
        let mut err_conn = sample_conn(10, "curl", Some("bad.local"), "local-socks5", 0, 0);
        err_conn.status = ConnectionStatus::Error;
        st.apply_event(DaemonEvent::ConnectionOpened(err_conn));

        assert_eq!(st.connections.len(), 1);
        assert!(!st.prune_expired_connections_at(Instant::now() + Duration::from_secs(1)));
        assert_eq!(st.connections.len(), 1);
        assert!(st.prune_expired_connections_at(Instant::now() + TERMINAL_CONN_RETENTION));
        assert!(st.connections.is_empty());
    }

    #[test]
    fn formats_connection_duration_cleanly() {
        assert_eq!(format_connection_duration(10_000, 10_000), "00:00");
        assert_eq!(format_connection_duration(10_000, 75_500), "01:05");
        assert_eq!(format_connection_duration(0, 3_661_000), "01:01:01");
    }

    #[test]
    fn sorts_connection_indices_by_column() {
        let mut st = UiState::new("/tmp/test.sock".into());
        let mut c1 = sample_conn(1, "zeta", Some("b.example.com"), "Direct", 100, 100);
        c1.started_at_ms = 5_000;
        let mut c2 = sample_conn(2, "alpha", Some("a.example.com"), "proxy-1", 500, 900);
        c2.started_at_ms = 1_000;
        st.apply_event(DaemonEvent::ConnectionOpened(c1));
        st.apply_event(DaemonEvent::ConnectionOpened(c2));

        let mut idx = st.filtered_connection_indices("");
        st.sort_connection_indices(&mut idx, ConnSortCol::App, true, 10_000);
        assert_eq!(st.connections[idx[0]].app_name, "alpha");

        st.sort_connection_indices(&mut idx, ConnSortCol::Traffic, false, 10_000);
        assert_eq!(st.connections[idx[0]].conn_id, 2);

        st.sort_connection_indices(&mut idx, ConnSortCol::TimeStatus, true, 10_000);
        // c1 elapsed 5s < c2 elapsed 9s
        assert_eq!(st.connections[idx[0]].conn_id, 1);
    }

    #[test]
    fn hides_direct_connections_when_tracking_disabled() {
        let mut st = UiState::new("/tmp/test.sock".into());
        let mut prof = ProfileConfig::from_toml_str("").expect("default profile parses");
        prof.daemon.track_direct_stats = true;
        st.profile = Some(prof);

        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            1,
            "firefox",
            Some("github.com"),
            "local-socks5",
            100,
            200,
        )));
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            2,
            "curl",
            Some("example.com"),
            "Direct (kernel)",
            50,
            60,
        )));
        assert_eq!(st.connections.len(), 2);

        if let Some(ref mut p) = st.profile {
            p.daemon.track_direct_stats = false;
        }
        st.prune_direct_connections();
        assert_eq!(st.connections.len(), 1);
        assert_eq!(st.connections[0].via, "local-socks5");

        // New direct events should be ignored while disabled
        st.apply_event(DaemonEvent::ConnectionOpened(sample_conn(
            3,
            "wget",
            Some("example.org"),
            "Direct",
            10,
            20,
        )));
        assert_eq!(st.connections.len(), 1);
    }

    #[test]
    fn formats_byte_units_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_rate(1024), "1.0 KB/s");
    }

    fn log_entry(level: &str, message: &str) -> LogEntry {
        LogEntry {
            timestamp_ms: 1_700_000_000_000,
            level: level.into(),
            message: message.into(),
        }
    }

    #[test]
    fn caches_formatted_log_display_and_evicts_oldest() {
        let mut st = UiState::new("/tmp/test.sock".into());
        for i in 0..(MAX_UI_LOGS + 5) {
            st.append_log(log_entry("INFO", &format!("line {i}")));
        }
        assert_eq!(st.logs.len(), MAX_UI_LOGS);
        // Display text is pre-rendered with the classic timestamp prefix.
        assert!(st.logs.front().unwrap().display.starts_with('['));
        assert!(st.logs.front().unwrap().display.ends_with("line 5"));
        assert!(st.logs.back().unwrap().display.ends_with("line 2004"));
        // Sequence numbers keep increasing across eviction.
        assert!(st.logs.front().unwrap().seq < st.logs.back().unwrap().seq);
    }

    #[test]
    fn replace_and_clear_bump_the_log_epoch() {
        let mut st = UiState::new("/tmp/test.sock".into());
        st.append_log(log_entry("INFO", "before"));
        let epoch = st.log_epoch();

        st.replace_logs(vec![log_entry("WARN", "after")]);
        assert!(st.log_epoch() != epoch);
        assert_eq!(st.logs.len(), 1);
        assert_eq!(st.logs[0].level, "WARN");

        let epoch = st.log_epoch();
        st.clear_logs();
        assert!(st.logs.is_empty());
        assert!(st.log_epoch() != epoch);
    }

    #[test]
    fn replaces_with_only_the_most_recent_logs() {
        let mut st = UiState::new("/tmp/test.sock".into());
        let entries = (0..(MAX_UI_LOGS + 10))
            .map(|i| log_entry("INFO", &format!("snapshot {i}")))
            .collect();
        st.replace_logs(entries);
        assert_eq!(st.logs.len(), MAX_UI_LOGS);
        assert!(st.logs.front().unwrap().display.ends_with("snapshot 10"));
    }

    #[test]
    fn log_level_filters_match_kept_semantics() {
        let info = CachedLog {
            seq: 0,
            level: "INFO".into(),
            display: String::new(),
        };
        assert!(info.matches(LogVerbosity::Normal, None));
        assert!(!info.matches(LogVerbosity::ErrorsOnly, None));
        assert!(info.matches(LogVerbosity::Normal, Some("info")));
        assert!(!info.matches(LogVerbosity::Normal, Some("WARN")));
    }

    #[test]
    fn pinned_notifications_survive_expiry_pruning() {
        let mut st = UiState::new("/tmp/test.sock".into());
        st.push_notification(NotificationKind::Error, "line 1\nline 2");
        st.push_notification(NotificationKind::Info, "transient");
        let pinned_id = st.notifications[0].id;
        for n in &mut st.notifications {
            n.duration = Duration::ZERO;
        }
        assert!(st.prune_expired_notifications_with_pinned(|id| id == pinned_id));
        assert_eq!(st.notifications.len(), 1);
        assert_eq!(st.notifications[0].id, pinned_id);
        assert!(st.prune_expired_notifications_with_pinned(|_| false));
        assert!(st.notifications.is_empty());
    }
}
