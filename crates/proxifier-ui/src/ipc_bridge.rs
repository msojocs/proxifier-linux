use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::{ProxyCheckOptions, ProxyCheckResult};
use proxifier_core::config::{ProfileConfig, RuleAction, RuleProtocol};
use proxifier_core::dns::FakeIpEntry;
use proxifier_ipc::{
    ConnectionSnapshot, DaemonEvent, DaemonStatus, IpcClient, IpcRequest, IpcResponse, LogEntry,
    TrafficSample,
};
use tokio::sync::{mpsc as tokio_mpsc, watch};

use crate::state::DaemonUpdateInfo;
use crate::updater::{
    default_download_dir, download_asset_multithreaded, install_package, DownloadError,
    DownloadProgress, InstallError, ReleaseAsset, UpdateChannel, UpdateCheckResult,
};

/// Capacity of the bounded bridge→UI update channel. State updates block the
/// bridge thread when the UI falls behind (they must never be lost); batched
/// logs are dropped instead, since losing a few log lines is harmless.
const BRIDGE_UPDATE_CAPACITY: usize = 1024;
/// How often coalesced log lines and connection traffic counters are flushed.
const BRIDGE_BATCH_INTERVAL: Duration = Duration::from_millis(100);
/// Flush a pending log batch early once it grows to this many lines.
const BRIDGE_LOG_BATCH_MAX: usize = 512;
/// Flush coalesced connection updates early once this many connections differ.
const BRIDGE_CONN_BATCH_MAX: usize = 512;

type UpdateSender = std_mpsc::SyncSender<BridgeUpdate>;

/// Latest byte counters for one connection, coalesced by the bridge thread.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionUpdate {
    pub conn_id: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Commands sent from the GPUI UI thread (or system tray) to the background Tokio IPC bridge.
#[derive(Debug)]
pub enum UiCommand {
    RefreshAll,
    SwitchSocket(PathBuf),
    StartDaemon {
        dry_run: bool,
        target_socket: PathBuf,
    },
    RestartDaemon,
    UpdateDaemon,
    SetEnabled(bool),
    SetLeakPrevention(bool),
    ReloadProfile,
    SaveProfile {
        profile: Box<ProfileConfig>,
        persist: bool,
    },
    CheckProxies {
        proxy_id: Option<String>,
        options: ProxyCheckOptions,
    },
    SimulateRule {
        app: String,
        dst_ip: String,
        dst_host: Option<String>,
        dst_port: u16,
        protocol: RuleProtocol,
        uid: Option<u32>,
        cgroup_path: Option<String>,
    },
    KillConnection(u64),
    RefreshDnsCache,
    CheckAppUpdate {
        channel: UpdateChannel,
    },
    DownloadAppUpdate {
        asset: ReleaseAsset,
    },
    CancelAppUpdateDownload,
    InstallAppUpdate {
        path: PathBuf,
    },
    Shutdown(std_mpsc::SyncSender<()>),
}

/// Messages pushed from the background Tokio IPC bridge back to the GPUI UI thread.
#[derive(Debug)]
pub enum BridgeUpdate {
    Connected,
    Disconnected(String),
    SocketChanged(String),
    FullSnapshot {
        status: DaemonStatus,
        profile: Box<ProfileConfig>,
        health: Vec<ProxyHealthSnapshot>,
        connections: Vec<ConnectionSnapshot>,
        traffic_history: Vec<TrafficSample>,
        fake_ip_entries: Vec<FakeIpEntry>,
        logs: Vec<LogEntry>,
    },
    Event(DaemonEvent),
    /// Batched log lines, coalesced by the bridge thread. May be dropped under
    /// backpressure (unlike `Event`, which is never dropped).
    Logs(Vec<LogEntry>),
    /// Latest byte counters per connection, coalesced by `conn_id`.
    ConnectionUpdates(Vec<ConnectionUpdate>),
    Ack(String),
    Error(String),
    CheckResults(Vec<ProxyCheckResult>),
    SimulateResult {
        summary: String,
        rule_name: String,
        action: RuleAction,
    },
    FakeIpEntries(Vec<FakeIpEntry>),
    DaemonUpdateAvailable(Option<DaemonUpdateInfo>),
    DaemonUpdateFinished,
    AppUpdateCheckFinished(Result<UpdateCheckResult, String>),
    AppUpdateDownloadProgress(DownloadProgress),
    AppUpdateDownloadFinished(Result<PathBuf, String>),
    AppUpdateDownloadCancelled,
    AppUpdateInstallFinished(Result<(), InstallError>),
}

/// Handle held by the GPUI root view and system tray to talk to `proxifierd`.
#[derive(Clone)]
pub struct IpcBridgeHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<UiCommand>,
}

impl IpcBridgeHandle {
    pub fn send(&self, cmd: UiCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Stops interception on the connected daemon, terminates any UI-managed local daemon,
    /// and waits up to `timeout` for completion before exiting the UI process.
    pub fn shutdown_blocking(&self, timeout: Duration) {
        let (done_tx, done_rx) = std_mpsc::sync_channel(1);
        if self.cmd_tx.send(UiCommand::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(timeout);
        }
    }
}

/// Spawns a dedicated background Tokio thread that maintains an auto-reconnecting
/// UDS connection to `proxifierd`, subscribes to live `DaemonEvent` streams, and
/// executes interactive UI commands.
pub fn spawn_ipc_bridge(socket_path: PathBuf) -> (IpcBridgeHandle, std_mpsc::Receiver<BridgeUpdate>) {
    let (cmd_tx, mut cmd_rx) = tokio_mpsc::unbounded_channel::<UiCommand>();
    // Bounded: the UI drains this every 150ms; if it stalls, state updates
    // apply backpressure instead of growing memory without limit.
    let (upd_tx, upd_rx) = std_mpsc::sync_channel::<BridgeUpdate>(BRIDGE_UPDATE_CAPACITY);

    std::thread::Builder::new()
        .name("proxifier-ipc-bridge".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("failed to build Tokio runtime for IPC bridge");

            rt.block_on(async move {
                // Auto-discover `/tmp/proxifier.sock` if default `/run/proxifier/daemon.sock` is absent.
                let initial_sock = if !socket_path.exists()
                    && socket_path == Path::new("/run/proxifier/daemon.sock")
                    && Path::new("/tmp/proxifier.sock").exists()
                {
                    let alt = PathBuf::from("/tmp/proxifier.sock");
                    let _ = upd_tx.send(BridgeUpdate::SocketChanged(alt.display().to_string()));
                    alt
                } else {
                    socket_path
                };

                let (sock_tx, sock_rx) = watch::channel(initial_sock);
                let managed_child: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

                // Spawn continuous event subscription task with auto-reconnect & live socket switching.
                let sub_rx = sock_rx.clone();
                let sub_tx = upd_tx.clone();
                tokio::spawn(async move {
                    subscription_loop(sub_rx, sub_tx).await;
                });

                // Command execution loop.
                let mut active_download_cancel: Option<watch::Sender<bool>> = None;

                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        UiCommand::SwitchSocket(new_path) => {
                            let _ = upd_tx
                                .send(BridgeUpdate::SocketChanged(new_path.display().to_string()));
                            let _ = sock_tx.send(new_path);
                        }
                        UiCommand::StartDaemon {
                            dry_run,
                            target_socket,
                        } => {
                            let tx = upd_tx.clone();
                            let sock_tx_clone = sock_tx.clone();
                            let child_slot = Arc::clone(&managed_child);
                            tokio::spawn(async move {
                                launch_daemon(dry_run, target_socket, sock_tx_clone, child_slot, tx)
                                    .await;
                            });
                        }
                        UiCommand::RestartDaemon => {
                            let current_sock = sock_rx.borrow().clone();
                            let tx = upd_tx.clone();
                            let sock_tx_clone = sock_tx.clone();
                            let child_slot = Arc::clone(&managed_child);
                            tokio::spawn(async move {
                                restart_daemon(current_sock, sock_tx_clone, child_slot, tx).await;
                            });
                        }
                        UiCommand::UpdateDaemon => {
                            let current_sock = sock_rx.borrow().clone();
                            let tx = upd_tx.clone();
                            let sock_tx_clone = sock_tx.clone();
                            let child_slot = Arc::clone(&managed_child);
                            tokio::spawn(async move {
                                update_daemon(current_sock, sock_tx_clone, child_slot, tx).await;
                            });
                        }
                        UiCommand::CheckAppUpdate { channel } => {
                            let tx = upd_tx.clone();
                            tokio::spawn(async move {
                                let res = crate::updater::check_for_updates(channel).await;
                                let _ = tx.send(BridgeUpdate::AppUpdateCheckFinished(res));
                            });
                        }
                        UiCommand::DownloadAppUpdate { asset } => {
                            if let Some(prev_cancel) = active_download_cancel.take() {
                                let _ = prev_cancel.send(true);
                            }
                            let (cancel_tx, cancel_rx) = watch::channel(false);
                            active_download_cancel = Some(cancel_tx);
                            let tx = upd_tx.clone();
                            let tx_progress = upd_tx.clone();
                            tokio::spawn(async move {
                                let dest_dir = default_download_dir();
                                let res = download_asset_multithreaded(
                                    &asset,
                                    &dest_dir,
                                    cancel_rx,
                                    move |progress| {
                                        let _ = tx_progress.try_send(
                                            BridgeUpdate::AppUpdateDownloadProgress(progress),
                                        );
                                    },
                                )
                                .await;
                                match res {
                                    Ok(path) => {
                                        let _ = tx.send(BridgeUpdate::AppUpdateDownloadFinished(Ok(
                                            path,
                                        )));
                                    }
                                    Err(DownloadError::Cancelled) => {
                                        let _ = tx.send(BridgeUpdate::AppUpdateDownloadCancelled);
                                    }
                                    Err(DownloadError::Failed(err)) => {
                                        let _ = tx.send(BridgeUpdate::AppUpdateDownloadFinished(
                                            Err(err),
                                        ));
                                    }
                                }
                            });
                        }
                        UiCommand::CancelAppUpdateDownload => {
                            if let Some(cancel_tx) = active_download_cancel.take() {
                                let _ = cancel_tx.send(true);
                            }
                        }
                        UiCommand::InstallAppUpdate { path } => {
                            let tx = upd_tx.clone();
                            tokio::spawn(async move {
                                let res = install_package(&path).await;
                                let _ = tx.send(BridgeUpdate::AppUpdateInstallFinished(res));
                            });
                        }
                        UiCommand::Shutdown(done_tx) => {
                            if let Some(cancel_tx) = active_download_cancel.take() {
                                let _ = cancel_tx.send(true);
                            }
                            let sock = sock_rx.borrow().clone();
                            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                                if let Ok(mut client) = IpcClient::connect(&sock).await {
                                    let _ = client
                                        .request(&IpcRequest::SetEnabled { enabled: false })
                                        .await;
                                }
                            })
                            .await;
                            if let Ok(mut guard) = managed_child.lock()
                                && let Some(mut child) = guard.take()
                            {
                                let _ = child.kill();
                                let _ = child.wait();
                            }
                            let _ = done_tx.send(());
                            break;
                        }
                        other => {
                            let sock = sock_rx.borrow().clone();
                            let tx = upd_tx.clone();
                            tokio::spawn(async move {
                                execute_command(sock, other, tx).await;
                            });
                        }
                    }
                }

                // Terminate any locally spawned dry-run daemon on exit.
                if let Ok(mut guard) = managed_child.lock()
                    && let Some(mut child) = guard.take()
                {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            });
        })
        .expect("failed to spawn IPC bridge thread");

    (IpcBridgeHandle { cmd_tx }, upd_rx)
}

/// Coalesces the high-frequency daemon events into at most one message per
/// batch interval: logs are buffered (dropped rather than blocking) and
/// connection traffic counters are reduced to the latest value per `conn_id`.
#[derive(Default)]
struct PendingBatches {
    logs: Vec<LogEntry>,
    conn_updates: HashMap<u64, (u64, u64)>,
}

impl PendingBatches {
    fn flush(&mut self, tx: &UpdateSender) {
        if !self.conn_updates.is_empty() {
            let updates = self
                .conn_updates
                .drain()
                .map(|(conn_id, (tx_bytes, rx_bytes))| ConnectionUpdate {
                    conn_id,
                    tx_bytes,
                    rx_bytes,
                })
                .collect();
            if tx.send(BridgeUpdate::ConnectionUpdates(updates)).is_err() {
                self.logs.clear();
                return;
            }
        }
        if !self.logs.is_empty() {
            let logs = std::mem::take(&mut self.logs);
            // Logs may be dropped: never block on a UI backlog for them.
            let _ = tx.try_send(BridgeUpdate::Logs(logs));
        }
    }
}

async fn subscription_loop(mut sock_rx: watch::Receiver<PathBuf>, tx: UpdateSender) {
    let mut auto_enabled_on_start = false;
    let mut pending = PendingBatches::default();
    loop {
        let socket_path = sock_rx.borrow_and_update().clone();
        let (mut snapshot, mut last_status) = match fetch_full_snapshot(&socket_path).await {
            Ok(snapshot) => {
                let status_opt = match &snapshot {
                    BridgeUpdate::FullSnapshot { status, .. } => Some(status.clone()),
                    _ => None,
                };
                (snapshot, status_opt)
            }
            Err(err) => {
                pending.flush(&tx);
                let offline_update = detect_offline_daemon_update();
                let _ = tx.send(BridgeUpdate::Disconnected(err));
                let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(offline_update));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = sock_rx.changed() => {}
                }
                continue;
            }
        };

        if !auto_enabled_on_start {
            auto_enabled_on_start = true;
            if last_status.as_ref().is_some_and(|st| !st.enabled) {
                match IpcClient::connect(&socket_path).await {
                    Ok(mut client) => match client.request(&IpcRequest::SetEnabled { enabled: true }).await {
                        Ok(IpcResponse::Ack { .. }) => {
                            if let Some(ref mut st) = last_status {
                                st.enabled = true;
                            }
                            if let BridgeUpdate::FullSnapshot { ref mut status, .. } = snapshot {
                                status.enabled = true;
                            }
                        }
                        Ok(IpcResponse::Error { message }) => {
                            tracing::warn!("auto-enable interception on startup failed: {message}");
                        }
                        Err(err) => {
                            tracing::warn!("auto-enable interception on startup IPC error: {err}");
                        }
                        _ => {}
                    },
                    Err(err) => {
                        tracing::warn!("auto-enable interception on startup connect failed: {err}");
                    }
                }
            }
        }

        let mut last_update_info = last_status.as_ref().and_then(detect_daemon_update);
        pending.flush(&tx);
        let _ = tx.send(BridgeUpdate::Connected);
        let _ = tx.send(snapshot);
        let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(
            last_update_info.clone(),
        ));

        // Open dedicated streaming connection for real-time events.
        match IpcClient::connect(&socket_path).await {
            Ok(client) => match client.subscribe().await {
                Ok(mut stream) => {
                    let mut update_check_tick = tokio::time::interval(Duration::from_secs(5));
                    update_check_tick.tick().await;
                    let mut batch_tick = tokio::time::interval(BRIDGE_BATCH_INTERVAL);
                    batch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    batch_tick.tick().await;
                    loop {
                        tokio::select! {
                            ev_res = stream.next_event() => {
                                match ev_res {
                                    Ok(ev) => match ev {
                                        DaemonEvent::Log {
                                            level,
                                            message,
                                            timestamp_ms,
                                        } => {
                                            pending.logs.push(LogEntry {
                                                timestamp_ms,
                                                level,
                                                message,
                                            });
                                            if pending.logs.len() >= BRIDGE_LOG_BATCH_MAX {
                                                pending.flush(&tx);
                                            }
                                        }
                                        DaemonEvent::ConnectionUpdated {
                                            conn_id,
                                            tx_bytes,
                                            rx_bytes,
                                        } => {
                                            // Keep only the newest counters per connection.
                                            pending
                                                .conn_updates
                                                .insert(conn_id, (tx_bytes, rx_bytes));
                                            if pending.conn_updates.len() >= BRIDGE_CONN_BATCH_MAX {
                                                pending.flush(&tx);
                                            }
                                        }
                                        other => {
                                            let is_reload =
                                                matches!(other, DaemonEvent::ProfileReloaded { .. });
                                            // Deliver queued batches before this event.
                                            pending.flush(&tx);
                                            if tx.send(BridgeUpdate::Event(other)).is_err() {
                                                return;
                                            }
                                            if is_reload
                                                && let Ok(snap) = fetch_full_snapshot(&socket_path).await
                                            {
                                                if let BridgeUpdate::FullSnapshot { ref status, .. } = snap {
                                                    last_status = Some(status.clone());
                                                    let next_info = detect_daemon_update(status);
                                                    if next_info != last_update_info {
                                                        last_update_info = next_info.clone();
                                                        let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(next_info));
                                                    }
                                                }
                                                let _ = tx.send(snap);
                                            }
                                        }
                                    },
                                    Err(_) => {
                                        pending.flush(&tx);
                                        let _ = tx.send(BridgeUpdate::Disconnected(
                                            "event stream closed by daemon".into(),
                                        ));
                                        break;
                                    }
                                }
                            }
                            _ = batch_tick.tick() => {
                                pending.flush(&tx);
                            }
                            _ = update_check_tick.tick() => {
                                if let Some(ref st) = last_status {
                                    let next_info = detect_daemon_update(st);
                                    if next_info != last_update_info {
                                        last_update_info = next_info.clone();
                                        let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(next_info));
                                    }
                                }
                            }
                            _ = sock_rx.changed() => {
                                pending.flush(&tx);
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(BridgeUpdate::Disconnected(err.to_string()));
                }
            },
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Disconnected(err.to_string()));
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = sock_rx.changed() => {}
        }
    }
}

fn has_systemd_unit() -> bool {
    Path::new("/usr/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/etc/systemd/system/proxifierd.service").exists()
}

fn file_mtime_ms(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

fn evaluate_daemon_update(
    status: &DaemonStatus,
    ui_version: &str,
    candidate_bin: Option<(&Path, u64)>,
    candidate_ebpf: Option<(&Path, u64)>,
    systemd_installed: bool,
) -> Option<DaemonUpdateInfo> {
    let bin_is_system = candidate_bin
        .map(|(p, _)| p == Path::new("/usr/bin/proxifierd"))
        .unwrap_or(true);
    let ebpf_is_system = candidate_ebpf
        .map(|(p, _)| p == Path::new("/usr/lib/proxifier/proxifier-ebpf"))
        .unwrap_or(true);
    let will_install_systemd = systemd_installed && (!bin_is_system || !ebpf_is_system);

    let fingerprint = format!(
        "v={}|start={}|bin={}|ebpf={}",
        status.version,
        status.started_at_ms,
        candidate_bin.map(|(_, m)| m).unwrap_or(0),
        candidate_ebpf.map(|(_, m)| m).unwrap_or(0),
    );

    if status.version != ui_version {
        return Some(DaemonUpdateInfo {
            fingerprint,
            reason_zh: format!(
                "运行中的守护进程版本 (v{}) 与当前 UI 版本 (v{}) 不一致，需要更新守护进程",
                status.version, ui_version
            ),
            reason_en: format!(
                "Running daemon version (v{}) differs from UI version (v{}); update required",
                status.version, ui_version
            ),
            will_install_systemd,
        });
    }

    if status.started_at_ms == 0 {
        return Some(DaemonUpdateInfo {
            fingerprint,
            reason_zh: "运行中的守护进程为旧版构建，请更新并重启以应用最新修复".into(),
            reason_en: "Running daemon is an older build; update and restart to apply latest fixes"
                .into(),
            will_install_systemd,
        });
    }

    let bin_baseline = status.exe_mtime_ms.unwrap_or(status.started_at_ms);
    let bin_updated = candidate_bin.is_some_and(|(_, mtime)| mtime > bin_baseline);

    let ebpf_baseline = status.ebpf_mtime_ms.unwrap_or(status.started_at_ms);
    let ebpf_updated =
        status.ebpf_attached && candidate_ebpf.is_some_and(|(_, mtime)| mtime > ebpf_baseline);

    match (bin_updated, ebpf_updated) {
        (true, true) => Some(DaemonUpdateInfo {
            fingerprint,
            reason_zh: "检测到新的 proxifierd 程序与 eBPF 字节码，需要更新并重启守护进程".into(),
            reason_en:
                "Newer proxifierd binary and eBPF bytecode detected; update daemon to apply".into(),
            will_install_systemd,
        }),
        (true, false) => Some(DaemonUpdateInfo {
            fingerprint,
            reason_zh: "检测到新的 proxifierd 程序，需要更新并重启守护进程".into(),
            reason_en: "Newer proxifierd binary detected; update daemon to apply".into(),
            will_install_systemd,
        }),
        (false, true) => Some(DaemonUpdateInfo {
            fingerprint,
            reason_zh: "检测到新的 eBPF 内核字节码，需要更新并重启守护进程以重新加载".into(),
            reason_en: "Newer eBPF bytecode detected; update daemon to reload kernel hooks".into(),
            will_install_systemd,
        }),
        (false, false) => None,
    }
}

pub fn detect_daemon_update(status: &DaemonStatus) -> Option<DaemonUpdateInfo> {
    let bin_path = find_proxifierd_binary();
    let bin_meta = bin_path
        .as_deref()
        .and_then(|p| file_mtime_ms(p).map(|m| (p, m)));
    let ebpf_path = find_ebpf_object();
    let ebpf_meta = ebpf_path
        .as_deref()
        .and_then(|p| file_mtime_ms(p).map(|m| (p, m)));

    evaluate_daemon_update(
        status,
        env!("CARGO_PKG_VERSION"),
        bin_meta,
        ebpf_meta,
        has_systemd_unit(),
    )
}

/// Detects whether locally built `proxifierd` / `proxifier-ebpf` artifacts are newer than
/// the systemd-installed `/usr/bin/proxifierd` and `/usr/lib/proxifier/proxifier-ebpf`
/// even when the daemon is currently stopped or failed to start.
pub fn detect_offline_daemon_update() -> Option<DaemonUpdateInfo> {
    if !has_systemd_unit() {
        return None;
    }

    let bin_path = find_proxifierd_binary();
    let ebpf_path = find_ebpf_object();

    let sys_bin = Path::new("/usr/bin/proxifierd");
    let sys_ebpf = Path::new("/usr/lib/proxifier/proxifier-ebpf");

    let bin_mtime = bin_path.as_deref().and_then(file_mtime_ms).unwrap_or(0);
    let sys_bin_mtime = file_mtime_ms(sys_bin).unwrap_or(0);
    let ebpf_mtime = ebpf_path.as_deref().and_then(file_mtime_ms).unwrap_or(0);
    let sys_ebpf_mtime = file_mtime_ms(sys_ebpf).unwrap_or(0);

    let bin_newer = bin_path
        .as_deref()
        .is_some_and(|p| p != sys_bin && bin_mtime > sys_bin_mtime);
    let ebpf_newer = ebpf_path
        .as_deref()
        .is_some_and(|p| p != sys_ebpf && ebpf_mtime > sys_ebpf_mtime);

    if !bin_newer && !ebpf_newer {
        return None;
    }

    let fingerprint = format!(
        "offline|bin={bin_mtime}|sys_bin={sys_bin_mtime}|ebpf={ebpf_mtime}|sys_ebpf={sys_ebpf_mtime}"
    );
    let (reason_zh, reason_en) = match (bin_newer, ebpf_newer) {
        (true, true) => (
            "守护进程未运行，且检测到更新的 proxifierd 程序与 eBPF 字节码，请先一键更新并启动"
                .into(),
            "Daemon is offline and newer proxifierd binary + eBPF bytecode were found; update and start now".into(),
        ),
        (true, false) => (
            "守护进程未运行，且检测到更新的 proxifierd 程序，请先一键更新并启动".into(),
            "Daemon is offline and a newer proxifierd binary was found; update and start now"
                .into(),
        ),
        (false, true) => (
            "守护进程未运行，且检测到更新的 eBPF 内核字节码，请先一键更新并启动".into(),
            "Daemon is offline and newer eBPF bytecode was found; update and start now".into(),
        ),
        (false, false) => unreachable!(),
    };

    Some(DaemonUpdateInfo {
        fingerprint,
        reason_zh,
        reason_en,
        will_install_systemd: true,
    })
}

fn canonical_if_file(p: PathBuf) -> Option<PathBuf> {
    if p.is_file() {
        Some(std::fs::canonicalize(&p).unwrap_or(p))
    } else {
        None
    }
}

fn find_proxifierd_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && let Some(p) = canonical_if_file(dir.join("proxifierd"))
    {
        return Some(p);
    }
    for candidate in [
        PathBuf::from("target/debug/proxifierd"),
        PathBuf::from("target/release/proxifierd"),
        PathBuf::from("/usr/bin/proxifierd"),
    ] {
        if let Some(p) = canonical_if_file(candidate) {
            return Some(p);
        }
    }
    None
}

fn find_default_config() -> Option<PathBuf> {
    canonical_if_file(PathBuf::from("/etc/proxifier/config.toml"))
}

fn find_ebpf_object() -> Option<PathBuf> {
    for candidate in [
        PathBuf::from("target/bpfel-unknown-none/release/proxifier-ebpf"),
        PathBuf::from("/usr/lib/proxifier/proxifier-ebpf"),
    ] {
        if let Some(p) = canonical_if_file(candidate) {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(target_dir) = exe.parent().and_then(|p| p.parent())
        && let Some(p) =
            canonical_if_file(target_dir.join("bpfel-unknown-none/release/proxifier-ebpf"))
    {
        return Some(p);
    }
    None
}

async fn launch_daemon(
    dry_run: bool,
    target_socket: PathBuf,
    sock_tx: watch::Sender<PathBuf>,
    managed_child: Arc<Mutex<Option<Child>>>,
    tx: UpdateSender,
) {
    if dry_run {
        let Some(bin) = find_proxifierd_binary() else {
            let _ = tx.send(BridgeUpdate::Error(
                "未找到 proxifierd 可执行文件，请先运行 `cargo build --workspace`".into(),
            ));
            return;
        };
        let Some(cfg) = find_default_config() else {
            let _ = tx.send(BridgeUpdate::Error(
                "未找到配置文件 (/etc/proxifier/config.toml)".into(),
            ));
            return;
        };

        let _ = tx.send(BridgeUpdate::Ack(format!(
            "正在启动本地预览守护进程 ({})...",
            target_socket.display()
        )));

        // Terminate any previously managed dry-run child before spawning a fresh one.
        if let Ok(mut guard) = managed_child.lock()
            && let Some(mut old) = guard.take()
        {
            let _ = old.kill();
            let _ = old.wait();
        }

        let spawn_res = Command::new(&bin)
            .arg("--config")
            .arg(&cfg)
            .arg("--dry-run")
            .arg("--ipc-socket")
            .arg(&target_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();

        match spawn_res {
            Ok(child) => {
                if let Ok(mut guard) = managed_child.lock() {
                    *guard = Some(child);
                }
                // Wait briefly for socket to appear then switch bridge immediately.
                for _ in 0..20 {
                    if target_socket.exists() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let _ = tx.send(BridgeUpdate::SocketChanged(
                    target_socket.display().to_string(),
                ));
                let _ = sock_tx.send(target_socket);
                let _ = tx.send(BridgeUpdate::Ack(
                    "已启动本地预览模式 (Dry-Run)，正在同步状态...".into(),
                ));
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Error(format!(
                    "启动本地 proxifierd 失败: {err}"
                )));
            }
        }
        return;
    }

    // Full privileged eBPF mode: prefer systemd service if installed, else `pkexec proxifierd`.
    let has_systemd_unit = Path::new("/usr/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/etc/systemd/system/proxifierd.service").exists();

    if has_systemd_unit {
        let _ = tx.send(BridgeUpdate::Ack(
            "正在通过 Polkit (pkexec) 启动 systemd proxifierd 服务...".into(),
        ));
        let status = tokio::task::spawn_blocking(|| {
            Command::new("pkexec")
                .args(["systemctl", "start", "proxifierd"])
                .status()
        })
        .await;
        match status {
            Ok(Ok(s)) if s.success() => {
                let _ = tx.send(BridgeUpdate::SocketChanged(
                    target_socket.display().to_string(),
                ));
                let _ = sock_tx.send(target_socket);
                let _ = tx.send(BridgeUpdate::Ack("proxifierd 服务已启动，正在连接...".into()));
            }
            Ok(Ok(s)) => {
                let _ = tx.send(BridgeUpdate::Error(format!(
                    "pkexec systemctl start 失败或已取消 (exit={s})"
                )));
            }
            Ok(Err(err)) => {
                let _ = tx.send(BridgeUpdate::Error(format!(
                    "调用 pkexec 失败: {err}（也可在终端执行 `sudo systemctl start proxifierd`）"
                )));
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Error(format!("启动任务异常: {err}")));
            }
        }
        return;
    }

    let Some(bin) = find_proxifierd_binary() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到 proxifierd 可执行文件，请先运行 `cargo xtask build`".into(),
        ));
        return;
    };
    let Some(cfg) = find_default_config() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到配置文件 (/etc/proxifier/config.toml)".into(),
        ));
        return;
    };
    let Some(ebpf) = find_ebpf_object() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到 eBPF 字节码 (target/bpfel-unknown-none/release/proxifier-ebpf)，请先运行 `cargo xtask build`".into(),
        ));
        return;
    };

    let _ = tx.send(BridgeUpdate::Ack(
        "正在弹出管理员授权窗口 (pkexec) 启动完整 eBPF 守护进程...".into(),
    ));

    let log_path = PathBuf::from("/tmp/proxifierd-pkexec.log");
    let log_file = std::fs::File::create(&log_path).ok();
    let stdout_cfg = log_file
        .as_ref()
        .and_then(|f| f.try_clone().ok())
        .map(Stdio::from)
        .unwrap_or_else(Stdio::null);
    let stderr_cfg = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);

    let spawn_res = Command::new("pkexec")
        .arg(&bin)
        .arg("--config")
        .arg(&cfg)
        .arg("--ebpf-path")
        .arg(&ebpf)
        .arg("--ipc-socket")
        .arg(&target_socket)
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg)
        .spawn();

    match spawn_res {
        Ok(mut child) => {
            let _ = tx.send(BridgeUpdate::SocketChanged(
                target_socket.display().to_string(),
            ));
            let _ = sock_tx.send(target_socket.clone());

            // Reap the child in background and surface any startup error from the log file.
            tokio::task::spawn_blocking(move || {
                if let Ok(status) = child.wait()
                    && !status.success()
                {
                    let detail = std::fs::read_to_string(&log_path)
                        .ok()
                        .map(|s| {
                            s.lines()
                                .rev()
                                .take(3)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect::<Vec<_>>()
                                .join(" | ")
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("exit={status}"));
                    let _ = tx.send(BridgeUpdate::Error(format!(
                        "proxifierd 启动退出 ({status}): {detail}（完整日志: {}）",
                        log_path.display()
                    )));
                }
            });
        }
        Err(err) => {
            let _ = tx.send(BridgeUpdate::Error(format!(
                "无法调用 pkexec ({err})；请先使用「本地预览模式」或在终端执行 `sudo {} --config {} --ebpf-path {} --ipc-socket {}`",
                bin.display(),
                cfg.display(),
                ebpf.display(),
                target_socket.display()
            )));
        }
    }
}

async fn restart_daemon(
    current_socket: PathBuf,
    sock_tx: watch::Sender<PathBuf>,
    managed_child: Arc<Mutex<Option<Child>>>,
    tx: UpdateSender,
) {
    let has_managed_dry_run = managed_child
        .lock()
        .ok()
        .is_some_and(|guard| guard.is_some());

    if has_managed_dry_run || current_socket == Path::new("/tmp/proxifier.sock") {
        launch_daemon(true, current_socket, sock_tx, managed_child, tx).await;
        return;
    }

    let has_systemd_unit = Path::new("/usr/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/lib/systemd/system/proxifierd.service").exists()
        || Path::new("/etc/systemd/system/proxifierd.service").exists();

    if has_systemd_unit {
        let _ = tx.send(BridgeUpdate::Ack(
            "正在通过 Polkit (pkexec) 重启 systemd proxifierd 服务...".into(),
        ));
        let status = tokio::task::spawn_blocking(|| {
            Command::new("pkexec")
                .args(["systemctl", "restart", "proxifierd"])
                .status()
        })
        .await;
        match status {
            Ok(Ok(s)) if s.success() => {
                let _ = sock_tx.send(current_socket);
                let _ = tx.send(BridgeUpdate::Ack("proxifierd 服务已重启，正在重连...".into()));
            }
            Ok(Ok(s)) => {
                let _ = tx.send(BridgeUpdate::Error(format!(
                    "pkexec systemctl restart 失败或已取消 (exit={s})"
                )));
            }
            Ok(Err(err)) => {
                let _ = tx.send(BridgeUpdate::Error(format!("调用 pkexec 失败: {err}")));
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Error(format!("重启任务异常: {err}")));
            }
        }
        return;
    }

    let Some(bin) = find_proxifierd_binary() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到 proxifierd 可执行文件，请先运行 `cargo build -p proxifier-daemon`".into(),
        ));
        return;
    };
    let Some(cfg) = find_default_config() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到配置文件 (/etc/proxifier/config.toml)".into(),
        ));
        return;
    };
    let Some(ebpf) = find_ebpf_object() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到 eBPF 字节码 (target/bpfel-unknown-none/release/proxifier-ebpf)".into(),
        ));
        return;
    };

    let _ = tx.send(BridgeUpdate::Ack(
        "正在弹出管理员授权窗口 (pkexec) 重启 proxifierd...".into(),
    ));

    let log_path = PathBuf::from("/tmp/proxifierd-pkexec.log");
    let log_file = std::fs::File::create(&log_path).ok();
    let stdout_cfg = log_file
        .as_ref()
        .and_then(|f| f.try_clone().ok())
        .map(Stdio::from)
        .unwrap_or_else(Stdio::null);
    let stderr_cfg = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);

    let spawn_res = Command::new("pkexec")
        .arg("sh")
        .arg("-c")
        .arg("pkill -x proxifierd || true; sleep 0.3; exec \"$1\" --config \"$2\" --ebpf-path \"$3\" --ipc-socket \"$4\"")
        .arg("_")
        .arg(&bin)
        .arg(&cfg)
        .arg(&ebpf)
        .arg(&current_socket)
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg)
        .spawn();

    match spawn_res {
        Ok(mut child) => {
            let _ = sock_tx.send(current_socket.clone());
            tokio::task::spawn_blocking(move || {
                if let Ok(status) = child.wait()
                    && !status.success()
                {
                    let detail = std::fs::read_to_string(&log_path)
                        .ok()
                        .map(|s| {
                            s.lines()
                                .rev()
                                .take(3)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect::<Vec<_>>()
                                .join(" | ")
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("exit={status}"));
                    let _ = tx.send(BridgeUpdate::Error(format!(
                        "proxifierd 重启退出 ({status}): {detail}（完整日志: {}）",
                        log_path.display()
                    )));
                }
            });
        }
        Err(err) => {
            let _ = tx.send(BridgeUpdate::Error(format!("无法调用 pkexec ({err})")));
        }
    }
}

async fn update_daemon(
    current_socket: PathBuf,
    sock_tx: watch::Sender<PathBuf>,
    managed_child: Arc<Mutex<Option<Child>>>,
    tx: UpdateSender,
) {
    let has_managed_dry_run = managed_child
        .lock()
        .ok()
        .is_some_and(|guard| guard.is_some());

    if has_managed_dry_run || current_socket == Path::new("/tmp/proxifier.sock") {
        launch_daemon(true, current_socket, sock_tx, managed_child, tx.clone()).await;
        let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
        return;
    }

    let Some(bin) = find_proxifierd_binary() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到新的 proxifierd 可执行文件，请先运行 `cargo xtask build`".into(),
        ));
        let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
        return;
    };
    let Some(ebpf) = find_ebpf_object() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到新的 eBPF 字节码 (proxifier-ebpf)，请先运行 `cargo xtask build`".into(),
        ));
        let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
        return;
    };

    if has_systemd_unit() {
        let bin_is_system = bin == Path::new("/usr/bin/proxifierd");
        let ebpf_is_system = ebpf == Path::new("/usr/lib/proxifier/proxifier-ebpf");
        let need_install = !bin_is_system || !ebpf_is_system;

        if need_install {
            let _ = tx.send(BridgeUpdate::Ack(
                "正在通过 Polkit (pkexec) 安装最新守护进程与 eBPF 字节码并重启服务...".into(),
            ));
        } else {
            let _ = tx.send(BridgeUpdate::Ack(
                "正在通过 Polkit (pkexec) 重启 systemd proxifierd 服务...".into(),
            ));
        }

        let bin_arg = bin.clone();
        let ebpf_arg = ebpf.clone();
        let res = tokio::task::spawn_blocking(move || {
            if need_install {
                Command::new("pkexec")
                    .arg("sh")
                    .arg("-c")
                    .arg(
                        "set -e; \
                         systemctl stop proxifierd || true; \
                         pkill -x proxifierd || true; \
                         sleep 0.3; \
                         install -Dm755 \"$1\" /usr/bin/proxifierd; \
                         install -Dm644 \"$2\" /usr/lib/proxifier/proxifier-ebpf; \
                         systemctl start proxifierd",
                    )
                    .arg("_")
                    .arg(&bin_arg)
                    .arg(&ebpf_arg)
                    .output()
            } else {
                Command::new("pkexec")
                    .arg("sh")
                    .arg("-c")
                    .arg(
                        "set -e; \
                         systemctl stop proxifierd || true; \
                         pkill -x proxifierd || true; \
                         sleep 0.3; \
                         systemctl start proxifierd",
                    )
                    .output()
            }
        })
        .await;

        match res {
            Ok(Ok(out)) if out.status.success() => {
                let target_sock = PathBuf::from("/run/proxifier/daemon.sock");
                let _ = tx.send(BridgeUpdate::SocketChanged(
                    target_sock.display().to_string(),
                ));
                let _ = sock_tx.send(target_sock);
                let _ = tx.send(BridgeUpdate::Ack(
                    "守护进程已更新并重启，正在重新连接...".into(),
                ));
            }
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("exit={}", out.status)
                } else {
                    stderr
                };
                let _ = tx.send(BridgeUpdate::Error(format!(
                    "更新守护进程失败或已取消: {detail}"
                )));
            }
            Ok(Err(err)) => {
                let _ = tx.send(BridgeUpdate::Error(format!("调用 pkexec 失败: {err}")));
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Error(format!("更新任务异常: {err}")));
            }
        }
        let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
        return;
    }

    let Some(cfg) = find_default_config() else {
        let _ = tx.send(BridgeUpdate::Error(
            "未找到配置文件 (/etc/proxifier/config.toml)".into(),
        ));
        let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
        return;
    };

    let _ = tx.send(BridgeUpdate::Ack(
        "正在弹出管理员授权窗口 (pkexec) 更新并重启 proxifierd...".into(),
    ));

    let log_path = PathBuf::from("/tmp/proxifierd-pkexec.log");
    let log_file = std::fs::File::create(&log_path).ok();
    let stdout_cfg = log_file
        .as_ref()
        .and_then(|f| f.try_clone().ok())
        .map(Stdio::from)
        .unwrap_or_else(Stdio::null);
    let stderr_cfg = log_file.map(Stdio::from).unwrap_or_else(Stdio::null);

    let spawn_res = Command::new("pkexec")
        .arg("sh")
        .arg("-c")
        .arg("pkill -x proxifierd || true; sleep 0.3; exec \"$1\" --config \"$2\" --ebpf-path \"$3\" --ipc-socket \"$4\"")
        .arg("_")
        .arg(&bin)
        .arg(&cfg)
        .arg(&ebpf)
        .arg(&current_socket)
        .stdin(Stdio::null())
        .stdout(stdout_cfg)
        .stderr(stderr_cfg)
        .spawn();

    match spawn_res {
        Ok(mut child) => {
            let _ = sock_tx.send(current_socket.clone());
            let tx_wait = tx.clone();
            tokio::task::spawn_blocking(move || {
                if let Ok(status) = child.wait()
                    && !status.success()
                {
                    let detail = std::fs::read_to_string(&log_path)
                        .ok()
                        .map(|s| {
                            s.lines()
                                .rev()
                                .take(3)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect::<Vec<_>>()
                                .join(" | ")
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("exit={status}"));
                    let _ = tx_wait.send(BridgeUpdate::Error(format!(
                        "proxifierd 更新退出 ({status}): {detail}（完整日志: {}）",
                        log_path.display()
                    )));
                }
            });
        }
        Err(err) => {
            let _ = tx.send(BridgeUpdate::Error(format!("无法调用 pkexec ({err})")));
        }
    }
    let _ = tx.send(BridgeUpdate::DaemonUpdateFinished);
}

async fn fetch_full_snapshot(socket_path: &PathBuf) -> Result<BridgeUpdate, String> {
    let mut client = IpcClient::connect(socket_path)
        .await
        .map_err(|e| format!("cannot connect to {}: {e}", socket_path.display()))?;

    let status = match client
        .request(&IpcRequest::GetStatus)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::Status(s) => s,
        IpcResponse::Error { message } => return Err(message),
        _ => return Err("unexpected GetStatus response".into()),
    };

    let profile = match client
        .request(&IpcRequest::GetProfile)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::Profile(p) => p,
        IpcResponse::Error { message } => return Err(message),
        _ => return Err("unexpected GetProfile response".into()),
    };

    let health = match client
        .request(&IpcRequest::ListProxies)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::Proxies { health, .. } => health,
        _ => Vec::new(),
    };

    let connections = match client
        .request(&IpcRequest::ListConnections)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::Connections { connections } => connections,
        _ => Vec::new(),
    };

    let traffic_history = match client
        .request(&IpcRequest::GetTrafficHistory)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::TrafficHistory { samples } => samples,
        _ => Vec::new(),
    };

    let fake_ip_entries = match client
        .request(&IpcRequest::ListFakeIpEntries)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::FakeIpEntries { entries } => entries,
        _ => Vec::new(),
    };

    let logs = match client
        .request(&IpcRequest::ListLogs)
        .await
        .map_err(|e| e.to_string())?
    {
        IpcResponse::Logs { entries } => entries,
        _ => Vec::new(),
    };

    Ok(BridgeUpdate::FullSnapshot {
        status,
        profile,
        health,
        connections,
        traffic_history,
        fake_ip_entries,
        logs,
    })
}

async fn execute_command(socket_path: PathBuf, cmd: UiCommand, tx: UpdateSender) {
    if matches!(cmd, UiCommand::RefreshAll) {
        match fetch_full_snapshot(&socket_path).await {
            Ok(snap) => {
                let update_info = match &snap {
                    BridgeUpdate::FullSnapshot { status, .. } => detect_daemon_update(status),
                    _ => None,
                };
                let _ = tx.send(BridgeUpdate::Connected);
                let _ = tx.send(snap);
                let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(update_info));
            }
            Err(err) => {
                let offline_update = detect_offline_daemon_update();
                let _ = tx.send(BridgeUpdate::Disconnected(err));
                let _ = tx.send(BridgeUpdate::DaemonUpdateAvailable(offline_update));
            }
        }
        return;
    }

    let mut client = match IpcClient::connect(&socket_path).await {
        Ok(c) => c,
        Err(err) => {
            let _ = tx.send(BridgeUpdate::Error(format!("IPC connect failed: {err}")));
            return;
        }
    };

    match cmd {
        UiCommand::SetEnabled(enabled) => {
            match client.request(&IpcRequest::SetEnabled { enabled }).await {
                Ok(IpcResponse::Ack { message }) => {
                    let _ = tx.send(BridgeUpdate::Ack(message));
                    if let Ok(snap) = fetch_full_snapshot(&socket_path).await {
                        let _ = tx.send(snap);
                    }
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::SetLeakPrevention(enabled) => {
            match client
                .request(&IpcRequest::SetLeakPrevention { enabled })
                .await
            {
                Ok(IpcResponse::Ack { message }) => {
                    let _ = tx.send(BridgeUpdate::Ack(message));
                    if let Ok(snap) = fetch_full_snapshot(&socket_path).await {
                        let _ = tx.send(snap);
                    }
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::ReloadProfile => match client.request(&IpcRequest::ReloadProfile).await {
            Ok(IpcResponse::Ack { .. }) => {
                // The ProfileReloaded event already provides the success notification.
                if let Ok(snap) = fetch_full_snapshot(&socket_path).await {
                    let _ = tx.send(snap);
                }
            }
            Ok(IpcResponse::Error { message }) => {
                let _ = tx.send(BridgeUpdate::Error(message));
            }
            Err(e) => {
                let _ = tx.send(BridgeUpdate::Error(e.to_string()));
            }
            _ => {}
        },
        UiCommand::SaveProfile { profile, persist } => {
            match client
                .request(&IpcRequest::SaveProfile { profile, persist })
                .await
            {
                Ok(IpcResponse::Ack { message }) => {
                    let _ = tx.send(BridgeUpdate::Ack(message));
                    if let Ok(snap) = fetch_full_snapshot(&socket_path).await {
                        let _ = tx.send(snap);
                    }
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::CheckProxies { proxy_id, options } => {
            match client
                .request(&IpcRequest::CheckProxy { proxy_id, options })
                .await
            {
                Ok(IpcResponse::CheckResults { results }) => {
                    let _ = tx.send(BridgeUpdate::CheckResults(results));
                    if let Ok(snap) = fetch_full_snapshot(&socket_path).await {
                        let _ = tx.send(snap);
                    }
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::SimulateRule {
            app,
            dst_ip,
            dst_host,
            dst_port,
            protocol,
            uid,
            cgroup_path,
        } => {
            let summary = format!(
                "{app} ({protocol:?}) -> {}:{dst_port}",
                dst_host.as_deref().unwrap_or(&dst_ip)
            );
            match client
                .request(&IpcRequest::SimulateRule {
                    app,
                    exe_path: None,
                    dst_ip,
                    dst_host,
                    dst_port,
                    protocol,
                    uid,
                    cgroup_path,
                    container_id: None,
                })
                .await
            {
                Ok(IpcResponse::SimulateResult { rule_name, action }) => {
                    let _ = tx.send(BridgeUpdate::SimulateResult {
                        summary,
                        rule_name,
                        action,
                    });
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::KillConnection(conn_id) => {
            match client
                .request(&IpcRequest::KillConnection { conn_id })
                .await
            {
                Ok(IpcResponse::Ack { message }) => {
                    let _ = tx.send(BridgeUpdate::Ack(message));
                }
                Ok(IpcResponse::Error { message }) => {
                    let _ = tx.send(BridgeUpdate::Error(message));
                }
                Err(e) => {
                    let _ = tx.send(BridgeUpdate::Error(e.to_string()));
                }
                _ => {}
            }
        }
        UiCommand::RefreshDnsCache => match client.request(&IpcRequest::ListFakeIpEntries).await {
            Ok(IpcResponse::FakeIpEntries { entries }) => {
                let _ = tx.send(BridgeUpdate::FakeIpEntries(entries));
            }
            Ok(IpcResponse::Error { message }) => {
                let _ = tx.send(BridgeUpdate::Error(message));
            }
            Err(e) => {
                let _ = tx.send(BridgeUpdate::Error(e.to_string()));
            }
            _ => {}
        },
        UiCommand::RefreshAll
        | UiCommand::SwitchSocket(_)
        | UiCommand::StartDaemon { .. }
        | UiCommand::RestartDaemon
        | UiCommand::UpdateDaemon
        | UiCommand::CheckAppUpdate { .. }
        | UiCommand::DownloadAppUpdate { .. }
        | UiCommand::CancelAppUpdateDownload
        | UiCommand::InstallAppUpdate { .. }
        | UiCommand::Shutdown(_) => {
            unreachable!()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxifier_core::config::DnsMode;

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            profile_name: "Default".into(),
            config_path: "/etc/proxifier/config.toml".into(),
            enabled: true,
            leak_prevention: false,
            ebpf_attached: true,
            dns_enabled: true,
            dns_mode: DnsMode::Auto,
            effective_proxy_dns: false,
            active_connections: 0,
            total_connections: 0,
            proxy_count: 1,
            chain_count: 0,
            rule_count: 1,
            pid: 1234,
            started_at_ms: 1_700_000_000_000,
            exe_path: Some("/usr/bin/proxifierd".into()),
            ebpf_path: Some("/usr/lib/proxifier/proxifier-ebpf".into()),
            exe_mtime_ms: Some(1_700_000_000_000),
            ebpf_mtime_ms: Some(1_700_000_000_000),
        }
    }

    #[test]
    fn detects_legacy_daemon_without_started_at_metadata() {
        let mut st = sample_status();
        st.started_at_ms = 0;
        let info = evaluate_daemon_update(
            &st,
            "0.1.0",
            Some((Path::new("/usr/bin/proxifierd"), 1_700_000_000_000)),
            Some((Path::new("/usr/lib/proxifier/proxifier-ebpf"), 1_700_000_000_000)),
            true,
        );
        assert!(info.is_some());
        assert!(!info.unwrap().will_install_systemd);
    }

    #[test]
    fn detects_newer_ebpf_or_binary_and_clears_when_up_to_date() {
        let st = sample_status();
        // Up to date
        let none = evaluate_daemon_update(
            &st,
            "0.1.0",
            Some((Path::new("/usr/bin/proxifierd"), 1_700_000_000_000)),
            Some((Path::new("/usr/lib/proxifier/proxifier-ebpf"), 1_700_000_000_000)),
            true,
        );
        assert!(none.is_none());

        // Newer local dev build + eBPF
        let info = evaluate_daemon_update(
            &st,
            "0.1.0",
            Some((Path::new("target/debug/proxifierd"), 1_700_000_005_000)),
            Some((
                Path::new("target/bpfel-unknown-none/release/proxifier-ebpf"),
                1_700_000_005_000,
            )),
            true,
        )
        .expect("should detect newer binary and ebpf");
        assert!(info.will_install_systemd);
        assert!(info.reason_en.contains("binary and eBPF"));
    }

    #[test]
    fn detects_version_mismatch() {
        let mut st = sample_status();
        st.version = "0.0.9".into();
        let info = evaluate_daemon_update(&st, "0.1.0", None, None, false)
            .expect("should detect version mismatch");
        assert!(info.reason_en.contains("0.0.9"));
    }

    fn log(message: &str) -> LogEntry {
        LogEntry {
            timestamp_ms: 1,
            level: "INFO".into(),
            message: message.into(),
        }
    }

    #[test]
    fn batches_logs_and_coalesces_connection_updates() {
        let (tx, rx) = std_mpsc::sync_channel::<BridgeUpdate>(8);
        let mut pending = PendingBatches::default();
        pending.logs.push(log("a"));
        pending.logs.push(log("b"));
        pending.conn_updates.insert(7, (1, 2));
        pending.conn_updates.insert(7, (3, 4));

        pending.flush(&tx);
        pending.flush(&tx); // nothing pending: no extra messages

        match rx.try_recv().expect("connection batch") {
            BridgeUpdate::ConnectionUpdates(updates) => {
                assert_eq!(updates.len(), 1, "per-connection updates are coalesced");
                assert_eq!(
                    (updates[0].conn_id, updates[0].tx_bytes, updates[0].rx_bytes),
                    (7, 3, 4)
                );
            }
            other => panic!("unexpected message: {other:?}"),
        }
        match rx.try_recv().expect("log batch") {
            BridgeUpdate::Logs(logs) => {
                assert_eq!(logs.len(), 2);
                assert_eq!(logs[1].message, "b");
            }
            other => panic!("unexpected message: {other:?}"),
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn full_channel_drops_log_batch_instead_of_blocking() {
        let (tx, rx) = std_mpsc::sync_channel::<BridgeUpdate>(1);
        tx.send(BridgeUpdate::Connected).unwrap();
        let mut pending = PendingBatches::default();
        pending.logs.push(log("dropped"));

        // Would block forever if logs were sent with a blocking `send`.
        pending.flush(&tx);

        assert!(matches!(rx.try_recv(), Ok(BridgeUpdate::Connected)));
        assert!(rx.try_recv().is_err());
    }
}
