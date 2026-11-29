use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::{ProxyCheckOptions, ProxyCheckResult};
use proxifier_core::config::{ProfileConfig, RuleAction, RuleProtocol};
use proxifier_core::dns::FakeIpEntry;
use proxifier_ipc::{
    ConnectionSnapshot, DaemonEvent, DaemonStatus, IpcClient, IpcRequest, IpcResponse, LogEntry,
    TrafficSample,
};
use tokio::sync::{mpsc as tokio_mpsc, watch};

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
    Ack(String),
    Error(String),
    CheckResults(Vec<ProxyCheckResult>),
    SimulateResult {
        summary: String,
        rule_name: String,
        action: RuleAction,
    },
    FakeIpEntries(Vec<FakeIpEntry>),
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
    let (upd_tx, upd_rx) = std_mpsc::channel::<BridgeUpdate>();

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
                        UiCommand::Shutdown(done_tx) => {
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

async fn subscription_loop(
    mut sock_rx: watch::Receiver<PathBuf>,
    tx: std_mpsc::Sender<BridgeUpdate>,
) {
    loop {
        let socket_path = sock_rx.borrow_and_update().clone();
        match fetch_full_snapshot(&socket_path).await {
            Ok(snapshot) => {
                let _ = tx.send(BridgeUpdate::Connected);
                let _ = tx.send(snapshot);
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Disconnected(err));
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = sock_rx.changed() => {}
                }
                continue;
            }
        }

        // Open dedicated streaming connection for real-time events.
        match IpcClient::connect(&socket_path).await {
            Ok(client) => match client.subscribe().await {
                Ok(mut stream) => {
                    loop {
                        tokio::select! {
                            ev_res = stream.next_event() => {
                                match ev_res {
                                    Ok(ev) => {
                                        let is_reload = matches!(ev, DaemonEvent::ProfileReloaded { .. });
                                        if tx.send(BridgeUpdate::Event(ev)).is_err() {
                                            return;
                                        }
                                        if is_reload
                                            && let Ok(snap) = fetch_full_snapshot(&socket_path).await
                                        {
                                            let _ = tx.send(snap);
                                        }
                                    }
                                    Err(_) => {
                                        let _ = tx.send(BridgeUpdate::Disconnected(
                                            "event stream closed by daemon".into(),
                                        ));
                                        break;
                                    }
                                }
                            }
                            _ = sock_rx.changed() => {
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
    for candidate in [
        PathBuf::from("config.example.toml"),
        PathBuf::from("/etc/proxifier/config.toml"),
    ] {
        if let Some(p) = canonical_if_file(candidate) {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(root) = exe.parent().and_then(|p| p.parent()).and_then(|p| p.parent())
        && let Some(p) = canonical_if_file(root.join("config.example.toml"))
    {
        return Some(p);
    }
    None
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
    tx: std_mpsc::Sender<BridgeUpdate>,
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
                "未找到配置文件 (config.example.toml 或 /etc/proxifier/config.toml)".into(),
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
            "未找到配置文件 (config.example.toml 或 /etc/proxifier/config.toml)".into(),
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
    tx: std_mpsc::Sender<BridgeUpdate>,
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
            "未找到配置文件 (config.example.toml 或 /etc/proxifier/config.toml)".into(),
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

async fn execute_command(
    socket_path: PathBuf,
    cmd: UiCommand,
    tx: std_mpsc::Sender<BridgeUpdate>,
) {
    if matches!(cmd, UiCommand::RefreshAll) {
        match fetch_full_snapshot(&socket_path).await {
            Ok(snap) => {
                let _ = tx.send(BridgeUpdate::Connected);
                let _ = tx.send(snap);
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Disconnected(err));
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
        | UiCommand::Shutdown(_) => {
            unreachable!()
        }
    }
}
