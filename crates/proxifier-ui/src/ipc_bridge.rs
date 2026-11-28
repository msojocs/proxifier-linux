use std::path::PathBuf;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use proxifier_core::chain::ProxyHealthSnapshot;
use proxifier_core::checker::{ProxyCheckOptions, ProxyCheckResult};
use proxifier_core::config::{ProfileConfig, RuleAction, RuleProtocol};
use proxifier_core::dns::FakeIpEntry;
use proxifier_ipc::{
    ConnectionSnapshot, DaemonEvent, DaemonStatus, IpcClient, IpcRequest, IpcResponse, LogEntry,
    TrafficSample,
};
use tokio::sync::mpsc as tokio_mpsc;

/// Commands sent from the GPUI UI thread (or system tray) to the background Tokio IPC bridge.
#[derive(Debug)]
pub enum UiCommand {
    RefreshAll,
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
}

/// Messages pushed from the background Tokio IPC bridge back to the GPUI UI thread.
#[derive(Debug)]
pub enum BridgeUpdate {
    Connected,
    Disconnected(String),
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
                // Spawn continuous event subscription task with auto-reconnect.
                let sub_sock = socket_path.clone();
                let sub_tx = upd_tx.clone();
                tokio::spawn(async move {
                    subscription_loop(sub_sock, sub_tx).await;
                });

                // Command execution loop.
                while let Some(cmd) = cmd_rx.recv().await {
                    let sock = socket_path.clone();
                    let tx = upd_tx.clone();
                    tokio::spawn(async move {
                        execute_command(sock, cmd, tx).await;
                    });
                }
            });
        })
        .expect("failed to spawn IPC bridge thread");

    (IpcBridgeHandle { cmd_tx }, upd_rx)
}

async fn subscription_loop(socket_path: PathBuf, tx: std_mpsc::Sender<BridgeUpdate>) {
    loop {
        match fetch_full_snapshot(&socket_path).await {
            Ok(snapshot) => {
                let _ = tx.send(BridgeUpdate::Connected);
                let _ = tx.send(snapshot);
            }
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Disconnected(err));
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        }

        // Open dedicated streaming connection for real-time events.
        match IpcClient::connect(&socket_path).await {
            Ok(client) => match client.subscribe().await {
                Ok(mut stream) => {
                    while let Ok(ev) = stream.next_event().await {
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
                    let _ = tx.send(BridgeUpdate::Disconnected(
                        "event stream closed by daemon".into(),
                    ));
                }
                Err(err) => {
                    let _ = tx.send(BridgeUpdate::Disconnected(err.to_string()));
                }
            },
            Err(err) => {
                let _ = tx.send(BridgeUpdate::Disconnected(err.to_string()));
            }
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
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
        UiCommand::RefreshAll => unreachable!(),
    }
}
