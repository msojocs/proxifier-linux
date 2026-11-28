use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use proxifier_core::checker::check_proxies_concurrent;
use proxifier_core::rules::MatchContext;
use proxifier_ipc::{read_frame, write_frame, IpcRequest, IpcResponse};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

use crate::state::DaemonContext;

pub struct BoundIpcListener {
    pub listener: UnixListener,
    pub path: PathBuf,
}

pub fn bind_ipc_listener(socket_path: &Path) -> Result<BoundIpcListener> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("failed to create IPC socket directory {}", parent.display())
        })?;
    }

    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind IPC Unix socket at {}", socket_path.display()))?;

    // Allow owner & group (e.g. `proxifier` group) read/write access.
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
    info!(socket = %socket_path.display(), "IPC Unix socket listener bound");

    Ok(BoundIpcListener {
        listener,
        path: socket_path.to_path_buf(),
    })
}

pub fn spawn_ipc_server(bound: BoundIpcListener, ctx: Arc<DaemonContext>) {
    tokio::spawn(async move {
        loop {
            match bound.listener.accept().await {
                Ok((stream, _addr)) => {
                    let c = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        handle_ipc_client(stream, c).await;
                    });
                }
                Err(err) => {
                    warn!("IPC accept error: {err}");
                }
            }
        }
    });
}

async fn handle_ipc_client(mut stream: UnixStream, ctx: Arc<DaemonContext>) {
    if let Ok(cred) = stream.peer_cred() {
        debug!(
            uid = cred.uid(),
            gid = cred.gid(),
            pid = ?cred.pid(),
            "IPC client connected"
        );
    }

    loop {
        let req: IpcRequest = match read_frame(&mut stream).await {
            Ok(r) => r,
            Err(_) => break,
        };

        if matches!(req, IpcRequest::SubscribeEvents) {
            let mut rx = ctx.events_tx.subscribe();
            if write_frame(&mut stream, &IpcResponse::Subscribed)
                .await
                .is_err()
            {
                break;
            }
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if write_frame(&mut stream, &ev).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        debug!(skipped, "IPC event subscriber lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        }

        let resp = dispatch_request(req, &ctx).await;
        if write_frame(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn dispatch_request(req: IpcRequest, ctx: &DaemonContext) -> IpcResponse {
    match req {
        IpcRequest::GetStatus => IpcResponse::Status(ctx.status()),
        IpcRequest::GetProfile => IpcResponse::Profile(Box::new(ctx.active.load().profile.clone())),
        IpcRequest::SaveProfile { profile, persist } => match ctx.apply_profile(*profile, persist) {
            Ok(name) => IpcResponse::Ack {
                message: format!("saved and applied profile '{name}'"),
            },
            Err(err) => IpcResponse::Error {
                message: format!("{err:#}"),
            },
        },
        IpcRequest::SetEnabled { enabled } => match ctx.set_enabled(enabled) {
            Ok(()) => IpcResponse::Ack {
                message: format!(
                    "interception {}",
                    if enabled { "enabled" } else { "paused" }
                ),
            },
            Err(err) => IpcResponse::Error {
                message: format!("{err:#}"),
            },
        },
        IpcRequest::ReloadProfile => match ctx.reload_profile(None) {
            Ok(name) => IpcResponse::Ack {
                message: format!("reloaded profile '{name}'"),
            },
            Err(err) => IpcResponse::Error {
                message: format!("{err:#}"),
            },
        },
        IpcRequest::SwitchProfile { path } => match ctx.reload_profile(Some(PathBuf::from(path))) {
            Ok(name) => IpcResponse::Ack {
                message: format!("switched to profile '{name}'"),
            },
            Err(err) => IpcResponse::Error {
                message: format!("{err:#}"),
            },
        },
        IpcRequest::ListProxies => {
            let rt = ctx.active.load();
            IpcResponse::Proxies {
                proxies: rt.profile.proxies.clone(),
                health: rt.chains.health_snapshots(),
            }
        }
        IpcRequest::ListChains => {
            let rt = ctx.active.load();
            IpcResponse::Chains {
                chains: rt.profile.chains.clone(),
            }
        }
        IpcRequest::ListRules => {
            let rt = ctx.active.load();
            IpcResponse::Rules {
                rules: rt.profile.rules.clone(),
                default_action: rt.profile.default_action.clone(),
            }
        }
        IpcRequest::CheckProxy { proxy_id, options } => {
            let rt = ctx.active.load();
            let targets = if let Some(id) = proxy_id {
                match rt.profile.find_proxy(&id) {
                    Some(p) => vec![p.clone()],
                    None => {
                        return IpcResponse::Error {
                            message: format!("proxy '{id}' not found"),
                        };
                    }
                }
            } else {
                rt.profile.proxies.clone()
            };
            let results = check_proxies_concurrent(&targets, &options).await;
            for r in &results {
                if r.success {
                    rt.chains.mark_healthy(&r.proxy_id);
                } else if let Some(ref err) = r.error {
                    rt.chains.mark_failed(&r.proxy_id, err.clone());
                }
            }
            IpcResponse::CheckResults { results }
        }
        IpcRequest::SimulateRule {
            app,
            exe_path,
            dst_ip,
            dst_host,
            dst_port,
            protocol,
        } => {
            let ip: IpAddr = match dst_ip.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    return IpcResponse::Error {
                        message: format!("invalid dst_ip '{dst_ip}'"),
                    };
                }
            };
            let rt = ctx.active.load();
            let m = rt.rules.evaluate(&MatchContext {
                app_name: &app,
                exe_path: exe_path.as_deref(),
                dst_ip: ip,
                dst_host: dst_host.as_deref(),
                dst_port,
                protocol,
            });
            IpcResponse::SimulateResult {
                rule_name: m.rule_name,
                action: m.action,
            }
        }
        IpcRequest::ListConnections => IpcResponse::Connections {
            connections: ctx.connections.list(),
        },
        IpcRequest::KillConnection { conn_id } => {
            if ctx.connections.kill(conn_id) {
                IpcResponse::Ack {
                    message: format!("sent kill signal to connection #{conn_id}"),
                }
            } else {
                IpcResponse::Error {
                    message: format!("active killable connection #{conn_id} not found"),
                }
            }
        }
        IpcRequest::ListFakeIpEntries => {
            let rt = ctx.active.load();
            IpcResponse::FakeIpEntries {
                entries: rt.dns.list_fake_ip_entries(),
            }
        }
        IpcRequest::GetTrafficHistory => IpcResponse::TrafficHistory {
            samples: ctx.traffic_history(),
        },
        IpcRequest::ListLogs => IpcResponse::Logs {
            entries: ctx.recent_logs(),
        },
        IpcRequest::SubscribeEvents => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxifier_core::config::{ProfileConfig, RuleProtocol};
    use proxifier_ipc::IpcClient;
    use std::time::Duration;

    use crate::proc_cache::ProcCache;
    use crate::state::ActiveRuntime;

    #[tokio::test]
    async fn ipc_server_handles_status_and_rule_simulation() {
        let sock_path = PathBuf::from(format!(
            "/tmp/proxifier-test-ipc-{}.sock",
            std::process::id()
        ));
        let profile = ProfileConfig::from_toml_str(
            r#"
name = "IPC-Test"

[[proxies]]
id = "s5"
protocol = "socks5"
address = "127.0.0.1"
port = 1080

[[rules]]
name = "GitHub via s5"
target_hosts = ["*.github.com"]
action = { type = "proxy", proxy_id = "s5" }
"#,
        )
        .unwrap();

        let active = ActiveRuntime::build(PathBuf::from("inline.toml"), profile).unwrap();
        let proc_cache = Arc::new(ProcCache::new(Duration::from_secs(5), 64));
        let ctx = DaemonContext::new(active, proc_cache, None);

        let bound = bind_ipc_listener(&sock_path).unwrap();
        spawn_ipc_server(bound, Arc::clone(&ctx));

        let mut client = IpcClient::connect(&sock_path).await.unwrap();
        let resp = client.request(&IpcRequest::GetStatus).await.unwrap();
        match resp {
            IpcResponse::Status(s) => {
                assert_eq!(s.profile_name, "IPC-Test");
                assert_eq!(s.proxy_count, 1);
                assert_eq!(s.rule_count, 1);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let sim = client
            .request(&IpcRequest::SimulateRule {
                app: "git".into(),
                exe_path: Some("/usr/bin/git".into()),
                dst_ip: "140.82.121.4".into(),
                dst_host: Some("api.github.com".into()),
                dst_port: 443,
                protocol: RuleProtocol::Tcp,
            })
            .await
            .unwrap();
        match sim {
            IpcResponse::SimulateResult { rule_name, .. } => {
                assert_eq!(rule_name, "GitHub via s5");
            }
            other => panic!("unexpected simulate response: {other:?}"),
        }

        let _ = std::fs::remove_file(&sock_path);
    }
}
