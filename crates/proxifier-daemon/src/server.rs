use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use proxifier_common::PROXIFIER_SO_MARK;
use proxifier_core::config::{ProfileConfig, RuleAction};
use proxifier_core::proxy::{
    connect_tcp_with_mark, decode_ebpf_addr, dial_via_proxy, TargetAddr,
};
use proxifier_core::rules::{CompiledRuleSet, MatchContext};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::ebpf::EbpfRuntime;
use crate::proc_cache::ProcCache;

pub struct ProxyServerState {
    pub profile: ProfileConfig,
    pub rules: CompiledRuleSet,
    pub proc_cache: Arc<ProcCache>,
    pub ebpf: Option<Arc<EbpfRuntime>>,
}

pub struct BoundListeners {
    pub v4: TcpListener,
    pub v6: Option<TcpListener>,
}

pub async fn bind_tcp_listeners(profile: &ProfileConfig) -> Result<BoundListeners> {
    let v4_addr: SocketAddr = ([127, 0, 0, 1], profile.daemon.listen_port_v4).into();
    let v4 = TcpListener::bind(v4_addr)
        .await
        .with_context(|| format!("failed to bind IPv4 proxy listener on {v4_addr}"))?;
    info!(addr = %v4_addr, "TCP transparent listener bound (IPv4)");

    let v6 = if profile.daemon.listen_port_v6 != 0 {
        let v6_addr: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, profile.daemon.listen_port_v6)
            .into();
        match TcpListener::bind(v6_addr).await {
            Ok(listener) => {
                info!(addr = %v6_addr, "TCP transparent listener bound (IPv6)");
                Some(listener)
            }
            Err(err) => {
                warn!(addr = %v6_addr, "IPv6 listener unavailable (continuing IPv4-only): {err}");
                None
            }
        }
    } else {
        None
    };

    Ok(BoundListeners { v4, v6 })
}

pub fn spawn_tcp_accept_loops(listeners: BoundListeners, state: Arc<ProxyServerState>) {
    let state_v4 = Arc::clone(&state);
    tokio::spawn(async move {
        accept_loop(listeners.v4, state_v4).await;
    });

    if let Some(v6_listener) = listeners.v6 {
        tokio::spawn(async move {
            accept_loop(v6_listener, state).await;
        });
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<ProxyServerState>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, peer_addr, st).await {
                        debug!(peer = %peer_addr, "connection ended with error: {err:#}");
                    }
                });
            }
            Err(err) => {
                warn!("accept error on transparent listener: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<ProxyServerState>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    let Some(ebpf) = state.ebpf.as_ref() else {
        warn!(peer = %peer_addr, "received connection in --dry-run mode without eBPF metadata; dropping");
        return Ok(());
    };

    let Some(meta) = ebpf.lookup_conn_meta(&client, peer_addr) else {
        warn!(peer = %peer_addr, "missing original destination metadata for accepted socket; dropping");
        return Ok(());
    };

    let Some(orig_dst) = decode_ebpf_addr(meta.family, meta.orig_ip, meta.orig_port) else {
        warn!(peer = %peer_addr, family = meta.family, "failed to decode original destination");
        return Ok(());
    };

    let proc_info = state.proc_cache.resolve(meta.pid, &meta.comm);
    let rule_match = state.rules.evaluate(&MatchContext {
        app_name: proc_info.display_name(),
        exe_path: proc_info.exe_path.as_deref(),
        dst_ip: orig_dst.ip(),
        dst_host: None,
        dst_port: orig_dst.port(),
    });

    let connect_timeout = Duration::from_secs(state.profile.daemon.connect_timeout_secs);

    match &rule_match.action {
        RuleAction::Block => {
            info!(
                app = proc_info.display_name(),
                exe = ?proc_info.exe_path,
                pid = meta.pid,
                dst = %orig_dst,
                rule = %rule_match.rule_name,
                action = "BLOCK",
                "connection blocked"
            );
            Ok(())
        }
        RuleAction::Direct => {
            info!(
                app = proc_info.display_name(),
                pid = meta.pid,
                dst = %orig_dst,
                rule = %rule_match.rule_name,
                action = "DIRECT",
                "opening direct connection"
            );
            let mut upstream =
                connect_tcp_with_mark(orig_dst, Some(PROXIFIER_SO_MARK), connect_timeout).await?;
            let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            info!(
                app = proc_info.display_name(),
                pid = meta.pid,
                dst = %orig_dst,
                tx_bytes = tx,
                rx_bytes = rx,
                action = "DIRECT",
                "connection closed"
            );
            Ok(())
        }
        RuleAction::Proxy { proxy_id } => {
            let proxy_cfg = state
                .profile
                .find_proxy(proxy_id)
                .with_context(|| format!("proxy '{proxy_id}' not found in active profile"))?;
            info!(
                app = proc_info.display_name(),
                pid = meta.pid,
                dst = %orig_dst,
                rule = %rule_match.rule_name,
                proxy = %proxy_cfg.id,
                protocol = ?proxy_cfg.protocol,
                "opening proxied connection"
            );
            let target = TargetAddr::Socket(orig_dst);
            let mut upstream = dial_via_proxy(proxy_cfg, &target, connect_timeout).await?;
            let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            info!(
                app = proc_info.display_name(),
                pid = meta.pid,
                dst = %orig_dst,
                proxy = %proxy_cfg.id,
                tx_bytes = tx,
                rx_bytes = rx,
                "proxied connection closed"
            );
            Ok(())
        }
    }
}
