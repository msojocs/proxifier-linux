use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use proxifier_common::PROXIFIER_SO_MARK;
use proxifier_core::config::{ProfileConfig, ProxyProtocol, RuleAction, RuleProtocol};
use proxifier_core::proxy::{
    EffectiveInterface, Socks5UdpSession, TargetAddr, bind_udp_with_options, decode_ebpf_addr,
};
use proxifier_core::rules::MatchContext;
use proxifier_ipc::{ConnectionSnapshot, ConnectionStatus, DaemonEvent};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::state::{
    format_proxifier_bytes, format_proxifier_lifetime, format_proxy_endpoint, now_ms, DaemonContext,
};

pub struct BoundUdpListeners {
    pub v4: Option<Arc<UdpSocket>>,
    pub v4_bridge: Option<Arc<UdpSocket>>,
    pub v6: Option<Arc<UdpSocket>>,
}

pub async fn bind_udp_listeners(
    profile: &ProfileConfig,
    bridge_ip_v4: Option<Ipv4Addr>,
) -> Result<BoundUdpListeners> {
    if !profile.daemon.intercept_udp {
        return Ok(BoundUdpListeners {
            v4: None,
            v4_bridge: None,
            v6: None,
        });
    }

    let v4 = if profile.daemon.udp_listen_port_v4 != 0 {
        let addr: SocketAddr = ([127, 0, 0, 1], profile.daemon.udp_listen_port_v4).into();
        let sock = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("failed to bind IPv4 UDP proxy listener on {addr}"))?;
        info!(addr = %addr, "UDP transparent listener bound (IPv4)");
        Some(Arc::new(sock))
    } else {
        None
    };

    let v4_bridge = if profile.daemon.udp_listen_port_v4 != 0
        && let Some(ip) = bridge_ip_v4
    {
        let addr: SocketAddr = (ip, profile.daemon.udp_listen_port_v4).into();
        match UdpSocket::bind(addr).await {
            Ok(sock) => {
                info!(addr = %addr, "UDP transparent listener bound (container bridge IPv4)");
                Some(Arc::new(sock))
            }
            Err(err) => {
                warn!(addr = %addr, "container bridge IPv4 UDP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    let v6 = if profile.daemon.udp_listen_port_v6 != 0 {
        let addr: SocketAddr = (Ipv6Addr::LOCALHOST, profile.daemon.udp_listen_port_v6).into();
        match UdpSocket::bind(addr).await {
            Ok(sock) => {
                info!(addr = %addr, "UDP transparent listener bound (IPv6)");
                Some(Arc::new(sock))
            }
            Err(err) => {
                warn!(addr = %addr, "IPv6 UDP proxy listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    Ok(BoundUdpListeners { v4, v4_bridge, v6 })
}

pub fn spawn_udp_servers(listeners: BoundUdpListeners, ctx: Arc<DaemonContext>) {
    if let Some(sock) = listeners.v4 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_accept_loop(sock, c).await;
        });
    }
    if let Some(sock) = listeners.v4_bridge {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_accept_loop(sock, c).await;
        });
    }
    if let Some(sock) = listeners.v6 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_accept_loop(sock, c).await;
        });
    }
}

type SessionTable = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

async fn udp_accept_loop(listener: Arc<UdpSocket>, ctx: Arc<DaemonContext>) {
    let sessions: SessionTable = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];

    loop {
        let (n, peer) = match listener.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(err) => {
                warn!("UDP transparent listener recv_from error: {err}");
                continue;
            }
        };
        let payload = buf[..n].to_vec();

        // Fast path: existing UDP NAT session for this client peer address.
        let existing_tx = {
            let map = sessions.lock().await;
            map.get(&peer).cloned()
        };
        if let Some(tx) = existing_tx
            && tx.try_send(payload.clone()).is_ok()
        {
            continue;
        }

        // New UDP session: resolve original destination & PID via eBPF map.
        let Some(ebpf) = ctx.ebpf.as_ref() else {
            debug!(peer = %peer, "UDP packet in --dry-run mode without eBPF metadata; dropping");
            continue;
        };
        let Some(meta) = ebpf.lookup_udp_meta(peer) else {
            debug!(peer = %peer, "missing UDP eBPF metadata; dropping datagram");
            continue;
        };
        let Some(orig_dst) = decode_ebpf_addr(meta.family, meta.orig_ip, meta.orig_port) else {
            continue;
        };

        let proc_info = ctx.proc_cache.resolve(meta.pid, &meta.comm);
        let rt = ctx.active.load();

        // Offload unconditionally Direct/Block processes to kernel `PID_FAST_POLICY`
        // so subsequent UDP/TCP sockets stay native in kernel (preserving P2P hole-punching).
        if let Some(fast_action) = rt.rules.evaluate_process_fast_action(
            proc_info.display_name(),
            proc_info.exe_path.as_deref(),
            Some(meta.uid),
            proc_info.cgroup_path.as_deref(),
            proc_info.container_id.as_deref(),
        ) {
            ebpf.set_pid_fast_policy(meta.pid, fast_action);
        }
        let resolved_domain = rt.dns.resolve_ip_to_domain(orig_dst.ip());
        let dst_host = resolved_domain.as_ref().map(|(d, _)| d.as_str());

        let rule_match = rt.rules.evaluate(&MatchContext {
            app_name: proc_info.display_name(),
            exe_path: proc_info.exe_path.as_deref(),
            dst_ip: orig_dst.ip(),
            dst_host,
            dst_port: orig_dst.port(),
            protocol: RuleProtocol::Udp,
            uid: Some(meta.uid),
            cgroup_path: proc_info.cgroup_path.as_deref(),
            container_id: proc_info.container_id.as_deref(),
        });

        let target = match &resolved_domain {
            Some((domain, true)) => TargetAddr::Domain(domain.clone(), orig_dst.port()),
            _ => TargetAddr::Socket(orig_dst),
        };

        let conn_id = ctx.connections.alloc_id();
        if matches!(rule_match.action, RuleAction::Block) {
            let snap = ConnectionSnapshot {
                conn_id,
                pid: meta.pid,
                app_name: proc_info.display_name().to_string(),
                exe_path: proc_info.exe_path.clone(),
                protocol: RuleProtocol::Udp,
                dst_ip: orig_dst.ip().to_string(),
                dst_host: dst_host.map(str::to_string),
                dst_port: orig_dst.port(),
                rule_name: rule_match.rule_name.clone(),
                via: "Blocked".into(),
                status: ConnectionStatus::Blocked,
                tx_bytes: payload.len() as u64,
                rx_bytes: 0,
                started_at_ms: now_ms(),
                kernel_fast_path: false,
            };
            ctx.connections.record_immediate(snap.clone());
            ctx.emit(DaemonEvent::ConnectionOpened(snap));
            ctx.push_log(
                "WARN",
                format!(
                    "{} - {} (UDP) blocked by rule \"{}\"",
                    proc_info.display_name(),
                    target,
                    rule_match.rule_name
                ),
            );
            continue;
        }

        // Resolve proxy config if routing via Proxy or Chain (UDP uses first healthy SOCKS5 member).
        let mut udp_proxy = match &rule_match.action {
            RuleAction::Direct => None,
            RuleAction::Proxy { proxy_id } => rt.profile.find_proxy(proxy_id).cloned(),
            RuleAction::Chain { chain_id } => rt.profile.find_chain(chain_id).and_then(|c| {
                c.members.iter().filter(|m| m.enabled).find_map(|m| {
                    let p = rt.profile.find_proxy(&m.proxy_id)?;
                    (p.protocol == ProxyProtocol::Socks5).then(|| p.clone())
                })
            }),
            RuleAction::Block => unreachable!(),
        };

        if rt.profile.daemon.detect_connection_loop
            && let Some(ref proxy_cfg) = udp_proxy
        {
            let target_str = target.to_string();
            let (is_loop, should_log) = ctx.loop_detector.check_connection_loop(
                meta.pid,
                &target_str,
                &proxy_cfg.id,
            );
            if is_loop {
                if should_log {
                    ctx.push_log(
                        "WARN",
                        format!(
                            "{} (PID {}) - {} (UDP) infinite connection loop detected through proxy {}; switching to Direct",
                            proc_info.display_name(),
                            meta.pid,
                            target_str,
                            proxy_cfg.id
                        ),
                    );
                }
                udp_proxy = None;
            }
        }

        let is_direct = udp_proxy.is_none();
        let record_conn = !is_direct || rt.profile.daemon.track_direct_stats;
        let started_at_ms = now_ms();
        let app_display = proc_info.display_name().to_string();
        let target_display = target.to_string();
        let via = udp_proxy
            .as_ref()
            .map(|p| format!("{} (UDP)", p.id))
            .unwrap_or_else(|| "Direct (UDP)".into());

        let (tx, rx) = mpsc::channel::<Vec<u8>>(128);
        let _ = tx.try_send(payload);
        sessions.lock().await.insert(peer, tx);

        if record_conn {
            let snap = ConnectionSnapshot {
                conn_id,
                pid: meta.pid,
                app_name: app_display.clone(),
                exe_path: proc_info.exe_path.clone(),
                protocol: RuleProtocol::Udp,
                dst_ip: orig_dst.ip().to_string(),
                dst_host: dst_host.map(str::to_string),
                dst_port: orig_dst.port(),
                rule_name: rule_match.rule_name.clone(),
                via,
                status: ConnectionStatus::Active,
                tx_bytes: 0,
                rx_bytes: 0,
                started_at_ms,
                kernel_fast_path: false,
            };
            ctx.connections.register_active(snap.clone(), None, None);
            ctx.emit(DaemonEvent::ConnectionOpened(snap));

            let open_msg = match &udp_proxy {
                Some(p) => format!(
                    "{app_display} - {target_display} (UDP) open through proxy {}",
                    format_proxy_endpoint(p)
                ),
                None => format!("{app_display} - {target_display} (UDP) open directly"),
            };
            ctx.push_log("INFO", open_msg);
        }

        let listener_clone = Arc::clone(&listener);
        let sessions_clone = Arc::clone(&sessions);
        let ctx_clone = Arc::clone(&ctx);
        let connect_timeout = Duration::from_secs(rt.profile.daemon.connect_timeout_secs);
        let rule_interface = rule_match.interface.clone();

        tokio::spawn(async move {
            let (tx_bytes, rx_bytes, status) = run_udp_session(
                listener_clone,
                peer,
                target,
                orig_dst,
                udp_proxy,
                rule_interface,
                connect_timeout,
                rx,
                Arc::clone(&ctx_clone),
                conn_id,
                is_direct,
                record_conn,
            )
            .await;

            sessions_clone.lock().await.remove(&peer);
            if record_conn {
                ctx_clone
                    .connections
                    .close_by_id(conn_id, tx_bytes, rx_bytes, status);
                ctx_clone.emit(DaemonEvent::ConnectionClosed {
                    conn_id,
                    tx_bytes,
                    rx_bytes,
                    status,
                });
                let lifetime = format_proxifier_lifetime(now_ms().saturating_sub(started_at_ms));
                ctx_clone.push_log(
                    "INFO",
                    format!(
                        "{app_display} - {target_display} (UDP) close, {} sent, {} received, lifetime {lifetime}",
                        format_proxifier_bytes(tx_bytes),
                        format_proxifier_bytes(rx_bytes),
                    ),
                );
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session(
    listener: Arc<UdpSocket>,
    client_peer: SocketAddr,
    target: TargetAddr,
    orig_dst: SocketAddr,
    udp_proxy: Option<proxifier_core::config::ProxyServerConfig>,
    rule_interface: EffectiveInterface,
    connect_timeout: Duration,
    mut rx_from_client: mpsc::Receiver<Vec<u8>>,
    ctx: Arc<DaemonContext>,
    conn_id: u64,
    is_direct: bool,
    record_conn: bool,
) -> (u64, u64, ConnectionStatus) {
    const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
    const REPORT_INTERVAL: Duration = Duration::from_millis(500);
    let mut tx_bytes = 0u64;
    let mut rx_bytes = 0u64;
    let mut reported_tx = 0u64;
    let mut reported_rx = 0u64;
    let mut last_report = std::time::Instant::now();

    let mut maybe_report = |tx_now: u64, rx_now: u64, force: bool| {
        if !record_conn {
            return;
        }
        if !force && last_report.elapsed() < REPORT_INTERVAL {
            return;
        }
        let d_tx = tx_now.saturating_sub(reported_tx);
        let d_rx = rx_now.saturating_sub(reported_rx);
        if d_tx > 0 || d_rx > 0 {
            ctx.record_traffic_bytes(d_tx, d_rx, is_direct);
            ctx.connections.update_by_id(conn_id, tx_now, rx_now);
            ctx.emit(DaemonEvent::ConnectionUpdated {
                conn_id,
                tx_bytes: tx_now,
                rx_bytes: rx_now,
            });
            reported_tx = tx_now;
            reported_rx = rx_now;
            last_report = std::time::Instant::now();
        }
    };

    if let Some(proxy_cfg) = udp_proxy {
        let session = match Socks5UdpSession::establish_with_effective_interface(
            &proxy_cfg,
            &rule_interface,
            connect_timeout,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                debug!(proxy = %proxy_cfg.id, target = %target, "SOCKS5 UDP ASSOCIATE failed: {err}");
                return (0, 0, ConnectionStatus::Error);
            }
        };

        let mut reply_buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                pkt = timeout(IDLE_TIMEOUT, rx_from_client.recv()) => {
                    match pkt {
                        Ok(Some(data)) => {
                            tx_bytes = tx_bytes.saturating_add(data.len() as u64);
                            maybe_report(tx_bytes, rx_bytes, false);
                            if session.send_datagram(&target, &data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                res = timeout(IDLE_TIMEOUT, session.recv_datagram(&mut reply_buf)) => {
                    match res {
                        Ok(Ok((_from, n))) => {
                            rx_bytes = rx_bytes.saturating_add(n as u64);
                            maybe_report(tx_bytes, rx_bytes, false);
                            if listener.send_to(&reply_buf[..n], client_peer).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        maybe_report(tx_bytes, rx_bytes, true);
        return (tx_bytes, rx_bytes, ConnectionStatus::Closed);
    }

    // Direct UDP forwarding with SO_MARK exemption.
    let bind_addr: SocketAddr = match orig_dst {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let Ok(upstream) = bind_udp_with_options(
        bind_addr,
        Some(PROXIFIER_SO_MARK),
        rule_interface.resolve(None),
    ) else {
        return (0, 0, ConnectionStatus::Error);
    };
    if upstream.connect(orig_dst).await.is_err() {
        return (0, 0, ConnectionStatus::Error);
    }

    let mut reply_buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            pkt = timeout(IDLE_TIMEOUT, rx_from_client.recv()) => {
                match pkt {
                    Ok(Some(data)) => {
                        tx_bytes = tx_bytes.saturating_add(data.len() as u64);
                        maybe_report(tx_bytes, rx_bytes, false);
                        if upstream.send(&data).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            res = timeout(IDLE_TIMEOUT, upstream.recv(&mut reply_buf)) => {
                match res {
                    Ok(Ok(n)) => {
                        rx_bytes = rx_bytes.saturating_add(n as u64);
                        maybe_report(tx_bytes, rx_bytes, false);
                        if listener.send_to(&reply_buf[..n], client_peer).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    maybe_report(tx_bytes, rx_bytes, true);
    (tx_bytes, rx_bytes, ConnectionStatus::Closed)
}
