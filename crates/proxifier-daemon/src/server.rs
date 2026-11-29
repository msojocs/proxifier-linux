use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use proxifier_common::PROXIFIER_SO_MARK;
use proxifier_core::config::{ProfileConfig, RuleAction, RuleProtocol};
use proxifier_core::proxy::{
    TargetAddr, connect_tcp_with_options, decode_ebpf_addr,
    dial_via_proxy_with_effective_interface,
};
use proxifier_core::rules::MatchContext;
use proxifier_core::sniff::peek_stream_hostname;
use proxifier_ipc::{ConnectionSnapshot, ConnectionStatus, DaemonEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::state::{
    format_proxifier_bytes, format_proxifier_lifetime, format_proxy_endpoint, now_ms, DaemonContext,
};

pub struct BoundListeners {
    pub v4: TcpListener,
    pub v4_bridge: Option<TcpListener>,
    pub v6: Option<TcpListener>,
}

pub async fn bind_tcp_listeners(
    profile: &ProfileConfig,
    bridge_ip_v4: Option<Ipv4Addr>,
) -> Result<BoundListeners> {
    let v4_addr: SocketAddr = ([127, 0, 0, 1], profile.daemon.listen_port_v4).into();
    let v4 = TcpListener::bind(v4_addr)
        .await
        .with_context(|| format!("failed to bind IPv4 proxy listener on {v4_addr}"))?;
    info!(addr = %v4_addr, "TCP transparent listener bound (IPv4)");

    let v4_bridge = if let Some(ip) = bridge_ip_v4 {
        let addr: SocketAddr = (ip, profile.daemon.listen_port_v4).into();
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(addr = %addr, "TCP transparent listener bound (container bridge IPv4)");
                Some(listener)
            }
            Err(err) => {
                warn!(addr = %addr, "container bridge IPv4 TCP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    let v6 = if profile.daemon.listen_port_v6 != 0 {
        let v6_addr: SocketAddr = (Ipv6Addr::LOCALHOST, profile.daemon.listen_port_v6).into();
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

    Ok(BoundListeners { v4, v4_bridge, v6 })
}

pub fn spawn_tcp_accept_loops(listeners: BoundListeners, ctx: Arc<DaemonContext>) {
    let ctx_v4 = Arc::clone(&ctx);
    tokio::spawn(async move {
        accept_loop(listeners.v4, ctx_v4).await;
    });

    if let Some(bridge_listener) = listeners.v4_bridge {
        let ctx_bridge = Arc::clone(&ctx);
        tokio::spawn(async move {
            accept_loop(bridge_listener, ctx_bridge).await;
        });
    }

    if let Some(v6_listener) = listeners.v6 {
        tokio::spawn(async move {
            accept_loop(v6_listener, ctx).await;
        });
    }
}

async fn accept_loop(listener: TcpListener, ctx: Arc<DaemonContext>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                let c = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(stream, peer_addr, c).await {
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
    ctx: Arc<DaemonContext>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    let Some(ebpf) = ctx.ebpf.as_ref() else {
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

    let rt = ctx.active.load();
    let proc_info = ctx.proc_cache.resolve(meta.pid, &meta.comm);

    // Offload unconditionally Direct/Block processes to kernel `PID_FAST_POLICY`
    // so subsequent TCP/UDP sockets bypass userspace redirection with zero-copy stats.
    if let Some(fast_action) = rt.rules.evaluate_process_fast_action(
        proc_info.display_name(),
        proc_info.exe_path.as_deref(),
        Some(meta.uid),
        proc_info.cgroup_path.as_deref(),
        proc_info.container_id.as_deref(),
    ) {
        ebpf.set_pid_fast_policy(meta.pid, fast_action);
    }

    // 1. Reverse-resolve Fake-IP or cached local DNS domain.
    let mut resolved_domain = rt.dns.resolve_ip_to_domain(orig_dst.ip());
    let mut is_fake_ip = resolved_domain.as_ref().is_some_and(|(_, f)| *f);

    // 2. Fallback: zero-consumption TLS SNI / HTTP Host peek when no hostname is known.
    if resolved_domain.is_none()
        && (rt.profile.daemon.sniff_tls_sni || rt.profile.daemon.sniff_http_host)
        && let Some(sniffed) = peek_stream_hostname(
            &client,
            Duration::from_millis(250),
            rt.profile.daemon.sniff_tls_sni,
            rt.profile.daemon.sniff_http_host,
        )
        .await
    {
        debug!(
            dst = %orig_dst,
            proto = ?sniffed.protocol,
            host = %sniffed.hostname,
            "sniffed hostname from initial payload"
        );
        resolved_domain = Some((sniffed.hostname, false));
        is_fake_ip = false;
    }

    let dst_host_owned = resolved_domain.map(|(d, _)| d);
    let mut rule_match = rt.rules.evaluate(&MatchContext {
        app_name: proc_info.display_name(),
        exe_path: proc_info.exe_path.as_deref(),
        dst_ip: orig_dst.ip(),
        dst_host: dst_host_owned.as_deref(),
        dst_port: orig_dst.port(),
        protocol: RuleProtocol::Tcp,
        uid: Some(meta.uid),
        cgroup_path: proc_info.cgroup_path.as_deref(),
        container_id: proc_info.container_id.as_deref(),
    });

    let connect_timeout = Duration::from_secs(rt.profile.daemon.connect_timeout_secs);
    let conn_id = ctx.connections.alloc_id();

    // When routing through a proxy/chain, pass the domain name when available so the
    // proxy resolves DNS remotely (mandatory for Fake-IP targets).
    let proxy_target = match &dst_host_owned {
        Some(host) => TargetAddr::Domain(host.clone(), orig_dst.port()),
        None => TargetAddr::Socket(orig_dst),
    };

    // Infinite Connection Loop Detection (Proxifier-style):
    // If a process repeatedly loops proxy-bound connections to the same target,
    // break the loop by routing directly.
    if rt.profile.daemon.detect_connection_loop {
        let proxy_via = match &rule_match.action {
            RuleAction::Proxy { proxy_id } => Some(proxy_id.as_str()),
            RuleAction::Chain { chain_id } => Some(chain_id.as_str()),
            _ => None,
        };
        if let Some(via_label) = proxy_via {
            let target_str = proxy_target.to_string();
            let (is_loop, should_log) =
                ctx.loop_detector
                    .check_connection_loop(meta.pid, &target_str, via_label);
            if is_loop {
                if should_log {
                    warn!(
                        app = proc_info.display_name(),
                        pid = meta.pid,
                        target = %target_str,
                        via = via_label,
                        "infinite connection loop detected; bypassing directly"
                    );
                    ctx.push_log(
                        "WARN",
                        format!(
                            "{} (PID {}) - {} infinite connection loop detected through proxy {via_label}; switching to Direct",
                            proc_info.display_name(),
                            meta.pid,
                            target_str
                        ),
                    );
                }
                rule_match.action = RuleAction::Direct;
                rule_match.rule_name = "Loop Bypass (Direct)".into();
            }
        }
    }

    if matches!(rule_match.action, RuleAction::Block) {
        let snap = ConnectionSnapshot {
            conn_id,
            pid: meta.pid,
            app_name: proc_info.display_name().to_string(),
            exe_path: proc_info.exe_path.clone(),
            protocol: RuleProtocol::Tcp,
            dst_ip: orig_dst.ip().to_string(),
            dst_host: dst_host_owned,
            dst_port: orig_dst.port(),
            rule_name: rule_match.rule_name.clone(),
            via: "Blocked".into(),
            status: ConnectionStatus::Blocked,
            tx_bytes: 0,
            rx_bytes: 0,
            started_at_ms: now_ms(),
            kernel_fast_path: false,
        };
        ctx.connections.record_immediate(snap.clone());
        ctx.emit(DaemonEvent::ConnectionOpened(snap));
        ctx.push_log(
            "WARN",
            format!(
                "{} - {} blocked by rule \"{}\"",
                proc_info.display_name(),
                proxy_target,
                rule_match.rule_name
            ),
        );
        info!(
            app = proc_info.display_name(),
            pid = meta.pid,
            dst = %orig_dst,
            rule = %rule_match.rule_name,
            action = "BLOCK",
            "connection blocked"
        );
        return Ok(());
    }

    // Dial upstream according to rule action.
    let dial_res: Result<(TcpStream, String)> = match &rule_match.action {
        RuleAction::Direct => {
            // If target was a Fake-IP but rule chose Direct, resolve real IP via local DNS.
            let direct_addr = if is_fake_ip {
                let host = dst_host_owned
                    .as_deref()
                    .context("Fake-IP target missing domain mapping")?;
                let hp = format!("{host}:{}", orig_dst.port());
                tokio::net::lookup_host(&hp)
                    .await
                    .with_context(|| format!("failed to resolve Direct target {hp}"))?
                    .next()
                    .with_context(|| format!("no IP resolved for Direct target {hp}"))?
            } else {
                orig_dst
            };
            let s = connect_tcp_with_options(
                direct_addr,
                Some(PROXIFIER_SO_MARK),
                rule_match.interface.resolve(None),
                connect_timeout,
            )
            .await?;
            Ok((s, "Direct".to_string()))
        }
        RuleAction::Proxy { proxy_id } => {
            let proxy_cfg = rt
                .profile
                .find_proxy(proxy_id)
                .with_context(|| format!("proxy '{proxy_id}' not found in active profile"))?;
            let s = dial_via_proxy_with_effective_interface(
                proxy_cfg,
                &proxy_target,
                &rule_match.interface,
                connect_timeout,
            )
            .await?;
            Ok((s, proxy_cfg.id.clone()))
        }
        RuleAction::Chain { chain_id } => {
            let direct_fallback =
                (!is_fake_ip && !rt.profile.daemon.leak_prevention).then_some(orig_dst);
            let outcome = rt
                .chains
                .dial_chain(
                    chain_id,
                    &proxy_target,
                    direct_fallback,
                    &rule_match.interface,
                )
                .await?;
            Ok((outcome.stream, outcome.via))
        }
        RuleAction::Block => unreachable!(),
    };

    let (mut upstream, via) = match dial_res {
        Ok(pair) => pair,
        Err(err) => {
            let snap = ConnectionSnapshot {
                conn_id,
                pid: meta.pid,
                app_name: proc_info.display_name().to_string(),
                exe_path: proc_info.exe_path.clone(),
                protocol: RuleProtocol::Tcp,
                dst_ip: orig_dst.ip().to_string(),
                dst_host: dst_host_owned,
                dst_port: orig_dst.port(),
                rule_name: rule_match.rule_name,
                via: format!("Error: {err}"),
                status: ConnectionStatus::Error,
                tx_bytes: 0,
                rx_bytes: 0,
                started_at_ms: now_ms(),
                kernel_fast_path: false,
            };
            ctx.connections.record_immediate(snap.clone());
            ctx.emit(DaemonEvent::ConnectionOpened(snap));
            ctx.push_log(
                "ERROR",
                format!(
                    "{} - {} error : {err}",
                    proc_info.display_name(),
                    proxy_target
                ),
            );
            return Err(err);
        }
    };

    let is_direct = matches!(rule_match.action, RuleAction::Direct);
    let record_conn = !is_direct || rt.profile.daemon.track_direct_stats;
    let started_at_ms = now_ms();
    let report_interval = Duration::from_millis(
        rt.profile
            .daemon
            .stats_report_interval_ms
            .clamp(250, 2000),
    );

    let (tx, rx, status, reported_tx, reported_rx) = if record_conn {
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let snap = ConnectionSnapshot {
            conn_id,
            pid: meta.pid,
            app_name: proc_info.display_name().to_string(),
            exe_path: proc_info.exe_path.clone(),
            protocol: RuleProtocol::Tcp,
            dst_ip: orig_dst.ip().to_string(),
            dst_host: dst_host_owned.clone(),
            dst_port: orig_dst.port(),
            rule_name: rule_match.rule_name.clone(),
            via: via.clone(),
            status: ConnectionStatus::Active,
            tx_bytes: 0,
            rx_bytes: 0,
            started_at_ms,
            kernel_fast_path: false,
        };
        ctx.connections
            .register_active(snap.clone(), Some(kill_tx), None);
        ctx.emit(DaemonEvent::ConnectionOpened(snap));

        let open_desc = if is_direct {
            format!("{} - {} open directly", proc_info.display_name(), proxy_target)
        } else if let Some(proxy_cfg) = rt.profile.find_proxy(&via) {
            format!(
                "{} - {} open through proxy {}",
                proc_info.display_name(),
                proxy_target,
                format_proxy_endpoint(proxy_cfg)
            )
        } else {
            format!(
                "{} - {} open through proxy {via}",
                proc_info.display_name(),
                proxy_target
            )
        };
        ctx.push_log("INFO", open_desc);

        info!(
            conn_id,
            app = proc_info.display_name(),
            pid = meta.pid,
            target = %proxy_target,
            rule = %rule_match.rule_name,
            via = %via,
            "TCP connection established"
        );

        let tx_counter = Arc::new(AtomicU64::new(0));
        let rx_counter = Arc::new(AtomicU64::new(0));
        let reported_tx = Arc::new(AtomicU64::new(0));
        let reported_rx = Arc::new(AtomicU64::new(0));

        let reporter = {
            let ctx_r = Arc::clone(&ctx);
            let tx_c = Arc::clone(&tx_counter);
            let rx_c = Arc::clone(&rx_counter);
            let rep_tx = Arc::clone(&reported_tx);
            let rep_rx = Arc::clone(&reported_rx);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(report_interval);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let cur_tx = tx_c.load(Ordering::Relaxed);
                    let cur_rx = rx_c.load(Ordering::Relaxed);
                    let prev_tx = rep_tx.swap(cur_tx, Ordering::Relaxed);
                    let prev_rx = rep_rx.swap(cur_rx, Ordering::Relaxed);
                    let d_tx = cur_tx.saturating_sub(prev_tx);
                    let d_rx = cur_rx.saturating_sub(prev_rx);
                    if d_tx > 0 || d_rx > 0 {
                        ctx_r.record_traffic_bytes(d_tx, d_rx, is_direct);
                        ctx_r.connections.update_by_id(conn_id, cur_tx, cur_rx);
                        ctx_r.emit(DaemonEvent::ConnectionUpdated {
                            conn_id,
                            tx_bytes: cur_tx,
                            rx_bytes: cur_rx,
                        });
                    }
                }
            })
        };

        let status = tokio::select! {
            res = relay_bidirectional_counted(client, upstream, Arc::clone(&tx_counter), Arc::clone(&rx_counter)) => {
                match res {
                    Ok(()) => ConnectionStatus::Closed,
                    Err(_) => ConnectionStatus::Error,
                }
            }
            _ = kill_rx => {
                info!(conn_id, "connection forcibly killed via IPC");
                ConnectionStatus::Closed
            }
        };

        reporter.abort();
        let final_tx = tx_counter.load(Ordering::Relaxed);
        let final_rx = rx_counter.load(Ordering::Relaxed);
        let already_tx = reported_tx.load(Ordering::Relaxed);
        let already_rx = reported_rx.load(Ordering::Relaxed);
        (final_tx, final_rx, status, already_tx, already_rx)
    } else {
        match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
            Ok((tx, rx)) => (tx, rx, ConnectionStatus::Closed, tx, rx),
            Err(_) => (0, 0, ConnectionStatus::Error, 0, 0),
        }
    };

    if record_conn {
        let rem_tx = tx.saturating_sub(reported_tx);
        let rem_rx = rx.saturating_sub(reported_rx);
        if rem_tx > 0 || rem_rx > 0 {
            ctx.record_traffic_bytes(rem_tx, rem_rx, is_direct);
        }
        ctx.connections.close_by_id(conn_id, tx, rx, status);
        ctx.emit(DaemonEvent::ConnectionClosed {
            conn_id,
            tx_bytes: tx,
            rx_bytes: rx,
            status,
        });
        let lifetime = format_proxifier_lifetime(now_ms().saturating_sub(started_at_ms));
        ctx.push_log(
            "INFO",
            format!(
                "{} - {} close, {} sent, {} received, lifetime {}",
                proc_info.display_name(),
                proxy_target,
                format_proxifier_bytes(tx),
                format_proxifier_bytes(rx),
                lifetime
            ),
        );
    }
    debug!(conn_id, tx_bytes = tx, rx_bytes = rx, status = ?status, "TCP connection closed");
    Ok(())
}

async fn relay_bidirectional_counted(
    client: TcpStream,
    upstream: TcpStream,
    tx_counter: Arc<AtomicU64>,
    rx_counter: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let (mut c_rd, mut c_wr) = client.into_split();
    let (mut u_rd, mut u_wr) = upstream.into_split();

    let c2u = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = c_rd.read(&mut buf).await?;
            if n == 0 {
                let _ = u_wr.shutdown().await;
                break;
            }
            u_wr.write_all(&buf[..n]).await?;
            tx_counter.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok::<(), std::io::Error>(())
    };

    let u2c = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = u_rd.read(&mut buf).await?;
            if n == 0 {
                let _ = c_wr.shutdown().await;
                break;
            }
            c_wr.write_all(&buf[..n]).await?;
            rx_counter.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok::<(), std::io::Error>(())
    };

    let (r1, r2) = tokio::join!(c2u, u2c);
    r1.and(r2)
}
