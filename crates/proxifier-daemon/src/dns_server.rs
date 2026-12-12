use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use proxifier_common::ConnMeta;
use proxifier_core::config::ProfileConfig;
use proxifier_core::dns::{extract_answer_ips, parse_dns_question};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info, warn};

use crate::state::DaemonContext;

pub struct BoundDnsListeners {
    pub udp_v4: Option<Arc<UdpSocket>>,
    pub udp_v4_bridge: Option<Arc<UdpSocket>>,
    pub udp_v6: Option<Arc<UdpSocket>>,
    pub tcp_v4: Option<TcpListener>,
    pub tcp_v4_bridge: Option<TcpListener>,
    pub tcp_v6: Option<TcpListener>,
}

pub async fn bind_dns_listeners(
    profile: &ProfileConfig,
    bridge_ip_v4: Option<Ipv4Addr>,
) -> Result<BoundDnsListeners> {
    if !profile.dns.enabled {
        return Ok(BoundDnsListeners {
            udp_v4: None,
            udp_v4_bridge: None,
            udp_v6: None,
            tcp_v4: None,
            tcp_v4_bridge: None,
            tcp_v6: None,
        });
    }

    let udp_v4 = if profile.daemon.dns_listen_port_v4 != 0 {
        let addr: SocketAddr = ([127, 0, 0, 1], profile.daemon.dns_listen_port_v4).into();
        let sock = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("failed to bind IPv4 DNS UDP listener on {addr}"))?;
        info!(addr = %addr, "built-in DNS UDP listener bound (IPv4)");
        Some(Arc::new(sock))
    } else {
        None
    };

    let udp_v4_bridge = if profile.daemon.dns_listen_port_v4 != 0
        && let Some(ip) = bridge_ip_v4
    {
        let addr: SocketAddr = (ip, profile.daemon.dns_listen_port_v4).into();
        match UdpSocket::bind(addr).await {
            Ok(sock) => {
                info!(addr = %addr, "built-in DNS UDP listener bound (container bridge IPv4)");
                Some(Arc::new(sock))
            }
            Err(err) => {
                warn!(addr = %addr, "container bridge IPv4 DNS UDP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    let tcp_v4 = if profile.daemon.dns_listen_port_v4 != 0 {
        let addr: SocketAddr = ([127, 0, 0, 1], profile.daemon.dns_listen_port_v4).into();
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind IPv4 DNS TCP listener on {addr}"))?;
        info!(addr = %addr, "built-in DNS TCP listener bound (IPv4)");
        Some(listener)
    } else {
        None
    };

    let tcp_v4_bridge = if profile.daemon.dns_listen_port_v4 != 0
        && let Some(ip) = bridge_ip_v4
    {
        let addr: SocketAddr = (ip, profile.daemon.dns_listen_port_v4).into();
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(addr = %addr, "built-in DNS TCP listener bound (container bridge IPv4)");
                Some(listener)
            }
            Err(err) => {
                warn!(addr = %addr, "container bridge IPv4 DNS TCP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    let udp_v6 = if profile.daemon.dns_listen_port_v6 != 0 {
        let addr: SocketAddr = (Ipv6Addr::LOCALHOST, profile.daemon.dns_listen_port_v6).into();
        match UdpSocket::bind(addr).await {
            Ok(sock) => {
                info!(addr = %addr, "built-in DNS UDP listener bound (IPv6)");
                Some(Arc::new(sock))
            }
            Err(err) => {
                warn!(addr = %addr, "IPv6 DNS UDP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    let tcp_v6 = if profile.daemon.dns_listen_port_v6 != 0 {
        let addr: SocketAddr = (Ipv6Addr::LOCALHOST, profile.daemon.dns_listen_port_v6).into();
        match TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(addr = %addr, "built-in DNS TCP listener bound (IPv6)");
                Some(listener)
            }
            Err(err) => {
                warn!(addr = %addr, "IPv6 DNS TCP listener unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    Ok(BoundDnsListeners {
        udp_v4,
        udp_v4_bridge,
        udp_v6,
        tcp_v4,
        tcp_v4_bridge,
        tcp_v6,
    })
}

pub fn spawn_dns_servers(listeners: BoundDnsListeners, ctx: Arc<DaemonContext>) {
    if let Some(sock) = listeners.udp_v4 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_dns_loop(sock, c).await;
        });
    }
    if let Some(sock) = listeners.udp_v4_bridge {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_dns_loop(sock, c).await;
        });
    }
    if let Some(sock) = listeners.udp_v6 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            udp_dns_loop(sock, c).await;
        });
    }
    if let Some(listener) = listeners.tcp_v4 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            tcp_dns_loop(listener, c).await;
        });
    }
    if let Some(listener) = listeners.tcp_v4_bridge {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            tcp_dns_loop(listener, c).await;
        });
    }
    if let Some(listener) = listeners.tcp_v6 {
        let c = Arc::clone(&ctx);
        tokio::spawn(async move {
            tcp_dns_loop(listener, c).await;
        });
    }
}

async fn resolve_dns_query(
    query: &[u8],
    peer_meta: Option<ConnMeta>,
    ctx: &DaemonContext,
) -> Result<Vec<u8>, proxifier_core::dns::DnsError> {
    let rt = ctx.active.load();
    let mut force_local = false;

    if let Ok((_, _, q)) = parse_dns_question(query) {
        let qname_lc = q.qname.trim().trim_end_matches('.').to_ascii_lowercase();

        // Avoid returning Fake-IPs for queries that can never match any Proxy/Chain rule
        // (unless leak_prevention is enabled), so Direct/P2P apps like RustDesk always
        // get real IPs and stay on the kernel fast-path.
        if !rt.profile.daemon.leak_prevention {
            let proc_info = peer_meta.map(|m| (m.uid, ctx.proc_cache.resolve(m.pid, &m.comm)));
            let may_use_proxy = match &proc_info {
                Some((uid, info)) => rt.rules.dns_query_may_use_proxy(
                    &qname_lc,
                    Some(info.display_name()),
                    info.exe_path.as_deref(),
                    Some(*uid),
                    info.cgroup_path.as_deref(),
                    info.container_id.as_deref(),
                ),
                None => rt
                    .rules
                    .dns_query_may_use_proxy(&qname_lc, None, None, None, None, None),
            };
            if !may_use_proxy {
                force_local = true;
            }
        }

        if rt.profile.daemon.detect_dns_loop {
            let is_proxy_host = rt.profile.proxies.iter().any(|p| {
                p.address
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&qname_lc)
            });
            let (is_loop, should_log) = ctx.loop_detector.check_dns_loop(&qname_lc, is_proxy_host);
            if is_loop {
                force_local = true;
                if should_log {
                    warn!(
                        domain = %qname_lc,
                        proxy_host = is_proxy_host,
                        "infinite DNS resolution loop detected; bypassing Fake-IP"
                    );
                    ctx.push_log(
                        "WARN",
                        format!(
                            "Infinite DNS resolution loop detected for \"{qname_lc}\"; bypassing Fake-IP to resolve directly"
                        ),
                    );
                }
            }
        }
    }

    let resp = rt.dns.handle_query_with_options(query, force_local).await?;
    if let Some(ebpf) = ctx.ebpf.as_ref() {
        for (domain, ip) in extract_answer_ips(&resp) {
            if rt.rules.domain_may_need_userspace(&domain) {
                ebpf.add_intercept_ip(ip);
            }
        }
    }
    Ok(resp)
}

async fn udp_dns_loop(sock: Arc<UdpSocket>, ctx: Arc<DaemonContext>) {
    let mut buf = vec![0u8; 4096];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                let query = buf[..n].to_vec();
                let peer_meta = ctx.ebpf.as_ref().and_then(|e| e.lookup_udp_meta(peer));
                let sock_clone = Arc::clone(&sock);
                let ctx_clone = Arc::clone(&ctx);
                tokio::spawn(async move {
                    match resolve_dns_query(&query, peer_meta, &ctx_clone).await {
                        Ok(resp) => {
                            let _ = sock_clone.send_to(&resp, peer).await;
                        }
                        Err(err) => {
                            debug!(peer = %peer, "UDP DNS query error: {err}");
                        }
                    }
                });
            }
            Err(err) => {
                warn!("UDP DNS recv_from error: {err}");
            }
        }
    }
}

async fn tcp_dns_loop(listener: TcpListener, ctx: Arc<DaemonContext>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let ctx_clone = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Err(err) = handle_tcp_dns(stream, peer, ctx_clone).await {
                        debug!(peer = %peer, "TCP DNS session ended: {err}");
                    }
                });
            }
            Err(err) => {
                warn!("TCP DNS accept error: {err}");
            }
        }
    }
}

async fn handle_tcp_dns(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<DaemonContext>,
) -> Result<()> {
    let peer_meta = ctx
        .ebpf
        .as_ref()
        .and_then(|e| e.lookup_conn_meta(&stream, peer));
    // RFC 1035 Section 4.2.2: TCP DNS messages are prefixed with a 2-byte length.
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            break;
        }
        let mut query = vec![0u8; len];
        stream.read_exact(&mut query).await?;

        if let Ok(resp) = resolve_dns_query(&query, peer_meta, &ctx).await {
            let resp_len = (resp.len() as u16).to_be_bytes();
            stream.write_all(&resp_len).await?;
            stream.write_all(&resp).await?;
        }
    }
    Ok(())
}
