use std::time::{Duration, Instant};

use proxifier_common::PROXIFIER_SO_MARK;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::config::{ProxyProtocol, ProxyServerConfig};
use crate::proxy::{
    connect_tcp_with_mark, handshake_over_stream, resolve_proxy_addr, TargetAddr,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCheckOptions {
    /// Target host:port tested through the proxy (defaults to `example.com:80`).
    pub target_host: String,
    pub target_port: u16,
    /// Perform a lightweight HTTP HEAD request after tunnel establishment.
    pub http_probe: bool,
    pub timeout_secs: u64,
}

impl Default for ProxyCheckOptions {
    fn default() -> Self {
        Self {
            target_host: "example.com".to_string(),
            target_port: 80,
            http_probe: true,
            timeout_secs: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCheckResult {
    pub proxy_id: String,
    pub protocol: ProxyProtocol,
    pub endpoint: String,
    pub success: bool,
    pub tcp_rtt_ms: Option<u64>,
    pub handshake_rtt_ms: Option<u64>,
    pub total_rtt_ms: u64,
    pub remote_dns_supported: bool,
    pub error: Option<String>,
    pub diagnostics: Vec<String>,
}

/// Checks a single proxy server step-by-step (DNS -> TCP -> Protocol Handshake -> Optional HTTP Probe).
pub async fn check_proxy(
    proxy: &ProxyServerConfig,
    opts: &ProxyCheckOptions,
) -> ProxyCheckResult {
    let start = Instant::now();
    let endpoint = format!("{}:{}", proxy.address, proxy.port);
    let mut diagnostics = Vec::new();
    let dur = Duration::from_secs(opts.timeout_secs.max(1));

    diagnostics.push(format!(
        "Testing proxy '{}' ({:?}) at {}",
        proxy.id, proxy.protocol, endpoint
    ));

    let proxy_addr = match resolve_proxy_addr(proxy).await {
        Ok(addr) => {
            diagnostics.push(format!("Resolved proxy address: {addr}"));
            addr
        }
        Err(err) => {
            return ProxyCheckResult {
                proxy_id: proxy.id.clone(),
                protocol: proxy.protocol,
                endpoint,
                success: false,
                tcp_rtt_ms: None,
                handshake_rtt_ms: None,
                total_rtt_ms: start.elapsed().as_millis() as u64,
                remote_dns_supported: false,
                error: Some(err.to_string()),
                diagnostics,
            };
        }
    };

    // 1. TCP connect to proxy
    let tcp_start = Instant::now();
    let stream = match connect_tcp_with_mark(proxy_addr, Some(PROXIFIER_SO_MARK), dur).await {
        Ok(s) => s,
        Err(err) => {
            diagnostics.push(format!("TCP connect failed: {err}"));
            return ProxyCheckResult {
                proxy_id: proxy.id.clone(),
                protocol: proxy.protocol,
                endpoint,
                success: false,
                tcp_rtt_ms: None,
                handshake_rtt_ms: None,
                total_rtt_ms: start.elapsed().as_millis() as u64,
                remote_dns_supported: false,
                error: Some(err.to_string()),
                diagnostics,
            };
        }
    };
    let tcp_rtt_ms = tcp_start.elapsed().as_millis() as u64;
    diagnostics.push(format!("TCP connection established in {tcp_rtt_ms} ms"));

    // 2. Protocol handshake (use Domain target to also verify remote DNS support where applicable)
    let is_domain_target = opts.target_host.parse::<std::net::IpAddr>().is_err();
    let target = if let Ok(ip) = opts.target_host.parse::<std::net::IpAddr>() {
        TargetAddr::Socket(std::net::SocketAddr::new(ip, opts.target_port))
    } else if proxy.protocol == ProxyProtocol::Socks4 {
        // Plain SOCKS4 does not support domain names; resolve locally for SOCKS4 test.
        match tokio::net::lookup_host(format!("{}:{}", opts.target_host, opts.target_port))
            .await
            .ok()
            .and_then(|mut it| it.next())
        {
            Some(sa) => TargetAddr::Socket(sa),
            None => TargetAddr::Domain(opts.target_host.clone(), opts.target_port),
        }
    } else {
        TargetAddr::Domain(opts.target_host.clone(), opts.target_port)
    };

    let hs_start = Instant::now();
    let mut tunneled = match handshake_over_stream(proxy, stream, &target, dur).await {
        Ok(s) => s,
        Err(err) => {
            diagnostics.push(format!("Proxy handshake failed: {err}"));
            return ProxyCheckResult {
                proxy_id: proxy.id.clone(),
                protocol: proxy.protocol,
                endpoint,
                success: false,
                tcp_rtt_ms: Some(tcp_rtt_ms),
                handshake_rtt_ms: None,
                total_rtt_ms: start.elapsed().as_millis() as u64,
                remote_dns_supported: false,
                error: Some(err.to_string()),
                diagnostics,
            };
        }
    };
    let handshake_rtt_ms = hs_start.elapsed().as_millis() as u64;
    let remote_dns_supported = is_domain_target && matches!(target, TargetAddr::Domain(_, _));
    diagnostics.push(format!(
        "Tunnel to {target} established in {handshake_rtt_ms} ms (remote_dns={remote_dns_supported})"
    ));

    // 3. Optional HTTP HEAD probe over tunnel
    if opts.http_probe {
        let req = format!(
            "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            opts.target_host
        );
        let probe_res = timeout(dur, async {
            tunneled.write_all(req.as_bytes()).await?;
            let mut buf = [0u8; 256];
            let n = tunneled.read(&mut buf).await?;
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf[..n]).into_owned())
        })
        .await;

        match probe_res {
            Ok(Ok(resp)) if !resp.is_empty() => {
                let first_line = resp.lines().next().unwrap_or("").trim();
                diagnostics.push(format!("HTTP probe response: {first_line}"));
            }
            Ok(Ok(_)) => {
                diagnostics.push("HTTP probe returned empty response".into());
            }
            Ok(Err(err)) => {
                diagnostics.push(format!("HTTP probe I/O error: {err}"));
                return ProxyCheckResult {
                    proxy_id: proxy.id.clone(),
                    protocol: proxy.protocol,
                    endpoint,
                    success: false,
                    tcp_rtt_ms: Some(tcp_rtt_ms),
                    handshake_rtt_ms: Some(handshake_rtt_ms),
                    total_rtt_ms: start.elapsed().as_millis() as u64,
                    remote_dns_supported,
                    error: Some(format!("HTTP probe failed: {err}")),
                    diagnostics,
                };
            }
            Err(_) => {
                diagnostics.push("HTTP probe timed out".into());
                return ProxyCheckResult {
                    proxy_id: proxy.id.clone(),
                    protocol: proxy.protocol,
                    endpoint,
                    success: false,
                    tcp_rtt_ms: Some(tcp_rtt_ms),
                    handshake_rtt_ms: Some(handshake_rtt_ms),
                    total_rtt_ms: start.elapsed().as_millis() as u64,
                    remote_dns_supported,
                    error: Some("HTTP probe timed out".into()),
                    diagnostics,
                };
            }
        }
    }

    ProxyCheckResult {
        proxy_id: proxy.id.clone(),
        protocol: proxy.protocol,
        endpoint,
        success: true,
        tcp_rtt_ms: Some(tcp_rtt_ms),
        handshake_rtt_ms: Some(handshake_rtt_ms),
        total_rtt_ms: start.elapsed().as_millis() as u64,
        remote_dns_supported,
        error: None,
        diagnostics,
    }
}

/// Concurrently checks all provided proxy servers and preserves input ordering.
pub async fn check_proxies_concurrent(
    proxies: &[ProxyServerConfig],
    opts: &ProxyCheckOptions,
) -> Vec<ProxyCheckResult> {
    let mut handles = Vec::with_capacity(proxies.len());
    for p in proxies {
        let p = p.clone();
        let o = opts.clone();
        handles.push(tokio::spawn(async move { check_proxy(&p, &o).await }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn checker_verifies_socks5_and_http_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            // Read domain CONNECT request
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[3], 0x03); // Domain ATYP
            let mut rest = vec![0u8; hdr[4] as usize + 2];
            s.read_exact(&mut rest).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            // Reply to HTTP HEAD probe
            let mut req = [0u8; 256];
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let proxy = ProxyServerConfig {
            id: "check-me".into(),
            protocol: ProxyProtocol::Socks5,
            address: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            label: None,
            interface: None,
        };

        let res = check_proxy(&proxy, &ProxyCheckOptions::default()).await;
        assert!(res.success, "diagnostics: {:?}", res.diagnostics);
        assert!(res.remote_dns_supported);
        assert!(res.tcp_rtt_ms.is_some());
        assert!(res.handshake_rtt_ms.is_some());
        srv.await.unwrap();
    }
}
