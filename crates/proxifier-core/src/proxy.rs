use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use proxifier_common::PROXIFIER_SO_MARK;
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::config::{ProxyAuthConfig, ProxyProtocol, ProxyServerConfig};

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection timed out")]
    Timeout,
    #[error("DNS resolution failed for proxy '{0}'")]
    ResolveFailed(String),
    #[error("SOCKS5 protocol error: {0}")]
    Socks5(String),
    #[error("HTTP CONNECT error: {0}")]
    HttpConnect(String),
    #[error("domain name too long for SOCKS5 ({0} bytes)")]
    DomainTooLong(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

#[async_trait]
pub trait ProxyDialer: Send + Sync {
    async fn handshake(
        &self,
        stream: TcpStream,
        target: &TargetAddr,
    ) -> Result<TcpStream, ProxyError>;
}

/// Opens a TCP connection to `addr` with `SO_MARK` set BEFORE `connect()`,
/// ensuring kernel eBPF hooks unconditionally exempt daemon outbound sockets.
pub async fn connect_tcp_with_mark(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };

    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_nodelay(true)?;

    #[cfg(target_os = "linux")]
    if let Some(m) = mark {
        // Setting SO_MARK requires CAP_NET_ADMIN; if running unprivileged in tests,
        // fall back cleanly on EPERM while still enforcing it under privileged daemon.
        if let Err(err) = sock.set_mark(m)
            && err.kind() != std::io::ErrorKind::PermissionDenied
        {
            return Err(ProxyError::Io(err));
        }
    }

    let std_socket: std::net::TcpStream = sock.into();
    // Convert via socket2 -> tokio TcpSocket by raw fd on Unix
    #[cfg(unix)]
    let tokio_sock = {
        use std::os::fd::{FromRawFd, IntoRawFd};
        let raw_fd = std_socket.into_raw_fd();
        unsafe { TcpSocket::from_raw_fd(raw_fd) }
    };

    let stream = timeout(connect_timeout, tokio_sock.connect(addr))
        .await
        .map_err(|_| ProxyError::Timeout)??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Connects to a configured proxy server (with anti-loop `SO_MARK`) and performs
/// the protocol handshake to reach `target`.
pub async fn dial_via_proxy(
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let proxy_addr = resolve_proxy_addr(proxy).await?;
    let stream = connect_tcp_with_mark(proxy_addr, Some(PROXIFIER_SO_MARK), connect_timeout).await?;

    match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let dialer = Socks5Dialer {
                auth: proxy.auth.clone(),
            };
            timeout(connect_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
        ProxyProtocol::HttpConnect => {
            let dialer = HttpConnectDialer {
                auth: proxy.auth.clone(),
            };
            timeout(connect_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
    }
}

async fn resolve_proxy_addr(proxy: &ProxyServerConfig) -> Result<SocketAddr, ProxyError> {
    if let Some(addr) = proxy.socket_addr() {
        return Ok(addr);
    }
    let host_port = format!("{}:{}", proxy.address, proxy.port);
    let first = tokio::net::lookup_host(&host_port).await?.next();
    first.ok_or(ProxyError::ResolveFailed(host_port))
}

/// RFC 1928 + RFC 1929 SOCKS5 client dialer.
#[derive(Debug, Clone)]
pub struct Socks5Dialer {
    pub auth: Option<ProxyAuthConfig>,
}

#[async_trait]
impl ProxyDialer for Socks5Dialer {
    async fn handshake(
        &self,
        mut stream: TcpStream,
        target: &TargetAddr,
    ) -> Result<TcpStream, ProxyError> {
        // 1. Method negotiation
        if self.auth.is_some() {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != 0x05 {
            return Err(ProxyError::Socks5(format!(
                "unexpected SOCKS version: {}",
                method_resp[0]
            )));
        }

        match method_resp[1] {
            0x00 => {} // No authentication required
            0x02 => {
                let auth = self.auth.as_ref().ok_or_else(|| {
                    ProxyError::Socks5("proxy requires username/password auth".into())
                })?;
                let u = auth.username.as_bytes();
                let p = auth.password.as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    return Err(ProxyError::Socks5(
                        "username or password exceeds 255 bytes".into(),
                    ));
                }
                let mut req = Vec::with_capacity(3 + u.len() + p.len());
                req.push(0x01); // RFC 1929 subnegotiation version
                req.push(u.len() as u8);
                req.extend_from_slice(u);
                req.push(p.len() as u8);
                req.extend_from_slice(p);
                stream.write_all(&req).await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(ProxyError::Socks5("authentication rejected".into()));
                }
            }
            0xFF => {
                return Err(ProxyError::Socks5(
                    "no acceptable authentication methods".into(),
                ));
            }
            other => {
                return Err(ProxyError::Socks5(format!(
                    "unsupported auth method: 0x{other:02x}"
                )));
            }
        }

        // 2. CONNECT request
        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        match target {
            TargetAddr::Socket(SocketAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.ip().octets());
                req.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Socket(SocketAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.ip().octets());
                req.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    return Err(ProxyError::DomainTooLong(bytes.len()));
                }
                req.push(0x03);
                req.push(bytes.len() as u8);
                req.extend_from_slice(bytes);
                req.extend_from_slice(&port.to_be_bytes());
            }
        }
        stream.write_all(&req).await?;

        // 3. CONNECT reply
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            return Err(ProxyError::Socks5(format!(
                "invalid reply version: {}",
                hdr[0]
            )));
        }
        if hdr[1] != 0x00 {
            return Err(ProxyError::Socks5(socks5_reply_error(hdr[1]).to_string()));
        }

        // Consume BND.ADDR + BND.PORT
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            atyp => {
                return Err(ProxyError::Socks5(format!(
                    "unknown ATYP in reply: 0x{atyp:02x}"
                )));
            }
        }

        Ok(stream)
    }
}

fn socks5_reply_error(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

/// HTTP/1.1 CONNECT tunnel dialer (supports optional Basic Proxy-Authorization).
#[derive(Debug, Clone)]
pub struct HttpConnectDialer {
    pub auth: Option<ProxyAuthConfig>,
}

#[async_trait]
impl ProxyDialer for HttpConnectDialer {
    async fn handshake(
        &self,
        mut stream: TcpStream,
        target: &TargetAddr,
    ) -> Result<TcpStream, ProxyError> {
        let authority = match target {
            TargetAddr::Socket(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            TargetAddr::Socket(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            TargetAddr::Domain(host, port) => format!("{host}:{port}"),
        };

        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some(auth) = &self.auth {
            let creds = format!("{}:{}", auth.username, auth.password);
            let encoded = base64::engine::general_purpose::STANDARD.encode(creds);
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        let n = reader.read_line(&mut status_line).await?;
        if n == 0 {
            return Err(ProxyError::HttpConnect(
                "EOF while reading proxy response".into(),
            ));
        }

        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                ProxyError::HttpConnect(format!("malformed status line: {}", status_line.trim()))
            })?;

        // Drain remaining response headers until blank line.
        let mut line = String::new();
        let mut header_count = 0usize;
        loop {
            line.clear();
            let read = reader.read_line(&mut line).await?;
            if read == 0 {
                return Err(ProxyError::HttpConnect(
                    "unexpected EOF in proxy response headers".into(),
                ));
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > 128 {
                return Err(ProxyError::HttpConnect("too many response headers".into()));
            }
        }

        if !(200..300).contains(&status_code) {
            return Err(ProxyError::HttpConnect(format!(
                "proxy returned HTTP {status_code}: {}",
                status_line.trim()
            )));
        }

        // Note: HTTP CONNECT tunnel does not allow pipelined bytes before 200 OK,
        // so buffer should normally be empty.
        Ok(reader.into_inner())
    }
}

/// Helper to build a `SocketAddr` from raw eBPF IPv4/IPv6 bytes.
pub fn decode_ebpf_addr(family: u8, ip_bytes: [u8; 16], port: u16) -> Option<SocketAddr> {
    match family {
        proxifier_common::AF_INET => {
            let ip = std::net::Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        proxifier_common::AF_INET6 => {
            let ip = std::net::Ipv6Addr::from(ip_bytes);
            if let Some(v4) = ip.to_ipv4_mapped() {
                Some(SocketAddr::new(IpAddr::V4(v4), port))
            } else {
                Some(SocketAddr::new(IpAddr::V6(ip), port))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_handshake_with_auth_and_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 4];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            // Select user/pass auth
            s.write_all(&[0x05, 0x02]).await.unwrap();

            // Read RFC 1929 auth
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut user = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            // Read CONNECT request (IPv4)
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[0..4], &[0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&req[4..8], &[93, 184, 216, 34]);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 443);

            // Reply success
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            // Echo payload
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let proxy_cfg = ProxyServerConfig {
            id: "test-s5".into(),
            protocol: ProxyProtocol::Socks5,
            address: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            auth: Some(ProxyAuthConfig {
                username: "alice".into(),
                password: "secret".into(),
            }),
            label: None,
        };

        let target = TargetAddr::Socket("93.184.216.34:443".parse().unwrap());
        let mut client = dial_via_proxy(&proxy_cfg, &target, Duration::from_secs(5))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_handshake_with_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(s);
            let mut req_line = String::new();
            reader.read_line(&mut req_line).await.unwrap();
            assert_eq!(req_line, "CONNECT example.com:443 HTTP/1.1\r\n");

            let mut saw_auth = false;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line.starts_with("Proxy-Authorization: Basic ") {
                    saw_auth = true;
                }
                if line == "\r\n" {
                    break;
                }
            }
            assert!(saw_auth);

            let mut s = reader.into_inner();
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();

            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let proxy_cfg = ProxyServerConfig {
            id: "test-http".into(),
            protocol: ProxyProtocol::HttpConnect,
            address: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            auth: Some(ProxyAuthConfig {
                username: "bob".into(),
                password: "pw".into(),
            }),
            label: None,
        };

        let target = TargetAddr::Domain("example.com".into(), 443);
        let mut client = dial_via_proxy(&proxy_cfg, &target, Duration::from_secs(5))
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello");

        server_task.await.unwrap();
    }
}
