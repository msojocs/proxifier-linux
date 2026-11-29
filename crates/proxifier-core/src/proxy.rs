use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use proxifier_common::PROXIFIER_SO_MARK;
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::{ProxyAuthConfig, ProxyProtocol, ProxyServerConfig};
use crate::credentials::CredentialStore;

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
    #[error("SOCKS4 protocol error: {0}")]
    Socks4(String),
    #[error("HTTP CONNECT error: {0}")]
    HttpConnect(String),
    #[error("domain name too long for SOCKS5 ({0} bytes)")]
    DomainTooLong(usize),
    #[error("UDP proxy error: {0}")]
    Udp(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EffectiveInterface {
    #[default]
    Inherit,
    Bind(String),
    SystemDefault,
}

impl EffectiveInterface {
    pub fn resolve<'a>(
        &'a self,
        proxy_interface: Option<&'a str>,
        default_interface: Option<&'a str>,
    ) -> Option<&'a str> {
        match self {
            Self::Inherit => proxy_interface.or(default_interface),
            Self::Bind(interface) => Some(interface),
            Self::SystemDefault => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(a) => a.port(),
            Self::Domain(_, p) => *p,
        }
    }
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
    connect_tcp_with_options(addr, mark, None, connect_timeout).await
}

/// Opens a TCP connection to `addr` with optional `SO_MARK` and `SO_BINDTODEVICE`
/// applied BEFORE `connect()`.
pub async fn connect_tcp_with_options(
    addr: SocketAddr,
    mark: Option<u32>,
    interface: Option<&str>,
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

    #[cfg(target_os = "linux")]
    if let Some(iface) = interface.map(str::trim).filter(|s| !s.is_empty()) {
        sock.bind_device(Some(iface.as_bytes()))?;
    }

    let std_socket: std::net::TcpStream = sock.into();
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

/// Binds a non-blocking UDP socket with `SO_MARK` applied BEFORE any `send_to()`,
/// preventing daemon outbound DNS & UDP traffic from looping back through eBPF.
pub fn bind_udp_with_mark(bind_addr: SocketAddr, mark: Option<u32>) -> Result<UdpSocket, ProxyError> {
    bind_udp_with_options(bind_addr, mark, None)
}

/// Binds a non-blocking UDP socket with optional `SO_MARK` and `SO_BINDTODEVICE`.
pub fn bind_udp_with_options(
    bind_addr: SocketAddr,
    mark: Option<u32>,
    interface: Option<&str>,
) -> Result<UdpSocket, ProxyError> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    if let Some(m) = mark
        && let Err(err) = sock.set_mark(m)
        && err.kind() != std::io::ErrorKind::PermissionDenied
    {
        return Err(ProxyError::Io(err));
    }

    #[cfg(target_os = "linux")]
    if let Some(iface) = interface.map(str::trim).filter(|s| !s.is_empty()) {
        sock.bind_device(Some(iface.as_bytes()))?;
    }

    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

fn resolve_proxy_auth(auth: Option<&ProxyAuthConfig>) -> Option<ProxyAuthConfig> {
    let a = auth?;
    if a.credential_ref.is_some() {
        let store = CredentialStore::default_system_or_user();
        match store.resolve_auth(a) {
            Ok(resolved) => return Some(resolved),
            Err(err) => {
                tracing::warn!(error = %err, "failed to resolve proxy credential_ref; falling back to inline auth");
            }
        }
    }
    Some(a.clone())
}

/// Performs a proxy protocol handshake over an already-established transport stream
/// (used both for single-hop proxies and multi-hop `Simple` proxy chains).
pub async fn handshake_over_stream(
    proxy: &ProxyServerConfig,
    stream: TcpStream,
    target: &TargetAddr,
    handshake_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let resolved_auth = resolve_proxy_auth(proxy.auth.as_ref());
    match proxy.protocol {
        ProxyProtocol::Socks5 => {
            let dialer = Socks5Dialer {
                auth: resolved_auth,
            };
            timeout(handshake_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
        ProxyProtocol::Socks4 => {
            let dialer = Socks4Dialer {
                userid: resolved_auth.as_ref().map(|a| a.username.clone()),
                socks4a: false,
            };
            timeout(handshake_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
        ProxyProtocol::Socks4a => {
            let dialer = Socks4Dialer {
                userid: resolved_auth.as_ref().map(|a| a.username.clone()),
                socks4a: true,
            };
            timeout(handshake_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
        ProxyProtocol::HttpConnect => {
            let dialer = HttpConnectDialer {
                auth: resolved_auth,
            };
            timeout(handshake_timeout, dialer.handshake(stream, target))
                .await
                .map_err(|_| ProxyError::Timeout)?
        }
    }
}

/// Connects to a configured proxy server (with anti-loop `SO_MARK`) and performs
/// the protocol handshake to reach `target`.
pub async fn dial_via_proxy(
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    dial_via_proxy_with_interface(proxy, target, None, connect_timeout).await
}

/// Connects to a configured proxy server with optional `SO_BINDTODEVICE` interface binding.
pub async fn dial_via_proxy_with_interface(
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
    default_interface: Option<&str>,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    dial_via_proxy_with_effective_interface(
        proxy,
        target,
        default_interface,
        &EffectiveInterface::Inherit,
        connect_timeout,
    )
    .await
}

pub async fn dial_via_proxy_with_effective_interface(
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
    default_interface: Option<&str>,
    effective_interface: &EffectiveInterface,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let proxy_addr = resolve_proxy_addr(proxy).await?;
    let iface = effective_interface.resolve(proxy.interface.as_deref(), default_interface);
    let stream =
        connect_tcp_with_options(proxy_addr, Some(PROXIFIER_SO_MARK), iface, connect_timeout)
            .await?;
    handshake_over_stream(proxy, stream, target, connect_timeout).await
}

pub async fn resolve_proxy_addr(proxy: &ProxyServerConfig) -> Result<SocketAddr, ProxyError> {
    if let Some(addr) = proxy.socket_addr() {
        return Ok(addr);
    }
    let host_port = format!("{}:{}", proxy.address, proxy.port);
    let first = tokio::net::lookup_host(&host_port).await?.next();
    first.ok_or(ProxyError::ResolveFailed(host_port))
}

/// Converts a proxy server's configured endpoint into a `TargetAddr` (used as the
/// intermediate hop target inside a `Simple` proxy chain).
pub fn proxy_endpoint_target(proxy: &ProxyServerConfig) -> TargetAddr {
    if let Some(addr) = proxy.socket_addr() {
        TargetAddr::Socket(addr)
    } else {
        TargetAddr::Domain(proxy.address.clone(), proxy.port)
    }
}

/// RFC 1928 + RFC 1929 SOCKS5 client dialer.
#[derive(Debug, Clone)]
pub struct Socks5Dialer {
    pub auth: Option<ProxyAuthConfig>,
}

impl Socks5Dialer {
    async fn negotiate_auth(&self, stream: &mut TcpStream) -> Result<(), ProxyError> {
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
            0x00 => Ok(()),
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
                req.push(0x01);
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
                Ok(())
            }
            0xFF => Err(ProxyError::Socks5(
                "no acceptable authentication methods".into(),
            )),
            other => Err(ProxyError::Socks5(format!(
                "unsupported auth method: 0x{other:02x}"
            ))),
        }
    }
}

#[async_trait]
impl ProxyDialer for Socks5Dialer {
    async fn handshake(
        &self,
        mut stream: TcpStream,
        target: &TargetAddr,
    ) -> Result<TcpStream, ProxyError> {
        self.negotiate_auth(&mut stream).await?;

        // 2. CONNECT request
        let mut req = Vec::with_capacity(32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        encode_socks5_addr(&mut req, target)?;
        stream.write_all(&req).await?;

        // 3. CONNECT reply
        let _bnd = read_socks5_reply(&mut stream).await?;
        Ok(stream)
    }
}

fn encode_socks5_addr(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<(), ProxyError> {
    match target {
        TargetAddr::Socket(SocketAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Socket(SocketAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(ProxyError::DomainTooLong(bytes.len()));
            }
            buf.push(0x03);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_socks5_reply(stream: &mut TcpStream) -> Result<TargetAddr, ProxyError> {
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

    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&rest[0..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(TargetAddr::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip_bytes)),
                port,
            )))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
            let domain = String::from_utf8_lossy(&rest[..len[0] as usize]).into_owned();
            let port = u16::from_be_bytes([rest[len[0] as usize], rest[len[0] as usize + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        atyp => Err(ProxyError::Socks5(format!(
            "unknown ATYP in reply: 0x{atyp:02x}"
        ))),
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

/// Active SOCKS5 UDP ASSOCIATE session (RFC 1928 Section 7).
/// Keeping `_control_stream` alive preserves the relay binding on the SOCKS5 server.
pub struct Socks5UdpSession {
    _control_stream: TcpStream,
    udp_socket: UdpSocket,
    relay_addr: SocketAddr,
}

impl Socks5UdpSession {
    pub async fn establish(
        proxy: &ProxyServerConfig,
        connect_timeout: Duration,
    ) -> Result<Self, ProxyError> {
        Self::establish_with_interface(proxy, None, connect_timeout).await
    }

    pub async fn establish_with_interface(
        proxy: &ProxyServerConfig,
        default_interface: Option<&str>,
        connect_timeout: Duration,
    ) -> Result<Self, ProxyError> {
        Self::establish_with_effective_interface(
            proxy,
            default_interface,
            &EffectiveInterface::Inherit,
            connect_timeout,
        )
        .await
    }

    pub async fn establish_with_effective_interface(
        proxy: &ProxyServerConfig,
        default_interface: Option<&str>,
        effective_interface: &EffectiveInterface,
        connect_timeout: Duration,
    ) -> Result<Self, ProxyError> {
        if proxy.protocol != ProxyProtocol::Socks5 {
            return Err(ProxyError::Udp(format!(
                "proxy '{}' protocol {:?} does not support UDP ASSOCIATE (requires SOCKS5)",
                proxy.id, proxy.protocol
            )));
        }

        let proxy_addr = resolve_proxy_addr(proxy).await?;
        let iface = effective_interface.resolve(proxy.interface.as_deref(), default_interface);
        let mut control =
            connect_tcp_with_options(proxy_addr, Some(PROXIFIER_SO_MARK), iface, connect_timeout)
                .await?;

        let dialer = Socks5Dialer {
            auth: resolve_proxy_auth(proxy.auth.as_ref()),
        };
        timeout(connect_timeout, dialer.negotiate_auth(&mut control))
            .await
            .map_err(|_| ProxyError::Timeout)??;

        // Send UDP ASSOCIATE request with 0.0.0.0:0 / [::]:0
        let mut req = Vec::with_capacity(24);
        req.extend_from_slice(&[0x05, 0x03, 0x00]); // VER=5, CMD=UDP ASSOCIATE, RSV=0
        let zero_addr = match proxy_addr {
            SocketAddr::V4(_) => TargetAddr::Socket(([0, 0, 0, 0], 0).into()),
            SocketAddr::V6(_) => TargetAddr::Socket((Ipv6Addr::UNSPECIFIED, 0).into()),
        };
        encode_socks5_addr(&mut req, &zero_addr)?;
        control.write_all(&req).await?;

        let bnd = timeout(connect_timeout, read_socks5_reply(&mut control))
            .await
            .map_err(|_| ProxyError::Timeout)??;

        let mut relay_addr = match bnd {
            TargetAddr::Socket(sa) => sa,
            TargetAddr::Domain(host, port) => {
                let hp = format!("{host}:{port}");
                let first = tokio::net::lookup_host(&hp).await?.next();
                first.ok_or(ProxyError::ResolveFailed(hp))?
            }
        };
        // Per RFC 1928, if server returns 0.0.0.0 or :: as BND.ADDR, substitute proxy IP.
        if relay_addr.ip().is_unspecified() {
            relay_addr.set_ip(proxy_addr.ip());
        }

        let bind_addr: SocketAddr = match relay_addr {
            SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let udp_socket = bind_udp_with_options(bind_addr, Some(PROXIFIER_SO_MARK), iface)?;
        udp_socket.connect(relay_addr).await?;

        Ok(Self {
            _control_stream: control,
            udp_socket,
            relay_addr,
        })
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    pub async fn send_datagram(&self, target: &TargetAddr, payload: &[u8]) -> Result<(), ProxyError> {
        let pkt = encode_socks5_udp_packet(target, payload)?;
        self.udp_socket.send(&pkt).await?;
        Ok(())
    }

    pub async fn recv_datagram(&self, buf: &mut [u8]) -> Result<(TargetAddr, usize), ProxyError> {
        let mut raw = vec![0u8; buf.len() + 280];
        let n = self.udp_socket.recv(&mut raw).await?;
        let (addr, payload) = decode_socks5_udp_packet(&raw[..n])?;
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((addr, copy_len))
    }
}

/// Encodes an RFC 1928 SOCKS5 UDP relay datagram (`RSV=0, FRAG=0, ATYP, DST.ADDR, DST.PORT, DATA`).
pub fn encode_socks5_udp_packet(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut pkt = Vec::with_capacity(32 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(1)=0
    encode_socks5_addr(&mut pkt, target)?;
    pkt.extend_from_slice(payload);
    Ok(pkt)
}

/// Decodes an RFC 1928 SOCKS5 UDP relay datagram into `(source_target, payload_slice)`.
pub fn decode_socks5_udp_packet(pkt: &[u8]) -> Result<(TargetAddr, &[u8]), ProxyError> {
    if pkt.len() < 4 {
        return Err(ProxyError::Udp("SOCKS5 UDP packet too short".into()));
    }
    if pkt[2] != 0 {
        return Err(ProxyError::Udp("fragmented SOCKS5 UDP not supported".into()));
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return Err(ProxyError::Udp("truncated IPv4 SOCKS5 UDP header".into()));
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((
                TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)),
                &pkt[10..],
            ))
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err(ProxyError::Udp("truncated IPv6 SOCKS5 UDP header".into()));
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((
                TargetAddr::Socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port)),
                &pkt[22..],
            ))
        }
        0x03 => {
            if pkt.len() < 5 {
                return Err(ProxyError::Udp("truncated domain SOCKS5 UDP header".into()));
            }
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return Err(ProxyError::Udp("truncated domain in SOCKS5 UDP".into()));
            }
            let domain = String::from_utf8_lossy(&pkt[5..5 + dlen]).into_owned();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((TargetAddr::Domain(domain, port), &pkt[7 + dlen..]))
        }
        atyp => Err(ProxyError::Udp(format!(
            "unsupported ATYP 0x{atyp:02x} in SOCKS5 UDP packet"
        ))),
    }
}

/// SOCKS4 / SOCKS4A client dialer.
#[derive(Debug, Clone)]
pub struct Socks4Dialer {
    pub userid: Option<String>,
    pub socks4a: bool,
}

#[async_trait]
impl ProxyDialer for Socks4Dialer {
    async fn handshake(
        &self,
        mut stream: TcpStream,
        target: &TargetAddr,
    ) -> Result<TcpStream, ProxyError> {
        let mut req = Vec::with_capacity(64);
        req.push(0x04); // VN=4
        req.push(0x01); // CD=CONNECT

        let mut socks4a_domain: Option<&str> = None;
        match target {
            TargetAddr::Socket(SocketAddr::V4(v4)) => {
                req.extend_from_slice(&v4.port().to_be_bytes());
                req.extend_from_slice(&v4.ip().octets());
            }
            TargetAddr::Socket(SocketAddr::V6(_)) => {
                return Err(ProxyError::Socks4("SOCKS4 does not support IPv6".into()));
            }
            TargetAddr::Domain(domain, port) => {
                if !self.socks4a {
                    return Err(ProxyError::Socks4(
                        "SOCKS4 requires IPv4 address (use socks4a for domains)".into(),
                    ));
                }
                req.extend_from_slice(&port.to_be_bytes());
                req.extend_from_slice(&[0, 0, 0, 1]); // SOCKS4A sentinel IP 0.0.0.1
                socks4a_domain = Some(domain.as_str());
            }
        }

        if let Some(ref uid) = self.userid {
            req.extend_from_slice(uid.as_bytes());
        }
        req.push(0x00);

        if let Some(dom) = socks4a_domain {
            req.extend_from_slice(dom.as_bytes());
            req.push(0x00);
        }

        stream.write_all(&req).await?;

        let mut resp = [0u8; 8];
        stream.read_exact(&mut resp).await?;
        if resp[1] != 0x5A {
            return Err(ProxyError::Socks4(format!(
                "SOCKS4 request rejected (code 0x{:02x})",
                resp[1]
            )));
        }
        Ok(stream)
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

        Ok(reader.into_inner())
    }
}

/// Helper to build a `SocketAddr` from raw eBPF IPv4/IPv6 bytes.
pub fn decode_ebpf_addr(family: u8, ip_bytes: [u8; 16], port: u16) -> Option<SocketAddr> {
    match family {
        proxifier_common::AF_INET => {
            let ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        proxifier_common::AF_INET6 => {
            let ip = Ipv6Addr::from(ip_bytes);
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

    #[test]
    fn resolves_rule_interface_precedence_and_system_default() {
        assert_eq!(
            EffectiveInterface::Inherit.resolve(Some("proxy0"), Some("global0")),
            Some("proxy0")
        );
        assert_eq!(
            EffectiveInterface::Inherit.resolve(None, Some("global0")),
            Some("global0")
        );
        assert_eq!(
            EffectiveInterface::Bind("rule0".into())
                .resolve(Some("proxy0"), Some("global0")),
            Some("rule0")
        );
        assert_eq!(
            EffectiveInterface::SystemDefault.resolve(Some("proxy0"), Some("global0")),
            None
        );
    }

    #[tokio::test]
    async fn socks5_handshake_with_auth_and_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 4];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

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

            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[0..4], &[0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&req[4..8], &[93, 184, 216, 34]);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 443);

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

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
                credential_ref: None,
            }),
            label: None,
            interface: None,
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
    async fn socks4a_handshake_with_domain() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0x04);
            assert_eq!(buf[1], 0x01);
            assert_eq!(&buf[4..8], &[0, 0, 0, 1]);
            assert!(buf[..n].windows(11).any(|w| w == b"example.com"));
            s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });

        let proxy_cfg = ProxyServerConfig {
            id: "test-s4a".into(),
            protocol: ProxyProtocol::Socks4a,
            address: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            auth: None,
            label: None,
            interface: None,
        };
        let target = TargetAddr::Domain("example.com".into(), 443);
        let _stream = dial_via_proxy(&proxy_cfg, &target, Duration::from_secs(5))
            .await
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_associate_roundtrip() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_relay_addr = udp_relay.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], 0x03); // UDP ASSOCIATE

            let mut reply = vec![0x05, 0x00, 0x00, 0x01];
            reply.extend_from_slice(&[127, 0, 0, 1]);
            reply.extend_from_slice(&udp_relay_addr.port().to_be_bytes());
            s.write_all(&reply).await.unwrap();

            // Echo one SOCKS5 UDP datagram back
            let mut buf = [0u8; 512];
            let (n, peer) = udp_relay.recv_from(&mut buf).await.unwrap();
            let (dst, payload) = decode_socks5_udp_packet(&buf[..n]).unwrap();
            assert_eq!(dst, TargetAddr::Domain("quic.example.com".into(), 443));
            assert_eq!(payload, b"udp-hi");
            let resp = encode_socks5_udp_packet(&dst, b"udp-ok").unwrap();
            udp_relay.send_to(&resp, peer).await.unwrap();
        });

        let proxy_cfg = ProxyServerConfig {
            id: "s5-udp".into(),
            protocol: ProxyProtocol::Socks5,
            address: tcp_addr.ip().to_string(),
            port: tcp_addr.port(),
            auth: None,
            label: None,
            interface: None,
        };

        let sess = Socks5UdpSession::establish(&proxy_cfg, Duration::from_secs(5))
            .await
            .unwrap();
        let target = TargetAddr::Domain("quic.example.com".into(), 443);
        sess.send_datagram(&target, b"udp-hi").await.unwrap();
        let mut out = [0u8; 64];
        let (from, len) = sess.recv_datagram(&mut out).await.unwrap();
        assert_eq!(from, target);
        assert_eq!(&out[..len], b"udp-ok");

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
                credential_ref: None,
            }),
            label: None,
            interface: None,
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
