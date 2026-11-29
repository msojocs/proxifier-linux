#![no_std]

/// Socket mark applied to all outbound sockets created by `proxifierd` so the
/// kernel eBPF hooks unconditionally bypass them and prevent proxy loops.
pub const PROXIFIER_SO_MARK: u32 = 0x5052_4F58; // "PROX"

/// Custom `SOL_IP` getsockopt option name intercepted by `cgroup/getsockopt`
/// to return `ConnMeta` directly for an accepted TCP socket.
pub const SO_PROXIFIER_META: i32 = 0x5052;

/// Address family constants matching Linux headers.
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// Transport protocol constants matching Linux headers.
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Kernel-to-userspace RingBuf event kinds.
pub const EVENT_DIRECT_OPEN: u8 = 1;
pub const EVENT_DIRECT_STATS: u8 = 2;
pub const EVENT_DIRECT_CLOSE: u8 = 3;
pub const EVENT_BLOCKED: u8 = 4;

/// Fast-path actions evaluated inside kernel eBPF programs.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum FastAction {
    /// Cannot decide solely in kernel space; redirect to `proxifierd`.
    #[default]
    InspectInUserspace = 0,
    /// Allow direct kernel fast-path and collect byte telemetry via `cgroup_skb`.
    DirectWithStats = 1,
    /// Allow direct kernel fast-path silently (e.g. daemon self or localhost exempt).
    BypassSilent = 2,
    /// Reject connection immediately in kernel with EPERM.
    Block = 3,
    /// Redirect directly to local proxy listener.
    RedirectProxy = 4,
    /// Redirect to built-in DNS engine.
    RedirectDns = 5,
}

impl FastAction {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DirectWithStats,
            2 => Self::BypassSilent,
            3 => Self::Block,
            4 => Self::RedirectProxy,
            5 => Self::RedirectDns,
            _ => Self::InspectInUserspace,
        }
    }
}

/// Global runtime configuration stored in `GLOBAL_CONFIG` BPF array map (index 0).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct GlobalConfig {
    /// 1 = active interception, 0 = global pause (pass-through).
    pub enabled: u8,
    /// Default fast-path action when no kernel fast rule matches (`FastAction as u8`).
    pub default_fast_action: u8,
    /// 1 = track Direct socket byte statistics via `cgroup_skb`.
    pub track_direct_stats: u8,
    /// 1 = intercept outbound port 53 (including 127.0.0.53) to built-in DNS engine.
    pub intercept_dns: u8,
    /// 1 = intercept non-DNS UDP traffic to local UDP proxy port.
    pub intercept_udp: u8,
    /// 1 = Leak Prevention / Fail-Close mode (block traffic instead of falling back to direct).
    pub leak_prevention: u8,
    /// 1 = Foreign network namespace sockets (e.g. Docker containers) must be inspected in
    /// userspace even when `default_fast_action` is `DirectWithStats`.
    pub force_inspect_containers: u8,
    pub _pad0: u8,
    /// Local IPv4 proxy TCP listener port in host byte order.
    pub proxy_port_v4: u16,
    /// Local IPv6 proxy TCP listener port in host byte order.
    pub proxy_port_v6: u16,
    /// Local IPv4 proxy UDP listener port in host byte order.
    pub udp_proxy_port_v4: u16,
    /// Local IPv6 proxy UDP listener port in host byte order.
    pub udp_proxy_port_v6: u16,
    /// Local built-in DNS listener port (UDP & TCP) in host byte order.
    pub dns_port_v4: u16,
    /// Local IPv6 built-in DNS listener port (UDP & TCP) in host byte order.
    pub dns_port_v6: u16,
    /// Socket mark value exempted from interception (`PROXIFIER_SO_MARK`).
    pub exempt_mark: u32,
    /// Minimum interval (nanoseconds) between periodic Direct stats RingBuf events per socket.
    pub stats_report_interval_ns: u64,
    /// Network namespace cookie (`SO_NETNS_COOKIE`) of `proxifierd`.
    /// When non-zero, sockets belonging to any other network namespace (e.g. Docker containers)
    /// are redirected to `bridge_ip_v4` if configured, or bypassed when `bridge_ip_v4 == 0`.
    pub daemon_netns_cookie: u64,
    /// Host bridge IPv4 address in network byte order (e.g. `docker0` `172.17.0.1`) used as
    /// the redirect target for foreign network namespaces (Docker/Podman bridge containers).
    /// `0` disables cross-netns redirection (foreign netns sockets are bypassed).
    pub bridge_ip_v4: u32,
    pub _pad1: u32,
}

impl GlobalConfig {
    pub const fn default_disabled() -> Self {
        Self {
            enabled: 0,
            default_fast_action: FastAction::InspectInUserspace as u8,
            track_direct_stats: 1,
            intercept_dns: 1,
            intercept_udp: 1,
            leak_prevention: 0,
            force_inspect_containers: 0,
            _pad0: 0,
            proxy_port_v4: 10888,
            proxy_port_v6: 10889,
            udp_proxy_port_v4: 10890,
            udp_proxy_port_v6: 10891,
            dns_port_v4: 10853,
            dns_port_v6: 10854,
            exempt_mark: PROXIFIER_SO_MARK,
            stats_report_interval_ns: 1_000_000_000, // 1s
            daemon_netns_cookie: 0,
            bridge_ip_v4: 0,
            _pad1: 0,
        }
    }
}

/// Key for IPv4 proxy endpoint anti-loop exemption map.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EndpointKeyV4 {
    /// IPv4 address in network byte order.
    pub ip: u32,
    /// Port in host byte order.
    pub port: u16,
    pub _pad: u16,
}

/// Key for IPv6 proxy endpoint anti-loop exemption map.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EndpointKeyV6 {
    /// IPv6 address bytes in network byte order.
    pub ip: [u8; 16],
    /// Port in host byte order.
    pub port: u16,
    pub _pad: u16,
}

/// Key linking a redirected local socket's ephemeral `(local_ip, local_port)`
/// to its original destination metadata.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TupleKey {
    /// Client-side local IP (for IPv4: first 4 bytes in network byte order, rest zeroed).
    pub local_ip: [u8; 16],
    /// Client-side ephemeral source port in host byte order.
    pub local_port: u16,
    /// `AF_INET` or `AF_INET6`.
    pub family: u8,
    /// `IPPROTO_TCP` or `IPPROTO_UDP`.
    pub proto: u8,
}

/// Original connection metadata preserved across kernel redirection.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ConnMeta {
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub uid: u32,
    /// Original destination IP (for IPv4: first 4 bytes in network byte order, rest zeroed).
    pub orig_ip: [u8; 16],
    /// Original destination port in host byte order.
    pub orig_port: u16,
    pub family: u8,
    pub proto: u8,
    /// Kernel task `comm` (up to 15 chars + NUL).
    pub comm: [u8; 16],
    pub _pad: u32,
}

/// Per-socket Direct connection statistics tracked in kernel maps.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct DirectSocketStats {
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub uid: u32,
    pub dst_ip: [u8; 16],
    pub dst_port: u16,
    pub family: u8,
    pub proto: u8,
    pub _pad0: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_report_ns: u64,
    pub comm: [u8; 16],
}

/// Event emitted from kernel eBPF programs over `EVENTS` RingBuf.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct KernelEvent {
    pub kind: u8,
    pub family: u8,
    pub proto: u8,
    pub _pad0: u8,
    pub pid: u32,
    pub uid: u32,
    pub dst_port: u16,
    pub _pad1: u16,
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub dst_ip: [u8; 16],
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub timestamp_ns: u64,
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
mod aya_pod_impls {
    use super::*;

    unsafe impl aya::Pod for GlobalConfig {}
    unsafe impl aya::Pod for EndpointKeyV4 {}
    unsafe impl aya::Pod for EndpointKeyV6 {}
    unsafe impl aya::Pod for TupleKey {}
    unsafe impl aya::Pod for ConnMeta {}
    unsafe impl aya::Pod for DirectSocketStats {}
    unsafe impl aya::Pod for KernelEvent {}
}
