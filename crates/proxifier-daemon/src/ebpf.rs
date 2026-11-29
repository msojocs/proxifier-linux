use std::ffi::CStr;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, CgroupSockopt, SockOps,
};
use aya::Ebpf;
use proxifier_common::{
    ConnMeta, EndpointKeyV4, EndpointKeyV6, FastAction, GlobalConfig, KernelEvent, TupleKey,
    AF_INET, AF_INET6, EVENT_BLOCKED, EVENT_DIRECT_CLOSE, EVENT_DIRECT_OPEN, EVENT_DIRECT_STATS,
    IPPROTO_TCP, IPPROTO_UDP, PROXIFIER_SO_MARK, SO_PROXIFIER_META,
};
use proxifier_core::config::{ProfileConfig, RuleProtocol};
use proxifier_core::proxy::decode_ebpf_addr;
use proxifier_core::rules::KernelOffloadPlan;
use proxifier_ipc::{ConnectionSnapshot, ConnectionStatus, DaemonEvent};
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::state::{format_proxifier_bytes, format_proxifier_lifetime, now_ms, DaemonContext};

/// Holds the loaded eBPF object and active cgroup links in process memory.
///
/// Because links are intentionally NOT pinned to `/sys/fs/bpf`, the Linux kernel
/// atomically detaches every hook if `proxifierd` crashes or receives `SIGKILL`,
/// guaranteeing Fail-Open connectivity for the host.
pub struct EbpfRuntime {
    ebpf: Mutex<Ebpf>,
    tuple_map: Mutex<BpfHashMap<MapData, TupleKey, ConnMeta>>,
    daemon_netns_cookie: u64,
    bridge_ip_v4: Option<Ipv4Addr>,
    ebpf_path: PathBuf,
    ebpf_mtime_ms: Option<u64>,
}

impl EbpfRuntime {
    pub fn load_and_attach(
        ebpf_path: &Path,
        cgroup_path: &Path,
        profile: &ProfileConfig,
        offload_plan: &KernelOffloadPlan,
        bridge_ip_v4: Option<Ipv4Addr>,
    ) -> Result<(Arc<Self>, RingBuf<MapData>)> {
        let resolved_ebpf_path =
            std::fs::canonicalize(ebpf_path).unwrap_or_else(|_| ebpf_path.to_path_buf());
        let ebpf_mtime_ms = std::fs::metadata(&resolved_ebpf_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64);

        let bytecode = std::fs::read(&resolved_ebpf_path).with_context(|| {
            format!(
                "failed to read eBPF object at {} (run `cargo xtask build-ebpf` first)",
                resolved_ebpf_path.display()
            )
        })?;
        let mut ebpf = Ebpf::load(&bytecode).context("failed to load eBPF ELF bytecode")?;

        if let Err(err) = aya_log::EbpfLogger::init(&mut ebpf) {
            debug!("aya-log not initialized (no eBPF log messages emitted): {err}");
        }

        let daemon_netns_cookie = current_netns_cookie();

        // Populate maps BEFORE attaching hooks so the very first intercepted
        // connection sees valid config and anti-loop exemptions.
        populate_maps(
            &mut ebpf,
            profile,
            offload_plan,
            true,
            daemon_netns_cookie,
            bridge_ip_v4,
        )?;

        let cgroup_file = File::open(cgroup_path).with_context(|| {
            format!(
                "failed to open cgroup v2 directory {}",
                cgroup_path.display()
            )
        })?;

        // TCP + Connected UDP + Unconnected UDP + Reverse Address Restore + getpeername
        for prog_name in [
            "connect4",
            "connect6",
            "sendmsg4",
            "sendmsg6",
            "recvmsg4",
            "recvmsg6",
            "getpeername4",
            "getpeername6",
        ] {
            attach_cgroup_sock_addr(&mut ebpf, prog_name, &cgroup_file)?;
        }

        {
            let prog: &mut SockOps = ebpf
                .program_mut("sock_ops_handler")
                .context("missing eBPF program `sock_ops_handler`")?
                .try_into()?;
            prog.load().context("failed to load sock_ops_handler")?;
            prog.attach(&cgroup_file, CgroupAttachMode::Single)
                .context("failed to attach sock_ops_handler")?;
        }

        {
            let prog: &mut CgroupSockopt = ebpf
                .program_mut("getsockopt_handler")
                .context("missing eBPF program `getsockopt_handler`")?
                .try_into()?;
            prog.load().context("failed to load getsockopt_handler")?;
            prog.attach(&cgroup_file, CgroupAttachMode::Single)
                .context("failed to attach getsockopt_handler")?;
        }

        attach_cgroup_skb(
            &mut ebpf,
            "cgroup_skb_egress",
            &cgroup_file,
            CgroupSkbAttachType::Egress,
        )?;
        attach_cgroup_skb(
            &mut ebpf,
            "cgroup_skb_ingress",
            &cgroup_file,
            CgroupSkbAttachType::Ingress,
        )?;

        let events_map = ebpf
            .take_map("EVENTS")
            .context("missing eBPF map `EVENTS`")?;
        let ring_buf = RingBuf::try_from(events_map).context("EVENTS is not a RingBuf")?;

        let tuple_raw = ebpf
            .take_map("TUPLE_TO_META")
            .context("missing eBPF map `TUPLE_TO_META`")?;
        let tuple_map: BpfHashMap<MapData, TupleKey, ConnMeta> =
            BpfHashMap::try_from(tuple_raw).context("TUPLE_TO_META map type mismatch")?;

        info!(
            cgroup = %cgroup_path.display(),
            v4_cidrs = offload_plan.v4_cidrs.len(),
            v6_cidrs = offload_plan.v6_cidrs.len(),
            comm_policies = offload_plan.comm_policies.len(),
            dns_intercept = profile.dns.enabled,
            udp_intercept = profile.daemon.intercept_udp,
            default_fast = ?offload_plan.default_fast_action,
            daemon_netns_cookie,
            bridge_ip_v4 = ?bridge_ip_v4,
            "eBPF cgroup v2 programs loaded and attached (12 hooks)"
        );

        let runtime = Arc::new(Self {
            ebpf: Mutex::new(ebpf),
            tuple_map: Mutex::new(tuple_map),
            daemon_netns_cookie,
            bridge_ip_v4,
            ebpf_path: resolved_ebpf_path,
            ebpf_mtime_ms,
        });
        Ok((runtime, ring_buf))
    }

    pub fn ebpf_path(&self) -> &Path {
        &self.ebpf_path
    }

    pub fn ebpf_mtime_ms(&self) -> Option<u64> {
        self.ebpf_mtime_ms
    }

    /// Re-synchronizes eBPF maps in place on hot profile reload or enable/disable toggle.
    pub fn sync_profile_maps(
        &self,
        profile: &ProfileConfig,
        offload_plan: &KernelOffloadPlan,
        enabled: bool,
    ) -> Result<()> {
        let mut ebpf = self.ebpf.lock().expect("ebpf lock poisoned");
        populate_maps(
            &mut ebpf,
            profile,
            offload_plan,
            enabled,
            self.daemon_netns_cookie,
            self.bridge_ip_v4,
        )
    }

    /// Dynamically installs a per-PID kernel fast-path policy (`DirectWithStats` or `Block`)
    /// so subsequent TCP/UDP sockets from `pid` bypass userspace redirection completely.
    pub fn set_pid_fast_policy(&self, pid: u32, action: FastAction) {
        if pid == 0 {
            return;
        }
        let Ok(mut ebpf) = self.ebpf.lock() else {
            return;
        };
        if let Some(map) = ebpf.map_mut("PID_FAST_POLICY")
            && let Ok(mut pid_map) = BpfHashMap::<_, u32, u8>::try_from(map)
        {
            let _ = pid_map.insert(pid, action as u8, 0);
        }
    }

    /// Dynamically marks a resolved IP address for userspace interception (`INTERCEPT_IPS_V4/V6`).
    /// Called by the built-in DNS server before replying when a resolved domain matches a non-Direct rule.
    pub fn add_intercept_ip(&self, ip: IpAddr) {
        let Ok(mut ebpf) = self.ebpf.lock() else {
            return;
        };
        match ip {
            IpAddr::V4(v4) => {
                if let Some(map) = ebpf.map_mut("INTERCEPT_IPS_V4")
                    && let Ok(mut ip_map) = BpfHashMap::<_, u32, u8>::try_from(map)
                {
                    let key = u32::from_ne_bytes(v4.octets());
                    let _ = ip_map.insert(key, 1, 0);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(map) = ebpf.map_mut("INTERCEPT_IPS_V6")
                    && let Ok(mut ip_map) = BpfHashMap::<_, [u8; 16], u8>::try_from(map)
                {
                    let _ = ip_map.insert(v6.octets(), 1, 0);
                }
            }
        }
    }

    /// Disconnects a kernel-fast-path socket by inserting its `sock_cookie` into `KILLED_COOKIES`
    /// so `cgroup_skb_egress`/`cgroup_skb_ingress` drop all further packets for that socket.
    pub fn kill_socket_cookie(&self, cookie: u64) {
        if cookie == 0 {
            return;
        }
        let Ok(mut ebpf) = self.ebpf.lock() else {
            return;
        };
        if let Some(map) = ebpf.map_mut("KILLED_COOKIES")
            && let Ok(mut killed) = BpfHashMap::<_, u64, u8>::try_from(map)
        {
            let _ = killed.insert(cookie, 1, 0);
        }
        if let Some(map) = ebpf.map_mut("DIRECT_STATS")
            && let Ok(mut stats) = BpfHashMap::<_, u64, proxifier_common::DirectSocketStats>::try_from(map)
        {
            let _ = stats.remove(&cookie);
        }
    }

    /// Gracefully pauses interception in kernel space before process teardown.
    pub fn disable_interception(&self) {
        let mut ebpf = self.ebpf.lock().expect("ebpf lock poisoned");
        if let Some(map) = ebpf.map_mut("GLOBAL_CONFIG")
            && let Ok(mut arr) = Array::<_, GlobalConfig>::try_from(map)
        {
            let mut cfg = GlobalConfig::default_disabled();
            cfg.enabled = 0;
            let _ = arr.set(0, cfg, 0);
        }
    }

    /// Retrieves original destination and process metadata for an accepted redirected TCP socket.
    pub fn lookup_conn_meta(&self, stream: &TcpStream, peer_addr: SocketAddr) -> Option<ConnMeta> {
        if let Some(meta) = getsockopt_conn_meta(stream) {
            self.remove_tuple_entry(peer_addr, IPPROTO_TCP);
            return Some(meta);
        }

        let key = socket_addr_to_tuple_key(peer_addr, IPPROTO_TCP);
        let mut map = self.tuple_map.lock().expect("tuple_map lock poisoned");
        let meta = map.get(&key, 0).ok();
        if meta.is_some() {
            let _ = map.remove(&key);
        }
        meta
    }

    /// Looks up original destination and process metadata for an intercepted UDP datagram.
    pub fn lookup_udp_meta(&self, peer_addr: SocketAddr) -> Option<ConnMeta> {
        let key = socket_addr_to_tuple_key(peer_addr, IPPROTO_UDP);
        let map = self.tuple_map.lock().expect("tuple_map lock poisoned");
        if let Ok(meta) = map.get(&key, 0) {
            return Some(meta);
        }
        // Unbound UDP sockets in foreign network namespaces may have `src_ip4 == 0` at `sendmsg4`
        // time, so fall back to `(0.0.0.0, peer_port)` for IPv4 peers.
        if let SocketAddr::V4(v4) = peer_addr {
            let wildcard = TupleKey {
                local_ip: [0u8; 16],
                local_port: v4.port(),
                family: AF_INET,
                proto: IPPROTO_UDP,
            };
            return map.get(&wildcard, 0).ok();
        }
        None
    }

    fn remove_tuple_entry(&self, peer_addr: SocketAddr, proto: u8) {
        let key = socket_addr_to_tuple_key(peer_addr, proto);
        if let Ok(mut map) = self.tuple_map.lock() {
            let _ = map.remove(&key);
        }
    }
}

fn attach_cgroup_sock_addr(ebpf: &mut Ebpf, name: &str, cgroup_file: &File) -> Result<()> {
    let prog: &mut CgroupSockAddr = ebpf
        .program_mut(name)
        .with_context(|| format!("missing eBPF program `{name}`"))?
        .try_into()?;
    prog.load()
        .with_context(|| format!("failed to load eBPF program `{name}`"))?;
    prog.attach(cgroup_file, CgroupAttachMode::Single)
        .with_context(|| format!("failed to attach eBPF program `{name}`"))?;
    Ok(())
}

fn attach_cgroup_skb(
    ebpf: &mut Ebpf,
    name: &str,
    cgroup_file: &File,
    attach_type: CgroupSkbAttachType,
) -> Result<()> {
    let prog: &mut CgroupSkb = ebpf
        .program_mut(name)
        .with_context(|| format!("missing eBPF program `{name}`"))?
        .try_into()?;
    prog.load()
        .with_context(|| format!("failed to load eBPF program `{name}`"))?;
    prog.attach(cgroup_file, attach_type, CgroupAttachMode::Single)
        .with_context(|| format!("failed to attach eBPF program `{name}`"))?;
    Ok(())
}

fn populate_maps(
    ebpf: &mut Ebpf,
    profile: &ProfileConfig,
    offload_plan: &KernelOffloadPlan,
    enabled: bool,
    daemon_netns_cookie: u64,
    bridge_ip_v4: Option<Ipv4Addr>,
) -> Result<()> {
    // 1. Exempt proxifierd's own PID.
    {
        let mut exempt: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(
            ebpf.map_mut("EXEMPT_PIDS")
                .context("missing EXEMPT_PIDS map")?,
        )?;
        let my_pid = std::process::id();
        exempt.insert(my_pid, 1, 0)?;
    }

    // 2. Refresh configured proxy endpoints to prevent recursive interception loops.
    {
        let mut eps_v4: BpfHashMap<_, EndpointKeyV4, u8> = BpfHashMap::try_from(
            ebpf.map_mut("PROXY_ENDPOINTS_V4")
                .context("missing PROXY_ENDPOINTS_V4 map")?,
        )?;
        let old_keys: Vec<_> = eps_v4.keys().filter_map(Result::ok).collect();
        for k in old_keys {
            let _ = eps_v4.remove(&k);
        }
        for proxy in &profile.proxies {
            if let Some(SocketAddr::V4(v4)) = proxy.socket_addr() {
                let key = EndpointKeyV4 {
                    ip: u32::from_ne_bytes(v4.ip().octets()),
                    port: v4.port(),
                    _pad: 0,
                };
                eps_v4.insert(key, 1, 0)?;
            }
        }
    }
    {
        let mut eps_v6: BpfHashMap<_, EndpointKeyV6, u8> = BpfHashMap::try_from(
            ebpf.map_mut("PROXY_ENDPOINTS_V6")
                .context("missing PROXY_ENDPOINTS_V6 map")?,
        )?;
        let old_keys: Vec<_> = eps_v6.keys().filter_map(Result::ok).collect();
        for k in old_keys {
            let _ = eps_v6.remove(&k);
        }
        for proxy in &profile.proxies {
            if let Some(SocketAddr::V6(v6)) = proxy.socket_addr() {
                let key = EndpointKeyV6 {
                    ip: v6.ip().octets(),
                    port: v6.port(),
                    _pad: 0,
                };
                eps_v6.insert(key, 1, 0)?;
            }
        }
    }

    // 3. Refresh LPM fast-path CIDR rules.
    {
        let mut trie_v4: LpmTrie<_, [u8; 4], u8> = LpmTrie::try_from(
            ebpf.map_mut("FAST_CIDR_V4")
                .context("missing FAST_CIDR_V4 map")?,
        )?;
        for (net, action) in &offload_plan.v4_cidrs {
            let key = LpmKey::new(net.prefix_len() as u32, net.addr().octets());
            trie_v4.insert(&key, *action as u8, 0)?;
        }
    }
    {
        let mut trie_v6: LpmTrie<_, [u8; 16], u8> = LpmTrie::try_from(
            ebpf.map_mut("FAST_CIDR_V6")
                .context("missing FAST_CIDR_V6 map")?,
        )?;
        for (net, action) in &offload_plan.v6_cidrs {
            let key = LpmKey::new(net.prefix_len() as u32, net.addr().octets());
            trie_v6.insert(&key, *action as u8, 0)?;
        }
    }

    // 3b. Refresh exact-comm fast-path rules and clear stale per-PID dynamic cache.
    {
        let mut comm_map: BpfHashMap<_, [u8; 16], u8> = BpfHashMap::try_from(
            ebpf.map_mut("COMM_FAST_POLICY")
                .context("missing COMM_FAST_POLICY map")?,
        )?;
        let old_keys: Vec<_> = comm_map.keys().filter_map(Result::ok).collect();
        for k in old_keys {
            let _ = comm_map.remove(&k);
        }
        for (comm_key, action) in &offload_plan.comm_policies {
            comm_map.insert(*comm_key, *action as u8, 0)?;
        }
    }
    {
        let mut pid_map: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(
            ebpf.map_mut("PID_FAST_POLICY")
                .context("missing PID_FAST_POLICY map")?,
        )?;
        let old_pids: Vec<_> = pid_map.keys().filter_map(Result::ok).collect();
        for p in old_pids {
            let _ = pid_map.remove(&p);
        }
    }
    {
        let mut ip4_map: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(
            ebpf.map_mut("INTERCEPT_IPS_V4")
                .context("missing INTERCEPT_IPS_V4 map")?,
        )?;
        let old_ips: Vec<_> = ip4_map.keys().filter_map(Result::ok).collect();
        for ip in old_ips {
            let _ = ip4_map.remove(&ip);
        }
    }
    {
        let mut ip6_map: BpfHashMap<_, [u8; 16], u8> = BpfHashMap::try_from(
            ebpf.map_mut("INTERCEPT_IPS_V6")
                .context("missing INTERCEPT_IPS_V6 map")?,
        )?;
        let old_ips: Vec<_> = ip6_map.keys().filter_map(Result::ok).collect();
        for ip in old_ips {
            let _ = ip6_map.remove(&ip);
        }
    }

    // 4. Write GLOBAL_CONFIG last to toggle/update interception atomically.
    {
        let mut cfg_map: Array<_, GlobalConfig> = Array::try_from(
            ebpf.map_mut("GLOBAL_CONFIG")
                .context("missing GLOBAL_CONFIG map")?,
        )?;
        let cfg = GlobalConfig {
            enabled: u8::from(enabled),
            default_fast_action: offload_plan.default_fast_action as u8,
            track_direct_stats: u8::from(profile.daemon.track_direct_stats),
            intercept_dns: u8::from(profile.dns.enabled),
            intercept_udp: u8::from(profile.daemon.intercept_udp),
            leak_prevention: u8::from(profile.daemon.leak_prevention),
            force_inspect_containers: u8::from(offload_plan.force_inspect_containers),
            _pad0: 0,
            proxy_port_v4: profile.daemon.listen_port_v4,
            proxy_port_v6: profile.daemon.listen_port_v6,
            udp_proxy_port_v4: profile.daemon.udp_listen_port_v4,
            udp_proxy_port_v6: profile.daemon.udp_listen_port_v6,
            dns_port_v4: profile.daemon.dns_listen_port_v4,
            dns_port_v6: profile.daemon.dns_listen_port_v6,
            exempt_mark: PROXIFIER_SO_MARK,
            stats_report_interval_ns: profile
                .daemon
                .stats_report_interval_ms
                .saturating_mul(1_000_000),
            daemon_netns_cookie,
            bridge_ip_v4: if profile.daemon.intercept_containers {
                bridge_ip_v4
                    .map(|ip| u32::from_ne_bytes(ip.octets()))
                    .unwrap_or(0)
            } else {
                0
            },
            _pad1: 0,
        };
        cfg_map.set(0, cfg, 0)?;
    }

    Ok(())
}

/// Resolves the host bridge IPv4 address used to intercept traffic from containers in
/// isolated bridge network namespaces (e.g. Docker `docker0`, Podman `podman0`, or `br-*`).
pub fn resolve_container_bridge_ip(profile: &ProfileConfig) -> Option<Ipv4Addr> {
    if !profile.daemon.intercept_containers {
        return None;
    }
    if let Some(raw) = profile.daemon.container_bridge_ip.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<Ipv4Addr>() {
                Ok(ip) if !ip.is_unspecified() && !ip.is_loopback() => return Some(ip),
                Ok(ip) => {
                    warn!(
                        ip = %ip,
                        "configured daemon.container_bridge_ip must be a non-loopback IPv4 address; ignoring"
                    );
                    return None;
                }
                Err(err) => {
                    warn!(
                        raw = trimmed,
                        "invalid daemon.container_bridge_ip ({err}); ignoring"
                    );
                    return None;
                }
            }
        }
    }

    let ifaces = list_host_ipv4_interfaces();
    pick_bridge_ipv4(&ifaces)
}

fn pick_bridge_ipv4(ifaces: &[(String, Ipv4Addr)]) -> Option<Ipv4Addr> {
    for preferred in ["docker0", "podman0", "cni-podman0"] {
        if let Some((_, ip)) = ifaces.iter().find(|(name, _)| name == preferred) {
            return Some(*ip);
        }
    }
    let mut custom_bridges: Vec<(&str, Ipv4Addr)> = ifaces
        .iter()
        .filter(|(name, _)| name.starts_with("br-"))
        .map(|(name, ip)| (name.as_str(), *ip))
        .collect();
    custom_bridges.sort_by_key(|(name, _)| *name);
    custom_bridges.first().map(|(_, ip)| *ip)
}

fn list_host_ipv4_interfaces() -> Vec<(String, Ipv4Addr)> {
    let mut result = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return result;
    }

    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                        .to_string_lossy()
                        .into_owned();
                    result.push((name, ip));
                }
            }
        }
        cur = ifa.ifa_next;
    }

    unsafe {
        libc::freeifaddrs(ifap);
    }
    result
}

/// Queries the kernel network namespace cookie (`SO_NETNS_COOKIE`) of the current process.
///
/// Returns `0` if the kernel does not support `SO_NETNS_COOKIE` (< Linux 5.12),
/// in which case eBPF cross-netns bypass is disabled gracefully.
fn current_netns_cookie() -> u64 {
    // `SO_NETNS_COOKIE` is 71 on Linux (asm-generic/socket.h).
    const SO_NETNS_COOKIE: libc::c_int = 71;

    let mut fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    }
    if fd < 0 {
        warn!(
            err = %std::io::Error::last_os_error(),
            "failed to create probe socket for SO_NETNS_COOKIE; cross-netns bypass disabled"
        );
        return 0;
    }

    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&mut cookie as *mut u64).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let err = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(fd);
    }

    if let Some(err) = err {
        warn!("getsockopt(SO_NETNS_COOKIE) failed ({err}); cross-netns bypass disabled");
        return 0;
    }
    if len as usize != std::mem::size_of::<u64>() {
        warn!(
            len,
            "unexpected SO_NETNS_COOKIE length; cross-netns bypass disabled"
        );
        return 0;
    }
    cookie
}

fn getsockopt_conn_meta(stream: &TcpStream) -> Option<ConnMeta> {
    let mut meta = std::mem::MaybeUninit::<ConnMeta>::zeroed();
    let mut len = std::mem::size_of::<ConnMeta>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_PROXIFIER_META,
            meta.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc == 0 && len as usize == std::mem::size_of::<ConnMeta>() {
        let val = unsafe { meta.assume_init() };
        if val.orig_port != 0 && (val.family == AF_INET || val.family == AF_INET6) {
            return Some(val);
        }
    }
    None
}

fn socket_addr_to_tuple_key(addr: SocketAddr, proto: u8) -> TupleKey {
    match addr {
        SocketAddr::V4(v4) => {
            let mut ip = [0u8; 16];
            ip[0..4].copy_from_slice(&v4.ip().octets());
            TupleKey {
                local_ip: ip,
                local_port: v4.port(),
                family: AF_INET,
                proto,
            }
        }
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                let mut ip = [0u8; 16];
                ip[0..4].copy_from_slice(&v4.octets());
                TupleKey {
                    local_ip: ip,
                    local_port: v6.port(),
                    family: AF_INET,
                    proto,
                }
            } else {
                TupleKey {
                    local_ip: v6.ip().octets(),
                    local_port: v6.port(),
                    family: AF_INET6,
                    proto,
                }
            }
        }
    }
}

/// Spawns an epoll-driven asynchronous consumer for the kernel `EVENTS` RingBuf,
/// publishing kernel fast-path Direct and Blocked events into the unified registry & IPC stream.
pub fn spawn_ringbuf_consumer(ring_buf: RingBuf<MapData>, ctx: Arc<DaemonContext>) {
    tokio::spawn(async move {
        // aya 0.13 RingBuf implements AsRawFd (not AsFd yet).
        #[allow(deprecated)]
        let mut async_fd = match AsyncFd::new(ring_buf) {
            Ok(fd) => fd,
            Err(err) => {
                warn!("failed to wrap eBPF RingBuf in AsyncFd: {err}");
                return;
            }
        };

        let event_size = std::mem::size_of::<KernelEvent>();
        loop {
            let Ok(mut guard) = async_fd.readable_mut().await else {
                break;
            };
            let rb = guard.get_inner_mut();
            while let Some(item) = rb.next() {
                if item.len() < event_size {
                    continue;
                }
                let ev = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<KernelEvent>()) };
                let proc_info = ctx.proc_cache.resolve(ev.pid, &ev.comm);
                let protocol = if ev.proto == IPPROTO_UDP {
                    RuleProtocol::Udp
                } else {
                    RuleProtocol::Tcp
                };
                let dst_addr = decode_ebpf_addr(ev.family, ev.dst_ip, ev.dst_port);
                let dst_ip_str = dst_addr
                    .map(|a| a.ip().to_string())
                    .unwrap_or_else(|| {
                        let ip: IpAddr = if ev.family == AF_INET {
                            IpAddr::V4(std::net::Ipv4Addr::new(
                                ev.dst_ip[0],
                                ev.dst_ip[1],
                                ev.dst_ip[2],
                                ev.dst_ip[3],
                            ))
                        } else {
                            IpAddr::V6(std::net::Ipv6Addr::from(ev.dst_ip))
                        };
                        ip.to_string()
                    });
                let dst_host = dst_addr.and_then(|a| {
                    ctx.active
                        .load()
                        .dns
                        .resolve_ip_to_domain(a.ip())
                        .map(|(d, _)| d)
                });

                let target_display = match &dst_host {
                    Some(h) => format!("{h}:{}", ev.dst_port),
                    None => format!("{dst_ip_str}:{}", ev.dst_port),
                };

                match ev.kind {
                    EVENT_BLOCKED => {
                        let conn_id = ctx.connections.alloc_id();
                        let snap = ConnectionSnapshot {
                            conn_id,
                            pid: ev.pid,
                            app_name: proc_info.display_name().to_string(),
                            exe_path: proc_info.exe_path.clone(),
                            protocol,
                            dst_ip: dst_ip_str.clone(),
                            dst_host,
                            dst_port: ev.dst_port,
                            rule_name: "Kernel Fast-Path".into(),
                            via: "Blocked".into(),
                            status: ConnectionStatus::Blocked,
                            tx_bytes: 0,
                            rx_bytes: 0,
                            started_at_ms: now_ms(),
                            kernel_fast_path: true,
                        };
                        ctx.connections.record_immediate(snap.clone());
                        ctx.emit(DaemonEvent::ConnectionOpened(snap));
                        ctx.push_log(
                            "WARN",
                            format!(
                                "{} - {} blocked (kernel fast-path)",
                                proc_info.display_name(),
                                target_display
                            ),
                        );
                        info!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            dst = %format!("{dst_ip_str}:{}", ev.dst_port),
                            action = "BLOCK (kernel)",
                            "connection blocked in kernel fast-path"
                        );
                    }
                    EVENT_DIRECT_OPEN => {
                        if !ctx.active.load().profile.daemon.track_direct_stats {
                            continue;
                        }
                        let conn_id = ctx.connections.alloc_id();
                        let snap = ConnectionSnapshot {
                            conn_id,
                            pid: ev.pid,
                            app_name: proc_info.display_name().to_string(),
                            exe_path: proc_info.exe_path.clone(),
                            protocol,
                            dst_ip: dst_ip_str.clone(),
                            dst_host,
                            dst_port: ev.dst_port,
                            rule_name: "Kernel Fast-Path".into(),
                            via: "Direct (kernel)".into(),
                            status: ConnectionStatus::Active,
                            tx_bytes: 0,
                            rx_bytes: 0,
                            started_at_ms: now_ms(),
                            kernel_fast_path: true,
                        };
                        ctx.connections
                            .register_active(snap.clone(), None, Some(ev.sock_cookie));
                        ctx.emit(DaemonEvent::ConnectionOpened(snap));
                        ctx.push_log(
                            "INFO",
                            format!("{} - {} open directly", proc_info.display_name(), target_display),
                        );
                    }
                    EVENT_DIRECT_STATS => {
                        if !ctx.active.load().profile.daemon.track_direct_stats {
                            continue;
                        }
                        if let Some((conn_id, d_tx, d_rx)) =
                            ctx.connections
                                .update_by_cookie(ev.sock_cookie, ev.tx_bytes, ev.rx_bytes)
                        {
                            if d_tx > 0 || d_rx > 0 {
                                ctx.record_traffic_bytes(d_tx, d_rx, true);
                            }
                            ctx.emit(DaemonEvent::ConnectionUpdated {
                                conn_id,
                                tx_bytes: ev.tx_bytes,
                                rx_bytes: ev.rx_bytes,
                            });
                        }
                    }
                    EVENT_DIRECT_CLOSE => {
                        if let Some((conn_id, started_at_ms, d_tx, d_rx)) =
                            ctx.connections.close_by_cookie(
                                ev.sock_cookie,
                                ev.tx_bytes,
                                ev.rx_bytes,
                                ConnectionStatus::Closed,
                            )
                        {
                            if d_tx > 0 || d_rx > 0 {
                                ctx.record_traffic_bytes(d_tx, d_rx, true);
                            }
                            ctx.emit(DaemonEvent::ConnectionClosed {
                                conn_id,
                                tx_bytes: ev.tx_bytes,
                                rx_bytes: ev.rx_bytes,
                                status: ConnectionStatus::Closed,
                            });
                            let lifetime =
                                format_proxifier_lifetime(now_ms().saturating_sub(started_at_ms));
                            ctx.push_log(
                                "INFO",
                                format!(
                                    "{} - {} close, {} sent, {} received, lifetime {}",
                                    proc_info.display_name(),
                                    target_display,
                                    format_proxifier_bytes(ev.tx_bytes),
                                    format_proxifier_bytes(ev.rx_bytes),
                                    lifetime
                                ),
                            );
                        }
                        debug!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            dst = %format!("{dst_ip_str}:{}", ev.dst_port),
                            tx_bytes = ev.tx_bytes,
                            rx_bytes = ev.rx_bytes,
                            "direct fast-path connection closed"
                        );
                    }
                    _ => {}
                }
            }
            guard.clear_ready();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_nonzero_netns_cookie() {
        let cookie = current_netns_cookie();
        assert_ne!(
            cookie, 0,
            "SO_NETNS_COOKIE should return a non-zero cookie on Linux 5.12+"
        );
    }

    #[test]
    fn picks_preferred_container_bridge_ipv4() {
        let ifaces = vec![
            ("enp1s0".to_string(), Ipv4Addr::new(192, 168, 8, 106)),
            ("br-f36701".to_string(), Ipv4Addr::new(172, 18, 0, 1)),
            ("docker0".to_string(), Ipv4Addr::new(172, 17, 0, 1)),
        ];
        assert_eq!(pick_bridge_ipv4(&ifaces), Some(Ipv4Addr::new(172, 17, 0, 1)));

        let custom_only = vec![
            ("enp1s0".to_string(), Ipv4Addr::new(192, 168, 8, 106)),
            ("br-z".to_string(), Ipv4Addr::new(172, 19, 0, 1)),
            ("br-a".to_string(), Ipv4Addr::new(172, 18, 0, 1)),
        ];
        assert_eq!(
            pick_bridge_ipv4(&custom_only),
            Some(Ipv4Addr::new(172, 18, 0, 1))
        );
    }
}
