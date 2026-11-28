use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, CgroupSockopt, SockOps,
};
use aya::Ebpf;
use proxifier_common::{
    ConnMeta, EndpointKeyV4, EndpointKeyV6, GlobalConfig, KernelEvent, TupleKey, AF_INET, AF_INET6,
    EVENT_BLOCKED, EVENT_DIRECT_CLOSE, EVENT_DIRECT_OPEN, EVENT_DIRECT_STATS, IPPROTO_TCP,
    PROXIFIER_SO_MARK, SO_PROXIFIER_META,
};
use proxifier_core::config::ProfileConfig;
use proxifier_core::proxy::decode_ebpf_addr;
use proxifier_core::rules::KernelOffloadPlan;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::proc_cache::ProcCache;

/// Holds the loaded eBPF object and active cgroup links in process memory.
///
/// Because links are intentionally NOT pinned to `/sys/fs/bpf`, the Linux kernel
/// atomically detaches every hook if `proxifierd` crashes or receives `SIGKILL`,
/// guaranteeing Fail-Open connectivity for the host.
pub struct EbpfRuntime {
    ebpf: Mutex<Ebpf>,
    tuple_map: Mutex<BpfHashMap<MapData, TupleKey, ConnMeta>>,
}

impl EbpfRuntime {
    pub fn load_and_attach(
        ebpf_path: &Path,
        cgroup_path: &Path,
        profile: &ProfileConfig,
        offload_plan: &KernelOffloadPlan,
    ) -> Result<(Arc<Self>, RingBuf<MapData>)> {
        let bytecode = std::fs::read(ebpf_path).with_context(|| {
            format!(
                "failed to read eBPF object at {} (run `cargo xtask build-ebpf` first)",
                ebpf_path.display()
            )
        })?;
        let mut ebpf = Ebpf::load(&bytecode).context("failed to load eBPF ELF bytecode")?;

        if let Err(err) = aya_log::EbpfLogger::init(&mut ebpf) {
            debug!("aya-log not initialized (no eBPF log messages emitted): {err}");
        }

        // Populate maps BEFORE attaching hooks so the very first intercepted
        // connection sees valid config and anti-loop exemptions.
        populate_maps(&mut ebpf, profile, offload_plan)?;

        let cgroup_file = File::open(cgroup_path).with_context(|| {
            format!(
                "failed to open cgroup v2 directory {}",
                cgroup_path.display()
            )
        })?;

        attach_cgroup_sock_addr(&mut ebpf, "connect4", &cgroup_file)?;
        attach_cgroup_sock_addr(&mut ebpf, "connect6", &cgroup_file)?;

        {
            let prog: &mut SockOps = ebpf
                .program_mut("sock_ops_handler")
                .context("missing eBPF program `sock_ops_handler`")?
                .try_into()?;
            prog.load().context("failed to load sock_ops_handler")?;
            prog.attach(&cgroup_file, CgroupAttachMode::AllowMultiple)
                .context("failed to attach sock_ops_handler")?;
        }

        {
            let prog: &mut CgroupSockopt = ebpf
                .program_mut("getsockopt_handler")
                .context("missing eBPF program `getsockopt_handler`")?
                .try_into()?;
            prog.load().context("failed to load getsockopt_handler")?;
            prog.attach(&cgroup_file, CgroupAttachMode::AllowMultiple)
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
            default_fast = ?offload_plan.default_fast_action,
            "eBPF cgroup v2 programs loaded and attached"
        );

        let runtime = Arc::new(Self {
            ebpf: Mutex::new(ebpf),
            tuple_map: Mutex::new(tuple_map),
        });
        Ok((runtime, ring_buf))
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

    /// Retrieves original destination and process metadata for an accepted redirected socket.
    ///
    /// Strategy 1: invoke `getsockopt(SOL_IP, SO_PROXIFIER_META)` serviced by our
    /// `cgroup/getsockopt` eBPF program.
    /// Strategy 2: fallback directly to querying the `TUPLE_TO_META` BPF map by peer address.
    pub fn lookup_conn_meta(&self, stream: &TcpStream, peer_addr: SocketAddr) -> Option<ConnMeta> {
        if let Some(meta) = getsockopt_conn_meta(stream) {
            self.remove_tuple_entry(peer_addr);
            return Some(meta);
        }

        let key = socket_addr_to_tuple_key(peer_addr);
        let mut map = self.tuple_map.lock().expect("tuple_map lock poisoned");
        let meta = map.get(&key, 0).ok();
        if meta.is_some() {
            let _ = map.remove(&key);
        }
        meta
    }

    fn remove_tuple_entry(&self, peer_addr: SocketAddr) {
        let key = socket_addr_to_tuple_key(peer_addr);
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
    prog.attach(cgroup_file, CgroupAttachMode::AllowMultiple)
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
    prog.attach(cgroup_file, attach_type, CgroupAttachMode::AllowMultiple)
        .with_context(|| format!("failed to attach eBPF program `{name}`"))?;
    Ok(())
}

fn populate_maps(
    ebpf: &mut Ebpf,
    profile: &ProfileConfig,
    offload_plan: &KernelOffloadPlan,
) -> Result<()> {
    // 1. Exempt proxifierd's own PID.
    {
        let mut exempt: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(
            ebpf.map_mut("EXEMPT_PIDS")
                .context("missing EXEMPT_PIDS map")?,
        )?;
        let my_pid = std::process::id();
        exempt.insert(my_pid, 1, 0)?;
        info!(pid = my_pid, "registered daemon PID in EXEMPT_PIDS");
    }

    // 2. Register configured proxy endpoints to prevent recursive interception loops.
    {
        let mut eps_v4: BpfHashMap<_, EndpointKeyV4, u8> = BpfHashMap::try_from(
            ebpf.map_mut("PROXY_ENDPOINTS_V4")
                .context("missing PROXY_ENDPOINTS_V4 map")?,
        )?;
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

    // 3. Populate LPM fast-path CIDR rules.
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

    // 4. Write GLOBAL_CONFIG last to enable interception atomically.
    {
        let mut cfg_map: Array<_, GlobalConfig> = Array::try_from(
            ebpf.map_mut("GLOBAL_CONFIG")
                .context("missing GLOBAL_CONFIG map")?,
        )?;
        let cfg = GlobalConfig {
            enabled: 1,
            default_fast_action: offload_plan.default_fast_action as u8,
            track_direct_stats: u8::from(profile.daemon.track_direct_stats),
            _pad0: 0,
            proxy_port_v4: profile.daemon.listen_port_v4,
            proxy_port_v6: profile.daemon.listen_port_v6,
            exempt_mark: PROXIFIER_SO_MARK,
            _pad1: 0,
            stats_report_interval_ns: profile
                .daemon
                .stats_report_interval_ms
                .saturating_mul(1_000_000),
        };
        cfg_map.set(0, cfg, 0)?;
    }

    Ok(())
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

fn socket_addr_to_tuple_key(addr: SocketAddr) -> TupleKey {
    match addr {
        SocketAddr::V4(v4) => {
            let mut ip = [0u8; 16];
            ip[0..4].copy_from_slice(&v4.ip().octets());
            TupleKey {
                local_ip: ip,
                local_port: v4.port(),
                family: AF_INET,
                proto: IPPROTO_TCP,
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
                    proto: IPPROTO_TCP,
                }
            } else {
                TupleKey {
                    local_ip: v6.ip().octets(),
                    local_port: v6.port(),
                    family: AF_INET6,
                    proto: IPPROTO_TCP,
                }
            }
        }
    }
}

/// Spawns an epoll-driven asynchronous consumer for the kernel `EVENTS` RingBuf.
pub fn spawn_ringbuf_consumer(ring_buf: RingBuf<MapData>, proc_cache: Arc<ProcCache>) {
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
                let proc_info = proc_cache.resolve(ev.pid, &ev.comm);
                let dst = decode_ebpf_addr(ev.family, ev.dst_ip, ev.dst_port)
                    .map(|a| a.to_string())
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
                        format!("{ip}:{}", ev.dst_port)
                    });

                match ev.kind {
                    EVENT_BLOCKED => {
                        info!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            uid = ev.uid,
                            dst = %dst,
                            action = "BLOCK (kernel)",
                            "connection blocked in kernel fast-path"
                        );
                    }
                    EVENT_DIRECT_OPEN => {
                        debug!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            dst = %dst,
                            cookie = ev.sock_cookie,
                            "direct fast-path connection opened"
                        );
                    }
                    EVENT_DIRECT_STATS => {
                        debug!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            dst = %dst,
                            tx_bytes = ev.tx_bytes,
                            rx_bytes = ev.rx_bytes,
                            "direct fast-path traffic update"
                        );
                    }
                    EVENT_DIRECT_CLOSE => {
                        info!(
                            app = proc_info.display_name(),
                            pid = ev.pid,
                            dst = %dst,
                            tx_bytes = ev.tx_bytes,
                            rx_bytes = ev.rx_bytes,
                            action = "DIRECT (kernel)",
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
