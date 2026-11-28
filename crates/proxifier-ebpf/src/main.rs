#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB, BPF_SOCK_OPS_STATE_CB, BPF_SOCK_OPS_STATE_CB_FLAG,
        BPF_TCP_CLOSE,
    },
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_sock_ops_cb_flags_set,
        r#gen::bpf_get_socket_cookie,
    },
    macros::{cgroup_skb, cgroup_sock_addr, cgroup_sockopt, map, sock_ops},
    maps::{
        lpm_trie::{Key as LpmKey, LpmTrie},
        Array, HashMap, LruHashMap, RingBuf,
    },
    programs::{SkBuffContext, SockAddrContext, SockOpsContext, SockoptContext},
    EbpfContext,
};
use proxifier_common::{
    ConnMeta, DirectSocketStats, EndpointKeyV4, EndpointKeyV6, FastAction, GlobalConfig,
    KernelEvent, TupleKey, AF_INET, AF_INET6, EVENT_BLOCKED, EVENT_DIRECT_CLOSE,
    EVENT_DIRECT_OPEN, EVENT_DIRECT_STATS, IPPROTO_TCP, SO_PROXIFIER_META,
};

const SOL_IP: i32 = 0;

/// Global configuration at index 0.
#[map]
static GLOBAL_CONFIG: Array<GlobalConfig> = Array::with_max_entries(1, 0);

/// Exempted PIDs (always contains `proxifierd`'s own PID).
#[map]
static EXEMPT_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

/// Per-PID fast policy synced by userspace after resolving `/proc/<pid>/exe`.
#[map]
static PID_FAST_POLICY: HashMap<u32, u8> = HashMap::with_max_entries(16384, 0);

/// Fast-path IPv4 CIDR rules (`LpmTrie`) compiled from leading IP-only rules.
#[map]
static FAST_CIDR_V4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(4096, 0);

/// Fast-path IPv6 CIDR rules (`LpmTrie`) compiled from leading IP-only rules.
#[map]
static FAST_CIDR_V6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(4096, 0);

/// Configured IPv4 proxy endpoints exempted from interception (anti-loop).
#[map]
static PROXY_ENDPOINTS_V4: HashMap<EndpointKeyV4, u8> = HashMap::with_max_entries(256, 0);

/// Configured IPv6 proxy endpoints exempted from interception (anti-loop).
#[map]
static PROXY_ENDPOINTS_V6: HashMap<EndpointKeyV6, u8> = HashMap::with_max_entries(256, 0);

/// Socket cookie -> original destination & process metadata for redirected connections.
#[map]
static SOCK_COOKIE_META: LruHashMap<u64, ConnMeta> = LruHashMap::with_max_entries(65536, 0);

/// `(local_ip, local_port, family, proto)` -> `ConnMeta` populated at `sock_ops`
/// `ACTIVE_ESTABLISHED` and queried by `proxifierd` (via `getsockopt` or map lookup).
#[map]
static TUPLE_TO_META: LruHashMap<TupleKey, ConnMeta> = LruHashMap::with_max_entries(65536, 0);

/// Socket cookie -> byte counters for kernel-fast-path Direct sockets.
#[map]
static DIRECT_STATS: LruHashMap<u64, DirectSocketStats> = LruHashMap::with_max_entries(65536, 0);

/// High-throughput kernel-to-userspace telemetry ring buffer.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[inline(always)]
fn load_config() -> Option<&'static GlobalConfig> {
    GLOBAL_CONFIG.get(0)
}

#[inline(always)]
fn is_exempt_pid(pid: u32) -> bool {
    unsafe { EXEMPT_PIDS.get(&pid).is_some() }
}

#[inline(always)]
fn is_loopback_v4(ip_be: u32) -> bool {
    let first_octet = ip_be.to_ne_bytes()[0];
    first_octet == 127 || ip_be == 0
}

#[inline(always)]
fn is_loopback_v6(ip6: [u32; 4]) -> bool {
    // ::1 in network byte order is [0, 0, 0, 1u32.to_be()]
    let is_v6_loopback = ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == 1u32.to_be();
    let is_unspec = ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == 0;
    is_v6_loopback || is_unspec
}

#[inline(always)]
fn is_v4_mapped_v6(ip6: [u32; 4]) -> bool {
    ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0x0000_ffffu32.to_be()
}

#[inline(always)]
fn ip6_words_to_bytes(ip6: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let w0 = ip6[0].to_ne_bytes();
    let w1 = ip6[1].to_ne_bytes();
    let w2 = ip6[2].to_ne_bytes();
    let w3 = ip6[3].to_ne_bytes();
    out[0..4].copy_from_slice(&w0);
    out[4..8].copy_from_slice(&w1);
    out[8..12].copy_from_slice(&w2);
    out[12..16].copy_from_slice(&w3);
    out
}

#[inline(always)]
fn emit_event(event: KernelEvent) {
    if let Some(mut entry) = EVENTS.reserve::<KernelEvent>(0) {
        entry.write(event);
        entry.submit(0);
    }
}

#[inline(always)]
fn current_comm() -> [u8; 16] {
    bpf_get_current_comm().unwrap_or([0u8; 16])
}

#[cgroup_sock_addr(connect4)]
pub fn connect4(ctx: SockAddrContext) -> i32 {
    match try_connect4(ctx) {
        Ok(ret) => ret,
        Err(_) => 1, // Fail-open on internal helper errors
    }
}

fn try_connect4(ctx: SockAddrContext) -> Result<i32, i64> {
    let Some(cfg) = load_config() else {
        return Ok(1);
    };
    if cfg.enabled == 0 {
        return Ok(1);
    }

    let sa = unsafe { &mut *ctx.sock_addr };
    // Phase 1 focuses on TCP; UDP passthrough until Phase 2.
    if sa.protocol != IPPROTO_TCP as u32 {
        return Ok(1);
    }

    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_exempt_pid(pid) {
        return Ok(1);
    }

    // Check socket SO_MARK exemption (anti-loop for proxifierd outbound sockets).
    let sk = unsafe { sa.__bindgen_anon_1.sk };
    if !sk.is_null() {
        let mark = unsafe { (*sk).mark };
        if mark == cfg.exempt_mark {
            return Ok(1);
        }
    }

    let orig_ip_be = sa.user_ip4;
    let orig_port_be = sa.user_port as u16;
    let orig_port = u16::from_be(orig_port_be);

    if is_loopback_v4(orig_ip_be) {
        return Ok(1);
    }

    // Anti-loop for configured proxy server endpoints.
    let ep_key = EndpointKeyV4 {
        ip: orig_ip_be,
        port: orig_port,
        _pad: 0,
    };
    if unsafe { PROXY_ENDPOINTS_V4.get(&ep_key).is_some() } {
        return Ok(1);
    }

    let uid = bpf_get_current_uid_gid() as u32;
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    let comm = current_comm();

    let mut orig_ip = [0u8; 16];
    let ip_bytes = orig_ip_be.to_ne_bytes();
    orig_ip[0..4].copy_from_slice(&ip_bytes);

    // Evaluate kernel fast-path policy: CIDR LPM -> PID policy -> Global default.
    let mut action = FastAction::from_u8(cfg.default_fast_action);
    let lpm_key = LpmKey::new(32, ip_bytes);
    if let Some(a) = FAST_CIDR_V4.get(&lpm_key) {
        action = FastAction::from_u8(*a);
    } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
        action = FastAction::from_u8(*a);
    }

    match action {
        FastAction::BypassSilent => Ok(1),
        FastAction::Block => {
            emit_event(KernelEvent {
                kind: EVENT_BLOCKED,
                family: AF_INET,
                proto: IPPROTO_TCP,
                _pad0: 0,
                pid,
                uid,
                dst_port: orig_port,
                _pad1: 0,
                sock_cookie: cookie,
                cgroup_id,
                dst_ip: orig_ip,
                tx_bytes: 0,
                rx_bytes: 0,
                timestamp_ns: unsafe { bpf_ktime_get_ns() },
                comm,
            });
            Ok(0) // EPERM
        }
        FastAction::DirectWithStats => {
            if cfg.track_direct_stats != 0 && cookie != 0 {
                let now = unsafe { bpf_ktime_get_ns() };
                let stats = DirectSocketStats {
                    sock_cookie: cookie,
                    cgroup_id,
                    pid,
                    uid,
                    dst_ip: orig_ip,
                    dst_port: orig_port,
                    family: AF_INET,
                    proto: IPPROTO_TCP,
                    _pad0: 0,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    last_report_ns: now,
                    comm,
                };
                let _ = DIRECT_STATS.insert(&cookie, &stats, 0);
                emit_event(KernelEvent {
                    kind: EVENT_DIRECT_OPEN,
                    family: AF_INET,
                    proto: IPPROTO_TCP,
                    _pad0: 0,
                    pid,
                    uid,
                    dst_port: orig_port,
                    _pad1: 0,
                    sock_cookie: cookie,
                    cgroup_id,
                    dst_ip: orig_ip,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    timestamp_ns: now,
                    comm,
                });
            }
            Ok(1)
        }
        FastAction::InspectInUserspace | FastAction::RedirectProxy => {
            if cfg.proxy_port_v4 == 0 || cookie == 0 {
                return Ok(1);
            }
            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip,
                orig_port,
                family: AF_INET,
                proto: IPPROTO_TCP,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);

            // Rewrite destination to 127.0.0.1:<proxy_port_v4>.
            sa.user_ip4 = u32::from_ne_bytes([127, 0, 0, 1]);
            sa.user_port = cfg.proxy_port_v4.to_be() as u32;
            Ok(1)
        }
    }
}

#[cgroup_sock_addr(connect6)]
pub fn connect6(ctx: SockAddrContext) -> i32 {
    match try_connect6(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

fn try_connect6(ctx: SockAddrContext) -> Result<i32, i64> {
    let Some(cfg) = load_config() else {
        return Ok(1);
    };
    if cfg.enabled == 0 {
        return Ok(1);
    }

    let sa = unsafe { &mut *ctx.sock_addr };
    if sa.protocol != IPPROTO_TCP as u32 {
        return Ok(1);
    }

    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_exempt_pid(pid) {
        return Ok(1);
    }

    let sk = unsafe { sa.__bindgen_anon_1.sk };
    if !sk.is_null() {
        let mark = unsafe { (*sk).mark };
        if mark == cfg.exempt_mark {
            return Ok(1);
        }
    }

    let ip6 = sa.user_ip6;
    let orig_port_be = sa.user_port as u16;
    let orig_port = u16::from_be(orig_port_be);

    if is_loopback_v6(ip6) {
        return Ok(1);
    }

    // Handle IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) as IPv4 for rules/loopback checks.
    let v4_mapped = is_v4_mapped_v6(ip6);
    if v4_mapped && is_loopback_v4(ip6[3]) {
        return Ok(1);
    }

    let orig_ip_bytes = ip6_words_to_bytes(ip6);

    if v4_mapped {
        let ep_key = EndpointKeyV4 {
            ip: ip6[3],
            port: orig_port,
            _pad: 0,
        };
        if unsafe { PROXY_ENDPOINTS_V4.get(&ep_key).is_some() } {
            return Ok(1);
        }
    } else {
        let ep_key = EndpointKeyV6 {
            ip: orig_ip_bytes,
            port: orig_port,
            _pad: 0,
        };
        if unsafe { PROXY_ENDPOINTS_V6.get(&ep_key).is_some() } {
            return Ok(1);
        }
    }

    let uid = bpf_get_current_uid_gid() as u32;
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    let comm = current_comm();

    let mut action = FastAction::from_u8(cfg.default_fast_action);
    if v4_mapped {
        let lpm_key = LpmKey::new(32, ip6[3].to_ne_bytes());
        if let Some(a) = FAST_CIDR_V4.get(&lpm_key) {
            action = FastAction::from_u8(*a);
        } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
            action = FastAction::from_u8(*a);
        }
    } else {
        let lpm_key = LpmKey::new(128, orig_ip_bytes);
        if let Some(a) = FAST_CIDR_V6.get(&lpm_key) {
            action = FastAction::from_u8(*a);
        } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
            action = FastAction::from_u8(*a);
        }
    }

    match action {
        FastAction::BypassSilent => Ok(1),
        FastAction::Block => {
            emit_event(KernelEvent {
                kind: EVENT_BLOCKED,
                family: AF_INET6,
                proto: IPPROTO_TCP,
                _pad0: 0,
                pid,
                uid,
                dst_port: orig_port,
                _pad1: 0,
                sock_cookie: cookie,
                cgroup_id,
                dst_ip: orig_ip_bytes,
                tx_bytes: 0,
                rx_bytes: 0,
                timestamp_ns: unsafe { bpf_ktime_get_ns() },
                comm,
            });
            Ok(0)
        }
        FastAction::DirectWithStats => {
            if cfg.track_direct_stats != 0 && cookie != 0 {
                let now = unsafe { bpf_ktime_get_ns() };
                let stats = DirectSocketStats {
                    sock_cookie: cookie,
                    cgroup_id,
                    pid,
                    uid,
                    dst_ip: orig_ip_bytes,
                    dst_port: orig_port,
                    family: AF_INET6,
                    proto: IPPROTO_TCP,
                    _pad0: 0,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    last_report_ns: now,
                    comm,
                };
                let _ = DIRECT_STATS.insert(&cookie, &stats, 0);
                emit_event(KernelEvent {
                    kind: EVENT_DIRECT_OPEN,
                    family: AF_INET6,
                    proto: IPPROTO_TCP,
                    _pad0: 0,
                    pid,
                    uid,
                    dst_port: orig_port,
                    _pad1: 0,
                    sock_cookie: cookie,
                    cgroup_id,
                    dst_ip: orig_ip_bytes,
                    tx_bytes: 0,
                    rx_bytes: 0,
                    timestamp_ns: now,
                    comm,
                });
            }
            Ok(1)
        }
        FastAction::InspectInUserspace | FastAction::RedirectProxy => {
            if cfg.proxy_port_v6 == 0 || cookie == 0 {
                return Ok(1);
            }
            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip: orig_ip_bytes,
                orig_port,
                family: AF_INET6,
                proto: IPPROTO_TCP,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);

            // Rewrite destination to [::1]:<proxy_port_v6>.
            sa.user_ip6 = [0, 0, 0, 1u32.to_be()];
            sa.user_port = cfg.proxy_port_v6.to_be() as u32;
            Ok(1)
        }
    }
}

#[sock_ops]
pub fn sock_ops_handler(ctx: SockOpsContext) -> u32 {
    let _ = try_sock_ops(ctx);
    1
}

fn try_sock_ops(ctx: SockOpsContext) -> Result<(), i64> {
    let op = ctx.op();
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return Ok(());
    }

    if op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB {
        // 1. If redirected to proxifierd, publish (local_ip, local_port) -> ConnMeta.
        if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
            let family = ctx.family() as u8;
            let mut local_ip = [0u8; 16];
            if family == AF_INET {
                local_ip[0..4].copy_from_slice(&ctx.local_ip4().to_ne_bytes());
            } else if family == AF_INET6 {
                local_ip = ip6_words_to_bytes(ctx.local_ip6());
            }
            let key = TupleKey {
                local_ip,
                local_port: ctx.local_port() as u16,
                family,
                proto: IPPROTO_TCP,
            };
            let meta_copy = *meta;
            let _ = TUPLE_TO_META.insert(&key, &meta_copy, 0);
            let _ = SOCK_COOKIE_META.remove(&cookie);
        }

        // 2. If tracked Direct connection, enable state transition callbacks so we detect close.
        if unsafe { DIRECT_STATS.get(&cookie).is_some() } {
            let flags = ctx.cb_flags() | BPF_SOCK_OPS_STATE_CB_FLAG;
            unsafe {
                bpf_sock_ops_cb_flags_set(ctx.ops, flags as i32);
            }
        }
    } else if op == BPF_SOCK_OPS_STATE_CB {
        let new_state = ctx.arg(1);
        if new_state == BPF_TCP_CLOSE {
            if let Some(stats) = unsafe { DIRECT_STATS.get(&cookie) } {
                let s = *stats;
                emit_event(KernelEvent {
                    kind: EVENT_DIRECT_CLOSE,
                    family: s.family,
                    proto: s.proto,
                    _pad0: 0,
                    pid: s.pid,
                    uid: s.uid,
                    dst_port: s.dst_port,
                    _pad1: 0,
                    sock_cookie: s.sock_cookie,
                    cgroup_id: s.cgroup_id,
                    dst_ip: s.dst_ip,
                    tx_bytes: s.tx_bytes,
                    rx_bytes: s.rx_bytes,
                    timestamp_ns: unsafe { bpf_ktime_get_ns() },
                    comm: s.comm,
                });
                let _ = DIRECT_STATS.remove(&cookie);
            }
        }
    }

    Ok(())
}

#[cgroup_sockopt(getsockopt)]
pub fn getsockopt_handler(ctx: SockoptContext) -> i32 {
    match try_getsockopt(ctx) {
        Ok(ret) => ret,
        Err(_) => 1,
    }
}

fn try_getsockopt(ctx: SockoptContext) -> Result<i32, i64> {
    let opt = unsafe { &mut *ctx.sockopt };
    if opt.level != SOL_IP || opt.optname != SO_PROXIFIER_META {
        return Ok(1);
    }

    let sk = unsafe { opt.__bindgen_anon_1.sk };
    if sk.is_null() {
        return Ok(1);
    }

    let family = unsafe { (*sk).family } as u8;
    // On the server's accepted socket, the client's ephemeral (local_ip, local_port)
    // is observed as `dst_ip4`/`dst_ip6` and `dst_port`.
    let mut client_ip = [0u8; 16];
    let client_port = u16::from_be(unsafe { (*sk).dst_port } as u16);
    if family == AF_INET {
        let ip4 = unsafe { (*sk).dst_ip4 };
        client_ip[0..4].copy_from_slice(&ip4.to_ne_bytes());
    } else if family == AF_INET6 {
        let ip6 = unsafe { (*sk).dst_ip6 };
        client_ip = ip6_words_to_bytes(ip6);
    } else {
        return Ok(1);
    }

    let key = TupleKey {
        local_ip: client_ip,
        local_port: client_port,
        family,
        proto: IPPROTO_TCP,
    };

    if let Some(meta) = unsafe { TUPLE_TO_META.get(&key) } {
        let needed = core::mem::size_of::<ConnMeta>();
        let optval = unsafe { opt.__bindgen_anon_2.optval } as *mut u8;
        let optval_end = unsafe { opt.__bindgen_anon_3.optval_end } as *mut u8;
        if !optval.is_null() && (optval as usize + needed) <= (optval_end as usize) {
            unsafe {
                core::ptr::write_unaligned(optval as *mut ConnMeta, *meta);
            }
            opt.optlen = needed as i32;
            opt.retval = 0;
        }
    }

    Ok(1)
}

#[cgroup_skb(egress)]
pub fn cgroup_skb_egress(ctx: SkBuffContext) -> i32 {
    record_direct_bytes(ctx, true);
    1
}

#[cgroup_skb(ingress)]
pub fn cgroup_skb_ingress(ctx: SkBuffContext) -> i32 {
    record_direct_bytes(ctx, false);
    1
}

#[inline(always)]
fn record_direct_bytes(ctx: SkBuffContext, is_egress: bool) {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return;
    }
    let Some(stats_ptr) = DIRECT_STATS.get_ptr_mut(&cookie) else {
        return;
    };

    let bytes = ctx.len() as u64;
    let now = unsafe { bpf_ktime_get_ns() };
    let interval = load_config()
        .map(|c| c.stats_report_interval_ns)
        .unwrap_or(1_000_000_000);

    unsafe {
        if is_egress {
            (*stats_ptr).tx_bytes = (*stats_ptr).tx_bytes.saturating_add(bytes);
        } else {
            (*stats_ptr).rx_bytes = (*stats_ptr).rx_bytes.saturating_add(bytes);
        }

        if now.saturating_sub((*stats_ptr).last_report_ns) >= interval {
            (*stats_ptr).last_report_ns = now;
            let s = *stats_ptr;
            emit_event(KernelEvent {
                kind: EVENT_DIRECT_STATS,
                family: s.family,
                proto: s.proto,
                _pad0: 0,
                pid: s.pid,
                uid: s.uid,
                dst_port: s.dst_port,
                _pad1: 0,
                sock_cookie: s.sock_cookie,
                cgroup_id: s.cgroup_id,
                dst_ip: s.dst_ip,
                tx_bytes: s.tx_bytes,
                rx_bytes: s.rx_bytes,
                timestamp_ns: now,
                comm: s.comm,
            });
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
