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
        r#gen::{bpf_get_netns_cookie, bpf_get_socket_cookie},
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
    EVENT_DIRECT_OPEN, EVENT_DIRECT_STATS, IPPROTO_TCP, IPPROTO_UDP, SO_PROXIFIER_META,
};

const SOL_IP: i32 = 0;
const DNS_PORT: u16 = 53;

/// Global configuration at index 0.
#[map]
static GLOBAL_CONFIG: Array<GlobalConfig> = Array::with_max_entries(1, 0);

/// Exempted PIDs (always contains `proxifierd`'s own PID).
#[map]
static EXEMPT_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

/// Per-PID fast policy synced by userspace after resolving `/proc/<pid>/exe`.
#[map]
static PID_FAST_POLICY: HashMap<u32, u8> = HashMap::with_max_entries(16384, 0);

/// Lowercase NUL-padded process `comm` (`<= 15` bytes) -> fast policy synced from
/// unshadowed app-only `Direct`/`Block` rules so even the first socket stays in kernel.
#[map]
static COMM_FAST_POLICY: HashMap<[u8; 16], u8> = HashMap::with_max_entries(1024, 0);

/// Fast-path IPv4 CIDR rules (`LpmTrie`) compiled from leading IP-only rules.
#[map]
static FAST_CIDR_V4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(4096, 0);

/// Fast-path IPv6 CIDR rules (`LpmTrie`) compiled from leading IP-only rules.
#[map]
static FAST_CIDR_V6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(4096, 0);

/// Dynamic IPv4 addresses resolved by built-in DNS for domains matching non-Direct rules.
/// Populated before DNS reply is sent so smart default-Direct mode intercepts only matching IPs.
#[map]
static INTERCEPT_IPS_V4: LruHashMap<u32, u8> = LruHashMap::with_max_entries(16384, 0);

/// Dynamic IPv6 addresses resolved by built-in DNS for domains matching non-Direct rules.
#[map]
static INTERCEPT_IPS_V6: LruHashMap<[u8; 16], u8> = LruHashMap::with_max_entries(16384, 0);

/// Configured IPv4 proxy endpoints exempted from interception (anti-loop).
#[map]
static PROXY_ENDPOINTS_V4: HashMap<EndpointKeyV4, u8> = HashMap::with_max_entries(256, 0);

/// Configured IPv6 proxy endpoints exempted from interception (anti-loop).
#[map]
static PROXY_ENDPOINTS_V6: HashMap<EndpointKeyV6, u8> = HashMap::with_max_entries(256, 0);

/// Socket cookie -> original destination & process metadata for redirected TCP & UDP sockets.
#[map]
static SOCK_COOKIE_META: LruHashMap<u64, ConnMeta> = LruHashMap::with_max_entries(65536, 0);

/// `(local_ip, local_port, family, proto)` -> `ConnMeta` populated at `sock_ops`
/// `ACTIVE_ESTABLISHED` (TCP) or `sendmsg`/`connect` (UDP) and queried by `proxifierd`.
#[map]
static TUPLE_TO_META: LruHashMap<TupleKey, ConnMeta> = LruHashMap::with_max_entries(65536, 0);

/// Socket cookie -> byte counters for kernel-fast-path Direct sockets.
#[map]
static DIRECT_STATS: LruHashMap<u64, DirectSocketStats> = LruHashMap::with_max_entries(65536, 0);

/// Socket cookies explicitly disconnected by the user (`KillConnection`).
/// `cgroup_skb_egress` and `cgroup_skb_ingress` drop all packets for these sockets.
#[map]
static KILLED_COOKIES: LruHashMap<u64, u8> = LruHashMap::with_max_entries(4096, 0);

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

/// Returns true for IPv4 broadcast (`255.255.255.255`), multicast (`224.0.0.0/4`),
/// and link-local (`169.254.0.0/16`) destinations that must always stay native on the LAN
/// (e.g. RustDesk LAN discovery, mDNS, SSDP, P2P probes).
#[inline(always)]
fn is_lan_special_v4(ip_be: u32) -> bool {
    if ip_be == u32::MAX {
        return true;
    }
    let b = ip_be.to_ne_bytes();
    (b[0] & 0xf0) == 0xe0 || (b[0] == 169 && b[1] == 254)
}

#[inline(always)]
fn is_systemd_resolved_stub(ip_be: u32) -> bool {
    ip_be == u32::from_ne_bytes([127, 0, 0, 53])
}

#[inline(always)]
fn is_loopback_v6(ip6: [u32; 4]) -> bool {
    let is_v6_loopback = ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == 1u32.to_be();
    let is_unspec = ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == 0;
    is_v6_loopback || is_unspec
}

/// Returns true for IPv6 multicast (`ff00::/8`) and link-local (`fe80::/10`) destinations.
#[inline(always)]
fn is_lan_special_v6(ip6_bytes: &[u8; 16]) -> bool {
    ip6_bytes[0] == 0xff || (ip6_bytes[0] == 0xfe && (ip6_bytes[1] & 0xc0) == 0x80)
}

#[inline(always)]
fn is_v4_mapped_v6(ip6: [u32; 4]) -> bool {
    ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0x0000_ffffu32.to_be()
}

#[inline(always)]
unsafe fn read_ip6_volatile(ptr: *const u32) -> [u32; 4] {
    unsafe {
        [
            core::ptr::read_volatile(ptr),
            core::ptr::read_volatile(ptr.add(1)),
            core::ptr::read_volatile(ptr.add(2)),
            core::ptr::read_volatile(ptr.add(3)),
        ]
    }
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
fn bytes_to_ip6_words(b: [u8; 16]) -> [u32; 4] {
    [
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_ne_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_ne_bytes([b[12], b[13], b[14], b[15]]),
    ]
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

#[inline(always)]
fn lowercase_comm(comm: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        let b = comm[i];
        if b == 0 {
            break;
        }
        out[i] = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
        i += 1;
    }
    out
}

/// Shared IPv4 socket address redirection logic for `connect4` (TCP & connected UDP)
/// and `sendmsg4` (unconnected UDP).
#[inline(always)]
fn handle_sock_addr_v4(ctx: SockAddrContext, is_sendmsg: bool) -> Result<i32, i64> {
    let Some(cfg) = load_config() else {
        return Ok(1);
    };
    if cfg.enabled == 0 && cfg.leak_prevention == 0 {
        return Ok(1);
    }

    // Foreign network namespaces (e.g. Docker/Podman bridge containers):
    // redirect to the host bridge IPv4 (`cfg.bridge_ip_v4`) if configured,
    // or bypass cleanly when `bridge_ip_v4 == 0` so we never redirect into
    // the container's own isolated loopback.
    let mut is_foreign_netns = false;
    if cfg.daemon_netns_cookie != 0 {
        let netns_cookie = unsafe { bpf_get_netns_cookie(ctx.as_ptr() as *mut _) };
        if netns_cookie != 0 && netns_cookie != cfg.daemon_netns_cookie {
            if cfg.bridge_ip_v4 == 0 {
                return Ok(1);
            }
            is_foreign_netns = true;
        }
    }

    let sa = unsafe { &mut *ctx.sock_addr };
    let proto = sa.protocol as u8;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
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

    let orig_ip_be = sa.user_ip4;
    let orig_port = u16::from_be(sa.user_port as u16);

    if is_foreign_netns && orig_ip_be == cfg.bridge_ip_v4 {
        return Ok(1);
    }

    let redirect_ip_be = if is_foreign_netns {
        cfg.bridge_ip_v4
    } else {
        u32::from_ne_bytes([127, 0, 0, 1])
    };

    // DNS interception: catch outbound :53 AND systemd-resolved stub 127.0.0.53:53
    // before the generic loopback bypass so we preserve application PID attribution!
    // Processes explicitly offloaded to kernel Direct (`PID_FAST_POLICY` / `COMM_FAST_POLICY`)
    // bypass DNS interception so they always receive real IPs and never Fake-IPs.
    let is_dns_target = orig_port == DNS_PORT && cfg.intercept_dns != 0 && cfg.dns_port_v4 != 0;
    if is_dns_target && (!is_loopback_v4(orig_ip_be) || is_systemd_resolved_stub(orig_ip_be)) {
        let comm = current_comm();
        let explicit_direct = if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
            matches!(
                FastAction::from_u8(*a),
                FastAction::DirectWithStats | FastAction::BypassSilent
            )
        } else {
            let comm_key = lowercase_comm(comm);
            unsafe { COMM_FAST_POLICY.get(&comm_key) }.is_some_and(|a| {
                matches!(
                    FastAction::from_u8(*a),
                    FastAction::DirectWithStats | FastAction::BypassSilent
                )
            })
        };
        if explicit_direct {
            return Ok(1);
        }

        let uid = bpf_get_current_uid_gid() as u32;
        let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
        let mut orig_ip = [0u8; 16];
        orig_ip[0..4].copy_from_slice(&orig_ip_be.to_ne_bytes());

        if cookie != 0 {
            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip,
                orig_port,
                family: AF_INET,
                proto,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);
            if proto == IPPROTO_UDP && !sk.is_null() {
                let src_port = unsafe { (*sk).src_port } as u16;
                if src_port != 0 {
                    let mut local_ip = [0u8; 16];
                    if is_foreign_netns {
                        let src_ip4 = unsafe { (*sk).src_ip4 };
                        local_ip[0..4].copy_from_slice(&src_ip4.to_ne_bytes());
                    } else {
                        local_ip[0..4].copy_from_slice(&[127, 0, 0, 1]);
                    }
                    let key = TupleKey {
                        local_ip,
                        local_port: src_port,
                        family: AF_INET,
                        proto: IPPROTO_UDP,
                    };
                    let _ = TUPLE_TO_META.insert(&key, &meta, 0);
                }
            }
        }

        sa.user_ip4 = redirect_ip_be;
        sa.user_port = cfg.dns_port_v4.to_be() as u32;
        return Ok(1);
    }

    if is_loopback_v4(orig_ip_be) || is_lan_special_v4(orig_ip_be) {
        return Ok(1);
    }

    // If UDP interception is disabled, let non-DNS UDP pass through untouched.
    if proto == IPPROTO_UDP && cfg.intercept_udp == 0 {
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

    let mut action = if cfg.enabled == 0 && cfg.leak_prevention != 0 {
        FastAction::Block
    } else {
        FastAction::from_u8(cfg.default_fast_action)
    };
    if cfg.enabled != 0 {
        let lpm_key = LpmKey::new(32, ip_bytes);
        if let Some(a) = FAST_CIDR_V4.get(&lpm_key) {
            action = FastAction::from_u8(*a);
        } else if unsafe { INTERCEPT_IPS_V4.get(&orig_ip_be).is_some() } {
            action = FastAction::InspectInUserspace;
        } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
            action = FastAction::from_u8(*a);
        } else {
            let comm_key = lowercase_comm(comm);
            if let Some(a) = unsafe { COMM_FAST_POLICY.get(&comm_key) } {
                action = FastAction::from_u8(*a);
            } else if is_foreign_netns && cfg.force_inspect_containers != 0 {
                action = FastAction::InspectInUserspace;
            }
        }
    }

    match action {
        FastAction::BypassSilent => Ok(1),
        FastAction::Block => {
            emit_event(KernelEvent {
                kind: EVENT_BLOCKED,
                family: AF_INET,
                proto,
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
            Ok(0)
        }
        FastAction::DirectWithStats => {
            if cfg.track_direct_stats != 0 && cookie != 0 {
                let should_track = if proto == IPPROTO_TCP {
                    !is_sendmsg
                } else {
                    unsafe { DIRECT_STATS.get(&cookie).is_none() }
                };
                if should_track {
                    let now = unsafe { bpf_ktime_get_ns() };
                    let stats = DirectSocketStats {
                        sock_cookie: cookie,
                        cgroup_id,
                        pid,
                        uid,
                        dst_ip: orig_ip,
                        dst_port: orig_port,
                        family: AF_INET,
                        proto,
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
                        proto,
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
            }
            Ok(1)
        }
        FastAction::InspectInUserspace | FastAction::RedirectProxy | FastAction::RedirectDns => {
            let redirect_port = if proto == IPPROTO_UDP {
                cfg.udp_proxy_port_v4
            } else {
                cfg.proxy_port_v4
            };
            if redirect_port == 0 || cookie == 0 {
                return Ok(if cfg.leak_prevention != 0 { 0 } else { 1 });
            }

            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip,
                orig_port,
                family: AF_INET,
                proto,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);

            if proto == IPPROTO_UDP && !sk.is_null() {
                let src_port = unsafe { (*sk).src_port } as u16;
                if src_port != 0 {
                    let mut local_ip = [0u8; 16];
                    if is_foreign_netns {
                        let src_ip4 = unsafe { (*sk).src_ip4 };
                        local_ip[0..4].copy_from_slice(&src_ip4.to_ne_bytes());
                    } else {
                        local_ip[0..4].copy_from_slice(&[127, 0, 0, 1]);
                    }
                    let key = TupleKey {
                        local_ip,
                        local_port: src_port,
                        family: AF_INET,
                        proto: IPPROTO_UDP,
                    };
                    let _ = TUPLE_TO_META.insert(&key, &meta, 0);
                }
            }

            sa.user_ip4 = redirect_ip_be;
            sa.user_port = redirect_port.to_be() as u32;
            Ok(1)
        }
    }
}

/// Shared IPv6 socket address redirection logic for `connect6` and `sendmsg6`.
#[inline(always)]
fn handle_sock_addr_v6(ctx: SockAddrContext, is_sendmsg: bool) -> Result<i32, i64> {
    let Some(cfg) = load_config() else {
        return Ok(1);
    };
    if cfg.enabled == 0 && cfg.leak_prevention == 0 {
        return Ok(1);
    }

    // Bypass sockets in foreign network namespaces (e.g. Docker/Podman containers),
    // because redirecting them to 127.0.0.1 would target the container's own loopback
    // where `proxifierd` is not listening.
    if cfg.daemon_netns_cookie != 0 {
        let netns_cookie = unsafe { bpf_get_netns_cookie(ctx.as_ptr() as *mut _) };
        if netns_cookie != 0 && netns_cookie != cfg.daemon_netns_cookie {
            return Ok(1);
        }
    }

    let sa = unsafe { &mut *ctx.sock_addr };
    let proto = sa.protocol as u8;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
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

    let ip6 = unsafe { read_ip6_volatile(sa.user_ip6.as_ptr()) };
    let orig_port = u16::from_be(sa.user_port as u16);

    if is_loopback_v6(ip6) {
        return Ok(1);
    }

    let v4_mapped = is_v4_mapped_v6(ip6);
    let orig_ip_bytes = ip6_words_to_bytes(ip6);

    // DNS interception over IPv6 (including ::ffff:127.0.0.53:53).
    // Processes explicitly offloaded to kernel Direct (`PID_FAST_POLICY` / `COMM_FAST_POLICY`)
    // bypass DNS interception so they always receive real IPs and never Fake-IPs.
    let is_dns_target = orig_port == DNS_PORT && cfg.intercept_dns != 0 && cfg.dns_port_v6 != 0;
    if is_dns_target && (!v4_mapped || !is_loopback_v4(ip6[3]) || is_systemd_resolved_stub(ip6[3]))
    {
        let comm = current_comm();
        let explicit_direct = if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
            matches!(
                FastAction::from_u8(*a),
                FastAction::DirectWithStats | FastAction::BypassSilent
            )
        } else {
            let comm_key = lowercase_comm(comm);
            unsafe { COMM_FAST_POLICY.get(&comm_key) }.is_some_and(|a| {
                matches!(
                    FastAction::from_u8(*a),
                    FastAction::DirectWithStats | FastAction::BypassSilent
                )
            })
        };
        if explicit_direct {
            return Ok(1);
        }

        let uid = bpf_get_current_uid_gid() as u32;
        let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };

        if cookie != 0 {
            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip: orig_ip_bytes,
                orig_port,
                family: AF_INET6,
                proto,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);
            if proto == IPPROTO_UDP && !sk.is_null() {
                let src_port = unsafe { (*sk).src_port } as u16;
                if src_port != 0 {
                    let mut local_ip = [0u8; 16];
                    local_ip[15] = 1; // ::1
                    let key = TupleKey {
                        local_ip,
                        local_port: src_port,
                        family: AF_INET6,
                        proto: IPPROTO_UDP,
                    };
                    let _ = TUPLE_TO_META.insert(&key, &meta, 0);
                }
            }
        }

        sa.user_ip6 = [0, 0, 0, 1u32.to_be()];
        sa.user_port = cfg.dns_port_v6.to_be() as u32;
        return Ok(1);
    }

    if v4_mapped {
        if is_loopback_v4(ip6[3]) || is_lan_special_v4(ip6[3]) {
            return Ok(1);
        }
    } else if is_lan_special_v6(&orig_ip_bytes) {
        return Ok(1);
    }

    if proto == IPPROTO_UDP && cfg.intercept_udp == 0 {
        return Ok(1);
    }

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

    let mut action = if cfg.enabled == 0 && cfg.leak_prevention != 0 {
        FastAction::Block
    } else {
        FastAction::from_u8(cfg.default_fast_action)
    };
    if cfg.enabled != 0 {
        if v4_mapped {
            let lpm_key = LpmKey::new(32, ip6[3].to_ne_bytes());
            if let Some(a) = FAST_CIDR_V4.get(&lpm_key) {
                action = FastAction::from_u8(*a);
            } else if unsafe { INTERCEPT_IPS_V4.get(&ip6[3]).is_some() } {
                action = FastAction::InspectInUserspace;
            } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
                action = FastAction::from_u8(*a);
            } else {
                let comm_key = lowercase_comm(comm);
                if let Some(a) = unsafe { COMM_FAST_POLICY.get(&comm_key) } {
                    action = FastAction::from_u8(*a);
                }
            }
        } else {
            let lpm_key = LpmKey::new(128, orig_ip_bytes);
            if let Some(a) = FAST_CIDR_V6.get(&lpm_key) {
                action = FastAction::from_u8(*a);
            } else if unsafe { INTERCEPT_IPS_V6.get(&orig_ip_bytes).is_some() } {
                action = FastAction::InspectInUserspace;
            } else if let Some(a) = unsafe { PID_FAST_POLICY.get(&pid) } {
                action = FastAction::from_u8(*a);
            } else {
                let comm_key = lowercase_comm(comm);
                if let Some(a) = unsafe { COMM_FAST_POLICY.get(&comm_key) } {
                    action = FastAction::from_u8(*a);
                }
            }
        }
    }

    match action {
        FastAction::BypassSilent => Ok(1),
        FastAction::Block => {
            emit_event(KernelEvent {
                kind: EVENT_BLOCKED,
                family: AF_INET6,
                proto,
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
                let should_track = if proto == IPPROTO_TCP {
                    !is_sendmsg
                } else {
                    unsafe { DIRECT_STATS.get(&cookie).is_none() }
                };
                if should_track {
                    let now = unsafe { bpf_ktime_get_ns() };
                    let stats = DirectSocketStats {
                        sock_cookie: cookie,
                        cgroup_id,
                        pid,
                        uid,
                        dst_ip: orig_ip_bytes,
                        dst_port: orig_port,
                        family: AF_INET6,
                        proto,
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
                        proto,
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
            }
            Ok(1)
        }
        FastAction::InspectInUserspace | FastAction::RedirectProxy | FastAction::RedirectDns => {
            let redirect_port = if proto == IPPROTO_UDP {
                cfg.udp_proxy_port_v6
            } else {
                cfg.proxy_port_v6
            };
            if redirect_port == 0 || cookie == 0 {
                return Ok(if cfg.leak_prevention != 0 { 0 } else { 1 });
            }

            let meta = ConnMeta {
                sock_cookie: cookie,
                cgroup_id,
                pid,
                uid,
                orig_ip: orig_ip_bytes,
                orig_port,
                family: AF_INET6,
                proto,
                comm,
                _pad: 0,
            };
            let _ = SOCK_COOKIE_META.insert(&cookie, &meta, 0);

            if proto == IPPROTO_UDP && !sk.is_null() {
                let src_port = unsafe { (*sk).src_port } as u16;
                if src_port != 0 {
                    let mut local_ip = [0u8; 16];
                    local_ip[15] = 1; // ::1
                    let key = TupleKey {
                        local_ip,
                        local_port: src_port,
                        family: AF_INET6,
                        proto: IPPROTO_UDP,
                    };
                    let _ = TUPLE_TO_META.insert(&key, &meta, 0);
                }
            }

            sa.user_ip6 = [0, 0, 0, 1u32.to_be()];
            sa.user_port = redirect_port.to_be() as u32;
            Ok(1)
        }
    }
}

#[cgroup_sock_addr(connect4)]
pub fn connect4(ctx: SockAddrContext) -> i32 {
    handle_sock_addr_v4(ctx, false).unwrap_or(1)
}

#[cgroup_sock_addr(connect6)]
pub fn connect6(ctx: SockAddrContext) -> i32 {
    handle_sock_addr_v6(ctx, false).unwrap_or(1)
}

#[cgroup_sock_addr(sendmsg4)]
pub fn sendmsg4(ctx: SockAddrContext) -> i32 {
    handle_sock_addr_v4(ctx, true).unwrap_or(1)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn sendmsg6(ctx: SockAddrContext) -> i32 {
    handle_sock_addr_v6(ctx, true).unwrap_or(1)
}

/// Restores the original remote source IP:port on UDP replies coming back from
/// `proxifierd`'s local UDP/DNS listeners so client applications see the exact
/// remote server address they sent datagrams to.
#[cgroup_sock_addr(recvmsg4)]
pub fn recvmsg4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return 1;
    }
    if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
        if meta.family == AF_INET && meta.proto == IPPROTO_UDP {
            let sa = unsafe { &mut *ctx.sock_addr };
            sa.user_ip4 = u32::from_ne_bytes([
                meta.orig_ip[0],
                meta.orig_ip[1],
                meta.orig_ip[2],
                meta.orig_ip[3],
            ]);
            sa.user_port = meta.orig_port.to_be() as u32;
        }
    }
    1
}

#[cgroup_sock_addr(recvmsg6)]
pub fn recvmsg6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return 1;
    }
    if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
        if meta.family == AF_INET6 && meta.proto == IPPROTO_UDP {
            let sa = unsafe { &mut *ctx.sock_addr };
            sa.user_ip6 = bytes_to_ip6_words(meta.orig_ip);
            sa.user_port = meta.orig_port.to_be() as u32;
        }
    }
    1
}

/// Ensures `getpeername()` on redirected sockets returns the true original destination.
#[cgroup_sock_addr(getpeername4)]
pub fn getpeername4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return 1;
    }
    if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
        if meta.family == AF_INET {
            let sa = unsafe { &mut *ctx.sock_addr };
            sa.user_ip4 = u32::from_ne_bytes([
                meta.orig_ip[0],
                meta.orig_ip[1],
                meta.orig_ip[2],
                meta.orig_ip[3],
            ]);
            sa.user_port = meta.orig_port.to_be() as u32;
        }
    }
    1
}

#[cgroup_sock_addr(getpeername6)]
pub fn getpeername6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    if cookie == 0 {
        return 1;
    }
    if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
        if meta.family == AF_INET6 {
            let sa = unsafe { &mut *ctx.sock_addr };
            sa.user_ip6 = bytes_to_ip6_words(meta.orig_ip);
            sa.user_port = meta.orig_port.to_be() as u32;
        }
    }
    1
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
        // Keep `SOCK_COOKIE_META` populated so `getpeername()` continues returning the
        // original remote address throughout the socket's lifetime (LRU evicts old entries).
        if let Some(meta) = unsafe { SOCK_COOKIE_META.get(&cookie) } {
            let family = ctx.family() as u8;
            let mut local_ip = [0u8; 16];
            if family == AF_INET {
                local_ip[0..4].copy_from_slice(&ctx.local_ip4().to_ne_bytes());
            } else if family == AF_INET6 {
                let ip6 = unsafe { read_ip6_volatile((*ctx.ops).local_ip6.as_ptr()) };
                local_ip = ip6_words_to_bytes(ip6);
            }
            let key = TupleKey {
                local_ip,
                local_port: ctx.local_port() as u16,
                family,
                proto: IPPROTO_TCP,
            };
            let meta_copy = *meta;
            let _ = TUPLE_TO_META.insert(&key, &meta_copy, 0);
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
            let _ = SOCK_COOKIE_META.remove(&cookie);
            let _ = KILLED_COOKIES.remove(&cookie);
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
    let mut client_ip = [0u8; 16];
    let client_port = u16::from_be(unsafe { (*sk).dst_port } as u16);
    if family == AF_INET {
        let ip4 = unsafe { (*sk).dst_ip4 };
        client_ip[0..4].copy_from_slice(&ip4.to_ne_bytes());
    } else if family == AF_INET6 {
        let ip6 = unsafe { read_ip6_volatile((*sk).dst_ip6.as_ptr()) };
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
        const NEEDED: usize = core::mem::size_of::<ConnMeta>();
        let optval = unsafe { opt.__bindgen_anon_2.optval } as *mut u8;
        let optval_end = unsafe { opt.__bindgen_anon_3.optval_end } as *mut u8;
        if !optval.is_null() && unsafe { optval.add(NEEDED) <= optval_end } {
            // Copy ConnMeta word-by-word to avoid LLVM emitting an unresolved memcpy
            // and write optlen/retval with volatile 32-bit stores so LLVM cannot merge
            // them into an illegal 64-bit bpf_sockopt context store.
            let src = meta as *const ConnMeta as *const u64;
            let dst = optval as *mut u64;
            let mut i = 0usize;
            while i < NEEDED / 8 {
                unsafe {
                    core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
                }
                i += 1;
            }
            unsafe {
                core::ptr::write_volatile(&mut opt.optlen, NEEDED as i32);
                core::ptr::write_volatile(&mut opt.retval, 0);
            }
        }
    }

    Ok(1)
}

#[cgroup_skb(egress)]
pub fn cgroup_skb_egress(ctx: SkBuffContext) -> i32 {
    if is_killed_socket(&ctx) {
        return 0;
    }
    record_direct_bytes(ctx, true);
    1
}

#[cgroup_skb(ingress)]
pub fn cgroup_skb_ingress(ctx: SkBuffContext) -> i32 {
    if is_killed_socket(&ctx) {
        return 0;
    }
    record_direct_bytes(ctx, false);
    1
}

#[inline(always)]
fn is_killed_socket(ctx: &SkBuffContext) -> bool {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr() as *mut _) };
    cookie != 0 && unsafe { KILLED_COOKIES.get(&cookie).is_some() }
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
