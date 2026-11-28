# 02. 系统总体架构与 Linux 内核级流量处理方案

## 1. 架构核心设计原则

在 Linux 桌面环境下构建「内核级 Proxifier」，必须同时解决五个核心工程问题：
1. **高性能快慢路径分离**：Direct 流量不能经过用户态拷贝，Block 流量应在建连瞬间被内核直接拒绝，只有真正需要代理或域名嗅探的流量才进入用户态代理引擎。
2. **精准的进程归属**：桌面规则的核心是「按应用分流」，且必须兼容动态链接、静态链接（Go/Rust）、解释型脚本（Python/Node）、容器/Flatpak 等所有进程，且不能依赖慢速轮询 `/proc/net/tcp`。
3. **直连流量同样可观测**：即便是内核放行的 Direct 连接，GUI 也必须像 Proxifier 一样实时显示连接状态、收发字节数与速率。
4. **权限隔离与安全**：内核 eBPF 加载需要特权（`CAP_BPF` + `CAP_NET_ADMIN`），但 `gpui-kit` 桌面 GUI 必须以普通桌面用户身份运行，二者通过最小权限 IPC 通信。
5. **故障安全（Fail-Open）**：守护进程异常崩溃时，不能导致宿主机断网。

---

## 2. 系统总体架构

```mermaid
flowchart TB
    subgraph UserApps["用户态应用程序 (Firefox / Curl / IDE / Games / Containers)"]
        A1["TCP connect() / UDP sendmsg() / DNS"]
    end

    subgraph Kernel["Linux Kernel (eBPF 数据面 - Pure Rust Aya)"]
        direction TB
        H_EXEC["Tracepoint / LSM<br/>sched_process_exec & exit"]
        H_SOCK["cgroup v2 Socket Hooks<br/>connect4/6 · sendmsg4/6 · recvmsg4/6"]
        H_OPS["sock_ops & cgroup/getsockopt<br/>连接映射 · SO_ORIGINAL_DST 仿真"]
        H_SKB["cgroup_skb (ingress/egress)<br/>Direct 连接实时流量计数"]
        MAPS[("eBPF Maps & RingBuf<br/>PID_META / FAST_RULES / ORIG_DST / EVENTS")]

        H_EXEC --> MAPS
        H_SOCK <--> MAPS
        H_OPS <--> MAPS
        H_SKB --> MAPS
    end

    subgraph Daemon["proxifierd (特权守护进程 - Tokio Rust)"]
        direction TB
        LOADER["eBPF Loader & Map Sync"]
        RULES["规则引擎 & 进程路径缓存"]
        DNS["内置 DNS & Fake-IP 引擎"]
        PROXY["透明代理监听器 (TCP/UDP)<br/>协议栈: SOCKS5 / SOCKS4 / HTTP(S) / Chains"]
        TELEM["事件聚合器 & 流量统计"]
        IPC_SRV["IPC Server (Unix Domain Socket)"]

        LOADER <--> MAPS
        DNS <--> RULES
        PROXY <--> RULES
        PROXY --> TELEM
        LOADER --> TELEM
        TELEM --> IPC_SRV
        IPC_SRV --> RULES
        IPC_SRV --> LOADER
    end

    subgraph Frontend["普通用户态前端 (无特权)"]
        GUI["proxifier-ui (gpui-kit)<br/>连接表 · 波形图 · 规则/链编辑 · 托盘"]
        CLI["proxifier-cli / proxifier-run<br/>命令行控制与单应用代理"]
    end

    A1 --> H_SOCK
    H_SOCK -- "Block: EPERM" --> X["内核直接拒绝"]
    H_SOCK -- "Direct: 零拷贝直通" --> NIC["物理网卡 / 协议栈"]
    H_SOCK -- "Proxy / DNS / Sniff" --> PROXY
    H_SOCK -- "UDP/TCP :53" --> DNS
    PROXY --> NIC
    GUI <--> IPC_SRV
    CLI <--> IPC_SRV
```

---

## 3. Linux 内核级流量处理技术路线对比与选型

| 方案 | 原理 | 优点 | 缺点 | 结论 |
| :--- | :--- | :--- | :--- | :--- |
| **A. `LD_PRELOAD` Hook** | 劫持 glibc `connect`/`getaddrinfo` | 无需 root | 对 Go/Rust 静态二进制、Snap/Flatpak、直接 syscall 完全失效；非内核级 | **淘汰** |
| **B. `TUN` 虚拟网卡** | 修改默认路由将三层包引入 `tun0`，用户态跑 `smoltcp`/gVisor 协议栈 | 跨平台思路统一 | **所有流量（含 Direct）全量拷贝进用户态**，CPU 损耗高；三层数据包丢失 PID/进程上下文，需反查 `/proc/net`（存在短连接竞态） | **不作为主方案** |
| **C. `nftables` + `TPROXY`** | Netfilter `mangle/prerouting` 透明代理 | 内核原生支持 | Netfilter 无法直接按进程名/路径动态分流（仅粗粒度 cgroup/uid）；规则维护与宿主机防火墙/Docker 易冲突 | **仅作概念参考** |
| **D. 纯 eBPF (`cgroup_sock_addr` + `sock_ops` + `cgroup_skb`)** | 挂载在根 `cgroup v2` 的 Socket 层 eBPF 程序，直接拦截应用系统调用与 Socket 生命周期 | **1. 天然同步持有精确 PID/UID/Cgroup**<br>**2. Direct 零拷贝直通，Block 零唤醒阻断**<br>**3. 不篡改宿主机路由表与 iptables/nftables**<br>**4. 借助 `bpf_link` 天然实现崩溃自动摘除（Fail-Open）** | 依赖 Linux 5.10+ 且启用 cgroup v2（现代发行版 Ubuntu 22.04+/Fedora/Arch/Debian 12+ 均默认满足）；无连接 UDP 需配合 `sendmsg`/`recvmsg` 映射处理 | **选定为主方案** |

> [!TIP]
> **与 `dae` 的关键区别**：`dae` 面向网关/路由器场景需要处理转发流量（Forwarded Packets），因此重度依赖 `TC` 网卡层 + `TPROXY`。而 Proxifier 聚焦**本机桌面应用程序出站流量**，全部连接均源自本机进程创建的 Socket，因此以 **`cgroup v2` Socket Hooks 为核心**不仅能拿到 100% 精确的进程上下文，还能彻底摆脱 `iptables/nftables` 规则侵入与网卡多接口动态插拔（Wi-Fi/VPN/Ethernet 切换）的复杂性。

---

## 4. eBPF 内核数据面详细设计（Rust `Aya`）

所有 eBPF 程序挂载于系统根 cgroup v2（通常为 `/sys/fs/cgroup`），通过 `BPF_F_ALLOW_MULTI` 标志挂载以兼容 systemd / Docker / Podman 自身挂载的其他 cgroup eBPF 程序。

### 4.1 核心 Hook 点与职责

| eBPF Program Type | Attach Point | 核心职责 |
| :--- | :--- | :--- |
| `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | `cgroup/connect4`, `cgroup/connect6` | 拦截所有 IPv4/IPv6 TCP `connect()` 及已连接 UDP `connect()`：识别进程、回环豁免、快路径判别（Block/Direct/Proxy）、改写目标地址至本地 `proxifierd` 并写入原始目标映射 |
| `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | `cgroup/sendmsg4`, `cgroup/sendmsg6` | 拦截无连接 UDP `sendto()`/`sendmsg()`（如 DNS、QUIC、游戏）：识别进程、按规则放行/阻断或改写目的地址至本地 UDP 代理口，并保存 `(sock_cookie, dst)` 映射 |
| `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | `cgroup/recvmsg4`, `cgroup/recvmsg6` | 拦截 UDP 回包：将被代理 UDP 套接字返回的本地代理源地址还原为应用原本期望的远端 IP:Port |
| `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` | `cgroup/getpeername4`, `cgroup/getpeername6` | 拦截应用查询对端地址：对已重定向的 Socket 返回其原始远端地址，确保 TLS 证书校验或应用内部状态完全无感知 |
| `BPF_PROG_TYPE_SOCK_OPS` | `cgroup/sock_ops` | 在 `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` 阶段将 `(local_ip, local_port) -> orig_meta` 写入查询表供 `proxifierd` 反查；在 `BPF_SOCK_OPS_STATE_CB` 监听连接关闭，上报 Direct 连接结束事件 |
| `BPF_PROG_TYPE_CGROUP_SOCKOPT` | `cgroup/getsockopt` | 仅对 `proxifierd` 进程生效：仿真 `SO_ORIGINAL_DST`（或自定义 `SO_PROXIFIER_META`），允许用户态代理直接对 `accepted_fd` 零开销取回 `(orig_dst, pid, uid, cgroup_id)` |
| `BPF_PROG_TYPE_CGROUP_SKB` | `cgroup_skb/egress`, `cgroup_skb/ingress` | 轻量统计：检查 `bpf_sk_storage` 中带有 `TRACK_DIRECT` 标记的直连 Socket，累加 `tx_bytes`/`rx_bytes` 并周期性通过 RingBuf 推送增量（不碰 payload，极低开销） |
| `BPF_PROG_TYPE_RAW_TRACEPOINT` | `sched_process_exec`, `sched_process_exit` | 通知用户态新进程启动/退出，异步维护内核 `PID_META_MAP`（解决内核 `comm` 仅 16 字节截断的问题） |

### 4.2 进程精准归属机制（破解 16 字节 `comm` 限制）

Linux 内核辅助函数 `bpf_get_current_comm()` 仅返回 `task_struct->comm`（最长 15 字符 + `\0`），无法区分完整路径（如 `/usr/bin/python3` vs `/home/user/.venv/bin/python3`）或长二进制名称。本方案采用**两级联动识别**：

1. **内核态即时字段**：
   - 获取 `pid = bpf_get_current_pid_tgid() >> 32`、`uid = bpf_get_current_uid_gid() as u32`、`cgroup_id = bpf_get_current_cgroup_id()` 以及 16 字节 `comm`。
2. **完整可执行路径解析（快慢结合）**：
   - `sched_process_exec` 触发时通过 RingBuf 通知 `proxifierd`，守护进程读取 `/proc/<pid>/exe`（`readlink`）和 `/proc/<pid>/cmdline`，计算出该进程命中的规则掩码/策略 ID，并写回内核 `PID_POLICY_MAP`；
   - 对于极短生命周期、尚未完成异步写入的新进程：
     - 若存在**仅按进程路径/全名匹配的规则**且内核表未命中，eBPF 将连接转入**慢路径（交由 `proxifierd`）**，由用户态同步 `readlink("/proc/<pid>/exe")` 完成精确规则求值后再决定 Direct 转发或走代理；
     - 进程退出时通过 `sched_process_exit` 清理 `PID_POLICY_MAP`，防止 PID 复用污染。

### 4.3 TCP 透明劫持与元数据透传流程

```mermaid
sequenceDiagram
    autonumber
    participant App as 应用进程 (PID=4210)
    participant C4 as eBPF cgroup/connect4
    participant Ops as eBPF sock_ops
    participant GetOpt as eBPF cgroup/getsockopt
    participant Daemon as proxifierd (127.0.0.1:10888)

    App->>C4: connect(93.184.216.34:443)
    C4->>C4: 提取 pid/uid/cgroup/cookie<br/>检查回环豁免与快路径规则
    alt 命中快路径 Block
        C4-->>App: 返回 0 (EPERM) 直接阻断
    else 命中快路径 Direct
        C4->>C4: 在 sk_storage 标记 TRACK_DIRECT
        C4-->>App: 放行原生内核协议栈 (零拷贝)
    else 需要 Proxy 或域名/路径慢路径求值
        C4->>C4: 写入 SK_ORIG_DST[cookie] = {orig_ip, orig_port, pid, uid, cgroup_id}
        C4->>C4: 改写 user_ip=127.0.0.1, user_port=10888
        C4-->>App: 继续向本地 proxifierd 建连
        Note over App,Daemon: TCP 三次握手完成
        Ops->>Ops: ACTIVE_ESTABLISHED: 写入<br/>TUPLE_META[src_ip:src_port] = SK_ORIG_DST[cookie]
        Daemon->>Daemon: accept() 获取客户端 TCPStream (peer=127.0.0.1:ephemeral)
        Daemon->>GetOpt: getsockopt(fd, SOL_IP, SO_PROXIFIER_META)
        GetOpt-->>Daemon: 返回完整 ConnMeta {orig_ip, orig_port, pid, uid, cgroup_id}
        Daemon->>Daemon: 反查 Fake-IP / 精确规则引擎 / 必要时嗅探 SNI<br/>转发至 Proxy / Chain / Direct
    end
```

> **IPv6 与双栈说明**：`connect6` 采用完全对等的逻辑，将目标改写为 `[::1]:10889`（或对 IPv4-mapped IPv6 `::ffff:a.b.c.d` 自动归一化为 IPv4 元数据），避免应用在双栈系统（Happy Eyeballs RFC 8305）下通过 IPv6 绕过代理规则。

### 4.4 UDP 透明处理（DNS / QUIC / 游戏）

UDP 是 Linux 透明代理的难点，需要区分两种使用形态：

1. **已连接 UDP（Connected UDP，常见于 QUIC/HTTP3、Chrome、部分游戏）**：
   - 应用先调用 `connect(remote_ip:port)`，再反复调用 `send()`/`recv()`；
   - 处理方式与 TCP 类似：`cgroup/connect4|6` 将对端改写为 `proxifierd` 本地 UDP 端口（如 `127.0.0.1:10890`），并记录 `cookie -> orig_dst`；`proxifierd` 通过客户端源端口反查 `orig_dst`，若走代理则复用/建立 **SOCKS5 UDP ASSOCIATE** 会话；回包时内核路由匹配源地址回送给应用。
2. **无连接 UDP（Unconnected UDP，常见于标准 DNS、VoIP、STUN）**：
   - 应用直接调用 `sendto(fd, buf, dst)` / `recvfrom(fd, buf, &src)`，同一个 Socket 可能向多个不同目的地址发包；
   - **发送阶段**：`cgroup/sendmsg4|6` 改写 `ctx.user_ip`/`ctx.user_port` 为 `127.0.0.1:10890`，并将 `(src_port, sock_cookie) -> orig_dst` 写入 BPF LRU Map；
   - **封装还原**：为了避免单 Socket 多目标并发发包导致映射覆盖，采用**按需单 Socket 绑定 + BPF Map 队列或可选 `IP_TRANSPARENT` (TPROXY) 辅助端口**：
     - P1 阶段优先采用 `cgroup/sendmsg4|6` + `cgroup/recvmsg4|6` 覆盖 95% 单目标 UDP 与 DNS 场景；
     - 针对同一未绑定 Socket 高频向多目标发包（如 BitTorrent DHT / P2P），提供可选 `sk_lookup` / `TPROXY` 模式（通过 `SO_MARK` 区分需走 TPROXY 的 UDP 包，在 `recvmsg` 时通过 `IP_ORIGDSTADDR` 精准获取每个报文的原始目标地址）。

### 4.5 内置 DNS 引擎与 Fake-IP 机制

Linux 桌面的 DNS 路径常见两种形态：
- 多数现代发行版（Ubuntu/Fedora/Arch）：`/etc/resolv.conf` 指向 `127.0.0.53`（`systemd-resolved` stub resolver）；
- 传统或容器环境：直接向局域网/公网 UDP/TCP 53 端口发包。

**本方案 DNS 拦截策略**：
1. **统一在 Socket 层拦截 53 端口**：
   - 在 `cgroup/connect4|6` 和 `cgroup/sendmsg4|6` 中，若目标端口为 `53`（含 `127.0.0.53:53` 与外部 DNS 服务器）且发起进程不是 `proxifierd` 自身，**且当前 DNS 模式需要拦截**，则将其重定向至 `proxifierd` 内置 DNS 服务器（`127.0.0.1:10853`）；
   - **优势**：因为是在应用向 `127.0.0.53:53` 发包时即刻拦截，`proxifierd` 能**精准知道是哪个应用 PID 在解析哪个域名**，并同步跳过 `systemd-resolved` 的缓存污染！
   - 对被配置为本地解析的域名（如匹配 DNS Exclusion List `*.local`、`*.lan`），`proxifierd` 直接转发给真实上游 DNS 或 `systemd-resolved`（`proxifierd` 自身豁免拦截，不会回环）。
2. **Fake-IP 分配与反查**：
   - IPv4 池：`198.18.0.0/15`（RFC 2544 基准测试网段，约 131,070 个可用地址，绝不与真实公网/常规内网及 `127.0.0.0/8` 冲突）；
   - IPv6 池：`fc00:dead::/48`（ULA 保留段）；
   - 采用双向 LRU 表：`domain <-> fake_ip`（短 TTL 如 15s 防止应用长期缓存过期映射）；
   - 当应用随后对 `198.18.x.y` 发起 TCP/UDP 连接时，`proxifierd` 立即反查出原始 `domain`，先执行域名规则匹配，再将域名直接送往 SOCKS5 (`ATYP=DOMAIN`) 或 HTTPS `CONNECT domain:port`。
3. **协议嗅探兜底（Protocol Sniffing）**：
   - 针对使用内置 DoH（如浏览器开启 DNS-over-HTTPS）或绕过 53 端口直连真实 IP 的场景，`proxifierd` 支持对首包进行无侵入 Peek（仅读取不消费）：
     - 解析 **TLS ClientHello SNI**（支持 443 及任意 TLS 端口）；
     - 解析 **明文 HTTP `Host` Header**；
   - 嗅探出域名后重新注入规则匹配引擎（可开关控制）。

### 4.6 回环防护（Anti-Loop）三重保障

为绝对杜绝 `App -> eBPF -> proxifierd -> eBPF -> proxifierd ...` 死循环：
1. **Daemon 身份豁免**：`proxifierd` 启动后将自身 `PID`（及专属 `cgroup_id`）写入内核 `EXEMPT_PIDS` / `EXEMPT_CGROUPS` Map，eBPF Hook 第一行即判断并直接放行。
2. **Socket Mark 豁免**：`proxifierd` 所有出站 Socket（连接上游代理、直连目标、上游 DNS）统一设置 `SO_MARK = 0x50524F58`（`PROX`），内核侧检测 `sk->mark` 匹配即无条件放行。
3. **动态代理节点白名单**：将所有已配置代理服务器的 `IP:Port` 同步到内核 `PROXY_ENDPOINTS_MAP`；当其他外部代理客户端（如用户本地跑了 `ssh -D 1080` 或 `clash` 作为上级代理）在规则中指向本地端口时，自动识别并避免循环劫持。

---

## 5. 核心 eBPF Maps 与共享数据结构设计

`proxifier-common` crate 使用 `#![no_std]` 定义内核与用户态共享的 `#[repr(C)]` 结构：

```rust
/// 规则快速动作（内核态可执行）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FastAction {
    /// 无法在内核决定，重定向至用户态 proxifierd 慢路径
    InspectInUserspace = 0,
    /// 内核直接放行，并在 sk_storage 中开启流量统计
    DirectWithStats = 1,
    /// 内核直接放行且豁免统计（如 Daemon 自身、Localhost 豁免）
    BypassSilent = 2,
    /// 内核直接拒绝 (EPERM)
    Block = 3,
    /// 直接重定向至用户态代理端口（已确定走代理）
    RedirectProxy = 4,
    /// 重定向至内置 DNS 引擎
    RedirectDns = 5,
}

/// 透传给用户态的原始连接元数据
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConnMeta {
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub uid: u32,
    pub orig_ip: [u8; 16], // IPv4 存入前 4 字节或 v4-mapped
    pub orig_port: u16,    // 网络字节序
    pub family: u8,        // AF_INET=2, AF_INET6=10
    pub proto: u8,         // IPPROTO_TCP=6, IPPROTO_UDP=17
    pub comm: [u8; 16],
}

/// 内核通过 RingBuf 上报给用户态的事件
#[repr(C)]
#[derive(Copy, Clone)]
pub struct KernelEvent {
    pub kind: u8,          // 1=DirectOpen, 2=DirectStats, 3=DirectClose, 4=Blocked, 5=ProcExec, 6=ProcExit
    pub family: u8,
    pub proto: u8,
    pub _pad: u8,
    pub pid: u32,
    pub uid: u32,
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub dst_ip: [u8; 16],
    pub dst_port: u16,
    pub _pad2: u16,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub timestamp_ns: u64,
}
```

### 核心 eBPF Maps 清单

| Map 名称 | 类型 | Key -> Value | 用途 |
| :--- | :--- | :--- | :--- |
| `GLOBAL_CONFIG` | `Array<GlobalConfig>` | `0 -> Config` | 全局总开关、监听端口、DNS 拦截模式、Leak Prevention 开关 |
| `EXEMPT_PIDS` | `HashMap<u32, u8>` | `pid -> flags` | 豁免进程（`proxifierd` 及其子进程/用户指定豁免） |
| `PID_FAST_POLICY` | `HashMap<u32, u8>` | `pid -> FastPolicy` | 用户态解析 `/proc/<pid>/exe` 后下发的进程快路径策略 |
| `FAST_CIDR_RULES` | `LpmTrie<IpKey, u8>` | `cidr -> FastAction` | 仅依赖 IP/CIDR 的静态快路径规则（如 Localhost、局域网直连、黑名单 IP） |
| `SK_META_STORAGE` | `SkStorage<SkState>` | `sock -> SkState` | 随 Socket 自动生灭，零清理成本：存储 `orig_dst`、Direct 统计字节数与上次上报时间 |
| `TUPLE_TO_META` | `LruHashMap<TupleKey, ConnMeta>` | `(local_ip, local_port, proto) -> ConnMeta` | `sock_ops` 写入、`proxifierd` 通过 `getsockopt` 反查原始目标与 PID |
| `EVENTS_RINGBUF` | `RingBuf` | 变长事件流 | 高吞吐、无锁向用户态上报 Direct 流量、Block 事件与进程生命周期 |

---

## 6. 内核版本要求与兼容矩阵

| 特性 | 最低内核版本 | 说明 |
| :--- | :--- | :--- |
| 基础 TCP/UDP 拦截 (`cgroup/connect4|6`, `sendmsg4|6`, `sock_ops`) | **Linux 5.4+** | cgroup v2 统一层级 |
| `BPF_MAP_TYPE_RINGBUF` & `BPF_LINK` 自动生命周期管理 | **Linux 5.8+** | 推荐基线，确保 Daemon 崩溃时自动 Fail-Open |
| `BPF_MAP_TYPE_SK_STORAGE` (Socket 级存储) | **Linux 5.10 LTS+** | **官方最低支持版本（覆盖 Debian 11+/Ubuntu 22.04+/RHEL 9+/Arch/Fedora）** |
| CO-RE (BTF `/sys/kernel/btf/vmlinux`) | **Linux 5.10+** | 一次编译，跨发行版/跨内核版本运行，无需安装 kernel-headers |
