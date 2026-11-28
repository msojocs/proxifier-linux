# 01. Proxifier 全功能深度调研

## 1. 产品定位与核心价值

**Proxifier** 是 Windows 与 macOS 平台上最具代表性的**应用层透明代理客户端**。其核心价值在于：让任意不支持代理配置（或仅支持部分代理、甚至忽略 `http_proxy` 环境变量）的应用程序，能够在**零修改代码、零侵入配置**的前提下，通过 SOCKS / HTTP(S) 代理或复杂代理链访问网络，同时提供极强的**实时连接可视化与审计能力**。

### 与 Linux 现有工具的本质差异

| 维度 | `proxychains-ng` | Clash / Mihomo / sing-box | `dae` / `daed` | **Proxifier（目标定位）** |
| :--- | :--- | :--- | :--- | :--- |
| **核心场景** | 命令行单次启动包装 | 翻墙/跨境分流（侧重加密隧道协议） | 高性能透明分流（侧重网关/旁路由与分流） | **桌面应用精细化代理管理、企业内网/开发调试、链式代理与连接审计** |
| **拦截方式** | `LD_PRELOAD`（无法拦截 Go/静态二进制/setuid） | 系统代理或 `TUN` 虚拟网卡 | eBPF (`TC` + `cgroup_sock` + `TPROXY`) | **内核级透明拦截（eBPF），全应用无感覆盖** |
| **规则粒度** | 全局静态列表 | 偏向域名/GeoIP/GeoSite 规则集 | 进程名 + 域名 + IP | **以「应用 × 目标主机 × 端口」为核心的可视化有序规则引擎** |
| **代理链能力** | 基础串行链（Random/Strict/Dynamic） | `dialer-proxy` / `relay`（配置繁琐） | 节点组 | **一等公民：Simple 串联链、Redundancy 主备容灾、Load Balancing 负载均衡** |
| **可观测性** | 仅终端 stderr 打印 | Web Dashboard（偏向节点延迟/总流量） | Web 面板 | **桌面原生实时连接表、吞吐波形图、错误诊断日志、代理检测器、流量转储** |

---

## 2. Proxifier 4 完整功能矩阵拆解

结合 Proxifier 4（Windows / macOS 官方手册与实际功能），其完整能力可划分为 **7 大模块**：

### 2.1 代理服务器管理（Proxy Servers）

1. **支持协议**：
   - **SOCKS5**：支持无认证、用户名/密码认证（RFC 1929），支持域名直传（`ATYP=0x03`）、IPv4/IPv6，以及在 Linux 版中扩展支持 **UDP ASSOCIATE**。
   - **SOCKS4 / SOCKS4A**：支持 UserID 与 SOCKS4A 远端域名解析。
   - **HTTPS（HTTP CONNECT）**：通过 `CONNECT host:port HTTP/1.1` 建立任意 TCP 隧道，支持 Basic 认证（及可选 Proxy-Authorization / TLS-over-HTTPS-Proxy）。
   - **HTTP（明文 HTTP 代理）**：面向传统仅支持明文 HTTP 转发（非 CONNECT）的 80 端口场景，Proxifier 提供专门的 HTTP 流量处理选项。
2. **代理节点配置项**：
   - 地址（IP / 域名）、端口、协议类型、认证凭据、备注标签（Label）、自定义连接超时。
3. **内置代理检测器（Proxy Checker）**：
   - 单节点或批量并发测试；
   - 检测项目：TCP 连通性、代理握手与认证结果、通过代理访问目标 URL（可自定义测试目标，默认如 `www.google.com:80` / 自定义探针）、**是否支持代理端域名解析**、往返延迟（RTT）及详细诊断日志。

### 2.2 代理链（Proxy Chains）

Proxifier 将多个代理节点编排为逻辑链（Chain），并可直接在规则 Action 中引用：

1. **Simple Chain（顺序串联链）**：
   - 流量按顺序经过 `Client -> Proxy A -> Proxy B -> Proxy C -> Target`；
   - 支持异构协议混排（例如 `SOCKS5 -> HTTPS CONNECT -> SOCKS5`）；
   - 支持单节点在链内的临时启用/禁用开关（无需删除重配）。
2. **Redundancy（主备故障转移 / 冗余链）**：
   - 按列表顺序优先使用第一个可用代理；
   - 若连接代理失败或超过设定超时（`Connection to proxy timeout`），自动标记为 `[failed]` 并无缝切换至下一个备用节点（不中断当前应用连接请求）；
   - 支持 **全部代理不可用时回退 Direct** 选项；
   - 支持后台周期性探活（`Recheck proxy each N sec.`），节点恢复后自动重新投入使用。
3. **Load Balancing（负载均衡链）**：
   - 将新建连接按轮询（Round-Robin）或加权策略分发至代理池中的健康节点，提升并发吞吐并分摊单节点出口压力；
   - 与健康状态联动，自动跳过 `[failed]` 节点。

### 2.3 代理规则引擎（Proxification Rules）

1. **匹配执行语义**：
   - **自顶向下顺序匹配（First-Match Wins）**，支持拖拽调整优先级与单条规则启用/禁用；
   - 单条规则内的多个维度为 **逻辑与（AND）** 关系，留空维度等价于 `Any`。
2. **匹配条件维度**：
   - **Applications（目标应用）**：支持可执行文件名、完整路径、通配符（`*`、`?`）、多值分号分隔（如 `firefox; chrome; /usr/bin/curl`）。
   - **Target Hosts（目标主机）**：支持域名、通配符域名（`*.example.com`）、单 IP（IPv4/IPv6）、CIDR（`10.0.0.0/8`）、IP 区间（`192.168.1.1-192.168.1.254`）。
   - **Target Ports（目标端口）**：单端口（`443`）、多端口列表（`80; 443; 8080`）、端口范围（`1000-2000`）。
   - *Linux 专属增强维度*：额外支持按 **UID / 用户组**、**Cgroup 路径（如 Docker/Podman/Systemd unit）**、**协议（TCP / UDP）** 匹配。
3. **规则动作（Action）**：
   - `Proxy <Server>`：经指定单代理转发；
   - `Chain <Chain>`：经指定代理链转发；
   - `Direct`：直连（不走代理，但仍接受监控统计）；
   - `Block`：直接阻断该连接。
4. **内置保护规则**：
   - **Localhost 规则**（默认置顶）：保护 `127.0.0.1`、`::1`、`localhost` 走 Direct，避免桌面服务与 IPC 崩溃；
   - **Default 规则**（固定置底，不可删除）：兜底动作，可配置为 Direct / Proxy / Chain / Block。
5. **高级规则选项**：
   - 出站网络接口绑定（对应 Linux `SO_BINDTODEVICE`，适合双网卡/VPN 分流场景）。

### 2.4 名称解析（Name Resolution / DNS）

DNS 处理是透明代理成败与防泄露的关键，Proxifier 4 提供完整机制：

1. **三种解析策略**：
   - **Resolve hostnames through proxy（通过代理解析）**：本地拦截 DNS 请求并立即返回本地占位 **Fake IP**（原版常用 `127.8.x.x`，Linux 上推荐使用 RFC 2544 保留测试网段 **`198.18.0.0/15`** 与 IPv6 **`fc00::/18`** 以避免 loopback 路由冲突）；应用连接该 Fake IP 时，代理引擎反查真实域名并通过 SOCKS5/HTTPS 代理将**域名本身**发给远端代理解析，彻底避免本地 DNS 污染与泄露。
   - **Resolve hostnames locally（本地解析）**：正常走系统 DNS，代理侧拿到目标 IP；同时引擎仍可记录 DNS 响应的 `IP -> Domain` 映射用于域名规则匹配。
   - **Detect DNS settings automatically（自动检测）**：定期探测本地 DNS 可用性，本地 DNS 不可用时自动切换为通过代理解析并记录日志。
2. **DNS 排除列表（Exclusion List）**：
   - 支持通配符（如 `*.local; *.lan; localhost; %SimpleHostnames%`），命中的域名强制走本地解析，保障局域网服务与内网主机名正常访问。
3. **DNS 与 IP 泄露防护模式（Leak Prevention Mode）**：
   - 阻断非代理通道的外部明文 DNS 探测及异常直连回退，防止真实出口 IP 或解析记录泄露。

### 2.5 实时监控、日志与统计（Monitoring & Observability）

1. **实时连接视图（Connections）**：
   - 展示每一条活跃/近期关闭的连接：进程名（含图标/PID）、目标主机（优先显示还原后的域名）与端口、匹配规则名称、代理路径（Direct / Proxy / Chain 节点）、状态（Opening / Active / Closed / Error / Blocked）、发送/接收字节数、当前速率、连接持续时间。
   - 支持暂停刷新、搜索筛选、右键一键「强制断开」或「基于该连接快速生成规则」。
2. **实时流量图（Traffic Graph）**：
   - 实时绘制发送（Upload）与接收（Download）速率曲线，支持自适应刻度与时间窗切换。
3. **统计面板（Statistics）**：
   - 全局总连接数、当前活跃数、历史总流量；
   - 按应用维度（Per-App）与按代理节点维度（Per-Proxy）聚合的流量与连接统计。
4. **日志输出（Output / Log）**：
   - 分级日志（Off / Error / Normal / Verbose），记录连接建立/关闭、代理握手失败原因、DNS 模式切换、回环警告、规则重载等，支持导出日志文件。
5. **流量转储（Traffic Dump，P2）**：
   - 对指定连接或调试会话导出负载摘要或 PCAP 文件，辅助协议排障。

### 2.6 配置与 Profile 管理

1. **多 Profile 切换**：保存多套独立配置（如「公司内网」「日常开发」「隐私链式代理」），一键热切换且不强制中断存量直连。
2. **导入与导出**：
   - 原生可读配置文件（TOML）；
   - 支持解析导入 Proxifier 官方 `.ppx`（XML）配置格式（降低老用户迁移成本）。
3. **自动更新 / 远端订阅（P2）**：可选支持从受信任 HTTP(S) 源拉取企业共享 Profile。

### 2.7 系统集成与核心防护机制

1. **回环检测（Connection Loop Detection）**：
   - 自动识别并放行代理进程自身（及本地运行的其他代理客户端如 `xray`/`sing-box`/`ssh -D`）发往上游代理服务器的流量，避免死循环耗尽文件描述符。
2. **后台服务模式（Daemon / Service）**：
   - 即使关闭 GUI 窗口，代理与规则仍在后台持续生效；支持开机自启（`systemd`）与托盘常驻。
3. **手动单应用代理（Manual Proxification）**：
   - Windows 上通过右键菜单启动；在 Linux 上通过 **CLI 包装器 `proxifier-run --proxy <name> -- <cmd>`**（利用独立 cgroup scope 或 socket 标记）以及桌面右键扩展实现同等甚至更灵活的单实例强制代理。
4. **全面支持 IPv6 与 UDP**：
   - 原版 Proxifier 在 UDP 支持上较为受限（主要聚焦 TCP）；Linux 版本利用 eBPF 原生同时支持 **IPv4/IPv6** 以及 **TCP + UDP（含 DNS、QUIC/HTTP3、游戏流量）**。

---

## 3. 功能优先级与演进划分

| 优先级 | 范围定义 | 核心交付功能 |
| :--- | :--- | :--- |
| **P0 (MVP)** | 打通内核级 TCP 透明代理闭环 | eBPF `cgroup/connect4|6` + `sock_ops` 拦截、PID/进程路径归属、Direct 内核直通 + 统计、Block 内核阻断、SOCKS5 & HTTP CONNECT 代理、基础规则引擎（App/Host/Port）、回环防护、`gpui-kit` 主界面（连接表 + 规则管理 + 代理管理 + 日志） |
| **P1 (完整对标)** | 达到 Proxifier 4 日常主力可用 | 完整代理链（Simple / Redundancy / Load Balancing）、内置 Proxy Checker、内置 DNS 引擎 + Fake-IP + 排除列表 + TLS SNI/HTTP Host 嗅探、UDP 透明代理（SOCKS5 UDP ASSOCIATE）、实时流量波形图 + 统计面板、系统托盘 + `systemd` 服务 + 多 Profile 热重载 |
| **P2 (Linux 增强)** | 超越原版的 Linux 原生能力 | `proxifier-run` 单进程临时代理、Cgroup/容器/UID 级规则维度、`.ppx` Profile 导入、DNS/IP 防泄露 Kill-Switch、出站网卡绑定（`SO_BINDTODEVICE`）、流量 PCAP 导出、明文 HTTP 代理兼容 |
