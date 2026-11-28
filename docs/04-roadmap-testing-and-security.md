# 04. 分阶段实施路线图、测试验证与安全加固

## 1. 分阶段实施路线图

### Phase 1：内核数据面与代理核心 MVP（预计 3-4 周）
- **目标**：在 Linux 5.10+ 上实现最小可用的内核级 TCP 透明代理闭环（命令行可运行验证）。
- **核心交付**：
  - 搭建 Cargo Workspace 与 `xtask` 一键构建（`bpfel-unknown-none` + 用户态）；
  - 实现 `proxifier-ebpf`：`cgroup/connect4|6`、`sock_ops`、`cgroup/getsockopt`、`cgroup_skb`（Direct 计数）与 `RingBuf`；
  - 实现回环防护（PID 豁免 + `SO_MARK` + Localhost 保护）与 `bpf_link` 崩溃自动摘除（Fail-Open）；
  - 实现 `proxifier-core` 基础规则匹配（App/IP/Port）与 SOCKS5 + HTTPS CONNECT 代理客户端；
  - 实现 `proxifier-daemon` 读取 `/proc/<pid>/exe` 并完成 Direct / Block / Proxy 三态分流。

### Phase 2：Proxifier 完整网络能力补齐（预计 3-4 周）
- **目标**：达到 Proxifier 4 核心网络功能对等，并补齐 Linux UDP 透明代理。
- **核心交付**：
  - 代理链引擎：Simple Chain、Redundancy（超时切换 + 后台重检 + Direct 回退）、Load Balancing；
  - 内置 DNS 引擎：拦截 53 端口（兼容 `systemd-resolved`）、Fake-IP (`198.18.0.0/15` / `fc00:dead::/48`) 双向 LRU、Exclusion List、自动模式检测；
  - TLS SNI / HTTP `Host` 首包嗅探兜底；
  - UDP 透明代理（`sendmsg4|6` + `recvmsg4|6` + SOCKS5 UDP ASSOCIATE）；
  - Proxy Checker 并发测试引擎、多 Profile 热重载（`ArcSwap`）、`proxifier-ipc` UDS 服务与 `proxifier-cli`。

### Phase 3：`gpui-kit` 原生桌面客户端（预计 3-4 周）
- **目标**：提供媲美甚至超越原版 Proxifier 的高流畅度 Linux 原生 GUI。
- **核心交付**：
  - 基于 `gpui-kit` 构建 Dock 主窗口、暗/亮主题、系统托盘（`ksni`）；
  - Connections 虚拟化实时连接表（过滤、排序、右键一键建规则/断开连接）；
  - Traffic 实时波形图与 Statistics 按应用/代理统计面板；
  - Rules 可视化编辑器（拖拽排序、系统进程/应用选择器、Rule Simulator 干跑器）；
  - Proxies & Chains 管理与 Proxy Checker 实时诊断弹窗；
  - DNS 配置页与 Logs 虚拟化日志流。

### Phase 4：增强特性、加固与发行版打包（预计 2-3 周）
- **目标**：生产级稳定性、安全审计与开箱即用安装包。
- **核心交付**：
  - `proxifier-run` 单进程树手动代理；
  - Proxifier `.ppx`（XML）配置导入器；
  - DNS/IP 防泄露模式（Leak Prevention / Kill-Switch）与 `SO_BINDTODEVICE` 出站网卡绑定；
  - Cgroup / 容器 / UID 规则维度；
  - Systemd service + Polkit 策略 + 打包脚本（`.deb`、`.rpm`、Arch `PKGBUILD`、Tarball）。

---

## 2. 验证与测试体系

### 2.1 Linux Network Namespace 自动化集成测试

利用 Linux `ip netns` + `veth` + 独立 cgroup v2 子树，在单机 CI 中搭建**完全隔离的端到端测试拓扑**，不污染宿主机网络：

```text
[ns_client (挂载 eBPF)] <---veth---> [ns_proxy (本地 Mock SOCKS5/HTTP/DNS 服务)] <---veth---> [ns_target (Mock Echo/HTTP/TLS/UDP 服务)]
```

**自动化覆盖用例清单**：
1. **TCP 全链路**：静态链接 Go/Rust 程序 & 动态链接 `curl` 经 SOCKS5 / HTTPS CONNECT / 3 跳 Simple Chain 访问 `ns_target`，验证对端收到的源 IP 为末跳代理 IP。
2. **Direct 零开销验证**：验证 Direct 规则流量不经过 `proxifierd` TCP accept，且 RingBuf 准确上报了发送/接收字节数。
3. **Block 即时阻断**：验证匹配 Block 规则的 `connect()` 立即返回 `EPERM`，`ns_target` 未收到任何 SYN 包。
4. **回环免疫测试**：配置 Default 规则为指向本地代理，验证无死循环且 CPU/FD 稳定。
5. **故障转移测试**：动态关闭 Redundancy 链主节点，验证后续连接无缝切至备节点并在主节点恢复后自动回切。
6. **DNS & Fake-IP 测试**：验证 Fake-IP 分配、Exclusion List 放行以及断网环境下通过代理解析域名。
7. **崩溃容错测试（Fail-Open）**：对 `proxifierd` 发送 `SIGKILL`，验证 1 秒内客户端恢复直连网络不中断。
8. **UDP / QUIC 测试**：验证 DNS UDP 与普通 UDP echo 经 SOCKS5 UDP ASSOCIATE 正确收发且源地址还原无误。

### 2.2 多内核 eBPF Verifier 矩阵测试

- 利用 `vmtest` / QEMU 在 CI 中启动精简内核镜像（覆盖 **Linux 5.10 LTS、5.15 LTS、6.1 LTS、6.6 LTS、6.12+**），实际执行 `Ebpf::load()` 与 `attach()`，确保 CO-RE 重定位与 Verifier 指令数/栈深度限制在所有 LTS 内核上 100% 通过。

### 2.3 UI 与性能基准

- **GUI 自动化测试**：利用 `gpui-kit` 内置无头测试能力（`#[gpui_kit::test]`）对规则编辑、过滤搜索、虚拟化表格状态更新编写集成测试。
- **性能基线目标**：
  - **Direct 路径**：对比未加载 eBPF，`iperf3` 吞吐损耗 `< 2%`，TCP 建连延迟增加 `< 50µs`；
  - **Proxy 路径**：本地 loopback 代理单核转发吞吐 `> 5 Gbps`，稳定承载 `> 20,000` 并发连接；
  - **桌面 UI**：在 10,000 条活跃/历史连接 + 每秒 500 次连接事件流下，GUI 内存占用 `< 120MB`，CPU 占用 `< 5%`，滚动保持 60fps。

---

## 3. 安全、权限与容错设计

### 3.1 最小权限模型（Privilege Separation）

严禁以 `root` 身份运行 `gpui-kit` 图形界面。特权仅授予 `proxifierd` systemd 服务，并通过 Capabilities 精确收敛：

```ini
# /etc/systemd/system/proxifierd.service (核心安全段落示例)
[Service]
ExecStart=/usr/bin/proxifierd --config /etc/proxifier/config.toml
User=proxifier
Group=proxifier
AmbientCapabilities=CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/run/proxifier /var/lib/proxifier /var/log/proxifier
ProtectHome=read-only
```

- `CAP_BPF` + `CAP_PERFMON`：加载 eBPF 程序与挂载 tracepoint / RingBuf；
- `CAP_NET_ADMIN`：挂载 cgroup 网络 Hook、设置 `SO_MARK`、`SO_BINDTODEVICE`；
- `CAP_DAC_READ_SEARCH`（或 `CAP_SYS_PTRACE`）：仅用于 `readlink("/proc/<pid>/exe")` 读取其他用户进程的可执行文件路径。

### 3.2 IPC 访问控制与凭据保护

1. **UDS 权限校验**：`/run/proxifier/daemon.sock` 设为 `0660 root:proxifier`，同时服务端校验 `SO_PEERCRED`，仅允许属于 `proxifier` 组（或经 Polkit 授权）的本地用户修改规则与代理配置，防止恶意普通进程篡改系统代理路由。
2. **代理密码安全存储**：Profile 配置文件中仅存储凭据引用 ID，真实代理用户名/密码优先通过 Linux **Secret Service API（`oo7` / `keyring` crate，对接 GNOME Keyring / KWallet）** 加密存储；无桌面密钥环环境（如 Headless 服务器）则使用 `0600` 权限独立密钥文件保存。

### 3.3 崩溃防断网（Fail-Open）与防泄露（Fail-Close）切换

- **默认安全策略（Fail-Open）**：
  - `proxifierd` 使用内核 `bpf_link` 挂载全部 cgroup eBPF 程序且**不 pin 到 `/sys/fs/bpf`**；
  - 一旦守护进程发生 panic、OOM 或收到 `SIGKILL`，Linux 内核在回收进程文件描述符时会自动 atomically detach 所有 eBPF Hook，宿主机网络瞬间恢复直连，杜绝「代理一挂全机断网」的事故。
- **严格隐私模式（Leak Prevention / Fail-Close，可选开关）**：
  - 仅当用户主动开启防泄露模式时，额外由独立的极简看门狗策略或在关闭前显式切换阻断标记，确保代理异常期间敏感应用不会悄悄泄露直连流量，并在 UI 与桌面通知中显著告警。
