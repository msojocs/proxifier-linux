# Proxifier for Linux 设计方案文档

> **项目定位**：面向 Linux 桌面环境的原生透明代理客户端与细粒度流量管控工具（对标 Windows/macOS 平台的 **Proxifier 4**），基于 **Rust + `gpui-kit` + Linux eBPF 内核级流量处理**构建。

> [!NOTE]
> 关于 GUI 框架名称说明：需求中提到的 `gupi-kit` 对应 Rust 生态中 Longbridge 开源的 **[`gpui-kit`](https://github.com/longbridge/gpui-kit)**（基于 Zed `GPUI` 的一体化桌面应用框架）。本文档均以实际 crate 名 `gpui-kit` 进行工程设计。

## 1. 核心目标

1. **完整对标 Proxifier 体验**：提供按进程/域名/IP/端口的细粒度代理规则、多协议代理与代理链（串联/主备容灾/负载均衡）、代理侧 DNS 解析与防泄露、代理连通性检测器（Proxy Checker）、以及实时连接与流量监控界面。
2. **Linux 内核级流量处理**：抛弃传统高开销的 `LD_PRELOAD`（无法覆盖静态链接/Go/Rust 程序）与全量 `TUN` 虚拟网卡模式，采用 **Pure Rust eBPF（`Aya`）** 在 Linux 内核 `cgroup v2` Socket 层实现**快慢路径分离**：
   - **Direct（直连）**：内核态直接放行，零 payload 拷贝，同时通过 eBPF 统计连接与流量事件供 UI 实时展示；
   - **Block（阻断）**：内核态 `connect`/`sendmsg` 阶段直接拒绝，零用户态唤醒；
   - **Proxy（代理）**：内核态透明重定向至本地守护进程并透传原始目标与进程元数据，支持 TCP 与 UDP（含 QUIC）。
3. **原生高性能桌面端（Rust + `gpui-kit`）**：利用 GPU 加速渲染（Vulkan + Wayland/X11）、虚拟化数据表格与实时图表，在数万条并发连接和高速流量日志下保持低内存与 60fps 流畅交互，并与特权守护进程严格分离。

## 2. 技术栈总览

| 层次 | 选型 | 选型理由 |
| :--- | :--- | :--- |
| **内核数据面** | `aya` + `aya-ebpf`（Linux eBPF, CO-RE） | 纯 Rust 编写内核字节码与加载器，与用户态共享 `#[repr(C)]` 结构；无需 `clang`/`libbpf` C 胶水 |
| **守护进程 (`proxifierd`)** | `tokio` + `socket2` + `hickory-dns` + `rustls` | 高并发异步 TCP/UDP 转发引擎、代理协议栈与内置 Fake-IP DNS 服务 |
| **桌面 UI (`proxifier-ui`)** | `gpui-kit`（封装 `gpui` + `gpui-base` + `gpui-component`） | 原生 GPU 渲染、内置 75+ 组件（虚拟化 Table、Chart、Dock 布局、多主题），避免 Electron/WebView 内存开销 |
| **进程间通信 (IPC)** | Unix Domain Socket + `tonic` (gRPC over UDS) 或 `postcard` 流式协议 | 低延迟全双工状态推送与规则热更新，结合 `SO_PEERCRED` 实现权限校验 |
| **系统集成** | `systemd` + `ksni` (StatusNotifierItem 托盘) + `polkit` | 适配 GNOME/KDE/Wayland/X11 桌面环境与安全提权 |

## 3. 文档导航

| 文档 | 内容摘要 |
| :--- | :--- |
| [01-proxifier-feature-research.md](./01-proxifier-feature-research.md) | **Proxifier 4 全功能深度调研**：功能全景拆解、核心机制分析、与同类工具差异、Linux 适配点及 P0/P1/P2 优先级规划 |
| [02-architecture-and-kernel-datapath.md](./02-architecture-and-kernel-datapath.md) | **总体架构与内核级流量处理方案**：权限分离架构、TUN/TPROXY/eBPF 路线对比、eBPF Hooks/Maps/RingBuf 详细设计、进程精准归属、TCP/UDP 劫持、DNS/Fake-IP 与回环防护 |
| [03-rust-gpui-kit-ui-and-workspace.md](./03-rust-gpui-kit-ui-and-workspace.md) | **Rust Workspace 工程与 `gpui-kit` 客户端设计**：Crate 划分、代理引擎与规则引擎设计、IPC 协议、`gpui-kit` 页面布局与组件映射、高频渲染性能优化 |
| [04-roadmap-testing-and-security.md](./04-roadmap-testing-and-security.md) | **实施路线图、测试验证与安全加固**：四阶段开发里程碑、基于 Linux Network Namespace 的自动化测试、多内核 CI、安全权限模型与崩溃防断网（Fail-Open）机制 |
