# Proxifier for Linux

面向 Linux 桌面的原生透明代理客户端与细粒度流量管控工具（对标 Proxifier 4），基于 **Rust + `gpui-kit` + Linux eBPF (`Aya`)** 构建。

完整调研与架构设计请查阅 [docs/README.md](./docs/README.md)。

## 当前进度：Phase 3 完成（`gpui-kit` 原生桌面客户端 + 完整内核与代理引擎）

- **`crates/proxifier-common`**：`#![no_std]` 内核/用户态共享 `#[repr(C)]` 结构与常量定义
- **`crates/proxifier-ebpf`**：纯 Rust eBPF 内核程序（12 个 cgroup v2 Hook：`connect4/6`、`sendmsg4/6`、`recvmsg4/6`、`getpeername4/6`、`sock_ops`、`getsockopt`、`cgroup_skb/egress|ingress`、`LpmTrie`、`RingBuf`；支持 `:53` 与 `systemd-resolved` `127.0.0.53:53` 拦截）
- **`crates/proxifier-core`**：TOML Profile、自顶向下规则引擎 + 内核下推编译器、SOCKS5 (TCP + UDP ASSOCIATE) / SOCKS4(A) / HTTP CONNECT、代理链（Simple / Redundancy / LoadBalancing）、内置 DNS & Fake-IP 引擎、TLS SNI / HTTP Host 首包嗅探、并发 Proxy Checker
- **`crates/proxifier-ipc`**：长度前缀 JSON over Unix Domain Socket 协议（含配置读取/热保存、事件流与每秒速率采样推送）
- **`crates/proxifier-daemon`**：`proxifierd` 特权守护进程（Aya 12-Hook 加载器、`ArcSwap` 无锁热重载、Fail-Open 自动摘除、TCP/UDP/DNS 透明服务、连接管理与 IPC 服务端）
- **`crates/proxifier-ui`**：基于 **`gpui-kit`**（GPUI + Vulkan + Wayland/X11）的原生桌面客户端：
  - 实时虚拟化连接监控表（搜索/仅活跃筛选、状态标签、一键 Kill / Block / Direct）
  - GPU 加速实时上下行吞吐面积图（`AreaChart`）与按应用 / 按代理统计面板
  - 规则可视化管理器（优先级上下移动、行内启停、快速添加、交互式 Rule Simulator 干跑器）
  - 代理服务器与代理链管理 + 内置 Proxy Checker 诊断面板
  - DNS 模式切换（Proxy Fake-IP / Local / Auto）与实时 Fake-IP 映射缓存表
  - 可拖拽调整/折叠的底部实时图表与日志 Dock、暗/亮主题切换、Linux `ksni` 系统托盘
- **`crates/proxifier-cli`**：`proxifier-cli` 命令行控制工具
- **`xtask`**：一键编译 eBPF 字节码与用户态 Workspace

## 构建前置条件

- Linux 内核 `5.10+`，挂载 `cgroup v2`（`/sys/fs/cgroup`）
- Linux 桌面开发依赖：`libwayland-dev`、`libxkbcommon-dev`、`libxkbcommon-x11-dev`、`libxcb1-dev`、`libfontconfig-dev`、`libvulkan1`
- Rust `stable` + `nightly`（含 `rust-src` 组件）与 [`bpf-linker`](https://github.com/aya-rs/bpf-linker/releases)

## 编译与运行

```bash
# 1. 一键编译 eBPF 字节码 + 用户态全部二进制（含 proxifierd / proxifier-ui / proxifier-cli）
cargo xtask build

# 2. 运行全部单元测试与异步集成测试
cargo test --workspace

# 3. 启动守护进程与原生桌面客户端联调（无特权 dry-run 示例）
cargo run -p proxifier-daemon -- --config config.example.toml --dry-run --ipc-socket /tmp/proxifier.sock
cargo run -p proxifier-ui -- --socket /tmp/proxifier.sock

# 4. 加载 eBPF 并启动完整透明代理守护进程（需要 CAP_BPF + CAP_NET_ADMIN 或 root）
cargo xtask run --runner "sudo -E" -- --config config.example.toml
```
