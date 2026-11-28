# Proxifier for Linux

面向 Linux 桌面的原生透明代理客户端与细粒度流量管控工具（对标 Proxifier 4），基于 **Rust + `gpui-kit` + Linux eBPF (`Aya`)** 构建。

完整调研与架构设计请查阅 [docs/README.md](./docs/README.md)。

## 当前进度：Phase 2 完成（Proxifier 完整网络能力 + UDP 透明代理 + IPC/CLI）

- **`crates/proxifier-common`**：`#![no_std]` 内核/用户态共享 `#[repr(C)]` 结构与常量定义（TCP/UDP/DNS 配置与元数据）
- **`crates/proxifier-ebpf`**：纯 Rust eBPF 内核程序（12 个 cgroup v2 Hook：`connect4/6`、`sendmsg4/6`、`recvmsg4/6`、`getpeername4/6`、`sock_ops`、`getsockopt`、`cgroup_skb/egress|ingress`、`LpmTrie`、`RingBuf`；支持 `:53` 与 `systemd-resolved` `127.0.0.53:53` 拦截）
- **`crates/proxifier-core`**：
  - TOML Profile 配置与校验（含 Proxy Chains、DNS、TCP/UDP 规则）
  - 自顶向下规则引擎 + 内核快路径下推编译器 `KernelOffloadPlan`
  - 代理协议栈：SOCKS5（TCP + RFC 1928 UDP ASSOCIATE）、SOCKS4/4A、HTTP CONNECT（出站自动 `SO_MARK` 防回环）
  - 代理链引擎：`Simple` 多跳串联、`Redundancy` 主备容灾（超时切换 + 后台探活恢复 + `fallback_direct`）、`LoadBalancing` 加权轮询
  - 内置 DNS 引擎：RFC 1035 解析、`Proxy` Fake-IP（`198.18.0.0/15` / `fc00:dead::/48`）双向 LRU、`Local` 反向缓存、`Auto` 自动探测切换、Exclusion List
  - 零消费首包协议嗅探：TLS ClientHello SNI & 明文 HTTP `Host` Header
  - 并发 Proxy Checker 诊断引擎
- **`crates/proxifier-ipc`**：长度前缀 JSON over Unix Domain Socket 协议与异步客户端（支持事件流订阅）
- **`crates/proxifier-daemon`**：`proxifierd` 特权守护进程（Aya 12-Hook 加载器、`ArcSwap` 无锁 Profile 热重载、Fail-Open 自动摘除、TCP/UDP/DNS 透明服务、连接表与强杀控制、IPC 服务端）
- **`crates/proxifier-cli`**：`proxifier-cli` 命令行管理工具（`status` / `enable` / `disable` / `reload` / `switch` / `proxies` / `chains` / `rules` / `check` / `simulate` / `connections` / `kill` / `dns-cache` / `watch`）
- **`xtask`**：一键编译 eBPF 字节码与用户态 Workspace

## 构建前置条件

- Linux 内核 `5.10+`，挂载 `cgroup v2`（`/sys/fs/cgroup`）
- Rust `stable` + `nightly`（含 `rust-src` 组件）：
  ```bash
  rustup toolchain install nightly --profile minimal --component rust-src
  ```
- [`bpf-linker`](https://github.com/aya-rs/bpf-linker/releases)（推荐直接从 Release 下载预编译二进制放入 `~/.cargo/bin`）

## 编译与运行

```bash
# 1. 一键编译 eBPF 字节码 + 用户态全部二进制
cargo xtask build

# 2. 运行全部单元测试与异步集成测试
cargo test --workspace

# 3. 无特权干跑模式校验配置、DNS 与 IPC（可配合 proxifier-cli 联调）
cargo run -p proxifier-daemon -- --config config.example.toml --dry-run --ipc-socket /tmp/proxifier.sock
cargo run -p proxifier-cli -- --socket /tmp/proxifier.sock status
cargo run -p proxifier-cli -- --socket /tmp/proxifier.sock simulate --app git --host api.github.com --port 443

# 4. 加载 eBPF 并启动完整透明代理守护进程（需要 CAP_BPF + CAP_NET_ADMIN 或 root）
cargo xtask run --runner "sudo -E" -- --config config.example.toml
```
