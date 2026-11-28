# Proxifier for Linux

面向 Linux 桌面的原生透明代理客户端与细粒度流量管控工具（对标 Proxifier 4），基于 **Rust + `gpui-kit` + Linux eBPF (`Aya`)** 构建。

完整调研与架构设计请查阅 [docs/README.md](./docs/README.md)。

## 当前进度：Phase 1（内核数据面与代理核心 MVP）

- `crates/proxifier-common`：`#![no_std]` 内核/用户态共享 `#[repr(C)]` 结构与常量定义
- `crates/proxifier-ebpf`：纯 Rust eBPF 内核程序（`cgroup/connect4|6`、`sock_ops`、`cgroup/getsockopt`、`cgroup_skb/egress|ingress`、`LpmTrie`、`RingBuf`）
- `crates/proxifier-core`：TOML Profile 配置、自顶向下规则引擎与内核快路径下推编译器、SOCKS5 (RFC 1928/1929) 与 HTTP CONNECT 代理客户端（出站自动设置 `SO_MARK` 防回环）
- `crates/proxifier-daemon`：`proxifierd` 特权守护进程（Aya 加载器、`/proc/<pid>/exe` 缓存、Fail-Open `bpf_link` 生命周期管理、双栈 TCP 透明代理转发器、异步 RingBuf 事件消费）
- `xtask`：一键编译 eBPF 字节码与用户态 Workspace

## 构建前置条件

- Linux 内核 `5.10+`，挂载 `cgroup v2`（`/sys/fs/cgroup`）
- Rust `stable` + `nightly`（含 `rust-src` 组件）：
  ```bash
  rustup toolchain install nightly --profile minimal --component rust-src
  ```
- [`bpf-linker`](https://github.com/aya-rs/bpf-linker/releases)（推荐直接从 Release 下载预编译二进制放入 `~/.cargo/bin`）

## 编译与运行

```bash
# 1. 一键编译 eBPF 字节码 + 用户态二进制
cargo xtask build

# 2. 运行单元测试与异步代理集成测试
cargo test --workspace

# 3. 以无特权干跑模式校验配置与监听
cargo run -p proxifier-daemon -- --config config.example.toml --dry-run

# 4. 加载 eBPF 并启动透明代理守护进程（需要 CAP_BPF + CAP_NET_ADMIN 或 root）
cargo xtask run --runner "sudo -E" -- --config config.example.toml
```
