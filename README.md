# Proxifier for Linux

面向 Linux 桌面的原生透明代理客户端与细粒度流量管控工具（对标 Proxifier 4），基于 **Rust + `gpui-kit` + Linux eBPF (`Aya`)** 构建。

完整调研与架构设计请查阅 [docs/README.md](./docs/README.md)。

## 当前进度：Phase 4 完成（生产级增强、安全加固与发行版打包）

- **`crates/proxifier-common`**：`#![no_std]` 内核/用户态共享 `#[repr(C)]` 结构与常量定义（含 Kill-Switch / Leak Prevention 配置）
- **`crates/proxifier-ebpf`**：纯 Rust eBPF 内核程序（12 个 cgroup v2 Hook：`connect4/6`、`sendmsg4/6`、`recvmsg4/6`、`getpeername4/6`、`sock_ops`、`getsockopt`、`cgroup_skb/egress|ingress`、`LpmTrie`、`RingBuf`；支持 `:53` 与 `127.0.0.53:53` 拦截及 Fail-Open / Fail-Close 切换）
- **`crates/proxifier-core`**：TOML Profile、Proxifier `.ppx`（XML）配置导入器、自顶向下规则引擎（支持 App / Host / Port / Protocol / **UID / Cgroup v2 / Container ID**）、SOCKS5 (TCP + UDP ASSOCIATE) / SOCKS4(A) / HTTP CONNECT、`SO_BINDTODEVICE` 出站网卡绑定、代理链（Simple / Redundancy / LoadBalancing）、内置 DNS & Fake-IP 引擎、TLS SNI / HTTP Host 首包嗅探、并发 Proxy Checker、`0600` / Secret Service 凭据库
- **`crates/proxifier-ipc`**：长度前缀 JSON over Unix Domain Socket 协议（含 `SO_PEERCRED` 权限校验、Kill-Switch 开关、配置热保存与实时事件流）
- **`crates/proxifier-daemon`**：`proxifierd` 特权守护进程（Aya 12-Hook 加载器、`ArcSwap` 无锁热重载、`/proc/<pid>/cgroup` 容器识别、Fail-Open 自动摘除与 Leak Prevention 防泄露、TCP/UDP/DNS 透明服务）
- **`crates/proxifier-ui`**：基于 **`gpui-kit`**（GPUI + Vulkan + Wayland/X11）的原生桌面客户端（虚拟化连接表、实时吞吐图表、规则编辑器与模拟器、代理/链管理、Proxy Checker、DNS/Fake-IP 面板、Kill-Switch 开关、暗/亮主题、`ksni` 托盘）
- **`crates/proxifier-cli`**：`proxifier-cli` 命令行控制工具（支持 `status`/`kill-switch`/`import-ppx`/`cred`/`check`/`simulate`/`watch` 等）
- **`crates/proxifier-run`**：`proxifier-run` 单进程树手动代理启动器（基于 cgroup v2 临时作用域与环境变量双保险）
- **`packaging/` & `tests/`**：最小权限 `systemd` 服务、`sysusers`/`tmpfiles`、`Polkit` 策略、`.desktop` 启动器、`.deb` / `.rpm` / Arch `PKGBUILD` / Tarball 打包脚本与 Linux Network Namespace 端到端集成测试（`tests/netns_e2e.sh`）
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
