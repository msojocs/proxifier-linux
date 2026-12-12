<p align="center">
  <img src="./packaging/desktop/proxifier-linux.svg" width="96" height="96" alt="Proxifier for Linux" />
</p>

<h1 align="center">Proxifier for Linux</h1>

<p align="center">
  Linux 桌面下的原生透明代理客户端，使用 Rust、eBPF (Aya) 与 GPUI 构建。
</p>

---

在 Linux 上想给指定应用走代理，常见的方案各有痛点：`LD_PRELOAD`（如 proxychains）对 Go / Rust 静态链接程序无效；全局 TUN 模式又往往过于粗暴，很难直观地按进程、域名、端口或容器逐条分流。

**Proxifier for Linux** 通过 Linux 内核的 `cgroup v2` eBPF Hook 直接在 socket 层接管连接，不依赖 `LD_PRELOAD`，也不必抢占系统路由表，同时提供一个轻量、原生渲染的桌面端界面来实时查看连接、流量和规则命中情况。

## 主要功能

- **按进程与多维条件分流**：支持按应用程序名、目标域名/IP/CIDR、端口、TCP/UDP 协议，以及 Linux 下的 UID、Cgroup 路径和容器 ID 编写自顶向下的匹配规则。
- **多协议与代理链**：支持 SOCKS5（含 UDP ASSOCIATE）、SOCKS4/4a、HTTP CONNECT，支持串联、主备容灾（Failover）和负载均衡代理链，并可指定出站网卡（`SO_BINDTODEVICE`）。
- **内置 DNS 与防泄露**：支持本地 DNS、代理侧 Fake-IP 以及自动切换模式；提供 Kill-Switch（Fail-Close）防泄露开关，以及无限连接循环 / 无限域名解析循环自动检测。
- **实时监控与诊断**：桌面端提供可调列宽的实时连接表、吞吐速率图表、Proxifier 风格实时日志（支持右键复制、等级与字号切换）、规则干跑模拟器和代理连通性检测。
- **兼容原版配置**：支持导入 Proxifier 3/4 导出的 `.ppx`（XML）配置文件，并支持中英文界面与暗/亮主题切换。

## 界面截图

|  |  |
| :---: | :---: |
| <img src="./docs/screenshots/connections.webp" alt="实时连接与流量监控" width="100%" /> | <img src="./docs/screenshots/rules.webp" alt="代理规则" width="100%" /> |
| **实时连接与流量监控** | **代理规则：自顶向下优先匹配** |
| <img src="./docs/screenshots/proxies.webp" alt="代理服务器与代理链" width="100%" /> | <img src="./docs/screenshots/logs.webp" alt="实时日志" width="100%" /> |
| **代理服务器与代理链** | **Proxifier 风格实时日志** |

## 安装

可以从 GitHub [Releases](../../releases) 下载与系统架构匹配的安装包。

| 系统架构（`uname -m`） | Debian / Ubuntu | 通用压缩包 |
| --- | --- | --- |
| `x86_64` | `*_amd64.deb` | `*-x86_64.tar.gz` |
| `aarch64`（ARM64） | `*_arm64.deb` | `*-aarch64.tar.gz` |

以 Debian / Ubuntu 为例：

```bash
sudo dpkg -i proxifier-linux_*_"$(dpkg --print-architecture)".deb

# 将当前用户加入 proxifier 组，以便无密码通过桌面端控制守护进程
sudo usermod -aG proxifier "$USER"

# 启动后台服务（重新登录后生效用户组权限）
sudo systemctl enable --now proxifierd
```

安装完成后即可从应用菜单启动 **Proxifier for Linux**，或在终端运行 `proxifier-ui`。

## 从源码构建

### 环境要求

- Linux 内核 `5.10+`，已挂载 `cgroup v2`（`/sys/fs/cgroup`）
- Rust `stable` 与 `nightly`（需安装 `rust-src` 组件）
- [`bpf-linker`](https://github.com/aya-rs/bpf-linker/releases)
- 桌面构建依赖（Ubuntu / Debian）：

```bash
sudo apt-get install -y \
  libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev \
  libxcb1-dev libfontconfig-dev libvulkan1 pkg-config llvm
```

### 编译与运行

```bash
# 安装 nightly 工具链与 bpf-linker
rustup toolchain install nightly --component rust-src
cargo install bpf-linker

# 编译 eBPF 字节码及全部用户态程序
cargo xtask build

# 运行测试
cargo test --workspace
```

运行方式（正式配置固定为 `/etc/proxifier/config.toml`，安装包会从示例生成；`config.example.toml` 仅供参考或显式开发测试）：

```bash
# 完整模式：加载 eBPF 拦截（需要 root 或 CAP_BPF + CAP_NET_ADMIN）
sudo target/debug/proxifierd \
  --config /etc/proxifier/config.toml \
  --ebpf-path target/bpfel-unknown-none/release/proxifier-ebpf \
  --ipc-socket /run/proxifier/daemon.sock

# 启动桌面客户端（也可直接在 UI 内点击按钮拉起/重启守护进程）
cargo run -p proxifier-ui
```

如果只想先体验界面而不加载 eBPF，可以用 `--dry-run` 模式免 root 启动：

```bash
cargo run -p proxifier-daemon -- --config config.example.toml --dry-run --ipc-socket /tmp/proxifier.sock
cargo run -p proxifier-ui -- --socket /tmp/proxifier.sock
```

## 命令行工具

除了桌面客户端，仓库还提供两个 CLI 工具：

```bash
# 查看状态、模拟规则、检测代理或导入 .ppx
proxifier-cli status
proxifier-cli simulate --app curl --host api.github.com --port 443
proxifier-cli check
proxifier-cli import-ppx ~/profile.ppx

# 仅对单条命令及其子进程启用代理
proxifier-run --proxy socks5://127.0.0.1:7890 -- curl https://ifconfig.me
```

## 配合 Clash / sing-box 使用

如果把本地的 Clash / mihomo / sing-box（例如 `127.0.0.1:7890`）作为上游代理使用，建议注意两点：

1. **关闭 Clash 的 TUN 模式**，避免两个透明代理同时接管系统流量与 DNS。
2. **给代理内核本身加一条置顶的 `Direct` 规则**（例如匹配 `mihomo; clash; sing-box`），并按需关闭内置 DNS 拦截或将 DNS 改为 `Local DNS`，防止代理进程自身的出站连接和节点解析被二次接管。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `crates/proxifier-ebpf` | 纯 Rust 编写的 eBPF 内核程序（socket 拦截、直连统计、RingBuf 事件） |
| `crates/proxifier-daemon` | `proxifierd` 后台守护进程，负责加载 eBPF、流量转发、DNS 与 IPC 服务 |
| `crates/proxifier-core` | 规则引擎、代理协议/代理链、DNS/Fake-IP、TLS/HTTP 嗅探与 `.ppx` 导入 |
| `crates/proxifier-ui` | 基于 `gpui-kit` 的原生桌面客户端与系统托盘 |
| `crates/proxifier-cli` | 命令行管理工具 `proxifier-cli` |
| `crates/proxifier-run` | 单进程树代理启动器 `proxifier-run` |
| `packaging/` | systemd、Polkit、`.desktop`、图标及 `.deb`/`.rpm`/PKGBUILD 打包脚本 |
| `docs/` | 详细架构设计与调研文档，见 [docs/README.md](./docs/README.md) |

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE).
