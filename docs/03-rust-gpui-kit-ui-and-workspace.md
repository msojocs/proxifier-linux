# 03. Rust Workspace 工程结构与 `gpui-kit` 客户端设计

## 1. Cargo Workspace 组织规划

项目采用标准 Rust Workspace 分层解耦，确保内核态字节码、核心网络引擎、特权守护进程、桌面 GUI 和 CLI 边界清晰：

```text
proxifier-linux/
├── Cargo.toml                        # Workspace 根配置
├── docs/                             # 设计与调研文档
├── crates/
│   ├── proxifier-common/             # #![no_std] 共享定义：eBPF Maps 结构体、常量、枚举
│   ├── proxifier-ebpf/               # Pure Rust eBPF 内核程序 (target: bpfel-unknown-none, aya-ebpf)
│   ├── proxifier-core/               # 核心业务逻辑（无特权依赖，易于单元测试）
│   │   ├── config/                   # Profile 模型、TOML 读写、.ppx XML 导入器
│   │   ├── rules/                    # 规则编译、通配符/CIDR/端口范围匹配、规则模拟器
│   │   ├── proxy/                    # 协议客户端：SOCKS5(TCP+UDP)、SOCKS4/4A、HTTPS CONNECT、HTTP
│   │   ├── chain/                    # 代理链编排：Simple / Redundancy / LoadBalancing + 后台探活
│   │   ├── checker/                  # Proxy Checker 并发连通性与延迟检测引擎
│   │   ├── dns/                      # 内置 DNS 服务器、Fake-IP LRU 映射、排除列表、自动模式检测
│   │   └── sniff/                    # TLS ClientHello SNI & HTTP Host 零消费首包嗅探
│   ├── proxifier-ipc/                # IPC 协议定义（Protobuf/gRPC 或 serde/postcard）与客户端/服务端封装
│   ├── proxifier-daemon/             # 特权守护进程 (proxifierd)：Aya 加载器、进程路径缓存、透明转发循环、IPC Server
│   ├── proxifier-ui/                 # 基于 gpui-kit 的原生 Linux 桌面客户端 (proxifier-ui)
│   │   ├── app/                      # GPUI Application 初始化、全局状态 Store、Theme、快捷键
│   │   ├── ipc_bridge/               # Tokio 异步接收 Daemon 推送流并节流同步到 GPUI Entity
│   │   ├── views/                    # 主视图：Connections / Traffic / Rules / Proxies / DNS / Logs / Settings
│   │   └── tray/                     # Linux StatusNotifierItem 托盘集成 (ksni)
│   └── proxifier-cli/                # 命令行工具：proxifier-cli (管理) & proxifier-run (单应用手动代理)
├── packaging/
│   ├── systemd/proxifierd.service    # Systemd 服务单元（含 Capability 最小化配置）
│   ├── polkit/                       # Polkit 权限策略
│   └── desktop/proxifier.desktop     # 桌面入口与图标
└── xtask/                            # 构建辅助任务：编译 eBPF 字节码 -> 嵌入 Daemon -> 运行 netns 集成测试
```

---

## 2. 核心引擎模块设计（`proxifier-core` & `proxifier-daemon`）

### 2.1 规则引擎（`proxifier-core::rules`）

为兼顾**表达力**与**微秒级求值速度**，用户编辑的声明式 Profile 在加载/热更新时会被编译为只读不可变的 `CompiledRuleSet`（通过 `ArcSwap` 实现无锁热切换）：

- **应用匹配**：预编译为 `AppMatcher`（支持精确 basename、绝对路径、Glob 通配符 `globset`、以及可选的 UID / Cgroup 匹配）；
- **主机匹配**：
  - 精确域名哈希集合 + 反转后缀树（匹配 `*.example.com` 为 $O(\text{labels})$）；
  - IPv4/IPv6 前缀树（`ip_network_table`）及范围二分查找；
- **端口匹配**：编译为有序合并的 `SmallVec<[(u16, u16); 4]>` 区间表；
- **快路径下推编译器（Kernel Offload Compiler）**：
  - 自动分析前导规则：对于无域名条件、仅依赖明确 IP/CIDR（如 `Localhost`）或已解析 PID 的纯 `Direct`/`Block` 规则，生成增量 diff 下发到 eBPF Maps；
  - 一旦遇到依赖域名或通配符主机名的规则，后续规则自动保守转入用户态精确匹配，确保**内核快路径语义 100% 等价于自顶向下规则顺序**，绝不出现规则穿透 Bug。

### 2.2 代理协议与链式拨号器（`proxifier-core::proxy` & `chain`）

抽象统一的异步流式 `Dialer` Trait，使任意代理协议可任意深度嵌套串联：

```rust
#[async_trait]
pub trait ProxyDialer: Send + Sync {
    /// 在已有底层传输流 `stream` 之上完成协议握手，连接到 `target`
    async fn handshake(
        &self,
        stream: BoxedStream,
        target: &TargetAddr, // Domain(String, u16) | Socket(SocketAddr)
    ) -> Result<BoxedStream, ProxyError>;
}
```

- **Simple Chain (`A -> B -> C -> Target`)**：
  1. 直连建立到 `A` 的 TCP 流（带 `SO_MARK` 豁免）；
  2. 在该流上以 `A` 的协议向 `B` 发起握手，得到通往 `B` 的隧道流；
  3. 在隧道流上以 `B` 的协议向 `C` 发起握手；
  4. 最终在 `C` 上向 `Target`（支持传域名）发起握手。
- **Redundancy Chain（故障转移）**：
  - 维护每个节点的原子健康状态（`Healthy` / `Failed(Instant)`）；
  - 拨号时按序尝试健康节点，连接超时（可配置，默认 10s）或握手失败立即标记 `Failed` 并无缝尝试下一节点；
  - 后台独立 Tokio 任务按 `recheck_interval_sec` 对 `Failed` 节点执行探活，恢复即重置为 `Healthy`；
  - 全部失败时按配置决定返回错误或回退 `Direct`。
- **Load Balancing Chain（负载均衡）**：
  - 对当前 `Healthy` 节点池执行 `AtomicUsize` 轮询或平滑加权轮询（SWRR）。

### 2.3 IPC 通信与状态推送架构（`proxifier-ipc`）

`proxifierd`（特权）与 `proxifier-ui`（普通用户）通过 Unix Domain Socket (`/run/proxifier/daemon.sock`) 通信：

1. **控制面（Request/Response）**：
   - Profile 切换 / 规则 CRUD / 代理节点 CRUD / 代理链 CRUD；
   - 触发 Proxy Checker 并流式返回逐节点检测进度；
   - 强制断开指定 `conn_id`；
   - 规则 Dry-Run 测试接口（输入 App + Host + Port，返回命中规则与决策原因）；
   - 服务总开关（全局启用 / 暂停拦截）。
2. **数据面（Server-Streaming 推送）**：
   - **连接与流量增量流**：Daemon 每 `250ms` 合并一次活跃连接字节增量、新建连接与关闭连接事件（批处理防止万级连接压垮 IPC 与 UI 渲染线程）；
   - **吞吐速率采样流**：每 `500ms` 推送 `{timestamp, total_tx_bps, total_rx_bps, direct_bps, proxy_bps}`；
   - **日志流**：带环形缓存（默认保留最近 10,000 条），支持 UI 断线重连后拉取历史上下文。

---

## 3. `gpui-kit` 桌面客户端设计（`proxifier-ui`）

### 3.1 为什么选择 `gpui-kit`

[`longbridge/gpui-kit`](https://github.com/longbridge/gpui-kit) 是基于 Zed `GPUI` 的一体化 Rust 桌面应用框架，完美契合 Proxifier 这种**高信息密度、高频实时刷新、专业工具风格**的应用：
- **单一依赖对齐版本**：通过 umbrella crate `gpui-kit` 统一锁定 `gpui` / `gpui-base` / `gpui-component` / `gpui-kit-assets`，规避上游 GPUI 快速迭代带来的依赖冲突；
- **原生 GPU 加速渲染**：Linux 上基于 Vulkan + Wayland/X11（支持按 Cargo feature 灵活配置 `wayland` / `x11`），无浏览器内核开销，常驻内存可控制在数十 MB 级别；
- **开箱即用的高密度专业组件**：内置 75+ 组件，直接提供**虚拟化数据表格（支持 10 万+ 行与列宽拖拽/排序）**、**虚拟化列表**、**原生 GPU 绘图 Chart/Plot**、**Dock/Split 可拖拽停靠面板**以及 **多套暗色/亮色主题系统**。

### 3.2 Linux 依赖与 Cargo Feature 配置

```toml
[dependencies]
gpui-kit = { version = "0.11", features = ["wayland", "x11"] } # 按发行版需要可仅启用 wayland
tokio = { version = "1", features = ["rt-multi-thread", "net", "sync", "time"] }
ksni = "0.3" # Linux StatusNotifierItem 系统托盘
```

> **Linux 系统编译/运行依赖**：`libvulkan-dev`、`libwayland-dev`、`libxkbcommon-dev`（若开启 `x11` 则需 `libx11-dev`、`libxkbcommon-x11-dev`）。

### 3.3 主界面信息架构（复刻并升级 Proxifier 经典体验）

```text
+-----------------------------------------------------------------------------------+
| [● Running]  Profile: [Work-Dev ▾]   [+ Rule]  [Proxy Checker]   [Pause]  [⚙]     |  <-- Header / Toolbar
+------------------+----------------------------------------------------------------+
|  Navigation      |  [Search: app / host / rule / ip...]   [All ▾] [Active Only ☑] |  <-- Filter Bar
|                  +----------------------------------------------------------------+
|  ● Connections   |  App        | Target Host       | Rule    | Via     | ↑/↓ Rate |
|  ▤ Rules (12)    |  firefox    | github.com:443    | DevNet  | HK-S5   | 120K/2.1M|  <-- Virtualized Table
|  ⇄ Proxies (4)   |  cargo      | crates.io:443     | DevNet  | Chain-1 | 12K /840K|      (gpui-kit Table)
|  ⛓ Chains (2)    |  spotify    | ap.spotify.com:443| Default | Direct  | 4K  /320K|
|  🌐 DNS / FakeIP |  curl       | 1.2.3.4:80        | BlockAd | Blocked | 0   /0   |
|  📊 Statistics   |  ...        | ...               | ...     | ...     | ...      |
|  ☰ Logs          +----------------------------------------------------------------+
|                  |  [Traffic Graph]  [Live Log Output]               [▲ Collapse] |  <-- Resizable Dock Panel
|  Daemon: eBPF OK |  ▲ 4.2 MB/s  ▼ 18.6 MB/s   Active: 84   Direct: 61  Proxy: 23  |      (gpui-kit Chart / List)
|  Kernel: 6.12    |  ~~~/\~~~~/\__/\~~~~ (60fps GPU-rendered area/line chart)      |
+------------------+----------------------------------------------------------------+
```

### 3.4 核心视图与 `gpui-kit` 组件映射

| 功能模块 | 交互特性 | `gpui-kit` 组件与实现方案 |
| :--- | :--- | :--- |
| **工作区框架** | 左侧导航 + 主内容区 + 底部可拖拽折叠的实时监控/日志面板（记忆布局状态） | `DockArea` / `ResizablePanel` + `Sidebar` + `TitleBar` |
| **Connections 实时连接表** | 万级记录流畅滚动、多列排序、按状态着色（绿=Active/灰=Closed/红=Error/橙=Blocked）、右键菜单（一键为该进程或域名建规则、复制目标、强制 Kill 连接） | 虚拟化 `Table` + `ContextMenu` + `Badge` + `Input` 搜索过滤 |
| **Traffic 实时波形图** | 同时展示总流量、Direct 流量、Proxy 流量的实时上下行曲线，悬停查看精确时刻数值 | `gpui-kit` `Chart` / `Plot`（环形队列维护最近 120 个采样点） |
| **Rules 规则管理** | 上下拖拽调整优先级、行内 Toggle 启停开关、命中次数统计、**规则编辑弹窗**（自动枚举当前运行进程与 `/usr/share/applications/*.desktop` 应用）、**Rule Simulator 干跑测试栏** | `Table` / 拖拽排序 List + `Modal`/`Sheet` + `Switch` + `Select` + `Tag` |
| **Proxies & Chains** | 代理节点增删改查、密码遮罩、**内置 Proxy Checker 弹窗**（实时逐条展示握手阶段日志与延迟）、代理链可视化编排器（Simple / Redundancy / Load Balancing 切换与链内节点排序） | `Table` + `Modal` + `Progress` + `Tabs` + 自定义节点连线渲染 |
| **DNS & Fake-IP** | 解析模式单选（Proxy / Local / Auto）、Exclusion List 编辑、Leak Prevention 开关、实时查看当前 Fake-IP 映射缓存表（便于排查 DNS 问题） | `RadioGroup` + `Switch` + `Textarea` + 虚拟化 `Table` |
| **Logs 日志面板** | 等级过滤（Error/Warn/Info/Debug）、关键字搜索、暂停自动滚动、一键清空与导出 `.log` | 虚拟化 `List`（固定或可变行高）+ 语法高亮颜色标签 |
| **主题与托盘** | 跟随系统暗色/亮色模式，支持内置主题切换；关闭窗口最小化到托盘，托盘菜单支持快速切换 Profile、一键暂停/恢复代理 | `gpui-kit` `Theme` / `ThemeColor` + `ksni` D-Bus 托盘 |

### 3.5 高频数据渲染与跨线程桥接设计

GPUI 采用单线程 UI 渲染循环（Foreground Executor）与后台异步执行器分离的模型，而 IPC 基于 Tokio 运行时：
1. **桥接模式**：在 `proxifier-ui` 中启动独立 Tokio runtime 线程负责维护 UDS 连接、自动重连与反序列化，通过有界 `flume` / `async_channel` 将聚合后的 `DaemonBatchEvent` 发往 GPUI 前台任务。
2. **UI 侧环形缓冲与增量更新**：
   - 连接表在 `ConnectionsStore` Entity 中维护：`active_map: IndexMap<ConnId, ConnRow>` + `history_ring: VecDeque<ConnRow>`（默认上限 50,000 条，防止长时间运行内存无限增长）；
   - 仅当可见视图处于对应 Tab 或底部折叠面板展开时触发 `cx.notify()`，后台隐藏 Tab 仅更新数据不触发无效重绘；
   - 表格列宽、排序与过滤在索引层缓存（`Vec<usize>` filtered indices），保证 250ms 一次的流量更新在 1ms 内完成 diff 与 GPU 渲染。

---

## 4. CLI 与单应用手动代理（`proxifier-cli` & `proxifier-run`）

补齐 Linux 开发者强依赖的命令行与「单实例手动代理」场景：
- `proxifier-cli status / profile list / profile use <name> / proxy check <id> / reload`
- `proxifier-run --proxy <name-or-chain> -- <command> [args...]`：
  - **实现原理**：向 `proxifierd` 注册一个临时规则（绑定新创建的临时子 cgroup 或子进程树 PID），然后 `exec` 目标命令；该进程及其所有子进程自动强制走指定代理，退出后自动回收临时策略，**彻底克服 `proxychains` 无法支持 Go/静态二进制的顽疾**。
