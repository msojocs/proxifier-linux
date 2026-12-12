pub mod connections;
pub mod dns;
pub mod logs;
pub mod modals;
pub mod proxies;
pub mod rules;
pub mod settings;
pub mod traffic;

use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState, TextareaState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenuItem};
use gpui_kit::component::notification::{Notification, NotificationType};
use gpui_kit::component::resizable::{resizable_panel, v_resizable};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{SearchableVec, SelectEvent, SelectState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::text::{TextView, TextViewState};
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme, ColorName, Disableable, IndexPath, Sizable, ThemeMode, TitleBar,
    WindowExt,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, rems, Anchor, AnimationExt, AppContext, ClipboardItem, Context, Entity,
    InteractiveElement, IntoElement, MouseButton, MouseMoveEvent, ParentElement, Render,
    ScrollHandle, SharedString, SpringAnimation, SpringConfig, StatefulInteractiveElement, Styled,
    Subscription, UniformListScrollHandle, Window,
};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::{
    InterfaceUnavailableBehavior, ProxyChainMember, ProxyChainType, ProxyProtocol, RuleAction,
    RuleConfig,
};

use crate::appearance::Appearance;
use crate::i18n::Lang;
use crate::ipc_bridge::{BridgeUpdate, IpcBridgeHandle, UiCommand};
use crate::state::{
    format_rate, scan_network_interfaces, ActiveModal, BottomDockTab, ConnSortCol,
    DownloadedUpdate, LogFontSize, LogVerbosity, NavTab, NotificationKind, SimulationOutput,
    UiState, MAX_UI_TRAFFIC_SAMPLES,
};
use crate::updater::{detect_install_method, InstallError};
use crate::tray::TrayHandles;

pub type SharedUpdatesReceiver = Arc<Mutex<std_mpsc::Receiver<BridgeUpdate>>>;

const NIC_AUTO_ZH: &str = "默认 (不绑定)";
const NIC_AUTO_EN: &str = "Default (Auto)";

/// Minimum interval between two log-editor refreshes. Logs arrive much faster
/// than a user can read them; coalescing keeps the UI at a few repaints per
/// second instead of one per event.
const LOG_REFRESH_INTERVAL: Duration = Duration::from_millis(300);

/// How long the incoming page slides when switching sidebar tabs.
const PAGE_SLIDE_DURATION: Duration = Duration::from_millis(220);
/// How far from its resting position the incoming page starts.
const PAGE_SLIDE_DISTANCE: f32 = 40.0;

/// Sidebar nav item height and the gap between items, in rems. Fixed so the
/// selection highlight can be placed from the tab index alone.
const NAV_ITEM_HEIGHT: f32 = 2.375;
const NAV_ITEM_GAP: f32 = 0.25;
/// Close to critically damped: the highlight glides to the new tab without a
/// visible bounce, and keeps its velocity when retargeted mid-flight.
const NAV_HIGHLIGHT_SPRING: SpringConfig = SpringConfig::new(500.0, 42.0, 1.0);

/// Starting vertical offset of the incoming page when switching tabs: a tab
/// above the current one slides the page down into place, a tab below slides
/// it up.
fn page_slide_offset(from: NavTab, to: NavTab) -> f32 {
    match to.cmp(&from) {
        std::cmp::Ordering::Less => -PAGE_SLIDE_DISTANCE,
        std::cmp::Ordering::Greater => PAGE_SLIDE_DISTANCE,
        std::cmp::Ordering::Equal => 0.0,
    }
}

/// What a batch of IPC updates requires from the window.
#[derive(Default, Clone, Copy)]
struct UpdateEffects {
    /// Non-log state changed in a way the visible UI must repaint.
    repaint: bool,
    /// The log ring buffer changed; subject to visibility and throttling.
    logs: bool,
    /// Connection rows changed; only the connections page needs a repaint.
    connections: bool,
}

impl UpdateEffects {
    fn merge(&mut self, other: Self) {
        self.repaint |= other.repaint;
        self.logs |= other.logs;
        self.connections |= other.connections;
    }
}

pub fn nic_select_options(
    lang: Lang,
    current: Option<&str>,
) -> (SearchableVec<SharedString>, usize) {
    let mut items = vec![SharedString::from(lang.t(NIC_AUTO_ZH, NIC_AUTO_EN))];
    let mut ifaces = scan_network_interfaces();
    if let Some(cur) = current
        && !cur.is_empty()
        && !ifaces.iter().any(|x| x == cur)
    {
        ifaces.push(cur.to_string());
    }
    let mut selected = 0usize;
    for iface in ifaces {
        if current == Some(iface.as_str()) {
            selected = items.len();
        }
        items.push(SharedString::from(iface));
    }
    (SearchableVec::new(items), selected)
}

pub fn parse_nic_selection(selected: Option<&SharedString>) -> Option<String> {
    let val = selected?.as_ref().trim();
    if val.is_empty() || val == NIC_AUTO_ZH || val == NIC_AUTO_EN {
        None
    } else {
        Some(val.to_string())
    }
}

fn interface_unavailable_options(lang: Lang) -> SearchableVec<SharedString> {
    vec![
        SharedString::from(lang.t("使用系统默认网卡", "Use system default NIC")),
        SharedString::from(lang.t("忽略规则", "Ignore rule")),
    ]
    .into()
}

pub struct ProxifierApp {
    pub state: UiState,
    pub bridge: IpcBridgeHandle,
    pub tray: Option<TrayHandles>,
    pub active_tab: NavTab,
    /// Running tab-switch transition: when it started and the page's initial
    /// vertical offset. Timed here rather than with `with_animation`, whose
    /// state is keyed by element path and would replay when the bottom dock
    /// toggles and re-parents the page.
    page_slide: Option<(Instant, f32)>,
    pub active_modal: Option<ActiveModal>,
    pub lang: Lang,
    pub bottom_dock_open: bool,
    pub bottom_dock_tab: BottomDockTab,
    pub autostart_enabled: bool,

    // Connection assistant & settings inputs
    pub socket_input: Entity<InputState>,
    pub set_connect_timeout: Entity<InputState>,

    // Connections filters & table layout
    pub conn_search: Entity<InputState>,
    pub conn_sort: Option<(ConnSortCol, bool)>,
    pub conn_col_widths: [f32; 8],
    pub conn_resizing_col: Option<(usize, f32, f32)>,
    pub conn_h_scroll: ScrollHandle,
    pub conn_v_scroll: UniformListScrollHandle,

    // Rules table layout & editor/simulator inputs
    pub rule_col_widths: [f32; 8],
    pub rule_resizing_col: Option<(usize, f32, f32)>,
    pub rule_h_scroll: ScrollHandle,
    pub rule_v_scroll: ScrollHandle,
    pub dns_v_scroll: UniformListScrollHandle,
    pub sim_app: Entity<InputState>,
    pub sim_host: Entity<InputState>,
    pub sim_port: Entity<InputState>,
    pub sim_uid: Entity<InputState>,
    pub sim_cgroup: Entity<InputState>,
    pub sim_proto_select: Entity<SelectState<SearchableVec<SharedString>>>,

    pub new_rule_name: Entity<InputState>,
    pub new_rule_apps: Entity<InputState>,
    pub new_rule_hosts: Entity<InputState>,
    pub new_rule_ports: Entity<InputState>,
    pub new_rule_uids: Entity<InputState>,
    pub new_rule_cgroups: Entity<InputState>,
    pub new_rule_containers: Entity<InputState>,
    pub new_rule_action_select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub show_rule_advanced: bool,
    pub new_rule_iface_select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub new_rule_iface_unavailable_select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub default_action_select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub _default_action_subscription: Subscription,
    pub rule_action_selects: Vec<Entity<SelectState<SearchableVec<SharedString>>>>,
    pub rule_action_subscriptions: Vec<Subscription>,
    pub ppx_import_path: Entity<InputState>,
    pub running_apps_picker: Vec<String>,
    pub show_app_picker: bool,

    // Proxy editor inputs
    pub new_proxy_addr: Entity<InputState>,
    pub new_proxy_port: Entity<InputState>,
    pub new_proxy_auth_enabled: bool,
    pub new_proxy_username: Entity<InputState>,
    pub new_proxy_password: Entity<InputState>,
    pub new_proxy_proto_select: Entity<SelectState<SearchableVec<SharedString>>>,

    // Delete proxy confirmation modal state
    pub delete_proxy_mode: crate::state::DeleteProxyMode,
    pub delete_proxy_action_select: Entity<SelectState<SearchableVec<SharedString>>>,

    // Proxy chain editor inputs
    pub new_chain_id: Entity<InputState>,
    pub new_chain_recheck_secs: Entity<InputState>,
    pub new_chain_timeout_secs: Entity<InputState>,
    pub new_chain_type_select: Entity<SelectState<SearchableVec<SharedString>>>,
    pub new_chain_fallback_direct: bool,
    pub new_chain_members: Vec<ProxyChainMember>,

    // Logs filter, verbosity, font size & read-only text editors
    pub log_level_filter: Option<String>,
    pub log_verbosity: LogVerbosity,
    pub log_font_size: LogFontSize,
    pub dock_log_editor: Entity<TextareaState>,
    pub page_log_editor: Entity<TextareaState>,
    pub dock_log_view: logs::LogTextViewState,
    pub page_log_view: logs::LogTextViewState,
    pub logs_dirty: bool,
    pub logs_force_scroll_bottom: bool,
    last_log_sync: Instant,
}

impl ProxifierApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        socket_path: String,
        bridge: IpcBridgeHandle,
        updates_rx: SharedUpdatesReceiver,
        tray: Option<TrayHandles>,
        initial_lang: Lang,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_socket = socket_path.clone();
        let socket_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("/run/proxifier/daemon.sock or /tmp/proxifier.sock")
                .default_value(initial_socket)
        });
        let set_connect_timeout = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("10")
                .default_value("10")
        });
        let conn_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter app, host, IP, rule, via..."));

        let sim_app = cx.new(|cx| InputState::new(window, cx).placeholder("app (e.g. curl)"));
        let sim_host =
            cx.new(|cx| InputState::new(window, cx).placeholder("host or IP (e.g. api.github.com)"));
        let sim_port = cx.new(|cx| InputState::new(window, cx).placeholder("port (443)"));
        let sim_uid = cx.new(|cx| InputState::new(window, cx).placeholder("uid (opt)"));
        let sim_cgroup = cx.new(|cx| InputState::new(window, cx).placeholder("cgroup path (opt)"));
        let sim_proto_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> =
                vec![SharedString::from("TCP"), SharedString::from("UDP")].into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });

        let new_rule_name = cx.new(|cx| InputState::new(window, cx).placeholder("Rule name"));
        let new_rule_apps =
            cx.new(|cx| InputState::new(window, cx).placeholder("Apps (e.g. firefox; curl)"));
        let new_rule_hosts =
            cx.new(|cx| InputState::new(window, cx).placeholder("Hosts (e.g. *.github.com)"));
        let new_rule_ports =
            cx.new(|cx| InputState::new(window, cx).placeholder("Ports (e.g. 80; 443)"));
        let new_rule_uids =
            cx.new(|cx| InputState::new(window, cx).placeholder("UIDs (e.g. 1000; 2000-2500)"));
        let new_rule_cgroups =
            cx.new(|cx| InputState::new(window, cx).placeholder("Cgroups (e.g. */docker-*.scope)"));
        let new_rule_containers =
            cx.new(|cx| InputState::new(window, cx).placeholder("Container IDs (opt)"));
        let new_rule_action_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> =
                vec![SharedString::from("Direct"), SharedString::from("Block")].into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });
        let new_rule_iface_select = cx.new(|cx| {
            let (items, selected) = nic_select_options(initial_lang, None);
            SelectState::new(
                items,
                Some(IndexPath::default().row(selected)),
                window,
                cx,
            )
        });
        let new_rule_iface_unavailable_select = cx.new(|cx| {
            SelectState::new(
                interface_unavailable_options(initial_lang),
                Some(IndexPath::default().row(0)),
                window,
                cx,
            )
        });
        let default_action_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> =
                vec![SharedString::from("Direct"), SharedString::from("Block")].into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });
        let default_action_subscription = cx.subscribe(
            &default_action_select,
            |this, _, event: &SelectEvent<SearchableVec<SharedString>>, cx| {
                let SelectEvent::Confirm(Some(value)) = event else {
                    return;
                };
                let selected = value.to_string();
                let Some((_, action)) = this
                    .available_rule_actions()
                    .into_iter()
                    .find(|(label, _)| label == &selected)
                else {
                    return;
                };
                this.save_profile_mutation(|profile| profile.default_action = action);
                cx.notify();
            },
        );
        let ppx_import_path = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Path to Proxifier .ppx XML file...")
        });

        let new_proxy_addr =
            cx.new(|cx| InputState::new(window, cx).placeholder("Address (127.0.0.1)"));
        let new_proxy_port = cx.new(|cx| InputState::new(window, cx).placeholder("Port (1080)"));
        let new_proxy_username =
            cx.new(|cx| InputState::new(window, cx).placeholder("Username"));
        let new_proxy_password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Password")
                .masked(true)
        });
        let new_proxy_proto_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> = vec![
                SharedString::from("SOCKS5"),
                SharedString::from("HTTPS"),
                SharedString::from("SOCKS4A"),
                SharedString::from("SOCKS4"),
            ]
            .into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });
        let delete_proxy_action_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> = vec![
                SharedString::from("Direct"),
                SharedString::from("Block"),
            ]
            .into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });

        let new_chain_id = cx.new(|cx| InputState::new(window, cx).placeholder("Chain ID"));
        let new_chain_recheck_secs = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("30")
                .default_value("30")
        });
        let new_chain_timeout_secs =
            cx.new(|cx| InputState::new(window, cx).placeholder("Default (opt)"));
        let new_chain_type_select = cx.new(|cx| {
            let items: SearchableVec<SharedString> = vec![
                SharedString::from(initial_lang.t("Simple (顺序多跳)", "Simple (Multi-hop)")),
                SharedString::from(
                    initial_lang.t("Redundancy (主备故障转移)", "Redundancy (Failover)"),
                ),
                SharedString::from(
                    initial_lang.t("LoadBalancing (加权负载均衡)", "LoadBalancing (Weighted)"),
                ),
            ]
            .into();
            SelectState::new(items, Some(IndexPath::default().row(0)), window, cx)
        });

        // With a tray, close the native window so it also leaves the taskbar. The
        // application-level restore task reopens it while the daemon keeps running.
        if tray.is_some() {
            window.on_window_should_close(cx, |_window, _cx| true);
        } else {
            let bridge_for_close = bridge.clone();
            window.on_window_should_close(cx, move |_window, cx| {
                bridge_for_close.shutdown_blocking(Duration::from_millis(1500));
                cx.quit();
                true
            });
        }

        let dock_log_editor = logs::new_log_editor(window, cx);
        let page_log_editor = logs::new_log_editor(window, cx);

        // Poll background IPC bridge updates, notification expirations, and
        // terminal connection retention at ~150ms.
        cx.spawn_in(window, async move |this, cx| {
            let mut last_duration_tick_sec = crate::state::current_unix_ms() / 1000;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;

                let batch = updates_rx
                    .lock()
                    .map(|rx| rx.try_iter().collect::<Vec<_>>())
                    .unwrap_or_default();
                let now_sec = crate::state::current_unix_ms() / 1000;
                let second_elapsed = now_sec != last_duration_tick_sec;
                if second_elapsed {
                    last_duration_tick_sec = now_sec;
                }

                let ok = this.update_in(cx, |app, window, cx| {
                    let mut effects = UpdateEffects::default();
                    for msg in batch {
                        effects.merge(app.handle_bridge_update(msg, window, cx));
                    }
                    app.flush_notifications(window, cx);
                    if app.state.prune_expired_connections() {
                        effects.repaint = true;
                    }
                    if second_elapsed
                        && app.active_tab == NavTab::Connections
                        && app.state.has_active_connections()
                    {
                        effects.repaint = true;
                    }

                    // Only repaint for state the currently visible page renders.
                    let mut repaint = effects.repaint
                        || (effects.connections && app.active_tab == NavTab::Connections);

                    // Logs are coalesced: only the visible editor is synced, and
                    // at most once per `LOG_REFRESH_INTERVAL`. The one repaint
                    // below makes the (inline) textarea draw the new document;
                    // per-event log storms no longer repaint the whole window.
                    if (effects.logs || app.logs_dirty)
                        && app.log_view_visible()
                        && app.last_log_sync.elapsed() >= LOG_REFRESH_INTERVAL
                    {
                        app.sync_visible_logs(window, cx);
                        repaint = true;
                    }

                    if repaint {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            state: UiState::new(socket_path),
            bridge,
            tray,
            active_tab: NavTab::Connections,
            page_slide: None,
            active_modal: None,
            lang: initial_lang,
            bottom_dock_open: true,
            bottom_dock_tab: BottomDockTab::TrafficGraph,
            autostart_enabled: crate::autostart::is_enabled(),
            socket_input,
            set_connect_timeout,
            conn_search,
            conn_sort: None,
            conn_col_widths: connections::DEFAULT_COL_WIDTHS,
            conn_resizing_col: None,
            conn_h_scroll: ScrollHandle::new(),
            conn_v_scroll: UniformListScrollHandle::new(),
            rule_col_widths: rules::DEFAULT_COL_WIDTHS,
            rule_resizing_col: None,
            rule_h_scroll: ScrollHandle::new(),
            rule_v_scroll: ScrollHandle::new(),
            dns_v_scroll: UniformListScrollHandle::new(),
            sim_app,
            sim_host,
            sim_port,
            sim_uid,
            sim_cgroup,
            sim_proto_select,
            new_rule_name,
            new_rule_apps,
            new_rule_hosts,
            new_rule_ports,
            new_rule_uids,
            new_rule_cgroups,
            new_rule_containers,
            new_rule_action_select,
            show_rule_advanced: false,
            new_rule_iface_select,
            new_rule_iface_unavailable_select,
            default_action_select,
            _default_action_subscription: default_action_subscription,
            rule_action_selects: Vec::new(),
            rule_action_subscriptions: Vec::new(),
            ppx_import_path,
            running_apps_picker: Vec::new(),
            show_app_picker: false,
            new_proxy_addr,
            new_proxy_port,
            new_proxy_auth_enabled: false,
            new_proxy_username,
            new_proxy_password,
            new_proxy_proto_select,
            delete_proxy_mode: crate::state::DeleteProxyMode::RemoveRules,
            delete_proxy_action_select,
            new_chain_id,
            new_chain_recheck_secs,
            new_chain_timeout_secs,
            new_chain_type_select,
            new_chain_fallback_direct: false,
            new_chain_members: Vec::new(),
            log_level_filter: None,
            log_verbosity: LogVerbosity::Normal,
            log_font_size: LogFontSize::Medium,
            dock_log_editor,
            page_log_editor,
            dock_log_view: logs::LogTextViewState::new(),
            page_log_view: logs::LogTextViewState::new(),
            logs_dirty: false,
            logs_force_scroll_bottom: false,
            // Allow the first batch of logs to render immediately.
            last_log_sync: Instant::now()
                .checked_sub(LOG_REFRESH_INTERVAL)
                .unwrap_or_else(Instant::now),
        }
    }

    /// Applies one bridge update and reports which parts of the UI it affects.
    /// Log and connection events are flagged separately so the poll loop can
    /// repaint only the corresponding visible view.
    fn handle_bridge_update(
        &mut self,
        msg: BridgeUpdate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> UpdateEffects {
        let mut effects = UpdateEffects {
            repaint: true,
            ..UpdateEffects::default()
        };
        match msg {
            BridgeUpdate::Connected => {
                let was_disconnected = !self.state.connected;
                self.state.connected = true;
                self.state.last_error = None;
                if was_disconnected {
                    self.state.push_notification(
                        NotificationKind::Success,
                        self.lang
                            .t("已连接到 proxifierd 守护进程", "Connected to proxifierd daemon"),
                    );
                }
            }
            BridgeUpdate::Disconnected(err) => {
                self.state.connected = false;
                self.state.last_error = Some(err);
            }
            BridgeUpdate::SocketChanged(new_sock) => {
                self.state.socket_path = new_sock;
            }
            BridgeUpdate::FullSnapshot {
                status,
                profile,
                health,
                connections,
                traffic_history,
                fake_ip_entries,
                logs,
            } => {
                self.state.connected = true;
                self.state.last_error = None;
                if let Some(ref tray) = self.tray {
                    tray.set_enabled(status.enabled);
                }
                self.state.status = Some(status);
                self.state.profile = Some(*profile);
                self.state.merge_health_snapshot(health);
                self.state.load_connections_snapshot(connections);
                self.state.traffic_samples.clear();
                for s in traffic_history.into_iter().take(MAX_UI_TRAFFIC_SAMPLES) {
                    self.state.traffic_samples.push_back(s);
                }
                self.state.fake_ip_entries = fake_ip_entries;
                self.state.replace_logs(logs);
                self.logs_dirty = true;
                self.logs_force_scroll_bottom = true;
                effects.logs = true;
            }
            BridgeUpdate::Event(ev) => {
                match &ev {
                    proxifier_ipc::DaemonEvent::Log { .. } => {
                        effects.repaint = false;
                        effects.logs = true;
                    }
                    proxifier_ipc::DaemonEvent::ConnectionOpened { .. }
                    | proxifier_ipc::DaemonEvent::ConnectionUpdated { .. }
                    | proxifier_ipc::DaemonEvent::ConnectionClosed { .. } => {
                        effects.repaint = false;
                        effects.connections = true;
                    }
                    proxifier_ipc::DaemonEvent::TrafficSample { .. } => {}
                    proxifier_ipc::DaemonEvent::ProfileReloaded { .. } => {}
                }
                self.state.apply_event(ev);
                if effects.logs {
                    self.logs_dirty = true;
                }
            }
            BridgeUpdate::Logs(entries) => {
                // Already formatted once by the bridge thread's batch; append
                // straight into the ring buffer.
                for entry in entries {
                    self.state.append_log(entry);
                }
                self.logs_dirty = true;
                effects.repaint = false;
                effects.logs = true;
            }
            BridgeUpdate::ConnectionUpdates(updates) => {
                self.state.apply_connection_updates(&updates);
                effects.repaint = false;
                effects.connections = true;
            }
            BridgeUpdate::Ack(msg) => {
                self.state.toast = Some(msg.clone());
                self.state.last_error = None;
                self.state.push_notification(NotificationKind::Success, msg);
            }
            BridgeUpdate::Error(err) => {
                self.state.last_error = Some(err.clone());
                self.state.checker_running = false;
                self.state.push_notification(NotificationKind::Error, err);
            }
            BridgeUpdate::CheckResults(results) => {
                self.state.checker_running = false;
                self.state.apply_check_results(&results);
                self.state.checker_results = results;
                let msg = self
                    .lang
                    .t("代理连通性检测已完成", "Proxy check completed")
                    .to_string();
                self.state.toast = Some(msg.clone());
                self.state.push_notification(NotificationKind::Info, msg);
            }
            BridgeUpdate::SimulateResult {
                summary,
                rule_name,
                action,
            } => {
                self.state.simulation = Some(SimulationOutput {
                    summary,
                    rule_name,
                    action,
                });
            }
            BridgeUpdate::FakeIpEntries(entries) => {
                self.state.fake_ip_entries = entries;
            }
            BridgeUpdate::DaemonUpdateAvailable(info) => {
                let became_available = self.state.daemon_update.is_none() && info.is_some();
                if let Some(ref new_info) = info
                    && self.state.dismissed_update_fingerprint.as_deref()
                        != Some(new_info.fingerprint.as_str())
                {
                    self.state.dismissed_update_fingerprint = None;
                }
                self.state.daemon_update = info;
                if became_available {
                    self.state.push_notification(
                        NotificationKind::Warning,
                        self.lang.t(
                            "检测到守护进程需要更新，请点击顶部横幅一键更新",
                            "Daemon update available; click the top banner to update",
                        ),
                    );
                }
            }
            BridgeUpdate::DaemonUpdateFinished => {
                self.state.daemon_updating = false;
            }
            BridgeUpdate::AppUpdateCheckFinished(result) => {
                self.state.app_update.checking = false;
                settings::show_update_result(result, self.lang, window, cx);
            }
            BridgeUpdate::AppUpdateDownloadProgress(progress) => {
                if self.state.app_update.downloading {
                    self.state.app_update.download_progress = Some(progress);
                }
            }
            BridgeUpdate::AppUpdateDownloadFinished(result) => {
                self.state.app_update.downloading = false;
                self.state.app_update.download_progress = None;
                let release_meta = self.state.app_update.downloading_release.take();
                match result {
                    Ok(path) => {
                        self.state.app_update.download_error = None;
                        let asset_name = path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("proxifier-update")
                            .to_string();
                        let (release_name, prerelease) =
                            release_meta.unwrap_or_else(|| (asset_name.clone(), false));
                        let pkg = DownloadedUpdate {
                            path,
                            release_name: release_name.clone(),
                            asset_name: asset_name.clone(),
                            prerelease,
                        };
                        self.state.app_update.downloaded = Some(pkg.clone());
                        let msg = if release_name == asset_name {
                            asset_name
                        } else {
                            format!("{release_name}\n{asset_name}")
                        };
                        self.state
                            .push_notification(NotificationKind::DownloadComplete(pkg), msg);
                    }
                    Err(err) => {
                        self.state.app_update.download_error = Some(err.clone());
                        let msg = match self.lang {
                            Lang::Zh => format!("下载更新包失败：{err}"),
                            Lang::En => format!("Update download failed: {err}"),
                        };
                        self.state.push_notification(NotificationKind::Error, msg);
                    }
                }
            }
            BridgeUpdate::AppUpdateDownloadCancelled => {
                self.state.app_update.downloading = false;
                self.state.app_update.download_progress = None;
                self.state.app_update.downloading_release = None;
                self.state.push_notification(
                    NotificationKind::Info,
                    self.lang.t("已取消下载更新包", "Update download cancelled"),
                );
            }
            BridgeUpdate::AppUpdateInstallFinished(result) => {
                self.state.app_update.installing = false;
                match result {
                    Ok(()) => {
                        let release_name = self
                            .state
                            .app_update
                            .downloaded
                            .take()
                            .map(|pkg| pkg.release_name)
                            .unwrap_or_default();
                        self.state.app_update.installed_release = Some(release_name);
                        self.state.push_notification(
                            NotificationKind::UpdateInstalled,
                            self.lang.t(
                                "新版本已安装完成，重启应用后生效。",
                                "The update has been installed. Restart the app to use the new version.",
                            ),
                        );
                    }
                    Err(InstallError::Cancelled) => {
                        self.state.push_notification(
                            NotificationKind::Info,
                            self.lang
                                .t("已取消安装更新", "Update installation cancelled"),
                        );
                    }
                    Err(InstallError::NotFound) => {
                        self.state.app_update.downloaded = None;
                        self.state.push_notification(
                            NotificationKind::Error,
                            self.lang.t(
                                "找不到安装包，请重新下载。",
                                "Package not found. Please download it again.",
                            ),
                        );
                    }
                    Err(InstallError::Unsupported) => {
                        self.state.push_notification(
                            NotificationKind::Warning,
                            self.lang.t(
                                "当前安装包不支持自动安装，请打开所在目录手动安装。",
                                "Automatic installation is unavailable for this package. Please install it manually.",
                            ),
                        );
                    }
                    Err(InstallError::Failed(err)) => {
                        let msg = match self.lang {
                            Lang::Zh => format!("安装更新失败：{err}"),
                            Lang::En => format!("Update installation failed: {err}"),
                        };
                        self.state.push_notification(NotificationKind::Error, msg);
                    }
                }
            }
        }
        effects
    }

    pub fn mark_logs_dirty(&mut self, force_bottom: bool) {
        self.logs_dirty = true;
        if force_bottom {
            self.logs_force_scroll_bottom = true;
        }
    }

    fn page_log_view_visible(&self) -> bool {
        self.active_tab == NavTab::Logs
    }

    fn dock_log_view_visible(&self) -> bool {
        self.bottom_dock_open && self.bottom_dock_tab == BottomDockTab::LiveLogs
    }

    fn log_view_visible(&self) -> bool {
        self.page_log_view_visible() || self.dock_log_view_visible()
    }

    /// Brings the visible log editor(s) up to date. Hidden editors are not
    /// touched; they resync from the retained ring buffer when shown again.
    pub fn sync_visible_logs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let force_bottom = self.logs_force_scroll_bottom;
        let epoch = self.state.log_epoch();
        let verbosity = self.log_verbosity;
        let level_filter = self.log_level_filter.clone();
        let mut synced = false;

        if self.dock_log_view_visible() {
            if let Some(editor) = logs::sync_log_view(
                &self.dock_log_editor,
                &mut self.dock_log_view,
                &self.state.logs,
                verbosity,
                level_filter.as_deref(),
                logs::DOCK_LOG_TAIL_LINES,
                epoch,
                force_bottom,
                window,
                cx,
            ) {
                self.dock_log_editor = editor;
            }
            synced = true;
        }
        if self.page_log_view_visible() {
            if let Some(editor) = logs::sync_log_view(
                &self.page_log_editor,
                &mut self.page_log_view,
                &self.state.logs,
                verbosity,
                level_filter.as_deref(),
                logs::PAGE_LOG_MAX_LINES,
                epoch,
                force_bottom,
                window,
                cx,
            ) {
                self.page_log_editor = editor;
            }
            synced = true;
        }

        if synced {
            self.logs_dirty = false;
            self.logs_force_scroll_bottom = false;
            self.last_log_sync = Instant::now();
        }
    }

    pub fn save_profile_mutation(&mut self, mutate: impl FnOnce(&mut proxifier_core::config::ProfileConfig)) {
        if let Some(mut profile) = self.state.profile.clone() {
            mutate(&mut profile);
            self.state.profile = Some(profile.clone());
            self.bridge.send(UiCommand::SaveProfile {
                profile: Box::new(profile),
                persist: true,
            });
        }
    }

    pub fn stop_process(&mut self, pid: u32, app_name: &str) {
        if pid <= 1 || pid == std::process::id() {
            self.state.push_notification(
                NotificationKind::Warning,
                self.lang.t(
                    "无法停止该系统或当前 UI 进程",
                    "Cannot stop this system or UI process",
                ),
            );
            return;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            self.state.push_notification(
                NotificationKind::Info,
                format!(
                    "{} {app_name} (PID {pid})",
                    self.lang.t("已停止进程", "Stopped process")
                ),
            );
        } else {
            let err = std::io::Error::last_os_error();
            let (kind, msg) = match err.raw_os_error() {
                Some(libc::EPERM) => (
                    NotificationKind::Error,
                    format!(
                        "{} {app_name} (PID {pid})",
                        self.lang.t("无权限停止进程", "Permission denied stopping")
                    ),
                ),
                Some(libc::ESRCH) => (
                    NotificationKind::Warning,
                    format!(
                        "{app_name} (PID {pid}) {}",
                        self.lang.t("已退出", "already exited")
                    ),
                ),
                _ => (
                    NotificationKind::Error,
                    format!(
                        "{} {app_name} (PID {pid}): {err}",
                        self.lang.t("停止进程失败", "Failed to stop")
                    ),
                ),
            };
            self.state.push_notification(kind, msg);
        }
    }

    #[allow(dead_code)]
    pub fn add_quick_app_rule(&mut self, app_name: String, action: RuleAction) {
        let label = match &action {
            RuleAction::Block => format!("Block {app_name}"),
            RuleAction::Direct => format!("Direct {app_name}"),
            RuleAction::Proxy { proxy_id } => {
                format!("{app_name} via {}", self.proxy_display_label(proxy_id))
            }
            RuleAction::Chain { chain_id } => format!("{app_name} via {chain_id}"),
        };
        self.save_profile_mutation(|profile| {
            profile.rules.insert(
                0,
                RuleConfig {
                    name: label,
                    enabled: true,
                    applications: vec![app_name],
                    target_hosts: Vec::new(),
                    target_ports: Vec::new(),
                    protocols: Vec::new(),
                    uids: Vec::new(),
                    cgroups: Vec::new(),
                    container_ids: Vec::new(),
                    interface: None,
                    interface_unavailable: Default::default(),
                    action,
                },
            );
        });
    }

    pub fn open_rule_editor(
        &mut self,
        edit_idx: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.show_app_picker = false;
        let actions = self.available_rule_actions();
        let selected_idx = if let Some(idx) = edit_idx
            && let Some(rule) = self
                .state
                .profile
                .as_ref()
                .and_then(|p| p.rules.get(idx))
                .cloned()
        {
            self.show_rule_advanced = rule.interface.is_some();
            let (iface_items, iface_selected) =
                nic_select_options(self.lang, rule.interface.as_deref());
            self.new_rule_iface_select.update(cx, |state, cx| {
                state.set_items(iface_items, window, cx);
                state.set_selected_index(
                    Some(IndexPath::default().row(iface_selected)),
                    window,
                    cx,
                );
            });
            let unavailable_idx = match rule.interface_unavailable {
                InterfaceUnavailableBehavior::UseSystemDefault => 0,
                InterfaceUnavailableBehavior::IgnoreRule => 1,
            };
            self.new_rule_iface_unavailable_select
                .update(cx, |state, cx| {
                    state.set_items(interface_unavailable_options(self.lang), window, cx);
                    state.set_selected_index(
                        Some(IndexPath::default().row(unavailable_idx)),
                        window,
                        cx,
                    );
                });
            self.new_rule_name
                .update(cx, |s, cx| s.set_value(rule.name, window, cx));
            self.new_rule_apps.update(cx, |s, cx| {
                s.set_value(rule.applications.join("; "), window, cx)
            });
            self.new_rule_hosts.update(cx, |s, cx| {
                s.set_value(rule.target_hosts.join("; "), window, cx)
            });
            self.new_rule_ports.update(cx, |s, cx| {
                s.set_value(rule.target_ports.join("; "), window, cx)
            });
            self.new_rule_uids
                .update(cx, |s, cx| s.set_value(rule.uids.join("; "), window, cx));
            self.new_rule_cgroups.update(cx, |s, cx| {
                s.set_value(rule.cgroups.join("; "), window, cx)
            });
            self.new_rule_containers.update(cx, |s, cx| {
                s.set_value(rule.container_ids.join("; "), window, cx)
            });
            actions
                .iter()
                .position(|(_, a)| a == &rule.action)
                .unwrap_or(0)
        } else {
            self.show_rule_advanced = false;
            let (iface_items, iface_selected) = nic_select_options(self.lang, None);
            self.new_rule_iface_select.update(cx, |state, cx| {
                state.set_items(iface_items, window, cx);
                state.set_selected_index(
                    Some(IndexPath::default().row(iface_selected)),
                    window,
                    cx,
                );
            });
            self.new_rule_iface_unavailable_select
                .update(cx, |state, cx| {
                    state.set_items(interface_unavailable_options(self.lang), window, cx);
                    state.set_selected_index(
                        Some(IndexPath::default().row(0)),
                        window,
                        cx,
                    );
                });
            self.new_rule_name
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_apps
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_hosts
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_ports
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_uids
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_cgroups
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_rule_containers
                .update(cx, |s, cx| s.set_value("", window, cx));
            0
        };
        let action_items: SearchableVec<SharedString> = actions
            .into_iter()
            .map(|(label, _)| SharedString::from(label))
            .collect::<Vec<_>>()
            .into();
        self.new_rule_action_select.update(cx, |state, cx| {
            state.set_items(action_items, window, cx);
            state.set_selected_index(Some(IndexPath::default().row(selected_idx)), window, cx);
        });
        self.active_modal = Some(ActiveModal::RuleEditor(edit_idx));
        cx.notify();
    }

    pub fn open_proxy_editor(
        &mut self,
        edit_idx: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(idx) = edit_idx
            && let Some(proxy) = self
                .state
                .profile
                .as_ref()
                .and_then(|p| p.proxies.get(idx))
                .cloned()
        {
            self.new_proxy_addr
                .update(cx, |s, cx| s.set_value(proxy.address, window, cx));
            self.new_proxy_port
                .update(cx, |s, cx| s.set_value(proxy.port.to_string(), window, cx));
            let (auth_enabled, username, password) = proxy
                .auth
                .map(|auth| (true, auth.username, auth.password))
                .unwrap_or_else(|| (false, String::new(), String::new()));
            self.new_proxy_auth_enabled = auth_enabled;
            self.new_proxy_username
                .update(cx, |s, cx| s.set_value(username, window, cx));
            self.new_proxy_password
                .update(cx, |s, cx| s.set_value(password, window, cx));
            let proto_idx = match proxy.protocol {
                ProxyProtocol::Socks5 => 0,
                ProxyProtocol::HttpConnect => 1,
                ProxyProtocol::Socks4a => 2,
                ProxyProtocol::Socks4 => 3,
            };
            self.new_proxy_proto_select.update(cx, |s, cx| {
                s.set_selected_index(Some(IndexPath::default().row(proto_idx)), window, cx);
            });
        } else {
            self.new_proxy_addr
                .update(cx, |s, cx| s.set_value("127.0.0.1", window, cx));
            self.new_proxy_port
                .update(cx, |s, cx| s.set_value("1080", window, cx));
            self.new_proxy_auth_enabled = false;
            self.new_proxy_username
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_proxy_password
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_proxy_proto_select.update(cx, |s, cx| {
                s.set_selected_index(Some(IndexPath::default().row(0)), window, cx);
            });
        }
        self.active_modal = Some(ActiveModal::ProxyEditor(edit_idx));
        cx.notify();
    }

    pub fn open_chain_editor(
        &mut self,
        edit_idx: Option<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let chain_type_items = SearchableVec::new(vec![
            SharedString::from(self.lang.t("Simple (顺序多跳)", "Simple (Multi-hop)")),
            SharedString::from(
                self.lang
                    .t("Redundancy (主备故障转移)", "Redundancy (Failover)"),
            ),
            SharedString::from(
                self.lang
                    .t("LoadBalancing (加权负载均衡)", "LoadBalancing (Weighted)"),
            ),
        ]);
        if let Some(idx) = edit_idx
            && let Some(chain) = self
                .state
                .profile
                .as_ref()
                .and_then(|p| p.chains.get(idx))
                .cloned()
        {
            self.new_chain_id
                .update(cx, |s, cx| s.set_value(chain.id, window, cx));
            self.new_chain_recheck_secs.update(cx, |s, cx| {
                s.set_value(chain.recheck_interval_secs.to_string(), window, cx)
            });
            self.new_chain_timeout_secs.update(cx, |s, cx| {
                s.set_value(
                    chain
                        .connect_timeout_secs
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    window,
                    cx,
                )
            });
            let type_idx = match chain.chain_type {
                ProxyChainType::Simple => 0,
                ProxyChainType::Redundancy => 1,
                ProxyChainType::LoadBalancing => 2,
            };
            self.new_chain_type_select.update(cx, |s, cx| {
                s.set_items(chain_type_items, window, cx);
                s.set_selected_index(Some(IndexPath::default().row(type_idx)), window, cx);
            });
            self.new_chain_fallback_direct = chain.fallback_direct;
            self.new_chain_members = chain.members;
        } else {
            self.new_chain_id
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_chain_recheck_secs
                .update(cx, |s, cx| s.set_value("30", window, cx));
            self.new_chain_timeout_secs
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.new_chain_type_select.update(cx, |s, cx| {
                s.set_items(chain_type_items, window, cx);
                s.set_selected_index(Some(IndexPath::default().row(0)), window, cx);
            });
            self.new_chain_fallback_direct = false;
            self.new_chain_members = self
                .state
                .profile
                .as_ref()
                .and_then(|p| p.proxies.first())
                .map(|first| {
                    vec![ProxyChainMember {
                        proxy_id: first.id.clone(),
                        enabled: true,
                        weight: 1,
                    }]
                })
                .unwrap_or_default();
        }
        self.active_modal = Some(ActiveModal::ChainEditor(edit_idx));
        cx.notify();
    }

    pub fn proxy_display_label(&self, proxy_id: &str) -> String {
        self.state
            .profile
            .as_ref()
            .and_then(|p| p.find_proxy(proxy_id))
            .map(|proxy| proxy.display_label())
            .unwrap_or_else(|| proxy_id.to_string())
    }

    pub fn format_action_label(&self, action: &RuleAction) -> String {
        match action {
            RuleAction::Direct => "Direct".into(),
            RuleAction::Block => "Block".into(),
            RuleAction::Proxy { proxy_id } => self
                .state
                .profile
                .as_ref()
                .and_then(|p| p.find_proxy(proxy_id))
                .map(|proxy| proxy.action_label())
                .unwrap_or_else(|| format!("Proxy: {proxy_id}")),
            RuleAction::Chain { chain_id } => format!("Chain: {chain_id}"),
        }
    }

    pub fn available_rule_actions(&self) -> Vec<(String, RuleAction)> {
        self.available_rule_actions_excluding(None)
    }

    pub fn available_rule_actions_excluding(
        &self,
        exclude_proxy_id: Option<&str>,
    ) -> Vec<(String, RuleAction)> {
        let mut out = vec![
            ("Direct".to_string(), RuleAction::Direct),
            ("Block".to_string(), RuleAction::Block),
        ];
        if let Some(ref p) = self.state.profile {
            for proxy in &p.proxies {
                if exclude_proxy_id == Some(proxy.id.as_str()) {
                    continue;
                }
                out.push((
                    proxy.action_label(),
                    RuleAction::Proxy {
                        proxy_id: proxy.id.clone(),
                    },
                ));
            }
            for chain in &p.chains {
                out.push((
                    format!("Chain: {}", chain.id),
                    RuleAction::Chain {
                        chain_id: chain.id.clone(),
                    },
                ));
            }
        }
        out
    }

    pub fn request_delete_proxy(
        &mut self,
        proxy_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(prof) = self.state.profile.as_ref() else {
            return;
        };

        // 3a. Check if the proxy is used by any proxy chain.
        let referencing_chains: Vec<String> = prof
            .chains
            .iter()
            .filter(|c| c.members.iter().any(|m| m.proxy_id == proxy_id))
            .map(|c| c.id.clone())
            .collect();
        if !referencing_chains.is_empty() {
            let chains_str = referencing_chains.join(", ");
            let msg = match self.lang {
                Lang::Zh => format!(
                    "该代理正被代理链（{chains_str}）使用，请先移除代理链中的使用"
                ),
                Lang::En => format!(
                    "This proxy is used by chain(s) ({chains_str}); remove it from the chain(s) first"
                ),
            };
            self.state.push_notification(NotificationKind::Error, msg);
            cx.notify();
            return;
        }

        // 3b. Check if the proxy is used by any rule (or default catch-all rule).
        let used_by_regular_rule = prof.rules.iter().any(|r| {
            matches!(&r.action, RuleAction::Proxy { proxy_id: pid } if pid == &proxy_id)
        });
        let used_by_default = matches!(
            &prof.default_action,
            RuleAction::Proxy { proxy_id: pid } if pid == &proxy_id
        );

        if used_by_regular_rule || used_by_default {
            let replacement_actions = self.available_rule_actions_excluding(Some(&proxy_id));
            let items: SearchableVec<SharedString> = replacement_actions
                .into_iter()
                .map(|(label, _)| SharedString::from(label))
                .collect::<Vec<_>>()
                .into();
            self.delete_proxy_action_select.update(cx, |state, cx| {
                state.set_items(items, window, cx);
                state.set_selected_index(Some(IndexPath::default().row(0)), window, cx);
            });
            self.delete_proxy_mode = if used_by_regular_rule {
                crate::state::DeleteProxyMode::RemoveRules
            } else {
                crate::state::DeleteProxyMode::ReassignAction
            };
            self.active_modal = Some(ActiveModal::DeleteProxyConfirm { proxy_id });
            cx.notify();
            return;
        }

        // Not referenced anywhere — delete immediately.
        self.save_profile_mutation(|p| {
            p.proxies.retain(|x| x.id != proxy_id);
        });
        cx.notify();
    }

    fn render_header(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.lang;
        let connected = self.state.connected;
        let enabled = self
            .state
            .status
            .as_ref()
            .map(|s| s.enabled)
            .unwrap_or(false);
        let leak_prevention = self
            .state
            .status
            .as_ref()
            .map(|s| s.leak_prevention)
            .unwrap_or(false);
        let profile_name = self
            .state
            .status
            .as_ref()
            .map(|s| s.profile_name.clone())
            .unwrap_or_else(|| lang.t("未连接", "Disconnected").into());
        let (tx_bps, rx_bps) = self.state.latest_rates();

        let title_bar = TitleBar::new().h(px(46.0)).on_close_window(cx.listener(
            |this, _, window, cx| {
                if this.tray.is_some() {
                    window.remove_window();
                } else {
                    this.bridge
                        .shutdown_blocking(Duration::from_millis(1500));
                    window.remove_window();
                    cx.quit();
                }
            },
        ));

        title_bar.child(
            h_flex()
                .flex_1()
                .h_full()
                .pr_3()
                .gap_3()
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .gap_3()
                        .items_center()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui_kit::FontWeight::BOLD)
                                .child("Proxifier Linux"),
                        )
                        .child(if connected {
                            Tag::color(ColorName::Green)
                                .small()
                                .child(lang.t("已连接", "Connected"))
                        } else {
                            Tag::color(ColorName::Red)
                                .small()
                                .child(lang.t("未连接", "Disconnected"))
                        })
                        .child(
                            Tag::secondary()
                                .small()
                                .child(format!("{}: {profile_name}", lang.t("配置", "Profile"))),
                        )
                        .child(
                            Switch::new("global-enable-switch")
                                .cursor_pointer()
                                .checked(enabled)
                                .label(if enabled {
                                    lang.t("拦截中", "Active")
                                } else {
                                    lang.t("已暂停", "Paused")
                                })
                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                    let next = *checked;
                                    if let Some(ref mut st) = this.state.status {
                                        st.enabled = next;
                                    }
                                    if let Some(ref tray) = this.tray {
                                        tray.set_enabled(next);
                                    }
                                    this.bridge.send(UiCommand::SetEnabled(next));
                                    cx.notify();
                                })),
                        )
                        .child(
                            Switch::new("leak-prevention-switch")
                                .cursor_pointer()
                                .checked(leak_prevention)
                                .label(if leak_prevention {
                                    lang.t("防泄露开", "Kill-Switch ON")
                                } else {
                                    lang.t("防泄露关", "Fail-Open")
                                })
                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                    let next = *checked;
                                    if let Some(ref mut st) = this.state.status {
                                        st.leak_prevention = next;
                                    }
                                    this.bridge.send(UiCommand::SetLeakPrevention(next));
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!(
                                    "↑ {}  ↓ {}",
                                    format_rate(tx_bps),
                                    format_rate(rx_bps)
                                )),
                        )
                        .child(
                            Button::new("hdr-check-proxies")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(if self.state.checker_running {
                                    lang.t("检测中...", "Checking...")
                                } else {
                                    lang.t("代理检测", "Checker")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.checker_running = true;
                                    this.active_modal = Some(ActiveModal::ProxyChecker);
                                    this.bridge.send(UiCommand::CheckProxies {
                                        proxy_id: None,
                                        options: ProxyCheckOptions::default(),
                                    });
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("hdr-reload")
                                .cursor_pointer()
                                .small()
                                .outline()
                                .label(lang.t("重载", "Reload"))
                                .on_click(cx.listener(|this, _, _, _| {
                                    this.bridge.send(UiCommand::ReloadProfile);
                                })),
                        )
                        .child(
                            Button::new("hdr-lang")
                                .cursor_pointer()
                                .small()
                                .outline()
                                .label(lang.badge())
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.lang = this.lang.toggle();
                                    if let Some(ref tray) = this.tray {
                                        tray.set_lang(this.lang);
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("hdr-theme")
                                .cursor_pointer()
                                .small()
                                .outline()
                                .label(if Appearance::global(cx).is_dark() {
                                    lang.t("亮色", "Light")
                                } else {
                                    lang.t("暗色", "Dark")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let mut appearance = Appearance::global(cx);
                                    appearance.mode = if appearance.is_dark() {
                                        ThemeMode::Light
                                    } else {
                                        ThemeMode::Dark
                                    };
                                    this.set_appearance(appearance, cx);
                                })),
                        ),
                ),
        )
    }

    /// Switches the theme mode or accent and remembers the choice for the
    /// next launch.
    pub fn set_appearance(&mut self, appearance: Appearance, cx: &mut Context<Self>) {
        if let Err(err) = appearance.apply_and_save(cx) {
            let msg = format!(
                "{}: {err}",
                self.lang.t("保存外观设置失败", "Failed to save appearance settings")
            );
            self.state.push_notification(NotificationKind::Error, msg);
        }
        cx.notify();
    }

    /// Offset and opacity of the incoming page for the current frame, or
    /// `None` once the tab-switch transition has finished. Schedules the next
    /// frame while the transition runs.
    fn page_slide_frame(&mut self, window: &Window) -> Option<(f32, f32)> {
        let (started, from) = self.page_slide?;
        let t = started.elapsed().as_secs_f32() / PAGE_SLIDE_DURATION.as_secs_f32();
        if t >= 1.0 {
            self.page_slide = None;
            return None;
        }
        window.request_animation_frame();
        let eased = gpui_kit::ease_out_quint()(t);
        Some((from * (1.0 - eased), eased))
    }

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let active_conns = self
            .state
            .status
            .as_ref()
            .map(|s| s.active_connections)
            .unwrap_or(0);
        let rules_cnt = self
            .state
            .profile
            .as_ref()
            .map(|p| p.rules.len())
            .unwrap_or(0);
        let proxies_cnt = self
            .state
            .profile
            .as_ref()
            .map(|p| p.proxies.len())
            .unwrap_or(0);
        let chains_cnt = self
            .state
            .profile
            .as_ref()
            .map(|p| p.chains.len())
            .unwrap_or(0);
        let fake_ip_cnt = self.state.fake_ip_entries.len();
        let logs_cnt = self.state.logs.len();

        let lang = self.lang;
        let nav_items: [(NavTab, &str, String); 7] = [
            (
                NavTab::Connections,
                lang.t("实时连接", "Connections"),
                active_conns.to_string(),
            ),
            (
                NavTab::Traffic,
                lang.t("流量统计", "Traffic & Stats"),
                String::new(),
            ),
            (NavTab::Rules, lang.t("代理规则", "Rules"), rules_cnt.to_string()),
            (
                NavTab::Proxies,
                lang.t("代理与链", "Proxies & Chains"),
                format!("{proxies_cnt}/{chains_cnt}"),
            ),
            (
                NavTab::Dns,
                lang.t("DNS 解析", "DNS & Fake-IP"),
                fake_ip_cnt.to_string(),
            ),
            (NavTab::Logs, lang.t("运行日志", "Logs"), logs_cnt.to_string()),
            (NavTab::Settings, lang.t("系统设置", "Settings"), String::new()),
        ];

        let ebpf_status = match &self.state.status {
            Some(s) if s.ebpf_attached => (
                lang.t("eBPF: 已挂载 (12 钩子)", "eBPF: Attached (12 hooks)"),
                theme.success,
            ),
            Some(_) => (
                lang.t("eBPF: 预览模式 (Dry-Run)", "eBPF: Dry-Run Mode"),
                theme.warning,
            ),
            None => (lang.t("eBPF: 未连接", "eBPF: Offline"), theme.danger),
        };
        let dns_status = self
            .state
            .status
            .as_ref()
            .map(|s| {
                format!(
                    "DNS: {:?} ({}={})",
                    s.dns_mode,
                    lang.t("代理", "proxy"),
                    s.effective_proxy_dns
                )
            })
            .unwrap_or_else(|| "DNS: --".into());

        // One highlight shared by all items, so switching tabs slides it from
        // the old item to the new one. `sidebar_accent` rather than `accent`:
        // in the light theme `accent` is nearly the sidebar color itself.
        let selected_ix = nav_items
            .iter()
            .position(|(tab, ..)| *tab == self.active_tab)
            .unwrap_or(0);
        let highlight_top = rems(selected_ix as f32 * (NAV_ITEM_HEIGHT + NAV_ITEM_GAP));
        let nav_highlight = div()
            .absolute()
            .left_0()
            .right_0()
            .h(rems(NAV_ITEM_HEIGHT))
            .rounded_md()
            .bg(theme.sidebar_accent)
            .child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(8.0))
                    .bottom(px(8.0))
                    .w(px(3.0))
                    .rounded_full()
                    .bg(theme.sidebar_primary),
            )
            .with_spring(
                "nav-highlight",
                SpringAnimation::new(NAV_HIGHLIGHT_SPRING)
                    .to(highlight_top)
                    .with_epsilon(0.01),
                |el, top| el.top(top),
            );

        v_flex()
            .w(px(210.0))
            .h_full()
            .justify_between()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.border)
            .p_2()
            .child(
                v_flex()
                    .relative()
                    .flex_1()
                    .gap(rems(NAV_ITEM_GAP))
                    .overflow_y_scrollbar()
                    // Painted first so it sits under the item labels.
                    .child(nav_highlight)
                    .children(nav_items.into_iter().map(|(tab, label, badge)| {
                        let selected = self.active_tab == tab;
                        let fg = if selected {
                            theme.sidebar_accent_foreground
                        } else {
                            theme.foreground
                        };
                        div()
                            .id(SharedString::from(format!("nav-{label}")))
                            .flex()
                            .flex_row()
                            .flex_shrink_0()
                            .items_center()
                            .justify_between()
                            .h(rems(NAV_ITEM_HEIGHT))
                            .px_3()
                            .rounded_md()
                            .cursor_pointer()
                            .text_color(fg)
                            .text_sm()
                            .when(selected, |el| {
                                el.font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            })
                            .when(!selected, |el| {
                                el.hover(|s| s.bg(theme.sidebar_accent.opacity(0.5)))
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if tab != this.active_tab && !cx.reduce_motion() {
                                    let offset = page_slide_offset(this.active_tab, tab);
                                    this.page_slide = Some((Instant::now(), offset));
                                }
                                this.active_tab = tab;
                                if tab == NavTab::Dns {
                                    this.bridge.send(UiCommand::RefreshDnsCache);
                                }
                                if tab == NavTab::Settings
                                    && let Some(ref prof) = this.state.profile
                                {
                                    let timeout = prof.daemon.connect_timeout_secs.to_string();
                                    this.set_connect_timeout
                                        .update(cx, |s, cx| s.set_value(timeout, window, cx));
                                }
                                if tab == NavTab::Logs {
                                    this.sync_visible_logs(window, cx);
                                }
                                cx.notify();
                            }))
                            .child(label)
                            .when(!badge.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(badge),
                                )
                            })
                    })),
            )
            .child(
                v_flex()
                    .gap_1()
                    .p_2()
                    .rounded_md()
                    .bg(theme.secondary)
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(ebpf_status.1)
                            .child(ebpf_status.0),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(dns_status),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .overflow_hidden()
                            .child(self.state.socket_path.clone()),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(
                                Button::new("sidebar-refresh")
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .flex_1()
                                    .label(lang.t("重连 / 同步", "Sync"))
                                    .on_click(cx.listener(|this, _, _, _| {
                                        this.bridge.send(UiCommand::RefreshAll);
                                    })),
                            )
                            .child(
                                Button::new("sidebar-restart-daemon")
                                    .cursor_pointer()
                                    .xsmall()
                                    .secondary()
                                    .flex_1()
                                    .label(lang.t("重启服务", "Restart"))
                                    .on_click(cx.listener(|this, _, _, _| {
                                        this.bridge.send(UiCommand::RestartDaemon);
                                    })),
                            ),
                    ),
            )
    }

    fn render_banner(&mut self, cx: &mut Context<Self>) -> Option<gpui_kit::AnyElement> {
        let theme = cx.theme().clone();
        if let Some(update_info) = self.state.visible_daemon_update().cloned() {
            let lang = self.lang;
            let updating = self.state.daemon_updating;
            let disconnected = !self.state.connected;
            let reason = match lang {
                Lang::Zh => update_info.reason_zh.clone(),
                Lang::En => update_info.reason_en.clone(),
            };
            let btn_label = if updating {
                lang.t("正在更新守护进程...", "Updating Daemon...")
            } else if disconnected && update_info.will_install_systemd {
                lang.t(
                    "一键更新并启动守护进程 (Polkit)",
                    "Update & Start Daemon (Polkit)",
                )
            } else if update_info.will_install_systemd {
                lang.t(
                    "一键安装并重启守护进程 (Polkit)",
                    "Install & Restart Daemon (Polkit)",
                )
            } else {
                lang.t("立即更新守护进程 (Polkit)", "Update Daemon Now (Polkit)")
            };
            let fp = update_info.fingerprint.clone();

            return Some(
                h_flex()
                    .w_full()
                    .px_4()
                    .py_2()
                    .gap_3()
                    .justify_between()
                    .items_center()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                Tag::color(ColorName::Yellow)
                                    .small()
                                    .child(lang.t("守护进程需要更新", "Daemon Update Required")),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::MEDIUM)
                                    .child(reason),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                Button::new("banner-update-daemon")
                                    .cursor_pointer()
                                    .small()
                                    .primary()
                                    .disabled(updating)
                                    .label(btn_label)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.state.daemon_updating {
                                            return;
                                        }
                                        this.state.daemon_updating = true;
                                        this.state.push_notification(
                                            NotificationKind::Info,
                                            this.lang.t(
                                                "正在请求管理员权限更新守护进程...",
                                                "Requesting privileges to update daemon...",
                                            ),
                                        );
                                        this.bridge.send(UiCommand::UpdateDaemon);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("banner-recheck-daemon")
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label(lang.t("重新检测", "Re-check"))
                                    .on_click(cx.listener(|this, _, _, _| {
                                        this.bridge.send(UiCommand::RefreshAll);
                                    })),
                            )
                            .child(
                                Button::new("banner-dismiss-update")
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label(lang.t("稍后提醒", "Later"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.state.dismissed_update_fingerprint = Some(fp.clone());
                                        cx.notify();
                                    })),
                            ),
                    )
                    .into_any_element(),
            );
        }

        if !self.state.connected {
            let err_detail = self
                .state
                .last_error
                .clone()
                .unwrap_or_else(|| format!("正在尝试连接 {} ...", self.state.socket_path));
            let toast_note = self.state.toast.clone();
            return Some(
                v_flex()
                    .w_full()
                    .px_4()
                    .py_3()
                    .gap_2()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        Tag::color(ColorName::Yellow)
                                            .small()
                                            .child("后台守护进程未运行"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                            .child("请启动 proxifierd 以启用透明代理，或一键开启本地预览模式："),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(
                                        Button::new("assist-start-ebpf")
                                            .cursor_pointer()
                                            .small()
                                            .primary()
                                            .label("启动完整 eBPF 服务 (Polkit 提权)")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let target = std::path::PathBuf::from(
                                                    "/run/proxifier/daemon.sock",
                                                );
                                                this.state.toast = Some(
                                                    "正在请求管理员权限启动 proxifierd...".into(),
                                                );
                                                this.bridge.send(UiCommand::StartDaemon {
                                                    dry_run: false,
                                                    target_socket: target,
                                                });
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("assist-start-dryrun")
                                            .cursor_pointer()
                                            .small()
                                            .secondary()
                                            .label("一键本地预览 (免 Root / Dry-Run)")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let sock = "/tmp/proxifier.sock";
                                                this.socket_input.update(cx, |s, cx| {
                                                    s.set_value(sock, window, cx)
                                                });
                                                this.state.toast = Some(
                                                    "正在启动本地 Dry-Run 守护进程...".into(),
                                                );
                                                this.bridge.send(UiCommand::StartDaemon {
                                                    dry_run: true,
                                                    target_socket: std::path::PathBuf::from(sock),
                                                });
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("IPC Socket:"),
                            )
                            .child(div().w(px(300.0)).child(Input::new(&self.socket_input).small()))
                            .child(
                                Button::new("assist-connect-custom")
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label("连接 / 重试")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let raw = this.socket_input.read(cx).value().trim().to_string();
                                        if !raw.is_empty() {
                                            this.bridge.send(UiCommand::SwitchSocket(
                                                std::path::PathBuf::from(raw),
                                            ));
                                        } else {
                                            this.bridge.send(UiCommand::RefreshAll);
                                        }
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("assist-preset-sys")
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label("/run/proxifier/daemon.sock")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let sock = "/run/proxifier/daemon.sock";
                                        this.socket_input
                                            .update(cx, |s, cx| s.set_value(sock, window, cx));
                                        this.bridge.send(UiCommand::SwitchSocket(
                                            std::path::PathBuf::from(sock),
                                        ));
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("assist-preset-tmp")
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label("/tmp/proxifier.sock")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let sock = "/tmp/proxifier.sock";
                                        this.socket_input
                                            .update(cx, |s, cx| s.set_value(sock, window, cx));
                                        this.bridge.send(UiCommand::SwitchSocket(
                                            std::path::PathBuf::from(sock),
                                        ));
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(if let Some(note) = toast_note {
                                format!("{note}  ({err_detail})")
                            } else {
                                format!("连接状态: {err_detail}")
                            }),
                    )
                    .into_any_element(),
            );
        }

        // Connected state toasts and errors are displayed as floating bottom-right notifications.
        None
    }

    fn flush_notifications(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pending = self.state.take_notifications();
        if pending.is_empty() {
            return;
        }
        let lang = self.lang;
        let app_weak = cx.weak_entity();
        for item in pending {
            let notif_type = match item.kind {
                NotificationKind::Success
                | NotificationKind::DownloadComplete(_)
                | NotificationKind::UpdateInstalled => NotificationType::Success,
                NotificationKind::Error => NotificationType::Error,
                NotificationKind::Warning => NotificationType::Warning,
                NotificationKind::Info => NotificationType::Info,
            };
            let full_message = item.message;
            let html = escape_html_for_text_view(&full_message);
            let view = cx.new(|cx| TextViewState::html(&html, cx).selectable(true));
            let nid = item.id;
            let note = Notification::new()
                .with_type(notif_type)
                .placement(Anchor::BottomRight)
                .content(move |_, _, cx| {
                    let theme = cx.theme();
                    let view_for_menu = view.clone();
                    let msg_for_menu = full_message.clone();
                    div()
                        .id(SharedString::from(format!("notif-msg-{nid}")))
                        .w_full()
                        .min_w_0()
                        .max_h(px(180.0))
                        .overflow_y_scrollbar()
                        .child(
                            TextView::new(&view)
                                .selectable(true)
                                .w_full()
                                .text_xs()
                                .text_color(theme.foreground),
                        )
                        .context_menu(move |menu, _window, cx| {
                            let selected = view_for_menu.read(cx).selected_text();
                            let has_sel = !selected.is_empty();
                            let all_copy = msg_for_menu.clone();
                            menu.item(
                                PopupMenuItem::new(lang.t("复制", "Copy"))
                                    .disabled(!has_sel)
                                    .on_click(move |_, _, cx| {
                                        if !selected.is_empty() {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                selected.clone(),
                                            ));
                                        }
                                    }),
                            )
                            .item(
                                PopupMenuItem::new(lang.t("复制全部", "Copy All"))
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            all_copy.clone(),
                                        ));
                                    }),
                            )
                        })
                        .into_any_element()
                });
            let note = match item.kind {
                NotificationKind::DownloadComplete(pkg) => {
                    let can_install = detect_install_method(&pkg.path).supports_direct_install();
                    let app_weak = app_weak.clone();
                    note.id::<crate::state::AppUpdateState>()
                        .title(lang.t("更新包已下载完成", "Update Package Ready"))
                        .autohide(false)
                        .action(move |_, _, cx| {
                            let pkg = pkg.clone();
                            let app_weak = app_weak.clone();
                            Button::new("open-downloaded-package")
                                .primary()
                                .label(if can_install {
                                    lang.t("安装更新", "Install Update")
                                } else {
                                    lang.t("查看安装包", "View Package")
                                })
                                .on_click(cx.listener(move |note, _, window, cx| {
                                    note.dismiss(window, cx);
                                    settings::show_downloaded_update_dialog(
                                        pkg.clone(),
                                        lang,
                                        app_weak.clone(),
                                        window,
                                        cx,
                                    );
                                }))
                        })
                }
                NotificationKind::UpdateInstalled => note
                    .id::<crate::state::AppUpdateState>()
                    .title(lang.t("更新安装完成", "Update Installed"))
                    .autohide(false)
                    .action(move |_, _, cx| {
                        Button::new("restart-after-update")
                            .primary()
                            .label(lang.t("立即重启", "Restart Now"))
                            .on_click(cx.listener(move |note, _, window, cx| {
                                note.dismiss(window, cx);
                                settings::trigger_app_restart(lang, window, cx);
                            }))
                    }),
                _ => note,
            };
            window.push_notification(note, cx);
        }
    }

    fn render_bottom_dock(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.lang;
        let dock_tab = self.bottom_dock_tab;

        v_flex()
            .size_full()
            .bg(theme.background)
            .border_t_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .w_full()
                    .h(px(34.0))
                    .px_3()
                    .gap_2()
                    .items_center()
                    .justify_between()
                    .bg(theme.secondary)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("dock-tab-graph")
                                    .cursor_pointer()
                                    .xsmall()
                                    .with_variant(if dock_tab == BottomDockTab::TrafficGraph {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Ghost
                                    })
                                    .label(lang.t("实时流量图", "Traffic Graph"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.bottom_dock_tab = BottomDockTab::TrafficGraph;
                                        this.bottom_dock_open = true;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("dock-tab-logs")
                                    .cursor_pointer()
                                    .xsmall()
                                    .with_variant(if dock_tab == BottomDockTab::LiveLogs {
                                        gpui_kit::component::button::ButtonVariant::Primary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Ghost
                                    })
                                    .label(format!(
                                        "{} ({})",
                                        lang.t("实时日志", "Live Logs"),
                                        self.state.logs.len()
                                    ))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.bottom_dock_tab = BottomDockTab::LiveLogs;
                                        this.bottom_dock_open = true;
                                        this.sync_visible_logs(window, cx);
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        Button::new("dock-collapse")
                            .cursor_pointer()
                            .xsmall()
                            .ghost()
                            .label(if self.bottom_dock_open {
                                lang.t("折叠", "Collapse")
                            } else {
                                lang.t("展开", "Expand")
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.bottom_dock_open = !this.bottom_dock_open;
                                if this.bottom_dock_open
                                    && this.bottom_dock_tab == BottomDockTab::LiveLogs
                                {
                                    this.sync_visible_logs(window, cx);
                                }
                                cx.notify();
                            })),
                    ),
            )
            .child(div().flex_1().w_full().overflow_hidden().child(
                match dock_tab {
                    BottomDockTab::TrafficGraph => {
                        traffic::render_compact_traffic_chart(self, cx).into_any_element()
                    }
                    BottomDockTab::LiveLogs => {
                        logs::render_compact_log_tail(self, cx).into_any_element()
                    }
                },
            ))
    }
}

impl Render for ProxifierApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.flush_notifications(window, cx);
        let theme = cx.theme().clone();
        let lang = self.lang;
        let active_page = match self.active_tab {
            NavTab::Connections => connections::render(self, cx).into_any_element(),
            NavTab::Traffic => traffic::render(self, cx).into_any_element(),
            NavTab::Rules => rules::render(self, window, cx).into_any_element(),
            NavTab::Proxies => proxies::render(self, cx).into_any_element(),
            NavTab::Dns => dns::render(self, cx).into_any_element(),
            NavTab::Logs => logs::render(self, cx).into_any_element(),
            NavTab::Settings => settings::render(self, cx).into_any_element(),
        };
        // The outer box clips the page while it is offset, so it never draws
        // over the header or the bottom dock.
        let page_slide = self.page_slide_frame(window);
        let active_page = div()
            .size_full()
            .overflow_hidden()
            .child(
                div()
                    .relative()
                    .size_full()
                    .when_some(page_slide, |el, (offset, opacity)| {
                        el.top(px(offset)).opacity(opacity)
                    })
                    .child(active_page),
            )
            .into_any_element();

        let center_content = if self.bottom_dock_open {
            v_resizable("proxifier-main-vsplit")
                .child(resizable_panel().child(active_page))
                .child(
                    resizable_panel()
                        .size(px(210.0))
                        .child(self.render_bottom_dock(cx)),
                )
                .into_any_element()
        } else {
            v_flex()
                .size_full()
                .child(div().flex_1().w_full().overflow_hidden().child(active_page))
                .child(
                    h_flex()
                        .w_full()
                        .h(px(32.0))
                        .px_3()
                        .items_center()
                        .justify_between()
                        .bg(theme.secondary)
                        .border_t_1()
                        .border_color(theme.border)
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(lang.t("底部面板已折叠", "Bottom Dock collapsed")),
                        )
                        .child(
                            Button::new("dock-reopen")
                                .cursor_pointer()
                                .xsmall()
                                .ghost()
                                .label(lang.t("展开流量图 / 日志", "Expand Graph / Logs"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.bottom_dock_open = true;
                                    if this.bottom_dock_tab == BottomDockTab::LiveLogs {
                                        this.sync_visible_logs(window, cx);
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .into_any_element()
        };

        v_flex()
            .relative()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                if let Some((col_idx, start_x, start_w)) = this.conn_resizing_col {
                    if !ev.dragging() {
                        this.conn_resizing_col = None;
                        cx.notify();
                        return;
                    }
                    let delta = f32::from(ev.position.x) - start_x;
                    let min_w = connections::MIN_COL_WIDTHS[col_idx];
                    this.conn_col_widths[col_idx] = (start_w + delta).clamp(min_w, 800.0);
                    cx.notify();
                } else if let Some((col_idx, start_x, start_w)) = this.rule_resizing_col {
                    if !ev.dragging() {
                        this.rule_resizing_col = None;
                        cx.notify();
                        return;
                    }
                    let delta = f32::from(ev.position.x) - start_x;
                    let min_w = rules::MIN_COL_WIDTHS[col_idx];
                    this.rule_col_widths[col_idx] = (start_w + delta).clamp(min_w, 800.0);
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    let cleared_conn = this.conn_resizing_col.take().is_some();
                    let cleared_rule = this.rule_resizing_col.take().is_some();
                    if cleared_conn || cleared_rule {
                        cx.notify();
                    }
                }),
            )
            .child(self.render_header(cx))
            .children(self.render_banner(cx))
            .child(
                h_flex()
                    .flex_1()
                    .w_full()
                    .overflow_hidden()
                    .child(self.render_sidebar(cx))
                    .child(div().flex_1().h_full().overflow_hidden().child(center_content)),
            )
            .children(modals::render_overlay(self, cx))
    }
}

fn escape_html_for_text_view(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("<br/>");
            }
            '\n' => out.push_str("<br/>"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_slides_down_for_tabs_above_and_up_for_tabs_below() {
        assert!(page_slide_offset(NavTab::Logs, NavTab::Connections) < 0.0);
        assert!(page_slide_offset(NavTab::Connections, NavTab::Logs) > 0.0);
        assert!(page_slide_offset(NavTab::Settings, NavTab::Dns) < 0.0);
        assert_eq!(page_slide_offset(NavTab::Rules, NavTab::Rules), 0.0);
    }
}
