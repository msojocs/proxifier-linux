use std::path::Path;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::Input;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::progress::ProgressCircle;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{Select, SelectItem, SelectState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme, ColorName, Disableable, IndexPath, Sizable, ThemeMode, WindowExt,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, transparent_black, Anchor, App, AppContext, Context, FontWeight, InteractiveElement,
    IntoElement, ParentElement, SharedString, StatefulInteractiveElement, Styled, Window,
};

use crate::appearance::{Accent, Appearance};
use crate::i18n::Lang;
use crate::ipc_bridge::UiCommand;
use crate::state::{
    format_bytes, format_rate, ActiveModal, DownloadedUpdate, NotificationKind,
};
use crate::updater::{
    detect_install_method, restart_current_app, select_default_asset, ReleaseAsset, UpdateChannel,
    UpdateCheckResult, CURRENT_VERSION,
};
use crate::views::ProxifierApp;

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let appearance = Appearance::global(cx);
    let enabled = app
        .state
        .status
        .as_ref()
        .map(|s| s.enabled)
        .unwrap_or(false);
    let daemon_cfg = app
        .state
        .profile
        .as_ref()
        .map(|p| p.daemon.clone())
        .unwrap_or_default();

    v_flex()
        .size_full()
        .p_4()
        .gap_4()
        .overflow_y_scrollbar()
        .child(
            // Section 1: Appearance & Language
            v_flex()
                .w_full()
                .flex_shrink_0()
                .p_4()
                .gap_3()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t("常规与界面", "General & Appearance")),
                )
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(lang.t("界面语言", "Interface Language")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(lang.t(
                                            "在中英文界面之间实时切换",
                                            "Switch between Simplified Chinese and English immediately",
                                        )),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("set-lang-zh")
                                        .cursor_pointer()
                                        .small()
                                        .with_variant(if lang == Lang::Zh {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        })
                                        .label("简体中文")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.lang = Lang::Zh;
                                            if let Some(ref tray) = this.tray {
                                                tray.set_lang(this.lang);
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("set-lang-en")
                                        .cursor_pointer()
                                        .small()
                                        .with_variant(if lang == Lang::En {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        })
                                        .label("English")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.lang = Lang::En;
                                            if let Some(ref tray) = this.tray {
                                                tray.set_lang(this.lang);
                                            }
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(lang.t("明暗模式", "Light / Dark Mode")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(lang.t(
                                            "切换暗色或亮色界面主题，下次启动时沿用",
                                            "Switch between dark and light themes, kept for the next launch",
                                        )),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("set-theme-dark")
                                        .cursor_pointer()
                                        .small()
                                        .with_variant(if appearance.is_dark() {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        })
                                        .label(lang.t("暗色", "Dark"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let mut appearance = Appearance::global(cx);
                                            appearance.mode = ThemeMode::Dark;
                                            this.set_appearance(appearance, cx);
                                        })),
                                )
                                .child(
                                    Button::new("set-theme-light")
                                        .cursor_pointer()
                                        .small()
                                        .with_variant(if !appearance.is_dark() {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        })
                                        .label(lang.t("亮色", "Light"))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let mut appearance = Appearance::global(cx);
                                            appearance.mode = ThemeMode::Light;
                                            this.set_appearance(appearance, cx);
                                        })),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(lang.t("主题色", "Accent Color")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(lang.t(
                                            "按钮、开关与选中标签使用的强调色，下次启动时沿用",
                                            "Color of buttons, switches and the selected tab, kept for the next launch",
                                        )),
                                ),
                        )
                        .child(
                            h_flex().gap_1().children(
                                Accent::ALL
                                    .into_iter()
                                    .map(|accent| accent_swatch(accent, appearance, lang, cx)),
                            ),
                        ),
                )
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .pt_2()
                        .border_t_1()
                        .border_color(theme.border.opacity(0.4))
                        .child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(lang.t("开机自启动", "Launch at Login")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(lang.t(
                                            "登录桌面后自动静默启动，仅显示在系统托盘，不显示主界面",
                                            "Start silently in the system tray on desktop login without showing the main window",
                                        )),
                                ),
                        )
                        .child(
                            Switch::new("set-autostart")
                                .cursor_pointer()
                                .checked(app.autostart_enabled)
                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                    let next = *checked;
                                    match crate::autostart::set_enabled(
                                        next,
                                        &this.state.socket_path,
                                    ) {
                                        Ok(()) => {
                                            this.autostart_enabled = next;
                                            let msg = if next {
                                                this.lang.t(
                                                    "已开启开机自启动（登录后静默启动到托盘）",
                                                    "Launch at login enabled (starts silently in system tray)",
                                                )
                                            } else {
                                                this.lang.t(
                                                    "已关闭开机自启动",
                                                    "Launch at login disabled",
                                                )
                                            };
                                            this.state
                                                .push_notification(NotificationKind::Success, msg);
                                        }
                                        Err(err) => {
                                            this.autostart_enabled =
                                                crate::autostart::is_enabled();
                                            let msg = format!(
                                                "{}: {err}",
                                                this.lang.t(
                                                    "更新开机自启动设置失败",
                                                    "Failed to update launch-at-login setting",
                                                )
                                            );
                                            this.state
                                                .push_notification(NotificationKind::Error, msg);
                                        }
                                    }
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            // Section 2: Proxifier-style Traffic Interception & Safety Switches
            v_flex()
                .w_full()
                .flex_shrink_0()
                .p_4()
                .gap_3()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t(
                            "流量接管与安全选项",
                            "Traffic Handling & Safety Options",
                        )),
                )
                .child(setting_switch_row(
                    "set-global-enable",
                    lang.t("启用全局透明代理拦截", "Enable Global Transparent Interception"),
                    lang.t(
                        "开启或暂停 eBPF 内核 cgroup v2 流量拦截（暂停时全部直连）",
                        "Toggle eBPF cgroup v2 interception (pass-through when paused)",
                    ),
                    enabled,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        if let Some(ref mut st) = this.state.status {
                            st.enabled = next;
                        }
                        if let Some(ref tray) = this.tray {
                            tray.set_enabled(next);
                        }
                        this.bridge.send(UiCommand::SetEnabled(next));
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-leak-prevention",
                    lang.t(
                        "防泄露模式 / Kill-Switch（Fail-Close）",
                        "Leak Prevention / Kill-Switch (Fail-Close)",
                    ),
                    lang.t(
                        "禁止代理故障时回退直连，并强制通过代理侧 Fake-IP 解析域名以防 DNS 泄露",
                        "Block direct fallback on proxy failure and force Fake-IP DNS to prevent leaks",
                    ),
                    daemon_cfg.leak_prevention,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        if let Some(ref mut st) = this.state.status {
                            st.leak_prevention = next;
                        }
                        this.bridge.send(UiCommand::SetLeakPrevention(next));
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-handle-direct",
                    lang.t(
                        "处理直连流量（Handle Direct Connections）",
                        "Handle Direct Connections",
                    ),
                    lang.t(
                        "通过内核 cgroup_skb 零拷贝采集 Direct 连接的上下行字节数并支持按连接断开",
                        "Track Direct fast-path sockets via cgroup_skb with zero-copy stats and disconnect support",
                    ),
                    daemon_cfg.track_direct_stats,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.track_direct_stats = next);
                        if !next {
                            this.state.prune_direct_connections();
                        }
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-intercept-udp",
                    lang.t("接管 UDP / QUIC 流量", "Intercept UDP / QUIC Traffic"),
                    lang.t(
                        "拦截非 DNS 的 UDP 数据报并通过 SOCKS5 UDP ASSOCIATE 透明转发",
                        "Intercept non-DNS UDP datagrams via SOCKS5 UDP ASSOCIATE",
                    ),
                    daemon_cfg.intercept_udp,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.intercept_udp = next);
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-intercept-containers",
                    lang.t(
                        "接管 Docker / 容器网桥流量",
                        "Intercept Docker / Container Bridge Traffic",
                    ),
                    lang.t(
                        "自动通过宿主机网桥 IP（如 docker0）接管独立网络命名空间容器的 DNS/TCP/UDP 流量并应用规则",
                        "Redirect isolated bridge container traffic (e.g. Docker default bridge) via host bridge IPv4",
                    ),
                    daemon_cfg.intercept_containers,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.intercept_containers = next);
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-sniff-tls",
                    lang.t("TLS SNI 首包域名嗅探", "TLS SNI Hostname Sniffing"),
                    lang.t(
                        "对直连 IP 的 HTTPS 流量无消耗嗅探 ClientHello SNI 以匹配域名规则",
                        "Zero-consumption peek of TLS ClientHello SNI for domain rule matching",
                    ),
                    daemon_cfg.sniff_tls_sni,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.sniff_tls_sni = next);
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-sniff-http",
                    lang.t("HTTP Host 首包域名嗅探", "HTTP Host Header Sniffing"),
                    lang.t(
                        "对明文 HTTP 流量嗅探 Host 请求头以匹配域名规则",
                        "Peek plain HTTP Host headers for domain rule matching",
                    ),
                    daemon_cfg.sniff_http_host,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.sniff_http_host = next);
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-detect-conn-loop",
                    lang.t(
                        "无限连接循环检测（Infinite Connection Loop）",
                        "Infinite Connection Loop Detection",
                    ),
                    lang.t(
                        "检测本地代理或应用触发的连接死循环，自动切换直连以打破循环",
                        "Detect recursive proxy connection loops and automatically route directly to break them",
                    ),
                    daemon_cfg.detect_connection_loop,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.detect_connection_loop = next);
                        cx.notify();
                    }),
                    &theme,
                ))
                .child(setting_switch_row(
                    "set-detect-dns-loop",
                    lang.t(
                        "无限域名解析循环检测（Infinite DNS Loop）",
                        "Infinite DNS Resolution Loop Detection",
                    ),
                    lang.t(
                        "检测高频重复的域名解析死循环，自动跳过 Fake-IP 并直连上游解析以打破循环",
                        "Detect recursive DNS resolution loops and bypass Fake-IP to resolve directly",
                    ),
                    daemon_cfg.detect_dns_loop,
                    cx.listener(|this, checked: &bool, _, cx| {
                        let next = *checked;
                        this.save_profile_mutation(|p| p.daemon.detect_dns_loop = next);
                        cx.notify();
                    }),
                    &theme,
                )),
        )
        .child(
            // Section 3: Advanced Network & Profile Management
            v_flex()
                .w_full()
                .flex_shrink_0()
                .p_4()
                .gap_3()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t("高级网络与配置文件", "Advanced Network & Profile")),
                )
                .child(
                    h_flex()
                        .gap_3()
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .w(px(110.0))
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(lang.t("连接超时(秒):", "Timeout (s):")),
                        )
                        .child(
                            div()
                                .w(px(80.0))
                                .child(Input::new(&app.set_connect_timeout).small()),
                        )
                        .child(
                            Button::new("set-save-net")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .label(lang.t("保存网络设置", "Save Network"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let timeout_secs: u64 = this
                                        .set_connect_timeout
                                        .read(cx)
                                        .value()
                                        .trim()
                                        .parse()
                                        .unwrap_or(10)
                                        .clamp(1, 120);
                                    this.save_profile_mutation(|p| {
                                        p.daemon.connect_timeout_secs = timeout_secs;
                                    });
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("set-open-ppx")
                                .cursor_pointer()
                                .small()
                                .outline()
                                .label(lang.t("导入 Proxifier .ppx...", "Import .ppx Profile..."))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_modal = Some(ActiveModal::ImportPpx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("set-restart-daemon")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(lang.t("重启守护进程", "Restart Daemon"))
                                .on_click(cx.listener(|this, _, _, _| {
                                    this.bridge.send(UiCommand::RestartDaemon);
                                })),
                        )
                        .child(
                            Button::new("set-update-daemon")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .disabled(app.state.daemon_updating)
                                .label(if app.state.daemon_updating {
                                    lang.t("正在更新...", "Updating...")
                                } else if app.state.daemon_update.is_some() {
                                    lang.t("更新守护进程 (有新版本)", "Update Daemon (Available)")
                                } else {
                                    lang.t("更新守护进程", "Update Daemon")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.state.daemon_updating {
                                        return;
                                    }
                                    this.state.daemon_updating = true;
                                    this.bridge.send(UiCommand::UpdateDaemon);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(render_app_update_section(app, cx))
}

impl SelectItem for ReleaseAsset {
    type Value = Self;

    fn title(&self) -> SharedString {
        if self.size > 0 {
            format!("{} ({})", self.name, format_bytes(self.size)).into()
        } else {
            self.name.clone().into()
        }
    }

    fn value(&self) -> &Self {
        self
    }
}

pub(super) fn show_update_result(
    result: Result<UpdateCheckResult, String>,
    lang: Lang,
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) {
    let check = match result {
        Ok(check) => check,
        Err(error) => {
            window.open_alert_dialog(cx, move |dialog, _, _| {
                dialog
                    .centered()
                    .title(lang.t("检查更新失败", "Update Check Failed"))
                    .description(error.clone())
                    .ok_text(lang.t("关闭", "Close"))
            });
            return;
        }
    };
    let Some(release) = check.latest else {
        window.open_alert_dialog(cx, move |dialog, _, _| {
            dialog
                .centered()
                .title(lang.t("软件更新", "Software Update"))
                .description(lang.t(
                    "当前通道暂无可用发布版本。",
                    "No releases found for the selected channel.",
                ))
                .ok_text(lang.t("关闭", "Close"))
        });
        return;
    };

    let title = if check.update_available {
        lang.t("发现新版本", "Update Available")
    } else {
        lang.t("当前已是最新版本", "You’re Up to Date")
    };
    let current = format!(
        "{} v{}",
        lang.t("当前版本", "Current version"),
        check.current_version
    );
    let published = release
        .published_at
        .get(..10)
        .unwrap_or_default()
        .to_string();
    let selected = select_default_asset(&release.assets).map(|index| {
        cx.new(|cx| {
            SelectState::new(
                release.assets,
                Some(IndexPath::default().row(index)),
                window,
                cx,
            )
        })
    });
    let app = cx.weak_entity();
    window.open_dialog(cx, move |dialog, _, cx| {
        let muted = cx.theme().muted_foreground;
        let mut footer = DialogFooter::new();
        if !release.html_url.is_empty() {
            let url = release.html_url.clone();
            footer = footer.child(
                Button::new("set-upd-open-release")
                    .outline()
                    .icon(IconName::ExternalLink)
                    .label(lang.t("查看发布页", "Release Page"))
                    .on_click(move |_, _, cx| cx.open_url(&url)),
            );
        }
        if let Some(selection) = selected.clone() {
            let app = app.clone();
            let release_name = release.name.clone();
            let prerelease = release.prerelease;
            footer = footer.child(
                Button::new("set-upd-download")
                    .primary()
                    .icon(IconName::Download)
                    .label(lang.t("后台下载", "Download in Background"))
                    .on_click(move |_, window, cx| {
                        let Some(asset) = selection.read(cx).selected_value().cloned() else {
                            return;
                        };
                        let release_name = release_name.clone();
                        let _ = app.update(cx, |app, cx| {
                            let update = &mut app.state.app_update;
                            if update.downloading || update.installing {
                                return;
                            }
                            update.downloading = true;
                            update.downloading_release = Some((release_name, prerelease));
                            update.download_error = None;
                            update.downloaded = None;
                            update.installed_release = None;
                            update.download_progress = None;
                            app.bridge.send(UiCommand::DownloadAppUpdate { asset });
                            cx.notify();
                        });
                        window.close_dialog(cx);
                    }),
            );
        }

        dialog
            .centered()
            .w(px(560.0))
            .title(title)
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(release.name.clone()),
                            )
                            .child(if release.prerelease {
                                Tag::color(ColorName::Yellow)
                                    .xsmall()
                                    .child(lang.t("预览版", "Preview"))
                            } else {
                                Tag::color(ColorName::Blue)
                                    .xsmall()
                                    .child(lang.t("正式版", "Stable"))
                            }),
                    )
                    .child(
                        h_flex()
                            .justify_between()
                            .text_xs()
                            .text_color(muted)
                            .child(current.clone())
                            .child(published.clone()),
                    )
                    .when_some(selected.as_ref(), |body, selection| {
                        body.child(Select::new(selection).cleanable(false))
                    })
                    .when(selected.is_none(), |body| {
                        body.child(
                            div()
                                .text_sm()
                                .child(lang.t("暂无可用安装包", "No packages available")),
                        )
                    }),
            )
            .footer(footer)
    });
}

pub(super) fn open_update_package(path: &Path, lang: Lang, window: &mut Window, cx: &mut App) {
    if path.is_file() {
        cx.open_with_system(path);
    } else {
        window.push_notification(
            Notification::error(lang.t(
                "找不到安装包，请重新下载。",
                "Package not found. Please download it again.",
            ))
            .placement(Anchor::BottomRight),
            cx,
        );
    }
}

pub(super) fn trigger_app_restart(lang: Lang, window: &mut Window, cx: &mut App) {
    match restart_current_app() {
        Ok(()) => cx.quit(),
        Err(err) => {
            let msg = match lang {
                Lang::Zh => format!("自动重启失败：{err}，请手动重新启动应用。"),
                Lang::En => format!("Failed to restart automatically: {err}. Please relaunch manually."),
            };
            window.push_notification(
                Notification::error(msg).placement(Anchor::BottomRight),
                cx,
            );
        }
    }
}

pub(super) fn show_downloaded_update_dialog(
    pkg: DownloadedUpdate,
    lang: Lang,
    app: gpui_kit::WeakEntity<ProxifierApp>,
    window: &mut Window,
    cx: &mut App,
) {
    let method = detect_install_method(&pkg.path);
    let can_install = method.supports_direct_install();
    let cmd_preview = method.command_preview(&pkg.path);
    let path_display = pkg.path.display().to_string();
    let folder = pkg
        .path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| pkg.path.clone());

    window.open_dialog(cx, move |dialog, _, cx| {
        let theme = cx.theme();
        let muted = theme.muted_foreground;
        let folder_for_btn = folder.clone();
        let path_for_open = pkg.path.clone();

        let mut footer = DialogFooter::new().child(
            Button::new("set-upd-dlg-open-folder")
                .outline()
                .icon(IconName::FolderOpen)
                .label(lang.t("打开所在目录", "Open Folder"))
                .on_click(move |_, _, cx| cx.open_with_system(&folder_for_btn)),
        );

        if can_install {
            let path_for_install = pkg.path.clone();
            let app_for_install = app.clone();
            footer = footer
                .child(
                    Button::new("set-upd-dlg-open-pkg")
                        .outline()
                        .icon(IconName::PackageOpen)
                        .label(lang.t("默认程序打开", "Open File"))
                        .on_click(move |_, window, cx| {
                            open_update_package(&path_for_open, lang, window, cx);
                        }),
                )
                .child(
                    Button::new("set-upd-dlg-install")
                        .primary()
                        .icon(IconName::Download)
                        .label(lang.t("立即安装", "Install Now"))
                        .on_click(move |_, window, cx| {
                            if !path_for_install.is_file() {
                                let _ = app_for_install.update(cx, |app, cx| {
                                    app.state.app_update.downloaded = None;
                                    cx.notify();
                                });
                                window.close_dialog(cx);
                                open_update_package(&path_for_install, lang, window, cx);
                                return;
                            }
                            let path = path_for_install.clone();
                            let _ = app_for_install.update(cx, |app, cx| {
                                let update = &mut app.state.app_update;
                                if update.installing {
                                    return;
                                }
                                update.installing = true;
                                app.bridge.send(UiCommand::InstallAppUpdate { path });
                                cx.notify();
                            });
                            window.close_dialog(cx);
                        }),
                );
        } else {
            footer = footer.child(
                Button::new("set-upd-dlg-open-pkg")
                    .primary()
                    .icon(IconName::PackageOpen)
                    .label(lang.t("打开安装包", "Open Package"))
                    .on_click(move |_, window, cx| {
                        open_update_package(&path_for_open, lang, window, cx);
                        window.close_dialog(cx);
                    }),
            );
        }

        dialog
            .centered()
            .w(px(540.0))
            .title(lang.t("更新包已就绪", "Update Package Ready"))
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(pkg.release_name.clone()),
                            )
                            .child(if pkg.prerelease {
                                Tag::color(ColorName::Yellow)
                                    .xsmall()
                                    .child(lang.t("预览版", "Preview"))
                            } else {
                                Tag::color(ColorName::Blue)
                                    .xsmall()
                                    .child(lang.t("正式版", "Stable"))
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .p_3()
                            .rounded_md()
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.secondary.opacity(0.35))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(pkg.asset_name.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(muted)
                                    .child(path_display.clone()),
                            ),
                    )
                    .when_some(cmd_preview.clone(), |body, cmd| {
                        body.child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div().text_xs().text_color(muted).child(lang.t(
                                        "点击「立即安装」将弹出管理员授权窗口（pkexec）执行系统包安装，完成后重启应用即可生效：",
                                        "Clicking \"Install Now\" will prompt for administrator authorization (pkexec) to install the package:",
                                    )),
                                )
                                .child(
                                    div()
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(theme.secondary.opacity(0.6))
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(cmd),
                                ),
                        )
                    })
                    .when(!can_install, |body| {
                        body.child(div().text_xs().text_color(muted).child(lang.t(
                            "当前安装包格式不支持自动安装，请打开所在目录手动解压或安装。",
                            "Automatic installation is unavailable for this package format. Open the folder to extract or install it manually.",
                        )))
                    }),
            )
            .footer(footer)
    });
}

fn render_app_update_section(
    app: &mut ProxifierApp,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let upd = &app.state.app_update;
    let channel = upd.prefs.channel;
    let busy = upd.checking || upd.downloading || upd.installing;
    let pct = upd
        .download_progress
        .as_ref()
        .map_or(0.0, |progress| progress.percent());

    let status_tag = if upd.installed_release.is_some() {
        Some(
            Tag::color(ColorName::Green)
                .xsmall()
                .child(lang.t("已安装 · 待重启", "Installed · Restart")),
        )
    } else if !busy && upd.downloaded.is_some() {
        Some(
            Tag::color(ColorName::Green)
                .xsmall()
                .child(lang.t("更新已就绪", "Ready to Install")),
        )
    } else {
        None
    };

    let trigger_check = cx.listener(|this, _, _, cx| {
        let update = &mut this.state.app_update;
        if update.checking || update.downloading || update.installing {
            return;
        }
        update.checking = true;
        this.bridge.send(UiCommand::CheckAppUpdate {
            channel: update.prefs.channel,
        });
        cx.notify();
    });

    let actions = if upd.installing {
        h_flex().gap_2().items_center().child(
            Button::new("set-check-app-update")
                .small()
                .primary()
                .loading(true)
                .label(lang.t("正在安装更新...", "Installing Update...")),
        )
    } else if upd.downloading {
        let percent = pct as u32;
        let dl_btn = Button::new("set-check-app-update")
            .small()
            .primary()
            .loading(true)
            .icon(ProgressCircle::new("set-upd-progress").value(pct))
            .label(match lang {
                Lang::Zh => format!("正在后台下载 {percent}%"),
                Lang::En => format!("Downloading {percent}%"),
            })
            .when_some(upd.download_progress.as_ref(), |button, progress| {
                let total = progress
                    .total_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "?".into());
                button.tooltip(format!(
                    "{}\n{} / {}  •  {}",
                    progress.asset_name,
                    format_bytes(progress.downloaded_bytes),
                    total,
                    format_rate(progress.speed_bps),
                ))
            });
        h_flex()
            .gap_2()
            .items_center()
            .child(dl_btn)
            .child(
                Button::new("set-upd-cancel-dl")
                    .cursor_pointer()
                    .small()
                    .outline()
                    .icon(IconName::X)
                    .tooltip(lang.t("取消下载", "Cancel Download"))
                    .on_click(cx.listener(|this, _, _, _| {
                        this.bridge.send(UiCommand::CancelAppUpdateDownload);
                    })),
            )
    } else if upd.checking {
        h_flex().gap_2().items_center().child(
            Button::new("set-check-app-update")
                .small()
                .primary()
                .loading(true)
                .label(lang.t("检查中...", "Checking...")),
        )
    } else if upd.installed_release.is_some() {
        h_flex()
            .gap_2()
            .items_center()
            .child(
                Button::new("set-upd-restart")
                    .cursor_pointer()
                    .small()
                    .primary()
                    .icon(IconName::RotateCw)
                    .label(lang.t("立即重启", "Restart Now"))
                    .on_click(move |_, window, cx| {
                        trigger_app_restart(lang, window, cx);
                    }),
            )
            .child(
                Button::new("set-check-app-update")
                    .cursor_pointer()
                    .small()
                    .outline()
                    .icon(IconName::RefreshCw)
                    .tooltip(lang.t("重新检查更新", "Check for Updates"))
                    .on_click(trigger_check),
            )
    } else if let Some(pkg) = upd.downloaded.clone() {
        let can_install = detect_install_method(&pkg.path).supports_direct_install();
        let pkg_tooltip = format!("{}\n{}", pkg.release_name, pkg.path.display());
        let folder = pkg
            .path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| pkg.path.clone());
        let folder_tooltip = match lang {
            Lang::Zh => format!("打开所在目录\n{}", folder.display()),
            Lang::En => format!("Open Folder\n{}", folder.display()),
        };
        let app_weak = cx.weak_entity();
        h_flex()
            .gap_2()
            .items_center()
            .child(
                Button::new("set-upd-ready-action")
                    .cursor_pointer()
                    .small()
                    .primary()
                    .icon(IconName::PackageOpen)
                    .label(if can_install {
                        lang.t("安装更新", "Install Update")
                    } else {
                        lang.t("查看更新包", "View Package")
                    })
                    .tooltip(pkg_tooltip)
                    .on_click(move |_, window, cx| {
                        show_downloaded_update_dialog(
                            pkg.clone(),
                            lang,
                            app_weak.clone(),
                            window,
                            cx,
                        );
                    }),
            )
            .child(
                Button::new("set-upd-open-folder")
                    .cursor_pointer()
                    .small()
                    .outline()
                    .icon(IconName::FolderOpen)
                    .tooltip(folder_tooltip)
                    .on_click(move |_, _, cx| cx.open_with_system(&folder)),
            )
            .child(
                Button::new("set-check-app-update")
                    .cursor_pointer()
                    .small()
                    .outline()
                    .icon(IconName::RefreshCw)
                    .tooltip(lang.t("重新检查更新", "Check for Updates"))
                    .on_click(trigger_check),
            )
            .child(
                Button::new("set-upd-dismiss-downloaded")
                    .cursor_pointer()
                    .small()
                    .ghost()
                    .icon(IconName::X)
                    .tooltip(lang.t("忽略已下载安装包", "Dismiss Downloaded Package"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.app_update.downloaded = None;
                        cx.notify();
                    })),
            )
    } else {
        h_flex().gap_2().items_center().child(
            Button::new("set-check-app-update")
                .cursor_pointer()
                .small()
                .primary()
                .icon(IconName::RefreshCw)
                .label(lang.t("检查更新", "Check for Updates"))
                .on_click(trigger_check),
        )
    };

    v_flex()
        .w_full()
        .flex_shrink_0()
        .p_4()
        .gap_3()
        .rounded_md()
        .border_1()
        .border_color(theme.border)
        .child(
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(lang.t("软件更新", "Software Update")),
                        )
                        .child(
                            Tag::secondary()
                                .xsmall()
                                .child(format!("v{CURRENT_VERSION}")),
                        )
                        .when_some(status_tag, |row, tag| row.child(tag)),
                )
                .child(actions),
        )
        .child(
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    v_flex()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .child(lang.t("更新通道", "Update Channel")),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(lang.t(
                                    "选择检查稳定正式版或主分支预览版构建",
                                    "Choose between official stable releases and main-branch preview builds",
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("set-upd-ch-stable")
                                .cursor_pointer()
                                .small()
                                .disabled(busy)
                                .with_variant(if channel == UpdateChannel::Stable {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                })
                                .label(lang.t("正式版", "Stable"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.app_update.prefs.channel = UpdateChannel::Stable;
                                    this.state.app_update.prefs.save();
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("set-upd-ch-preview")
                                .cursor_pointer()
                                .small()
                                .disabled(busy)
                                .with_variant(if channel == UpdateChannel::Preview {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                })
                                .label(lang.t("预览版", "Preview"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.app_update.prefs.channel = UpdateChannel::Preview;
                                    this.state.app_update.prefs.save();
                                    cx.notify();
                                })),
                        ),
                ),
        )
}

/// A round color swatch that applies `accent` when clicked; the current accent
/// is ringed in its own color.
fn accent_swatch(
    accent: Accent,
    appearance: Appearance,
    lang: Lang,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement + use<> {
    let color = accent.swatch(appearance.is_dark());
    let selected = appearance.accent == accent;
    let label = accent.label(lang);
    div()
        .id(SharedString::from(format!("set-accent-{accent:?}")))
        .p(px(2.0))
        .rounded_full()
        .border_2()
        .border_color(if selected { color } else { transparent_black() })
        .cursor_pointer()
        .when(!selected, |el| {
            el.hover(|s| s.border_color(color.opacity(0.4)))
        })
        .tooltip(move |window, cx| Tooltip::new(label).build(window, cx))
        .on_click(cx.listener(move |this, _, _, cx| {
            let mut appearance = Appearance::global(cx);
            appearance.accent = accent;
            this.set_appearance(appearance, cx);
        }))
        .child(div().size(px(18.0)).rounded_full().bg(color))
}

fn setting_switch_row(
    id: &'static str,
    title: &str,
    description: &str,
    checked: bool,
    on_click: impl Fn(&bool, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
    theme: &gpui_kit::component::Theme,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .justify_between()
        .items_center()
        .py_1()
        .border_b_1()
        .border_color(theme.border.opacity(0.4))
        .child(
            v_flex()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(description.to_string()),
                ),
        )
        .child(
            Switch::new(id)
                .cursor_pointer()
                .checked(checked)
                .on_click(on_click),
        )
}
