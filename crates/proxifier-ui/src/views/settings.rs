use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Disableable, Sizable, ThemeMode};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, transparent_black, Context, FontWeight, InteractiveElement, IntoElement,
    ParentElement, SharedString, StatefulInteractiveElement, Styled,
};

use crate::appearance::{Accent, Appearance};
use crate::i18n::Lang;
use crate::ipc_bridge::UiCommand;
use crate::state::{ActiveModal, NotificationKind};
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
