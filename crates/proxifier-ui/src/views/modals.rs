use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::Select;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, AnyElement, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, SharedString, Styled,
};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::{
    ProxyAuthConfig, ProxyProtocol, ProxyServerConfig, RuleAction, RuleConfig, RuleProtocol,
};
use proxifier_core::ppx::import_ppx_file;

use crate::ipc_bridge::UiCommand;
use crate::state::{scan_running_apps, ActiveModal, NotificationKind};
use crate::views::ProxifierApp;

fn split_semicolon(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn next_protocol(p: ProxyProtocol) -> ProxyProtocol {
    match p {
        ProxyProtocol::Socks5 => ProxyProtocol::HttpConnect,
        ProxyProtocol::HttpConnect => ProxyProtocol::Socks4a,
        ProxyProtocol::Socks4a => ProxyProtocol::Socks4,
        ProxyProtocol::Socks4 => ProxyProtocol::Socks5,
    }
}

fn format_action(action: &RuleAction) -> String {
    match action {
        RuleAction::Direct => "Direct".into(),
        RuleAction::Block => "Block".into(),
        RuleAction::Proxy { proxy_id } => format!("Proxy: {proxy_id}"),
        RuleAction::Chain { chain_id } => format!("Chain: {chain_id}"),
    }
}

/// Renders the currently active modal dialog overlay (if any) centered over the app window.
pub fn render_overlay(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> Option<AnyElement> {
    let modal = app.active_modal.clone()?;
    let theme = cx.theme().clone();
    let lang = app.lang;

    let (title, width, body): (String, f32, AnyElement) = match modal {
        ActiveModal::RuleEditor(edit_idx) => (
            if edit_idx.is_some() {
                lang.t("编辑代理规则", "Edit Proxification Rule").to_string()
            } else {
                lang.t("新建代理规则", "Add Proxification Rule").to_string()
            },
            680.0,
            render_rule_editor_body(app, edit_idx, cx).into_any_element(),
        ),
        ActiveModal::RuleSimulator => (
            lang.t("规则干跑模拟器 (Rule Simulator)", "Rule Simulator (Dry-Run)")
                .to_string(),
            640.0,
            render_rule_simulator_body(app, cx).into_any_element(),
        ),
        ActiveModal::ImportPpx => (
            lang.t("导入 Proxifier .ppx 配置", "Import Proxifier .ppx Profile")
                .to_string(),
            560.0,
            render_import_ppx_body(app, cx).into_any_element(),
        ),
        ActiveModal::ProxyEditor(edit_idx) => (
            if edit_idx.is_some() {
                lang.t("编辑代理服务器", "Edit Proxy Server").to_string()
            } else {
                lang.t("添加代理服务器", "Add Proxy Server").to_string()
            },
            560.0,
            render_proxy_editor_body(app, edit_idx, cx).into_any_element(),
        ),
        ActiveModal::ProxyChecker => (
            lang.t("代理连通性诊断 (Proxy Checker)", "Proxy Checker Diagnostics")
                .to_string(),
            680.0,
            render_proxy_checker_body(app, cx).into_any_element(),
        ),
    };

    Some(
        div()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .bg(gpui_kit::Hsla::black().opacity(0.55))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.active_modal = None;
                    cx.notify();
                }),
            )
            .child(
                v_flex()
                    .w(px(width))
                    .max_w(px(900.0))
                    .max_h(gpui_kit::relative(0.85))
                    .rounded_lg()
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.background)
                    .shadow_lg()
                    .overflow_hidden()
                    // Stop backdrop click-to-close when clicking inside modal card
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .flex_shrink_0()
                            .px_4()
                            .py_3()
                            .items_center()
                            .justify_between()
                            .bg(theme.secondary)
                            .border_b_1()
                            .border_color(theme.border)
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            )
                            .child(
                                Button::new("modal-close-btn")
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label("✕")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.active_modal = None;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .w_full()
                            .p_4()
                            .overflow_y_scrollbar()
                            .child(body),
                    ),
            )
            .into_any_element(),
    )
}

fn render_rule_editor_body(
    app: &mut ProxifierApp,
    edit_idx: Option<usize>,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;

    v_flex()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("规则名称:", "Rule Name:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_rule_name).small())),
        )
        .child(
            v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .w(px(110.0))
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(lang.t("应用程序:", "Applications:")),
                        )
                        .child(div().flex_1().child(Input::new(&app.new_rule_apps).small()))
                        .child(
                            Button::new("modal-pick-app")
                                .cursor_pointer()
                                .xsmall()
                                .outline()
                                .label(if app.show_app_picker {
                                    lang.t("收起进程", "Hide Apps")
                                } else {
                                    lang.t("选择运行中进程", "Pick Running")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.show_app_picker = !this.show_app_picker;
                                    if this.show_app_picker {
                                        this.running_apps_picker = scan_running_apps(20);
                                    }
                                    cx.notify();
                                })),
                        ),
                )
                .when(app.show_app_picker && !app.running_apps_picker.is_empty(), |el| {
                    let apps = app.running_apps_picker.clone();
                    el.child(
                        h_flex()
                            .pl(px(118.0))
                            .gap_1()
                            .flex_wrap()
                            .children(apps.into_iter().enumerate().map(|(i, pname)| {
                                let name_for_click = pname.clone();
                                Button::new(SharedString::from(format!("modal-pick-app-{i}")))
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label(pname)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let cur =
                                            this.new_rule_apps.read(cx).value().trim().to_string();
                                        let next = if cur.is_empty() {
                                            name_for_click.clone()
                                        } else {
                                            format!("{cur}; {name_for_click}")
                                        };
                                        this.new_rule_apps
                                            .update(cx, |s, cx| s.set_value(next, window, cx));
                                        cx.notify();
                                    }))
                            })),
                    )
                }),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("目标主机/IP:", "Target Hosts:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_rule_hosts).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("目标端口:", "Target Ports:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_rule_ports).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("UID 范围:", "UIDs:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_rule_uids).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("Cgroup 路径:", "Cgroups:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_rule_cgroups).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("容器 ID:", "Container IDs:")),
                )
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&app.new_rule_containers).small()),
                ),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(110.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("执行动作:", "Action:")),
                )
                .child(
                    div().flex_1().child(
                        Select::new(&app.new_rule_action_select)
                            .small()
                            .placeholder(lang.t("选择执行动作", "Select action")),
                    ),
                ),
        )
        .child(
            h_flex()
                .w_full()
                .pt_2()
                .justify_end()
                .gap_2()
                .child(
                    Button::new("modal-rule-cancel")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(lang.t("取消", "Cancel"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("modal-rule-save")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(if edit_idx.is_some() {
                            lang.t("保存修改", "Save Changes")
                        } else {
                            lang.t("添加规则", "Add Rule")
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let name_raw = this.new_rule_name.read(cx).value().to_string();
                            let apps_raw = this.new_rule_apps.read(cx).value().to_string();
                            let hosts_raw = this.new_rule_hosts.read(cx).value().to_string();
                            let ports_raw = this.new_rule_ports.read(cx).value().to_string();
                            let uids_raw = this.new_rule_uids.read(cx).value().to_string();
                            let cgroups_raw = this.new_rule_cgroups.read(cx).value().to_string();
                            let containers_raw =
                                this.new_rule_containers.read(cx).value().to_string();
                            let name = if name_raw.trim().is_empty() {
                                "Custom Rule".to_string()
                            } else {
                                name_raw.trim().to_string()
                            };
                            let actions = this.available_rule_actions();
                            let selected_label = this
                                .new_rule_action_select
                                .read(cx)
                                .selected_value()
                                .cloned();
                            let action = selected_label
                                .as_deref()
                                .and_then(|label| {
                                    actions
                                        .iter()
                                        .find(|(l, _)| l == label)
                                        .map(|(_, a)| a.clone())
                                })
                                .unwrap_or(RuleAction::Direct);

                            let existing_enabled = edit_idx
                                .and_then(|i| this.state.profile.as_ref()?.rules.get(i))
                                .map(|r| r.enabled)
                                .unwrap_or(true);
                            let existing_protos = edit_idx
                                .and_then(|i| this.state.profile.as_ref()?.rules.get(i))
                                .map(|r| r.protocols.clone())
                                .unwrap_or_default();

                            let rule = RuleConfig {
                                name,
                                enabled: existing_enabled,
                                applications: split_semicolon(&apps_raw),
                                target_hosts: split_semicolon(&hosts_raw),
                                target_ports: split_semicolon(&ports_raw),
                                protocols: existing_protos,
                                uids: split_semicolon(&uids_raw),
                                cgroups: split_semicolon(&cgroups_raw),
                                container_ids: split_semicolon(&containers_raw),
                                action,
                            };

                            this.save_profile_mutation(|p| {
                                if let Some(idx) = edit_idx
                                    && idx < p.rules.len()
                                {
                                    p.rules[idx] = rule;
                                } else {
                                    p.rules.push(rule);
                                }
                            });
                            this.active_modal = None;
                            this.show_app_picker = false;
                            cx.notify();
                        })),
                ),
        )
}

fn render_rule_simulator_body(
    app: &mut ProxifierApp,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;

    v_flex()
        .gap_3()
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(lang.t(
                    "输入模拟连接参数，在不产生真实网络流量的情况下测试规则匹配结果。",
                    "Dry-run a synthetic connection against the active rule set without sending traffic.",
                )),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(div().w(px(150.0)).child(Input::new(&app.sim_app).small()))
                .child(div().flex_1().child(Input::new(&app.sim_host).small()))
                .child(div().w(px(90.0)).child(Input::new(&app.sim_port).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(div().w(px(120.0)).child(Input::new(&app.sim_uid).small()))
                .child(div().flex_1().child(Input::new(&app.sim_cgroup).small()))
                .child(
                    Button::new("modal-sim-proto")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(format!("{:?}", app.sim_proto).to_uppercase())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.sim_proto = match this.sim_proto {
                                RuleProtocol::Tcp => RuleProtocol::Udp,
                                RuleProtocol::Udp => RuleProtocol::Tcp,
                            };
                            cx.notify();
                        })),
                ),
        )
        .children(app.state.simulation.as_ref().map(|sim| {
            v_flex()
                .p_3()
                .gap_2()
                .rounded_md()
                .bg(theme.secondary)
                .border_1()
                .border_color(theme.border)
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(sim.summary.clone()),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(Tag::info().small().child(format!(
                            "{}: {}",
                            lang.t("命中规则", "Matched Rule"),
                            sim.rule_name
                        )))
                        .child(Tag::primary().small().child(format_action(&sim.action))),
                )
        }))
        .child(
            h_flex()
                .justify_end()
                .gap_2()
                .pt_1()
                .child(
                    Button::new("modal-sim-close")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(lang.t("关闭", "Close"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("modal-sim-run")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(lang.t("开始模拟测试", "Run Simulation"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            let app_val = this.sim_app.read(cx).value().to_string();
                            let host_val = this.sim_host.read(cx).value().to_string();
                            let port_val = this.sim_port.read(cx).value().to_string();
                            let uid_val = this.sim_uid.read(cx).value().trim().parse::<u32>().ok();
                            let cg_raw = this.sim_cgroup.read(cx).value().trim().to_string();
                            let cgroup_path = (!cg_raw.is_empty()).then_some(cg_raw);
                            let app_name = if app_val.trim().is_empty() {
                                "curl".to_string()
                            } else {
                                app_val.trim().to_string()
                            };
                            let port: u16 = port_val.trim().parse().unwrap_or(443);
                            let (dst_ip, dst_host) =
                                if host_val.trim().parse::<std::net::IpAddr>().is_ok() {
                                    (host_val.trim().to_string(), None)
                                } else if host_val.trim().is_empty() {
                                    ("93.184.216.34".to_string(), None)
                                } else {
                                    (
                                        "93.184.216.34".to_string(),
                                        Some(host_val.trim().to_string()),
                                    )
                                };
                            this.bridge.send(UiCommand::SimulateRule {
                                app: app_name,
                                dst_ip,
                                dst_host,
                                dst_port: port,
                                protocol: this.sim_proto,
                                uid: uid_val,
                                cgroup_path,
                            });
                        })),
                ),
        )
}

fn render_import_ppx_body(
    app: &mut ProxifierApp,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;

    v_flex()
        .gap_3()
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(lang.t(
                    "输入原版 Proxifier 3/4 导出的 .ppx (XML) 配置文件路径，将自动转换并热加载到当前守护进程。",
                    "Enter the path to a Proxifier 3/4 .ppx (XML) profile to convert and apply immediately.",
                )),
        )
        .child(Input::new(&app.ppx_import_path).small())
        .child(
            h_flex()
                .justify_end()
                .gap_2()
                .child(
                    Button::new("modal-ppx-cancel")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(lang.t("取消", "Cancel"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("modal-ppx-apply")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(lang.t("导入并应用", "Import & Apply"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            let path = this.ppx_import_path.read(cx).value().trim().to_string();
                            if path.is_empty() {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "请输入 .ppx 文件路径",
                                        "Please enter a .ppx file path",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            match import_ppx_file(&path) {
                                Ok(report) => {
                                    let warn_suffix = if report.warnings.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({} warnings)", report.warnings.len())
                                    };
                                    this.state.push_notification(
                                        NotificationKind::Success,
                                        format!(
                                            "Imported '{}' from .ppx{warn_suffix}",
                                            report.profile.name
                                        ),
                                    );
                                    this.state.profile = Some(report.profile.clone());
                                    this.bridge.send(UiCommand::SaveProfile {
                                        profile: Box::new(report.profile),
                                        persist: true,
                                    });
                                    this.active_modal = None;
                                }
                                Err(err) => {
                                    this.state.push_notification(
                                        NotificationKind::Error,
                                        format!("PPX import failed: {err}"),
                                    );
                                }
                            }
                            cx.notify();
                        })),
                ),
        )
}

fn render_proxy_editor_body(
    app: &mut ProxifierApp,
    edit_idx: Option<usize>,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;

    v_flex()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(120.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("代理 ID:", "Proxy ID:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_proxy_id).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(120.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("代理协议:", "Protocol:")),
                )
                .child(
                    Button::new("modal-proxy-proto")
                        .cursor_pointer()
                        .small()
                        .secondary()
                        .label(format!("{:?}", app.new_proxy_proto))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.new_proxy_proto = next_protocol(this.new_proxy_proto);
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
                        .w(px(120.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("地址与端口:", "Address & Port:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_proxy_addr).small()))
                .child(div().w(px(90.0)).child(Input::new(&app.new_proxy_port).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(120.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("出站网卡 (可选):", "Outbound NIC (opt):")),
                )
                .child(div().flex_1().child(Input::new(&app.new_proxy_iface).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(120.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("凭据引用 (可选):", "Credential Ref (opt):")),
                )
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&app.new_proxy_cred_ref).small()),
                ),
        )
        .child(
            h_flex()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(
                    Button::new("modal-proxy-cancel")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(lang.t("取消", "Cancel"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.active_modal = None;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("modal-proxy-save")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(if edit_idx.is_some() {
                            lang.t("保存代理", "Save Proxy")
                        } else {
                            lang.t("添加代理", "Add Proxy")
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let id = this.new_proxy_id.read(cx).value().trim().to_string();
                            let addr = this.new_proxy_addr.read(cx).value().trim().to_string();
                            let port: u16 = this
                                .new_proxy_port
                                .read(cx)
                                .value()
                                .trim()
                                .parse()
                                .unwrap_or(1080);
                            let iface_raw =
                                this.new_proxy_iface.read(cx).value().trim().to_string();
                            let cred_raw =
                                this.new_proxy_cred_ref.read(cx).value().trim().to_string();
                            if id.is_empty() || addr.is_empty() || port == 0 {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "请填写有效的代理 ID、地址和端口",
                                        "Proxy ID, address, and valid port are required",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            let auth = (!cred_raw.is_empty()).then(|| ProxyAuthConfig {
                                username: String::new(),
                                password: String::new(),
                                credential_ref: Some(cred_raw),
                            });
                            let cfg = ProxyServerConfig {
                                id,
                                protocol: this.new_proxy_proto,
                                address: addr,
                                port,
                                auth,
                                label: None,
                                interface: (!iface_raw.is_empty()).then_some(iface_raw),
                            };
                            this.save_profile_mutation(|p| {
                                if let Some(idx) = edit_idx
                                    && idx < p.proxies.len()
                                {
                                    p.proxies[idx] = cfg;
                                } else {
                                    p.proxies.push(cfg);
                                }
                            });
                            this.active_modal = None;
                            cx.notify();
                        })),
                ),
        )
}

fn render_proxy_checker_body(
    app: &mut ProxifierApp,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;

    v_flex()
        .gap_3()
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(if app.state.checker_running {
                            lang.t("正在并发探测代理连通性与延迟...", "Probing proxies concurrently...")
                        } else {
                            lang.t(
                                "检测 TCP 建连、代理握手、远程 DNS 支持与 HTTP 探针状态",
                                "Verifies TCP connect, proxy handshake, remote DNS, and HTTP probe",
                            )
                        }),
                )
                .child(
                    Button::new("modal-checker-rerun")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(if app.state.checker_running {
                            lang.t("检测中...", "Checking...")
                        } else {
                            lang.t("重新检测全部", "Check All")
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.checker_running = true;
                            this.bridge.send(UiCommand::CheckProxies {
                                proxy_id: None,
                                options: ProxyCheckOptions::default(),
                            });
                            cx.notify();
                        })),
                ),
        )
        .child(if app.state.checker_results.is_empty() {
            div()
                .py_6()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(if app.state.checker_running {
                    lang.t("等待诊断结果返回...", "Waiting for probe results...")
                } else {
                    lang.t("暂无诊断结果，点击上方按钮开始测试。", "No results yet. Click Check All to begin.")
                })
                .into_any_element()
        } else {
            v_flex()
                .gap_2()
                .max_h(px(360.0))
                .overflow_y_scrollbar()
                .children(app.state.checker_results.iter().map(|r| {
                    v_flex()
                        .flex_shrink_0()
                        .gap_1()
                        .p_2()
                        .rounded_sm()
                        .border_1()
                        .border_color(theme.border)
                        .bg(theme.secondary.opacity(0.35))
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .text_xs()
                                .child(if r.success {
                                    Tag::success().xsmall().child("PASS")
                                } else {
                                    Tag::danger().xsmall().child("FAIL")
                                })
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(format!("{} ({})", r.proxy_id, r.endpoint)),
                                )
                                .child(div().text_color(theme.muted_foreground).child(format!(
                                    "total={}ms tcp={:?}ms hs={:?}ms remote_dns={}",
                                    r.total_rtt_ms,
                                    r.tcp_rtt_ms,
                                    r.handshake_rtt_ms,
                                    r.remote_dns_supported
                                ))),
                        )
                        .children(r.diagnostics.iter().map(|line| {
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!("  - {line}"))
                        }))
                }))
                .into_any_element()
        })
}
