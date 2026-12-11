use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::Select;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, ColorName, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, AnyElement, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, SharedString, Styled,
};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::{
    InterfaceUnavailableBehavior, ProxyAuthConfig, ProxyChainConfig, ProxyChainMember,
    ProxyChainType, ProxyProtocol, ProxyServerConfig, RuleAction, RuleConfig, RuleProtocol,
};
use proxifier_core::ppx::import_ppx_file;

use crate::ipc_bridge::UiCommand;
use crate::state::{scan_running_apps, ActiveModal, DeleteProxyMode, NotificationKind};
use crate::views::{parse_nic_selection, ProxifierApp};

fn split_semicolon(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn generate_unique_proxy_id(proxies: &[ProxyServerConfig]) -> String {
    let mut n = 1usize;
    loop {
        let candidate = format!("proxy-{n}");
        if !proxies.iter().any(|p| p.id == candidate) {
            return candidate;
        }
        n += 1;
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
        ActiveModal::ChainEditor(edit_idx) => (
            if edit_idx.is_some() {
                lang.t("编辑代理链", "Edit Proxy Chain").to_string()
            } else {
                lang.t("新建代理链", "Add Proxy Chain").to_string()
            },
            620.0,
            render_chain_editor_body(app, edit_idx, cx).into_any_element(),
        ),
        ActiveModal::ProxyChecker => (
            lang.t("代理连通性诊断 (Proxy Checker)", "Proxy Checker Diagnostics")
                .to_string(),
            680.0,
            render_proxy_checker_body(app, cx).into_any_element(),
        ),
        ActiveModal::DeleteProxyConfirm { proxy_id } => (
            lang.t("删除代理服务器", "Delete Proxy Server").to_string(),
            560.0,
            render_delete_proxy_confirm_body(app, proxy_id, cx).into_any_element(),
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
            v_flex()
                .gap_2()
                .child(
                    h_flex().child(
                        Button::new("modal-rule-advanced-toggle")
                            .cursor_pointer()
                            .xsmall()
                            .ghost()
                            .label(if app.show_rule_advanced {
                                lang.t("▾ 高级选项", "▾ Advanced Options")
                            } else {
                                lang.t("▸ 高级选项", "▸ Advanced Options")
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.show_rule_advanced = !this.show_rule_advanced;
                                cx.notify();
                            })),
                    ),
                )
                .when(app.show_rule_advanced, |el| {
                    el.child(
                        v_flex()
                            .gap_2()
                            .p_2()
                            .rounded_md()
                            .border_1()
                            .border_color(theme.border)
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(110.0))
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(lang.t("出站网卡:", "Outbound NIC:")),
                                    )
                                    .child(
                                        div().flex_1().child(
                                            Select::new(&app.new_rule_iface_select).small(),
                                        ),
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
                                            .child(lang.t("网卡未启用:", "When NIC is down:")),
                                    )
                                    .child(
                                        div().flex_1().child(
                                            Select::new(&app.new_rule_iface_unavailable_select)
                                                .small(),
                                        ),
                                    ),
                            ),
                    )
                }),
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

                            let interface = parse_nic_selection(
                                this.new_rule_iface_select.read(cx).selected_value(),
                            );
                            let unavailable_idx = this
                                .new_rule_iface_unavailable_select
                                .read(cx)
                                .selected_index(cx)
                                .map(|index| index.row)
                                .unwrap_or(0);
                            let interface_unavailable = if interface.is_some()
                                && unavailable_idx == 1
                            {
                                InterfaceUnavailableBehavior::IgnoreRule
                            } else {
                                InterfaceUnavailableBehavior::UseSystemDefault
                            };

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
                                interface,
                                interface_unavailable,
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
                    div()
                        .w(px(90.0))
                        .child(Select::new(&app.sim_proto_select).small()),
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
                        .child(Tag::color(ColorName::Blue).small().child(format!(
                            "{}: {}",
                            lang.t("命中规则", "Matched Rule"),
                            sim.rule_name
                        )))
                        .child(
                            Tag::color(ColorName::Green)
                                .small()
                                .child(app.format_action_label(&sim.action)),
                        ),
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
                            let protocol = match this
                                .sim_proto_select
                                .read(cx)
                                .selected_value()
                                .map(|v| v.as_ref())
                            {
                                Some("UDP") => RuleProtocol::Udp,
                                _ => RuleProtocol::Tcp,
                            };
                            this.bridge.send(UiCommand::SimulateRule {
                                app: app_name,
                                dst_ip,
                                dst_host,
                                dst_port: port,
                                protocol,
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
    let auth_enabled = app.new_proxy_auth_enabled;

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
                        .child(lang.t("代理协议:", "Protocol:")),
                )
                .child(
                    div()
                        .w(px(180.0))
                        .child(Select::new(&app.new_proxy_proto_select).small()),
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
                        .child(lang.t("认证:", "Authentication:")),
                )
                .child(
                    Checkbox::new("modal-proxy-auth-enabled")
                        .cursor_pointer()
                        .checked(auth_enabled)
                        .label(lang.t("使用账号密码", "Use username/password"))
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.new_proxy_auth_enabled = *checked;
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
                        .child(lang.t("账号:", "Username:")),
                )
                .child(
                    div().flex_1().child(
                        Input::new(&app.new_proxy_username)
                            .small()
                            .disabled(!auth_enabled),
                    ),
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
                        .child(lang.t("密码:", "Password:")),
                )
                .child(
                    div().flex_1().child(
                        Input::new(&app.new_proxy_password)
                            .small()
                            .mask_toggle()
                            .disabled(!auth_enabled),
                    ),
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
                            let addr = this.new_proxy_addr.read(cx).value().trim().to_string();
                            let port: u16 = this
                                .new_proxy_port
                                .read(cx)
                                .value()
                                .trim()
                                .parse()
                                .unwrap_or(0);
                            let username = this
                                .new_proxy_username
                                .read(cx)
                                .value()
                                .trim()
                                .to_string();
                            let password = this.new_proxy_password.read(cx).value().to_string();
                            if addr.is_empty() || port == 0 {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "请填写有效的代理地址和端口",
                                        "Valid proxy address and port are required",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            if this.new_proxy_auth_enabled
                                && (username.is_empty() || password.is_empty())
                            {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "启用认证后，请输入账号和密码",
                                        "Enter both username and password when authentication is enabled",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            let auth = this.new_proxy_auth_enabled.then_some(ProxyAuthConfig {
                                username,
                                password,
                                credential_ref: None,
                            });
                            let protocol = match this
                                .new_proxy_proto_select
                                .read(cx)
                                .selected_value()
                                .map(|v| v.as_ref())
                            {
                                Some("HTTPS" | "HttpConnect") => ProxyProtocol::HttpConnect,
                                Some("SOCKS4A" | "Socks4a") => ProxyProtocol::Socks4a,
                                Some("SOCKS4" | "Socks4") => ProxyProtocol::Socks4,
                                _ => ProxyProtocol::Socks5,
                            };
                            let duplicate = this.state.profile.as_ref().is_some_and(|p| {
                                p.proxies.iter().enumerate().any(|(i, existing)| {
                                    Some(i) != edit_idx
                                        && existing.protocol == protocol
                                        && existing.address == addr
                                        && existing.port == port
                                })
                            });
                            if duplicate {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "相同协议、地址和端口的代理已存在",
                                        "A proxy with the same protocol, address, and port already exists",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            this.save_profile_mutation(|p| {
                                if let Some(idx) = edit_idx
                                    && idx < p.proxies.len()
                                {
                                    let existing = &p.proxies[idx];
                                    let cfg = ProxyServerConfig {
                                        id: existing.id.clone(),
                                        protocol,
                                        address: addr,
                                        port,
                                        auth,
                                        label: existing.label.clone(),
                                        interface: existing.interface.clone(),
                                    };
                                    p.proxies[idx] = cfg;
                                } else {
                                    let id = generate_unique_proxy_id(&p.proxies);
                                    let cfg = ProxyServerConfig {
                                        id,
                                        protocol,
                                        address: addr,
                                        port,
                                        auth,
                                        label: None,
                                        interface: None,
                                    };
                                    p.proxies.push(cfg);
                                }
                            });
                            this.active_modal = None;
                            cx.notify();
                        })),
                ),
        )
}

fn render_chain_editor_body(
    app: &mut ProxifierApp,
    edit_idx: Option<usize>,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let available_proxies: Vec<(String, String)> = app
        .state
        .profile
        .as_ref()
        .map(|p| {
            p.proxies
                .iter()
                .map(|x| (x.id.clone(), x.display_label()))
                .collect()
        })
        .unwrap_or_default();
    let members = app.new_chain_members.clone();
    let member_count = members.len();

    v_flex()
        .w_full()
        .gap_3()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(130.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("代理链 ID:", "Chain ID:")),
                )
                .child(div().flex_1().child(Input::new(&app.new_chain_id).small())),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(130.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("调度策略:", "Chain Type:")),
                )
                .child(
                    div()
                        .flex_1()
                        .child(Select::new(&app.new_chain_type_select).small()),
                ),
        )
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(
                    div()
                        .w(px(130.0))
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("重试间隔 / 超时 (s):", "Recheck / Timeout (s):")),
                )
                .child(
                    div()
                        .w(px(110.0))
                        .child(Input::new(&app.new_chain_recheck_secs).small()),
                )
                .child(
                    div()
                        .w(px(110.0))
                        .child(Input::new(&app.new_chain_timeout_secs).small()),
                )
                .child(
                    Switch::new("modal-chain-fallback-direct")
                        .cursor_pointer()
                        .checked(app.new_chain_fallback_direct)
                        .label(lang.t("全故障回退直连", "Fallback Direct"))
                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                            this.new_chain_fallback_direct = *checked;
                            cx.notify();
                        })),
                ),
        )
        .child(
            v_flex()
                .gap_2()
                .p_2()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!(
                            "{} ({member_count})",
                            lang.t("链成员节点（按顺序生效）", "Chain Members (in order)")
                        )),
                )
                .when(members.is_empty(), |el| {
                    el.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(lang.t(
                                "尚未添加节点，请从下方可用代理点击添加。",
                                "No members yet — click an available proxy below to add.",
                            )),
                    )
                })
                .children(members.into_iter().enumerate().map(|(m_idx, m)| {
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(theme.secondary.opacity(0.6))
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!("#{}", m_idx + 1)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(app.proxy_display_label(&m.proxy_id)),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-w-dec-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label("-")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(mem) = this.new_chain_members.get_mut(m_idx) {
                                            mem.weight = mem.weight.saturating_sub(1).max(1);
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .px_1()
                                        .child(format!("w={}", m.weight)),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-w-inc-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label("+")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(mem) = this.new_chain_members.get_mut(m_idx) {
                                            mem.weight = mem.weight.saturating_add(1).min(100);
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-up-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label("↑")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if m_idx > 0 && m_idx < this.new_chain_members.len() {
                                            this.new_chain_members.swap(m_idx - 1, m_idx);
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-down-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label("↓")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if m_idx + 1 < this.new_chain_members.len() {
                                            this.new_chain_members.swap(m_idx, m_idx + 1);
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-en-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .with_variant(if m.enabled {
                                        gpui_kit::component::button::ButtonVariant::Secondary
                                    } else {
                                        gpui_kit::component::button::ButtonVariant::Ghost
                                    })
                                    .label(if m.enabled {
                                        lang.t("启用", "ON")
                                    } else {
                                        lang.t("停用", "OFF")
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(mem) = this.new_chain_members.get_mut(m_idx) {
                                            mem.enabled = !mem.enabled;
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    Button::new(SharedString::from(format!(
                                        "chain-ed-rm-{m_idx}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .danger()
                                    .label("×")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if m_idx < this.new_chain_members.len() {
                                            this.new_chain_members.remove(m_idx);
                                            cx.notify();
                                        }
                                    })),
                                ),
                        )
                })),
        )
        .child(
            v_flex()
                .gap_1()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t("点击添加可用代理节点:", "Click to add proxy server:")),
                )
                .child(if available_proxies.is_empty() {
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t(
                            "请先在左侧添加至少一个代理服务器。",
                            "Add at least one proxy server first.",
                        ))
                        .into_any_element()
                } else {
                    h_flex()
                        .gap_1()
                        .flex_wrap()
                        .children(
                            available_proxies
                                .into_iter()
                                .enumerate()
                                .map(|(i, (pid, label))| {
                                    let pid_add = pid.clone();
                                    Button::new(SharedString::from(format!(
                                        "chain-add-proxy-{i}-{pid}"
                                    )))
                                    .cursor_pointer()
                                    .xsmall()
                                    .outline()
                                    .label(format!("+ {label}"))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.new_chain_members.push(ProxyChainMember {
                                            proxy_id: pid_add.clone(),
                                            enabled: true,
                                            weight: 1,
                                        });
                                        cx.notify();
                                    }))
                                }),
                        )
                        .into_any_element()
                }),
        )
        .child(
            h_flex()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(
                    Button::new("modal-chain-cancel")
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
                    Button::new("modal-chain-save")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label(if edit_idx.is_some() {
                            lang.t("保存代理链", "Save Chain")
                        } else {
                            lang.t("创建代理链", "Add Chain")
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let id = this.new_chain_id.read(cx).value().trim().to_string();
                            if id.is_empty() {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t("请填写代理链 ID", "Chain ID is required"),
                                );
                                cx.notify();
                                return;
                            }
                            if this.new_chain_members.is_empty() {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t(
                                        "代理链至少需要包含 1 个代理节点",
                                        "Chain must contain at least one proxy member",
                                    ),
                                );
                                cx.notify();
                                return;
                            }
                            let duplicate = this.state.profile.as_ref().is_some_and(|p| {
                                p.chains
                                    .iter()
                                    .enumerate()
                                    .any(|(i, c)| Some(i) != edit_idx && c.id == id)
                            });
                            if duplicate {
                                this.state.push_notification(
                                    NotificationKind::Error,
                                    this.lang.t("代理链 ID 已存在", "Chain ID already exists"),
                                );
                                cx.notify();
                                return;
                            }
                            let recheck_interval_secs: u64 = this
                                .new_chain_recheck_secs
                                .read(cx)
                                .value()
                                .trim()
                                .parse()
                                .unwrap_or(30);
                            let timeout_raw = this
                                .new_chain_timeout_secs
                                .read(cx)
                                .value()
                                .trim()
                                .to_string();
                            let connect_timeout_secs = if timeout_raw.is_empty() {
                                None
                            } else {
                                timeout_raw.parse::<u64>().ok().filter(|&v| v > 0)
                            };

                            let chain_type = match this
                                .new_chain_type_select
                                .read(cx)
                                .selected_value()
                                .map(|v| v.as_ref())
                            {
                                Some(s) if s.starts_with("Redundancy") => {
                                    ProxyChainType::Redundancy
                                }
                                Some(s) if s.starts_with("LoadBalancing") => {
                                    ProxyChainType::LoadBalancing
                                }
                                _ => ProxyChainType::Simple,
                            };

                            let cfg = ProxyChainConfig {
                                id: id.clone(),
                                label: None,
                                chain_type,
                                members: this.new_chain_members.clone(),
                                connect_timeout_secs,
                                recheck_interval_secs,
                                fallback_direct: this.new_chain_fallback_direct,
                            };

                            this.save_profile_mutation(|p| {
                                if let Some(idx) = edit_idx
                                    && idx < p.chains.len()
                                {
                                    let old_id = p.chains[idx].id.clone();
                                    p.chains[idx] = cfg;
                                    if old_id != id {
                                        if let RuleAction::Chain { ref mut chain_id } =
                                            p.default_action
                                            && *chain_id == old_id
                                        {
                                            *chain_id = id.clone();
                                        }
                                        for rule in &mut p.rules {
                                            if let RuleAction::Chain { ref mut chain_id } =
                                                rule.action
                                                && *chain_id == old_id
                                            {
                                                *chain_id = id.clone();
                                            }
                                        }
                                    }
                                } else {
                                    p.chains.push(cfg);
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
                                    Tag::color(ColorName::Green).xsmall().child("PASS")
                                } else {
                                    Tag::color(ColorName::Red).xsmall().child("FAIL")
                                })
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(
                                            app.state
                                                .profile
                                                .as_ref()
                                                .and_then(|p| p.find_proxy(&r.proxy_id))
                                                .map(|p| p.display_label())
                                                .unwrap_or_else(|| r.endpoint.clone()),
                                        ),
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

fn render_delete_proxy_confirm_body(
    app: &mut ProxifierApp,
    proxy_id: String,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let proxy_label = app.proxy_display_label(&proxy_id);

    let (affected_rules, used_by_default) = app
        .state
        .profile
        .as_ref()
        .map(|prof| {
            let rules: Vec<(usize, String)> = prof
                .rules
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    matches!(&r.action, RuleAction::Proxy { proxy_id: pid } if pid == &proxy_id)
                })
                .map(|(idx, r)| {
                    let name = if r.name.trim().is_empty() {
                        lang.t("未命名规则", "Unnamed Rule").to_string()
                    } else {
                        r.name.clone()
                    };
                    (idx + 1, name)
                })
                .collect();
            let def = matches!(
                &prof.default_action,
                RuleAction::Proxy { proxy_id: pid } if pid == &proxy_id
            );
            (rules, def)
        })
        .unwrap_or_default();

    let has_regular_rules = !affected_rules.is_empty();
    let total_affected = affected_rules.len() + usize::from(used_by_default);
    let mode = if !has_regular_rules {
        DeleteProxyMode::ReassignAction
    } else {
        app.delete_proxy_mode
    };
    let pid_confirm = proxy_id.clone();

    let header_desc = match lang {
        crate::i18n::Lang::Zh => {
            format!("代理 {proxy_label} 正被以下 {total_affected} 条规则使用，请选择处理方式：")
        }
        crate::i18n::Lang::En => {
            format!("Proxy {proxy_label} is used by {total_affected} rule(s). Choose how to proceed:")
        }
    };

    let remove_desc = if !has_regular_rules {
        lang.t(
            "默认规则不可移除，请在下方为规则选择新的动作",
            "The Default rule cannot be removed; choose a new action below",
        )
    } else if used_by_default {
        lang.t(
            "移除上述普通规则，并将默认规则动作重置为 Direct",
            "Remove listed rules and reset Default rule action to Direct",
        )
    } else {
        lang.t(
            "删除代理的同时移除上述引用该代理的规则",
            "Delete the proxy and remove all listed rules referencing it",
        )
    };

    let radio_dot = |selected: bool| {
        div()
            .size(px(14.0))
            .flex_shrink_0()
            .rounded_full()
            .border_1()
            .border_color(if selected {
                theme.primary
            } else {
                theme.muted_foreground
            })
            .flex()
            .items_center()
            .justify_center()
            .when(selected, |el| {
                el.child(div().size(px(8.0)).rounded_full().bg(theme.primary))
            })
    };

    v_flex()
        .w_full()
        .gap_3()
        .child(
            div()
                .text_xs()
                .text_color(theme.foreground)
                .child(header_desc),
        )
        .child(
            v_flex()
                .w_full()
                .max_h(px(150.0))
                .overflow_y_scrollbar()
                .p_2()
                .gap_1()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .bg(theme.secondary.opacity(0.45))
                .children(affected_rules.into_iter().map(|(num, name)| {
                    h_flex()
                        .gap_2()
                        .items_center()
                        .text_xs()
                        .child(
                            div()
                                .text_color(theme.muted_foreground)
                                .child(format!("#{num}")),
                        )
                        .child(div().font_weight(FontWeight::MEDIUM).child(name))
                }))
                .when(used_by_default, |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .text_xs()
                            .child(div().text_color(theme.muted_foreground).child("*"))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(lang.t("默认规则 (兜底)", "Default (Catch-All)")),
                            ),
                    )
                }),
        )
        .child(
            v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .w_full()
                        .p_3()
                        .gap_2()
                        .items_start()
                        .rounded_md()
                        .border_1()
                        .border_color(if mode == DeleteProxyMode::RemoveRules {
                            theme.primary
                        } else {
                            theme.border
                        })
                        .bg(if mode == DeleteProxyMode::RemoveRules {
                            theme.primary.opacity(0.08)
                        } else {
                            theme.background
                        })
                        .when(has_regular_rules, |el| {
                            el.cursor_pointer().on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.delete_proxy_mode = DeleteProxyMode::RemoveRules;
                                    cx.notify();
                                }),
                            )
                        })
                        .when(!has_regular_rules, |el| el.opacity(0.5))
                        .child(div().pt(px(2.0)).child(radio_dot(mode == DeleteProxyMode::RemoveRules)))
                        .child(
                            v_flex()
                                .flex_1()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(lang.t("移除对应规则", "Remove affected rules")),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(remove_desc),
                                ),
                        ),
                )
                .child(
                    v_flex()
                        .w_full()
                        .p_3()
                        .gap_2()
                        .rounded_md()
                        .border_1()
                        .border_color(if mode == DeleteProxyMode::ReassignAction {
                            theme.primary
                        } else {
                            theme.border
                        })
                        .bg(if mode == DeleteProxyMode::ReassignAction {
                            theme.primary.opacity(0.08)
                        } else {
                            theme.background
                        })
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.delete_proxy_mode = DeleteProxyMode::ReassignAction;
                                cx.notify();
                            }),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .items_start()
                                .child(
                                    div()
                                        .pt(px(2.0))
                                        .child(radio_dot(mode == DeleteProxyMode::ReassignAction)),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child(lang.t(
                                                    "为规则选择新的动作",
                                                    "Choose a new action for these rules",
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(lang.t(
                                                    "将上述规则的动作统一替换为下方选中的动作，然后删除该代理",
                                                    "Reassign all listed rules to the selected action below, then delete the proxy",
                                                )),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .pl(px(22.0))
                                .child(
                                    Select::new(&app.delete_proxy_action_select)
                                        .small()
                                        .w_full(),
                                ),
                        ),
                ),
        )
        .child(
            h_flex()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(
                    Button::new("modal-del-proxy-cancel")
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
                    Button::new("modal-del-proxy-confirm")
                        .cursor_pointer()
                        .small()
                        .danger()
                        .label(lang.t("确认删除", "Confirm Delete"))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let effective_mode = if !has_regular_rules {
                                DeleteProxyMode::ReassignAction
                            } else {
                                this.delete_proxy_mode
                            };
                            let replacement_action = if effective_mode
                                == DeleteProxyMode::ReassignAction
                            {
                                let selected_label = this
                                    .delete_proxy_action_select
                                    .read(cx)
                                    .selected_value()
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "Direct".to_string());
                                this.available_rule_actions_excluding(Some(&pid_confirm))
                                    .into_iter()
                                    .find(|(label, _)| label == &selected_label)
                                    .map(|(_, action)| action)
                                    .unwrap_or(RuleAction::Direct)
                            } else {
                                RuleAction::Direct
                            };

                            this.save_profile_mutation(|p| {
                                match effective_mode {
                                    DeleteProxyMode::RemoveRules => {
                                        p.rules.retain(|r| {
                                            !matches!(
                                                &r.action,
                                                RuleAction::Proxy { proxy_id } if proxy_id == &pid_confirm
                                            )
                                        });
                                        if matches!(
                                            &p.default_action,
                                            RuleAction::Proxy { proxy_id } if proxy_id == &pid_confirm
                                        ) {
                                            p.default_action = RuleAction::Direct;
                                        }
                                    }
                                    DeleteProxyMode::ReassignAction => {
                                        for rule in &mut p.rules {
                                            if matches!(
                                                &rule.action,
                                                RuleAction::Proxy { proxy_id } if proxy_id == &pid_confirm
                                            ) {
                                                rule.action = replacement_action.clone();
                                            }
                                        }
                                        if matches!(
                                            &p.default_action,
                                            RuleAction::Proxy { proxy_id } if proxy_id == &pid_confirm
                                        ) {
                                            p.default_action = replacement_action.clone();
                                        }
                                    }
                                }
                                p.proxies.retain(|x| x.id != pid_confirm);
                            });
                            this.active_modal = None;
                            cx.notify();
                        })),
                ),
        )
}
