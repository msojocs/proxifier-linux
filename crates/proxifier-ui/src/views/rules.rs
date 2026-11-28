use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Disableable, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled,
};
use proxifier_core::config::{RuleAction, RuleConfig, RuleProtocol};
use proxifier_core::ppx::import_ppx_file;

use crate::ipc_bridge::UiCommand;
use crate::state::scan_running_apps;
use crate::views::ProxifierApp;

fn split_semicolon(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn format_action(action: &RuleAction) -> String {
    match action {
        RuleAction::Direct => "Direct".into(),
        RuleAction::Block => "Block".into(),
        RuleAction::Proxy { proxy_id } => format!("Proxy: {proxy_id}"),
        RuleAction::Chain { chain_id } => format!("Chain: {chain_id}"),
    }
}

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let actions = app.available_rule_actions();
    let action_idx = app.new_rule_action_idx % actions.len().max(1);
    let selected_action_label = actions
        .get(action_idx)
        .map(|(l, _)| l.clone())
        .unwrap_or_else(|| "Direct".into());
    let rules_snapshot = app
        .state
        .profile
        .as_ref()
        .map(|p| p.rules.clone())
        .unwrap_or_default();
    let default_action = app
        .state
        .profile
        .as_ref()
        .map(|p| p.default_action.clone())
        .unwrap_or(RuleAction::Direct);
    let rule_count = rules_snapshot.len();

    v_flex()
        .size_full()
        .p_3()
        .gap_3()
        .child(
            // Interactive Rule Simulator (Dry-Run)
            v_flex()
                .w_full()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .bg(theme.secondary.opacity(0.35))
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Rule Simulator (Dry-Run Evaluator)"),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(130.0)).child(Input::new(&app.sim_app).small()))
                        .child(div().flex_1().child(Input::new(&app.sim_host).small()))
                        .child(div().w(px(76.0)).child(Input::new(&app.sim_port).small()))
                        .child(div().w(px(80.0)).child(Input::new(&app.sim_uid).small()))
                        .child(div().w(px(160.0)).child(Input::new(&app.sim_cgroup).small()))
                        .child(
                            Button::new("sim-proto-toggle")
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
                        )
                        .child(
                            Button::new("sim-run")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .label("Simulate")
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
                .children(app.state.simulation.as_ref().map(|sim| {
                    h_flex()
                        .gap_2()
                        .items_center()
                        .text_xs()
                        .child(div().text_color(theme.muted_foreground).child(sim.summary.clone()))
                        .child(Tag::info().xsmall().child(format!("Rule: {}", sim.rule_name)))
                        .child(Tag::primary().xsmall().child(format_action(&sim.action)))
                })),
        )
        .child(
            // Quick Add Rule form (with Phase 4 UID / Cgroup / Container & Process Picker + .ppx Import)
            v_flex()
                .w_full()
                .p_3()
                .gap_2()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Add Proxification Rule (Top-to-Bottom Priority)"),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    Button::new("toggle-app-picker")
                                        .cursor_pointer()
                                        .xsmall()
                                        .outline()
                                        .label(if app.show_app_picker {
                                            "Hide Running Apps"
                                        } else {
                                            "Pick Running App"
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.show_app_picker = !this.show_app_picker;
                                            if this.show_app_picker {
                                                this.running_apps_picker = scan_running_apps(24);
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(div().w(px(230.0)).child(Input::new(&app.ppx_import_path).small()))
                                .child(
                                    Button::new("import-ppx-btn")
                                        .cursor_pointer()
                                        .xsmall()
                                        .secondary()
                                        .label("Import .ppx")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let path = this.ppx_import_path.read(cx).value().trim().to_string();
                                            if path.is_empty() {
                                                this.state.last_error = Some("Enter a .ppx file path to import".into());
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
                                                    this.state.toast = Some(format!(
                                                        "Imported '{}' from .ppx{warn_suffix}",
                                                        report.profile.name
                                                    ));
                                                    this.state.profile = Some(report.profile.clone());
                                                    this.bridge.send(UiCommand::SaveProfile {
                                                        profile: Box::new(report.profile),
                                                        persist: true,
                                                    });
                                                }
                                                Err(err) => {
                                                    this.state.last_error = Some(format!("PPX import failed: {err}"));
                                                }
                                            }
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .when(app.show_app_picker && !app.running_apps_picker.is_empty(), |el| {
                    let apps = app.running_apps_picker.clone();
                    el.child(
                        h_flex()
                            .gap_1()
                            .flex_wrap()
                            .children(apps.into_iter().enumerate().map(|(i, pname)| {
                                let name_for_click = pname.clone();
                                Button::new(SharedString::from(format!("pick-app-{i}")))
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label(pname)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let cur = this.new_rule_apps.read(cx).value().trim().to_string();
                                        let next = if cur.is_empty() {
                                            name_for_click.clone()
                                        } else {
                                            format!("{cur}; {name_for_click}")
                                        };
                                        this.new_rule_apps.update(cx, |s, cx| s.set_value(next, window, cx));
                                        cx.notify();
                                    }))
                            })),
                    )
                })
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(140.0)).child(Input::new(&app.new_rule_name).small()))
                        .child(div().w(px(160.0)).child(Input::new(&app.new_rule_apps).small()))
                        .child(div().flex_1().child(Input::new(&app.new_rule_hosts).small()))
                        .child(div().w(px(110.0)).child(Input::new(&app.new_rule_ports).small()))
                        .child(
                            Button::new("new-rule-action-cycle")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(selected_action_label)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let len = this.available_rule_actions().len().max(1);
                                    this.new_rule_action_idx = (this.new_rule_action_idx + 1) % len;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("new-rule-add")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .label("Add & Save")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let name_raw = this.new_rule_name.read(cx).value().to_string();
                                    let apps_raw = this.new_rule_apps.read(cx).value().to_string();
                                    let hosts_raw = this.new_rule_hosts.read(cx).value().to_string();
                                    let ports_raw = this.new_rule_ports.read(cx).value().to_string();
                                    let uids_raw = this.new_rule_uids.read(cx).value().to_string();
                                    let cgroups_raw = this.new_rule_cgroups.read(cx).value().to_string();
                                    let containers_raw = this.new_rule_containers.read(cx).value().to_string();
                                    let name = if name_raw.trim().is_empty() {
                                        "Custom Rule".to_string()
                                    } else {
                                        name_raw.trim().to_string()
                                    };
                                    let actions = this.available_rule_actions();
                                    let action = actions
                                        .get(this.new_rule_action_idx % actions.len().max(1))
                                        .map(|(_, a)| a.clone())
                                        .unwrap_or(RuleAction::Direct);

                                    let rule = RuleConfig {
                                        name,
                                        enabled: true,
                                        applications: split_semicolon(&apps_raw),
                                        target_hosts: split_semicolon(&hosts_raw),
                                        target_ports: split_semicolon(&ports_raw),
                                        protocols: Vec::new(),
                                        uids: split_semicolon(&uids_raw),
                                        cgroups: split_semicolon(&cgroups_raw),
                                        container_ids: split_semicolon(&containers_raw),
                                        action,
                                    };
                                    this.save_profile_mutation(|p| p.rules.push(rule));
                                    this.new_rule_name.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_apps.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_hosts.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_ports.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_uids.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_cgroups.update(cx, |s, cx| s.set_value("", window, cx));
                                    this.new_rule_containers.update(cx, |s, cx| s.set_value("", window, cx));
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().w(px(160.0)).child(Input::new(&app.new_rule_uids).small()))
                        .child(div().flex_1().child(Input::new(&app.new_rule_cgroups).small()))
                        .child(div().w(px(220.0)).child(Input::new(&app.new_rule_containers).small())),
                ),
        )
        .child(
            // Ordered Rules List
            v_flex()
                .flex_1()
                .w_full()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .overflow_hidden()
                .child(
                    h_flex()
                        .w_full()
                        .h(px(30.0))
                        .px_3()
                        .gap_2()
                        .items_center()
                        .bg(theme.secondary)
                        .border_b_1()
                        .border_color(theme.border)
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.muted_foreground)
                        .child(div().w(px(32.0)).child("#"))
                        .child(div().w(px(56.0)).child("ON"))
                        .child(div().w(px(170.0)).child("NAME"))
                        .child(div().w(px(140.0)).child("APPLICATIONS"))
                        .child(div().flex_1().child("TARGET HOSTS"))
                        .child(div().w(px(90.0)).child("PORTS"))
                        .child(div().w(px(130.0)).child("ACTION"))
                        .child(div().w(px(130.0)).child("ORDER / DEL")),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .w_full()
                        .overflow_hidden()
                        .children(rules_snapshot.into_iter().enumerate().map(|(idx, rule)| {
                            let mut app_parts = Vec::new();
                            if !rule.applications.is_empty() {
                                app_parts.push(rule.applications.join("; "));
                            }
                            if !rule.uids.is_empty() {
                                app_parts.push(format!("uid:{}", rule.uids.join(",")));
                            }
                            if !rule.cgroups.is_empty() {
                                app_parts.push(format!("cg:{}", rule.cgroups.join(",")));
                            }
                            if !rule.container_ids.is_empty() {
                                app_parts.push(format!("ctr:{}", rule.container_ids.join(",")));
                            }
                            let apps_str = if app_parts.is_empty() {
                                "Any".into()
                            } else {
                                app_parts.join(" | ")
                            };
                            let hosts_str = if rule.target_hosts.is_empty() {
                                "Any".into()
                            } else {
                                rule.target_hosts.join("; ")
                            };
                            let ports_str = if rule.target_ports.is_empty() {
                                "Any".into()
                            } else {
                                rule.target_ports.join("; ")
                            };
                            let action_tag = match &rule.action {
                                RuleAction::Direct => Tag::secondary().xsmall().child("Direct"),
                                RuleAction::Block => Tag::danger().xsmall().child("Block"),
                                RuleAction::Proxy { proxy_id } => {
                                    Tag::primary().xsmall().child(format!("Proxy: {proxy_id}"))
                                }
                                RuleAction::Chain { chain_id } => {
                                    Tag::info().xsmall().child(format!("Chain: {chain_id}"))
                                }
                            };

                            h_flex()
                                .w_full()
                                .h(px(34.0))
                                .px_3()
                                .gap_2()
                                .items_center()
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .child(
                                    div()
                                        .w(px(32.0))
                                        .text_color(theme.muted_foreground)
                                        .child(format!("{}", idx + 1)),
                                )
                                .child(
                                    div().w(px(56.0)).child(
                                        Switch::new(SharedString::from(format!("rule-en-{idx}")))
                                            .cursor_pointer()
                                            .checked(rule.enabled)
                                            .on_click(cx.listener(
                                                move |this, checked: &bool, _, cx| {
                                                    let val = *checked;
                                                    this.save_profile_mutation(|p| {
                                                        if let Some(r) = p.rules.get_mut(idx) {
                                                            r.enabled = val;
                                                        }
                                                    });
                                                    cx.notify();
                                                },
                                            )),
                                    ),
                                )
                                .child(
                                    div()
                                        .w(px(170.0))
                                        .overflow_hidden()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(rule.name),
                                )
                                .child(div().w(px(140.0)).overflow_hidden().child(apps_str))
                                .child(div().flex_1().overflow_hidden().child(hosts_str))
                                .child(div().w(px(90.0)).overflow_hidden().child(ports_str))
                                .child(div().w(px(130.0)).child(action_tag))
                                .child(
                                    h_flex()
                                        .w(px(130.0))
                                        .gap_1()
                                        .child(
                                            Button::new(SharedString::from(format!("rule-up-{idx}")))
                                                .xsmall()
                                                .outline()
                                                .disabled(idx == 0)
                                                .when(idx == 0, |b| b.cursor_not_allowed())
                                                .when(idx > 0, |b| b.cursor_pointer())
                                                .label("Up")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.save_profile_mutation(|p| {
                                                        if idx > 0 && idx < p.rules.len() {
                                                            p.rules.swap(idx - 1, idx);
                                                        }
                                                    });
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!("rule-dn-{idx}")))
                                                .xsmall()
                                                .outline()
                                                .disabled(idx + 1 >= rule_count)
                                                .when(idx + 1 >= rule_count, |b| b.cursor_not_allowed())
                                                .when(idx + 1 < rule_count, |b| b.cursor_pointer())
                                                .label("Dn")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.save_profile_mutation(|p| {
                                                        if idx + 1 < p.rules.len() {
                                                            p.rules.swap(idx, idx + 1);
                                                        }
                                                    });
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!("rule-del-{idx}")))
                                                .cursor_pointer()
                                                .xsmall()
                                                .danger()
                                                .label("Del")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.save_profile_mutation(|p| {
                                                        if idx < p.rules.len() {
                                                            p.rules.remove(idx);
                                                        }
                                                    });
                                                    cx.notify();
                                                })),
                                        ),
                                )
                        }))
                        .child(
                            // Built-in catch-all Default Rule row
                            h_flex()
                                .w_full()
                                .h(px(36.0))
                                .px_3()
                                .gap_2()
                                .items_center()
                                .bg(theme.secondary.opacity(0.5))
                                .text_xs()
                                .child(div().w(px(32.0)).child("*"))
                                .child(div().w(px(56.0)).child("Locked"))
                                .child(
                                    div()
                                        .w(px(170.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("Default (Catch-All)"),
                                )
                                .child(div().w(px(140.0)).child("Any"))
                                .child(div().flex_1().child("Any"))
                                .child(div().w(px(90.0)).child("Any"))
                                .child(
                                    div()
                                        .w(px(130.0))
                                        .child(Tag::info().xsmall().child(format_action(&default_action))),
                                )
                                .child(
                                    div().w(px(130.0)).child(
                                        Button::new("default-action-cycle")
                                            .cursor_pointer()
                                            .xsmall()
                                            .outline()
                                            .label("Cycle Action")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let avail = this.available_rule_actions();
                                                if avail.is_empty() {
                                                    return;
                                                }
                                                this.save_profile_mutation(|p| {
                                                    let cur = avail
                                                        .iter()
                                                        .position(|(_, a)| a == &p.default_action)
                                                        .unwrap_or(0);
                                                    p.default_action =
                                                        avail[(cur + 1) % avail.len()].1.clone();
                                                });
                                                cx.notify();
                                            })),
                                    ),
                                ),
                        ),
                ),
        )
}
