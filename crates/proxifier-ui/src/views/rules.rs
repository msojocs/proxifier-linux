use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Disableable, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled,
};
use proxifier_core::config::RuleAction;

use crate::state::ActiveModal;
use crate::views::ProxifierApp;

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
    let lang = app.lang;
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
            // Clean Toolbar — Add / Simulate / Import open focused Modal Dialogs
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!(
                            "{} ({rule_count})",
                            lang.t("代理规则（自顶向下优先匹配）", "Proxification Rules (Top-to-Bottom)")
                        )),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("rules-open-add")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .label(lang.t("+ 新建规则", "+ Add Rule"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_rule_editor(None, window, cx);
                                })),
                        )
                        .child(
                            Button::new("rules-open-sim")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(lang.t("规则模拟器", "Rule Simulator"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_modal = Some(ActiveModal::RuleSimulator);
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("rules-open-ppx")
                                .cursor_pointer()
                                .small()
                                .outline()
                                .label(lang.t("导入 .ppx", "Import .ppx"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.active_modal = Some(ActiveModal::ImportPpx);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            // Full-height Ordered Rules Table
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
                        .h(px(32.0))
                        .px_3()
                        .gap_2()
                        .items_center()
                        .bg(theme.secondary)
                        .border_b_1()
                        .border_color(theme.border)
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.muted_foreground)
                        .child(div().w(px(30.0)).child("#"))
                        .child(div().w(px(52.0)).child(lang.t("启用", "ON")))
                        .child(div().w(px(165.0)).child(lang.t("规则名", "NAME")))
                        .child(div().w(px(155.0)).child(lang.t("应用 / 作用域", "APPS / SCOPE")))
                        .child(div().flex_1().child(lang.t("目标主机", "TARGET HOSTS")))
                        .child(div().w(px(85.0)).child(lang.t("端口", "PORTS")))
                        .child(div().w(px(125.0)).child(lang.t("动作", "ACTION")))
                        .child(div().w(px(170.0)).child(lang.t("操作", "ACTIONS"))),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .w_full()
                        .overflow_y_scrollbar()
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
                                lang.t("任意", "Any").to_string()
                            } else {
                                app_parts.join(" | ")
                            };
                            let hosts_str = if rule.target_hosts.is_empty() {
                                lang.t("任意", "Any").to_string()
                            } else {
                                rule.target_hosts.join("; ")
                            };
                            let ports_str = if rule.target_ports.is_empty() {
                                lang.t("任意", "Any").to_string()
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
                                .h(px(36.0))
                                .flex_shrink_0()
                                .px_3()
                                .gap_2()
                                .items_center()
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .child(
                                    div()
                                        .w(px(30.0))
                                        .text_color(theme.muted_foreground)
                                        .child(format!("{}", idx + 1)),
                                )
                                .child(
                                    div().w(px(52.0)).child(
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
                                        .w(px(165.0))
                                        .overflow_hidden()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(rule.name),
                                )
                                .child(div().w(px(155.0)).overflow_hidden().child(apps_str))
                                .child(div().flex_1().overflow_hidden().child(hosts_str))
                                .child(div().w(px(85.0)).overflow_hidden().child(ports_str))
                                .child(div().w(px(125.0)).child(action_tag))
                                .child(
                                    h_flex()
                                        .w(px(170.0))
                                        .gap_1()
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "rule-edit-{idx}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .secondary()
                                            .label(lang.t("编辑", "Edit"))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.open_rule_editor(Some(idx), window, cx);
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "rule-up-{idx}"
                                            )))
                                            .xsmall()
                                            .outline()
                                            .disabled(idx == 0)
                                            .when(idx == 0, |b| b.cursor_not_allowed())
                                            .when(idx > 0, |b| b.cursor_pointer())
                                            .label("↑")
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
                                            Button::new(SharedString::from(format!(
                                                "rule-dn-{idx}"
                                            )))
                                            .xsmall()
                                            .outline()
                                            .disabled(idx + 1 >= rule_count)
                                            .when(idx + 1 >= rule_count, |b| b.cursor_not_allowed())
                                            .when(idx + 1 < rule_count, |b| b.cursor_pointer())
                                            .label("↓")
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
                                            Button::new(SharedString::from(format!(
                                                "rule-del-{idx}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .danger()
                                            .label(lang.t("删", "Del"))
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
                                .h(px(38.0))
                                .flex_shrink_0()
                                .px_3()
                                .gap_2()
                                .items_center()
                                .bg(theme.secondary.opacity(0.5))
                                .text_xs()
                                .child(div().w(px(30.0)).child("*"))
                                .child(div().w(px(52.0)).child(lang.t("固定", "Lock")))
                                .child(
                                    div()
                                        .w(px(165.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(lang.t("默认规则 (兜底)", "Default (Catch-All)")),
                                )
                                .child(div().w(px(155.0)).child(lang.t("任意", "Any")))
                                .child(div().flex_1().child(lang.t("任意", "Any")))
                                .child(div().w(px(85.0)).child(lang.t("任意", "Any")))
                                .child(
                                    div()
                                        .w(px(125.0))
                                        .child(Tag::info().xsmall().child(format_action(&default_action))),
                                )
                                .child(
                                    div().w(px(170.0)).child(
                                        Button::new("default-action-cycle")
                                            .cursor_pointer()
                                            .xsmall()
                                            .outline()
                                            .label(lang.t("切换默认动作", "Cycle Action"))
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
