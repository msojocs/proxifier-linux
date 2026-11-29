use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::{SearchableVec, Select, SelectEvent, SelectState};
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Disableable, Icon, IndexPath, InteractiveElementExt, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, AppContext, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, SharedString, StatefulInteractiveElement, Styled, Window,
};
use proxifier_core::config::RuleAction;

use crate::state::ActiveModal;
use crate::views::ProxifierApp;

/// Default widths (px) for the 8 columns in the Rules table:
/// #, ON, Name, Apps/Scope, Target Hosts, Ports, Action, Actions.
pub const DEFAULT_COL_WIDTHS: [f32; 8] = [38.0, 56.0, 165.0, 165.0, 240.0, 90.0, 250.0, 180.0];

/// Minimum widths (px) enforced while dragging column resize handles.
pub const MIN_COL_WIDTHS: [f32; 8] = [30.0, 48.0, 80.0, 80.0, 100.0, 56.0, 140.0, 155.0];

const RESIZE_HANDLE_W: f32 = 6.0;
const ROW_H_PAD: f32 = 24.0; // px_3 on left + right

fn action_label(label: &str, interface: Option<&str>) -> String {
    match interface {
        Some(interface) => format!("{label} via {interface}"),
        None => label.to_string(),
    }
}

fn sync_action_selects(
    app: &mut ProxifierApp,
    rules: &[proxifier_core::config::RuleConfig],
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) {
    let available_actions = app.available_rule_actions();

    for (idx, rule) in rules.iter().enumerate() {
        let action_labels: Vec<SharedString> = available_actions
            .iter()
            .map(|(label, _)| {
                SharedString::from(action_label(label, rule.interface.as_deref()))
            })
            .collect();
        let selected_idx = available_actions
            .iter()
            .position(|(_, action)| action == &rule.action)
            .unwrap_or(0);

        if idx >= app.rule_action_selects.len() {
            let items = SearchableVec::new(action_labels.clone());
            let select = cx.new(|cx| {
                SelectState::new(
                    items,
                    Some(IndexPath::default().row(selected_idx)),
                    window,
                    cx,
                )
            });
            let subscription = cx.subscribe(
                &select,
                move |this, _, event: &SelectEvent<SearchableVec<SharedString>>, cx| {
                    let SelectEvent::Confirm(Some(value)) = event else {
                        return;
                    };
                    let selected = value.to_string();
                    let interface = this
                        .state
                        .profile
                        .as_ref()
                        .and_then(|profile| profile.rules.get(idx))
                        .and_then(|rule| rule.interface.clone());
                    let Some((_, action)) = this
                        .available_rule_actions()
                        .into_iter()
                        .find(|(label, _)| {
                            action_label(label, interface.as_deref()) == selected
                        })
                    else {
                        return;
                    };
                    this.save_profile_mutation(|profile| {
                        if let Some(rule) = profile.rules.get_mut(idx) {
                            rule.action = action;
                        }
                    });
                    cx.notify();
                },
            );
            app.rule_action_selects.push(select);
            app.rule_action_subscriptions.push(subscription);
        } else {
            let select = app.rule_action_selects[idx].clone();
            let selected_label = action_labels[selected_idx].clone();
            select.update(cx, |state, cx| {
                state.set_items(SearchableVec::new(action_labels.clone()), window, cx);
                state.set_selected_value(&selected_label, window, cx);
            });
        }
    }

    app.rule_action_selects.truncate(rules.len());
    app.rule_action_subscriptions.truncate(rules.len());
}

fn sync_default_action_select(
    app: &mut ProxifierApp,
    default_action: &RuleAction,
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) {
    let available_actions = app.available_rule_actions();
    let action_labels: Vec<SharedString> = available_actions
        .iter()
        .map(|(label, _)| SharedString::from(label.clone()))
        .collect();
    let selected_idx = available_actions
        .iter()
        .position(|(_, action)| action == default_action)
        .unwrap_or(0);
    let selected_label = action_labels[selected_idx].clone();
    let select = app.default_action_select.clone();
    select.update(cx, |state, cx| {
        state.set_items(SearchableVec::new(action_labels), window, cx);
        state.set_selected_value(&selected_label, window, cx);
    });
}

pub fn render(
    app: &mut ProxifierApp,
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) -> impl IntoElement {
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
    let widths = app.rule_col_widths;
    let resizing_col = app.rule_resizing_col.map(|(idx, _, _)| idx);
    let table_width: f32 = widths.iter().sum::<f32>() + RESIZE_HANDLE_W * 8.0 + ROW_H_PAD;
    let cell_w = |idx: usize| px(widths[idx] + RESIZE_HANDLE_W);

    sync_action_selects(app, &rules_snapshot, window, cx);
    sync_default_action_select(app, &default_action, window, cx);

    let headers: [&str; 8] = [
        "#",
        lang.t("启用", "ON"),
        lang.t("规则名", "NAME"),
        lang.t("应用 / 作用域", "APPS / SCOPE"),
        lang.t("目标主机", "TARGET HOSTS"),
        lang.t("端口", "PORTS"),
        lang.t("动作", "ACTION"),
        lang.t("操作", "ACTIONS"),
    ];

    let header_row = h_flex()
        .w_full()
        .h(px(32.0))
        .flex_shrink_0()
        .px_3()
        .items_center()
        .bg(theme.secondary)
        .border_b_1()
        .border_color(theme.border)
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.muted_foreground)
        .children(headers.into_iter().enumerate().map(|(col_idx, title)| {
            let is_resizing = resizing_col == Some(col_idx);
            h_flex()
                .h_full()
                .w(cell_w(col_idx))
                .flex_shrink_0()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .pl_2()
                        .pr_1()
                        .child(title),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("rule-col-resize-{col_idx}")))
                        .w(px(RESIZE_HANDLE_W))
                        .h_full()
                        .flex_shrink_0()
                        .cursor_col_resize()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(theme.primary.opacity(0.25)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                this.rule_resizing_col = Some((
                                    col_idx,
                                    f32::from(ev.position.x),
                                    this.rule_col_widths[col_idx],
                                ));
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .w(px(1.0))
                                .h(px(14.0))
                                .bg(if is_resizing {
                                    theme.primary
                                } else {
                                    theme.border
                                }),
                        ),
                )
        }));

    let rows_body = v_flex()
        .id("rules-v-scroll")
        .flex_1()
        .w_full()
        .overflow_y_scroll()
        .lock_scroll_axis()
        .track_scroll(&app.rule_v_scroll)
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
            let action_select = app.rule_action_selects[idx].clone();

            h_flex()
                .w_full()
                .h(px(36.0))
                .flex_shrink_0()
                .px_3()
                .items_center()
                .border_b_1()
                .border_color(theme.border)
                .text_xs()
                .child(
                    div()
                        .w(cell_w(0))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_color(theme.muted_foreground)
                        .child(format!("{}", idx + 1)),
                )
                .child(
                    div().w(cell_w(1)).flex_shrink_0().pl_2().pr_2().child(
                        Switch::new(SharedString::from(format!("rule-en-{idx}")))
                            .cursor_pointer()
                            .checked(rule.enabled)
                            .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                                let val = *checked;
                                this.save_profile_mutation(|p| {
                                    if let Some(r) = p.rules.get_mut(idx) {
                                        r.enabled = val;
                                    }
                                });
                                cx.notify();
                            })),
                    ),
                )
                .child(
                    div()
                        .w(cell_w(2))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_weight(FontWeight::MEDIUM)
                        .child(rule.name),
                )
                .child(
                    div()
                        .w(cell_w(3))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(apps_str),
                )
                .child(
                    div()
                        .w(cell_w(4))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(hosts_str),
                )
                .child(
                    div()
                        .w(cell_w(5))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(ports_str),
                )
                .child(
                    div()
                        .w(cell_w(6))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .child(
                            Select::new(&action_select)
                                .small()
                                .w_full()
                                .accessibility_label(lang.t("规则动作", "Rule action")),
                        ),
                )
                .child(
                    h_flex()
                        .w(cell_w(7))
                        .flex_shrink_0()
                        .pl_2()
                        .gap_1()
                        .overflow_hidden()
                        .child(
                            Button::new(SharedString::from(format!("rule-edit-{idx}")))
                                .cursor_pointer()
                                .xsmall()
                                .ghost()
                                .icon(Icon::new(IconName::Pencil))
                                .tooltip(lang.t("编辑", "Edit"))
                                .accessibility_label(lang.t("编辑规则", "Edit rule"))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_rule_editor(Some(idx), window, cx);
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("rule-up-{idx}")))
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
                            Button::new(SharedString::from(format!("rule-dn-{idx}")))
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
                            Button::new(SharedString::from(format!("rule-del-{idx}")))
                                .cursor_pointer()
                                .xsmall()
                                .danger()
                                .icon(Icon::new(IconName::Trash))
                                .tooltip(lang.t("删除", "Delete"))
                                .accessibility_label(lang.t("删除规则", "Delete rule"))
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
                .items_center()
                .bg(theme.secondary.opacity(0.5))
                .text_xs()
                .child(div().w(cell_w(0)).flex_shrink_0().pl_2().pr_2().child("*"))
                .child(
                    div()
                        .w(cell_w(1))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(lang.t("固定", "Lock")),
                )
                .child(
                    div()
                        .w(cell_w(2))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t("默认规则 (兜底)", "Default (Catch-All)")),
                )
                .child(
                    div()
                        .w(cell_w(3))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .child(lang.t("任意", "Any")),
                )
                .child(
                    div()
                        .w(cell_w(4))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .child(lang.t("任意", "Any")),
                )
                .child(
                    div()
                        .w(cell_w(5))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .child(lang.t("任意", "Any")),
                )
                .child(
                    div()
                        .w(cell_w(6))
                        .flex_shrink_0()
                        .pl_2()
                        .pr_2()
                        .overflow_hidden()
                        .child(
                            Select::new(&app.default_action_select)
                                .small()
                                .w_full()
                                .accessibility_label(lang.t("默认规则动作", "Default rule action")),
                        ),
                )
                .child(div().w(cell_w(7)).flex_shrink_0().pl_2().overflow_hidden()),
        );

    v_flex()
        .size_full()
        .p_3()
        .gap_3()
        .child(
            // Clean Toolbar — Add / Simulate / Import open focused Modal Dialogs
            h_flex()
                .w_full()
                .flex_shrink_0()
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
            // Full-height Ordered Rules Table with resizable columns & horizontal scrollbar
            div()
                .relative()
                .flex_1()
                .w_full()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .overflow_hidden()
                .child(
                    div()
                        .id("rules-h-scroll")
                        .size_full()
                        .overflow_x_scroll()
                        .lock_scroll_axis()
                        .track_scroll(&app.rule_h_scroll)
                        .child(
                            v_flex()
                                .w(px(table_width))
                                .min_w_full()
                                .h_full()
                                .child(header_row)
                                .child(rows_body),
                        ),
                )
                .horizontal_scrollbar(&app.rule_h_scroll)
                .vertical_scrollbar(&app.rule_v_scroll),
        )
}
