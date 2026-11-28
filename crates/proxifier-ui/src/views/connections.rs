use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, uniform_list, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled,
};
use proxifier_core::config::RuleAction;
use proxifier_ipc::ConnectionStatus;

use crate::ipc_bridge::UiCommand;
use crate::state::format_bytes;
use crate::views::ProxifierApp;

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let query = app.conn_search.read(cx).value().to_string();
    let filtered = app
        .state
        .filtered_connection_indices(&query, app.conn_active_only);
    let count = filtered.len();

    v_flex()
        .size_full()
        .child(
            // Filter toolbar
            h_flex()
                .w_full()
                .p_3()
                .gap_3()
                .items_center()
                .justify_between()
                .border_b_1()
                .border_color(theme.border)
                .child(
                    h_flex()
                        .gap_3()
                        .items_center()
                        .child(div().w(px(320.0)).child(Input::new(&app.conn_search).small()))
                        .child(
                            Switch::new("conn-active-only")
                                .cursor_pointer()
                                .checked(app.conn_active_only)
                                .label(lang.t("仅显示活跃", "Active Only"))
                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                    this.conn_active_only = *checked;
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
                                    "{}: {count}",
                                    lang.t("当前显示连接数", "Showing connections")
                                )),
                        )
                        .child(
                            Button::new("conn-clear-closed")
                                .cursor_pointer()
                                .xsmall()
                                .outline()
                                .label(lang.t("清理已关闭", "Clear Closed"))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state
                                        .connections
                                        .retain(|c| c.status == ConnectionStatus::Active);
                                    cx.notify();
                                })),
                        ),
                ),
        )
        .child(
            // Table Header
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
                .child(div().w(px(120.0)).child(lang.t("应用程序", "APPLICATION")))
                .child(div().w(px(46.0)).child(lang.t("协议", "PROTO")))
                .child(div().flex_1().child(lang.t("目标地址 : 端口", "TARGET HOST : PORT")))
                .child(div().w(px(140.0)).child(lang.t("命中规则", "RULE")))
                .child(div().w(px(130.0)).child(lang.t("路由出口", "VIA")))
                .child(div().w(px(76.0)).child(lang.t("状态", "STATUS")))
                .child(div().w(px(130.0)).child(lang.t("上传 / 下载", "TX / RX")))
                .child(div().w(px(155.0)).child(lang.t("快捷操作", "QUICK ACTIONS"))),
        )
        .child(if count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_sm()
                .text_color(theme.muted_foreground)
                .child("No matching connections recorded yet.")
                .into_any_element()
        } else {
            let filtered_clone = filtered.clone();
            uniform_list(
                "connections-virtual-list",
                count,
                cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                    let theme = cx.theme().clone();
                    range
                        .map(|row_idx| {
                            let conn = &this.state.connections[filtered_clone[row_idx]];
                            let conn_id = conn.conn_id;
                            let app_name = conn.app_name.clone();
                            let app_for_block = app_name.clone();
                            let app_for_direct = app_name.clone();
                            let target = match &conn.dst_host {
                                Some(h) => format!("{h}:{}", conn.dst_port),
                                None => format!("{}:{}", conn.dst_ip, conn.dst_port),
                            };
                            let proto = format!("{:?}", conn.protocol).to_uppercase();
                            let status_tag = match conn.status {
                                ConnectionStatus::Active => Tag::success().xsmall().child("Active"),
                                ConnectionStatus::Closed => {
                                    Tag::secondary().xsmall().child("Closed")
                                }
                                ConnectionStatus::Blocked => {
                                    Tag::warning().xsmall().child("Blocked")
                                }
                                ConnectionStatus::Error => Tag::danger().xsmall().child("Error"),
                            };
                            let is_killable =
                                conn.status == ConnectionStatus::Active && !conn.kernel_fast_path;

                            h_flex()
                                .w_full()
                                .h(px(32.0))
                                .px_3()
                                .gap_2()
                                .items_center()
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .child(
                                    div()
                                        .w(px(120.0))
                                        .overflow_hidden()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(format!("{} ({})", conn.app_name, conn.pid)),
                                )
                                .child(
                                    div()
                                        .w(px(46.0))
                                        .text_color(theme.muted_foreground)
                                        .child(proto),
                                )
                                .child(div().flex_1().overflow_hidden().child(target))
                                .child(
                                    div()
                                        .w(px(140.0))
                                        .overflow_hidden()
                                        .text_color(theme.muted_foreground)
                                        .child(conn.rule_name.clone()),
                                )
                                .child(div().w(px(130.0)).overflow_hidden().child(conn.via.clone()))
                                .child(div().w(px(76.0)).child(status_tag))
                                .child(
                                    div()
                                        .w(px(130.0))
                                        .text_color(theme.muted_foreground)
                                        .child(format!(
                                            "{} / {}",
                                            format_bytes(conn.tx_bytes),
                                            format_bytes(conn.rx_bytes)
                                        )),
                                )
                                .child(
                                    h_flex()
                                        .w(px(155.0))
                                        .gap_1()
                                        .when(is_killable, |el| {
                                            el.child(
                                                Button::new(SharedString::from(format!(
                                                    "kill-{conn_id}"
                                                )))
                                                .cursor_pointer()
                                                .xsmall()
                                                .danger()
                                                .label("Kill")
                                                .on_click(cx.listener(move |this, _, _, _| {
                                                    this.bridge
                                                        .send(UiCommand::KillConnection(conn_id));
                                                })),
                                            )
                                        })
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "blk-{conn_id}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .outline()
                                            .label("Block")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.add_quick_app_rule(
                                                    app_for_block.clone(),
                                                    RuleAction::Block,
                                                );
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "dir-{conn_id}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .outline()
                                            .label("Direct")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.add_quick_app_rule(
                                                    app_for_direct.clone(),
                                                    RuleAction::Direct,
                                                );
                                                cx.notify();
                                            })),
                                        ),
                                )
                        })
                        .collect()
                }),
            )
            .flex_1()
            .w_full()
            .into_any_element()
        })
}
