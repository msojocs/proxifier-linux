use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, uniform_list, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, SharedString, StatefulInteractiveElement, Styled,
};
use proxifier_core::config::RuleAction;
use proxifier_ipc::ConnectionStatus;

use crate::ipc_bridge::UiCommand;
use crate::state::format_bytes;
use crate::views::ProxifierApp;

/// Default widths (px) for the 8 columns in the Connections table:
/// App, Proto, Target, Rule, Via, Status, TX/RX, Quick Actions.
pub const DEFAULT_COL_WIDTHS: [f32; 8] = [140.0, 58.0, 260.0, 145.0, 135.0, 80.0, 135.0, 165.0];

/// Minimum widths (px) enforced while dragging column resize handles.
pub const MIN_COL_WIDTHS: [f32; 8] = [72.0, 44.0, 100.0, 72.0, 72.0, 60.0, 84.0, 135.0];

const RESIZE_HANDLE_W: f32 = 6.0;
const ROW_H_PAD: f32 = 24.0; // px_3 on left + right

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let query = app.conn_search.read(cx).value().to_string();
    let filtered = app
        .state
        .filtered_connection_indices(&query, app.conn_active_only);
    let count = filtered.len();
    let widths = app.conn_col_widths;
    let resizing_col = app.conn_resizing_col.map(|(idx, _, _)| idx);
    let table_width: f32 = widths.iter().sum::<f32>() + RESIZE_HANDLE_W * 8.0 + ROW_H_PAD;

    let headers: [&str; 8] = [
        lang.t("应用程序", "APPLICATION"),
        lang.t("协议", "PROTO"),
        lang.t("目标地址 : 端口", "TARGET HOST : PORT"),
        lang.t("命中规则", "RULE"),
        lang.t("路由出口", "VIA"),
        lang.t("状态", "STATUS"),
        lang.t("上传 / 下载", "TX / RX"),
        lang.t("快捷操作", "QUICK ACTIONS"),
    ];

    let header_row = h_flex()
        .w_full()
        .h(px(30.0))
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
                .w(px(widths[col_idx] + RESIZE_HANDLE_W))
                .flex_shrink_0()
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .pr_1()
                        .child(title),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("conn-col-resize-{col_idx}")))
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
                                this.conn_resizing_col = Some((
                                    col_idx,
                                    f32::from(ev.position.x),
                                    this.conn_col_widths[col_idx],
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

    let table_body = if count == 0 {
        div()
            .flex_1()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(theme.muted_foreground)
            .child(lang.t("暂无匹配的连接记录。", "No matching connections recorded yet."))
            .into_any_element()
    } else {
        let filtered_clone = filtered.clone();
        uniform_list(
            "connections-virtual-list",
            count,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let theme = cx.theme().clone();
                let col_w = this.conn_col_widths;
                let cell_w = |idx: usize| px(col_w[idx] + RESIZE_HANDLE_W);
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
                            .items_center()
                            .border_b_1()
                            .border_color(theme.border)
                            .text_xs()
                            .child(
                                div()
                                    .w(cell_w(0))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(format!("{} ({})", conn.app_name, conn.pid)),
                            )
                            .child(
                                div()
                                    .w(cell_w(1))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.muted_foreground)
                                    .child(proto),
                            )
                            .child(
                                div()
                                    .w(cell_w(2))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(target),
                            )
                            .child(
                                div()
                                    .w(cell_w(3))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.muted_foreground)
                                    .child(conn.rule_name.clone()),
                            )
                            .child(
                                div()
                                    .w(cell_w(4))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(conn.via.clone()),
                            )
                            .child(
                                div()
                                    .w(cell_w(5))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .child(status_tag),
                            )
                            .child(
                                div()
                                    .w(cell_w(6))
                                    .flex_shrink_0()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "{} / {}",
                                        format_bytes(conn.tx_bytes),
                                        format_bytes(conn.rx_bytes)
                                    )),
                            )
                            .child(
                                h_flex()
                                    .w(cell_w(7))
                                    .flex_shrink_0()
                                    .gap_1()
                                    .overflow_hidden()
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
    };

    v_flex()
        .size_full()
        .child(
            // Filter toolbar
            h_flex()
                .w_full()
                .flex_shrink_0()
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
                        ),
                ),
        )
        .child(
            // Horizontally scrollable table container (header + virtualized rows scroll together)
            div()
                .relative()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .child(
                    div()
                        .id("connections-h-scroll")
                        .size_full()
                        .overflow_x_scroll()
                        .track_scroll(&app.conn_h_scroll)
                        .child(
                            v_flex()
                                .w(px(table_width))
                                .min_w_full()
                                .h_full()
                                .child(header_row)
                                .child(table_body),
                        ),
                )
                .horizontal_scrollbar(&app.conn_h_scroll),
        )
}
