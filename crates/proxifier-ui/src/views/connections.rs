use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{ContextMenuExt, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, ColorName, Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, uniform_list, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, SharedString, StatefulInteractiveElement, Styled,
};
use proxifier_ipc::ConnectionStatus;

use crate::ipc_bridge::UiCommand;
use crate::state::{current_unix_ms, format_bytes, format_connection_duration, ConnSortCol};
use crate::views::ProxifierApp;

/// Default widths (px) for the 8 columns in the Connections table:
/// App, Proto, Target, Rule, Via, Time/Status, TX/RX, Quick Actions.
pub const DEFAULT_COL_WIDTHS: [f32; 8] = [140.0, 58.0, 260.0, 145.0, 135.0, 116.0, 135.0, 96.0];

/// Minimum widths (px) enforced while dragging column resize handles.
pub const MIN_COL_WIDTHS: [f32; 8] = [72.0, 44.0, 100.0, 72.0, 72.0, 72.0, 84.0, 76.0];

const RESIZE_HANDLE_W: f32 = 6.0;
const ROW_H_PAD: f32 = 24.0; // px_3 on left + right

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let query = app.conn_search.read(cx).value().to_string();
    let mut filtered = app
        .state
        .filtered_connection_indices(&query, app.conn_active_only);
    if let Some((sort_col, ascending)) = app.conn_sort {
        app.state
            .sort_connection_indices(&mut filtered, sort_col, ascending, current_unix_ms());
    }
    let count = filtered.len();
    let widths = app.conn_col_widths;
    let resizing_col = app.conn_resizing_col.map(|(idx, _, _)| idx);
    let current_sort = app.conn_sort;
    let table_width: f32 = widths.iter().sum::<f32>() + RESIZE_HANDLE_W * 8.0 + ROW_H_PAD;

    let headers: [(&str, Option<ConnSortCol>); 8] = [
        (lang.t("应用程序", "APPLICATION"), Some(ConnSortCol::App)),
        (lang.t("协议", "PROTO"), Some(ConnSortCol::Proto)),
        (
            lang.t("目标地址 : 端口", "TARGET HOST : PORT"),
            Some(ConnSortCol::Target),
        ),
        (lang.t("命中规则", "RULE"), Some(ConnSortCol::Rule)),
        (lang.t("路由出口", "VIA"), Some(ConnSortCol::Via)),
        (
            lang.t("时间/状态", "TIME / STATUS"),
            Some(ConnSortCol::TimeStatus),
        ),
        (lang.t("上传 / 下载", "TX / RX"), Some(ConnSortCol::Traffic)),
        (lang.t("快捷操作", "QUICK ACTIONS"), None),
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
        .children(headers.into_iter().enumerate().map(|(col_idx, (title, sort_col))| {
            let is_resizing = resizing_col == Some(col_idx);
            let sort_indicator = sort_col.and_then(|col| match current_sort {
                Some((active, true)) if active == col => Some(" ▲"),
                Some((active, false)) if active == col => Some(" ▼"),
                _ => None,
            });
            let is_sorted = sort_indicator.is_some();
            let label = match sort_indicator {
                Some(ind) => format!("{title}{ind}"),
                None => title.to_string(),
            };
            h_flex()
                .h_full()
                .w(px(widths[col_idx] + RESIZE_HANDLE_W))
                .flex_shrink_0()
                .items_center()
                .child(
                    div()
                        .id(SharedString::from(format!("conn-col-sort-{col_idx}")))
                        .flex_1()
                        .h_full()
                        .flex()
                        .items_center()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .pl_2()
                        .pr_1()
                        .when(is_sorted, |el| el.text_color(theme.primary))
                        .when_some(sort_col, |el, col| {
                            el.cursor_pointer()
                                .hover(|s| s.text_color(theme.foreground))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.conn_sort = match this.conn_sort {
                                            Some((cur, true)) if cur == col => Some((col, false)),
                                            Some((cur, false)) if cur == col => None,
                                            _ => Some((col, true)),
                                        };
                                        cx.notify();
                                    }),
                                )
                        })
                        .child(label),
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
                let lang = this.lang;
                let now_ms = current_unix_ms();
                let col_w = this.conn_col_widths;
                let cell_w = |idx: usize| px(col_w[idx] + RESIZE_HANDLE_W);
                let self_pid = std::process::id();
                let app_entity = cx.entity().downgrade();
                range
                    .map(|row_idx| {
                        let conn = &this.state.connections[filtered_clone[row_idx]];
                        let conn_id = conn.conn_id;
                        let pid = conn.pid;
                        let app_name = conn.app_name.clone();
                        let app_for_stop_btn = app_name.clone();
                        let app_for_stop_menu = app_name.clone();
                        let target = match &conn.dst_host {
                            Some(h) => format!("{h}:{}", conn.dst_port),
                            None => format!("{}:{}", conn.dst_ip, conn.dst_port),
                        };
                        let proto = format!("{:?}", conn.protocol).to_uppercase();
                        let status_tag = match conn.status {
                            ConnectionStatus::Active => Tag::color(ColorName::Green)
                                .xsmall()
                                .child(format_connection_duration(conn.started_at_ms, now_ms)),
                            ConnectionStatus::Closed => {
                                let end_ms = this.state.closed_at_ms(conn_id).unwrap_or(now_ms);
                                let duration =
                                    format_connection_duration(conn.started_at_ms, end_ms);
                                Tag::secondary()
                                    .xsmall()
                                    .child(format!("{duration} Closed"))
                            }
                            ConnectionStatus::Blocked => {
                                Tag::warning().xsmall().child("Blocked")
                            }
                            ConnectionStatus::Error => Tag::danger().xsmall().child("Error"),
                        };
                        let is_killable =
                            conn.status == ConnectionStatus::Active && !conn.kernel_fast_path;
                        let can_stop_process = pid > 1 && pid != self_pid;
                        let menu_app_disconnect = app_entity.clone();
                        let menu_app_stop = app_entity.clone();

                        h_flex()
                            .id(SharedString::from(format!("conn-row-{conn_id}")))
                            .w_full()
                            .h(px(32.0))
                            .px_3()
                            .items_center()
                            .border_b_1()
                            .border_color(theme.border)
                            .hover(|s| s.bg(theme.secondary.opacity(0.45)))
                            .text_xs()
                            .context_menu(move |menu, _, _| {
                                let e_disc = menu_app_disconnect.clone();
                                let e_stop = menu_app_stop.clone();
                                let stop_name = app_for_stop_menu.clone();
                                menu.item(
                                    PopupMenuItem::new(lang.t("断开", "Disconnect"))
                                        .icon(Icon::new(IconName::Unplug))
                                        .disabled(!is_killable)
                                        .on_click(move |_, _, cx| {
                                            let _ = e_disc.update(cx, |app, _| {
                                                app.bridge
                                                    .send(UiCommand::KillConnection(conn_id));
                                            });
                                        }),
                                )
                                .item(
                                    PopupMenuItem::new(lang.t("停止进程", "Stop Process"))
                                        .icon(Icon::new(IconName::CircleStop))
                                        .disabled(!can_stop_process)
                                        .on_click(move |_, _, cx| {
                                            let _ = e_stop.update(cx, |app, cx| {
                                                app.stop_process(pid, &stop_name);
                                                cx.notify();
                                            });
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .w(cell_w(0))
                                    .flex_shrink_0()
                                    .pl_2()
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
                                    .pl_2()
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
                                    .pl_2()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(target),
                            )
                            .child(
                                div()
                                    .w(cell_w(3))
                                    .flex_shrink_0()
                                    .pl_2()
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
                                    .pl_2()
                                    .pr_2()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(conn.via.clone()),
                            )
                            .child(
                                div()
                                    .w(cell_w(5))
                                    .flex_shrink_0()
                                    .pl_2()
                                    .pr_2()
                                    .overflow_hidden()
                                    .child(status_tag),
                            )
                            .child(
                                div()
                                    .w(cell_w(6))
                                    .flex_shrink_0()
                                    .pl_2()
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
                                    .pl_2()
                                    .gap_1()
                                    .items_center()
                                    .overflow_hidden()
                                    .when(is_killable, |el| {
                                        el.child(
                                            Button::new(SharedString::from(format!(
                                                "disc-{conn_id}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .outline()
                                            .icon(Icon::new(IconName::Unplug))
                                            .tooltip(lang.t("断开连接", "Disconnect"))
                                            .on_click(cx.listener(move |this, _, _, _| {
                                                this.bridge
                                                    .send(UiCommand::KillConnection(conn_id));
                                            })),
                                        )
                                    })
                                    .when(can_stop_process, |el| {
                                        el.child(
                                            Button::new(SharedString::from(format!(
                                                "kill-proc-{conn_id}"
                                            )))
                                            .cursor_pointer()
                                            .xsmall()
                                            .danger()
                                            .icon(Icon::new(IconName::CircleStop))
                                            .tooltip(lang.t("停止进程", "Stop Process"))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.stop_process(pid, &app_for_stop_btn);
                                                cx.notify();
                                            })),
                                        )
                                    }),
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
