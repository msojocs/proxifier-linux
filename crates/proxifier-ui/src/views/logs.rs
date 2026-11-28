use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::{
    div, px, uniform_list, Context, Hsla, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled,
};

use crate::state::format_log_timestamp;
use crate::views::ProxifierApp;

pub fn render_compact_log_tail(
    app: &ProxifierApp,
    cx: &Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let skip = app.state.logs.len().saturating_sub(200);
    let tail: Vec<_> = app.state.logs.iter().skip(skip).cloned().collect();

    div()
        .relative()
        .size_full()
        .overflow_hidden()
        .child(
            v_flex()
                .id("dock-log-scroll")
                .size_full()
                .p_2()
                .gap_0p5()
                .overflow_y_scroll()
                .track_scroll(&app.dock_log_scroll)
                .children(tail.into_iter().map(|entry| {
                    let msg_color = level_text_color(&entry.level, &theme);
                    h_flex()
                        .w_full()
                        .flex_shrink_0()
                        .gap_1p5()
                        .items_center()
                        .text_xs()
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(theme.muted_foreground)
                                .child(format_log_timestamp(entry.timestamp_ms)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_color(msg_color)
                                .child(entry.message),
                        )
                })),
        )
        .vertical_scrollbar(&app.dock_log_scroll)
}

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let level_filter = app.log_level_filter.clone();
    let filtered: Vec<usize> = app
        .state
        .logs
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            level_filter
                .as_deref()
                .is_none_or(|lvl| l.level.eq_ignore_ascii_case(lvl))
        })
        .map(|(i, _)| i)
        .collect();
    let count = filtered.len();

    v_flex()
        .size_full()
        .child(
            h_flex()
                .w_full()
                .p_3()
                .gap_2()
                .items_center()
                .justify_between()
                .border_b_1()
                .border_color(theme.border)
                .child(
                    h_flex().gap_2().children(
                        [
                            (None, "ALL"),
                            (Some("INFO"), "INFO"),
                            (Some("WARN"), "WARN"),
                            (Some("ERROR"), "ERROR"),
                        ]
                        .into_iter()
                        .map(|(lvl, label)| {
                            let active = app.log_level_filter.as_deref() == lvl;
                            let lvl_owned = lvl.map(str::to_string);
                            Button::new(format!("log-filter-{label}"))
                                .cursor_pointer()
                                .xsmall()
                                .with_variant(if active {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                })
                                .label(label)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.log_level_filter = lvl_owned.clone();
                                    cx.notify();
                                }))
                        }),
                    ),
                )
                .child(
                    Button::new("logs-clear")
                        .cursor_pointer()
                        .xsmall()
                        .outline()
                        .label(lang.t("清空日志", "Clear"))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.logs.clear();
                            cx.notify();
                        })),
                ),
        )
        .child(if count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(lang.t("暂无运行日志。", "No log entries recorded yet."))
                .into_any_element()
        } else {
            let filtered_clone = filtered.clone();
            uniform_list(
                "logs-virtual-list",
                count,
                cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                    let theme = cx.theme().clone();
                    range
                        .map(|row| {
                            let entry = &this.state.logs[filtered_clone[row]];
                            let msg_color = level_text_color(&entry.level, &theme);
                            h_flex()
                                .w_full()
                                .h(px(22.0))
                                .px_3()
                                .gap_1p5()
                                .items_center()
                                .text_xs()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(theme.muted_foreground)
                                        .child(format_log_timestamp(entry.timestamp_ms)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(msg_color)
                                        .child(entry.message.clone()),
                                )
                        })
                        .collect()
                }),
            )
            .track_scroll(&app.logs_list_scroll)
            .flex_1()
            .w_full()
            .into_any_element()
        })
}

fn level_text_color(level: &str, theme: &gpui_kit::component::Theme) -> Hsla {
    if level.eq_ignore_ascii_case("error") {
        theme.danger
    } else if level.eq_ignore_ascii_case("warn") {
        theme.warning
    } else {
        theme.foreground
    }
}
