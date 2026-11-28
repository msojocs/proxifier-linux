use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::{div, px, uniform_list, Context, IntoElement, ParentElement, Styled};

use crate::views::ProxifierApp;

pub fn render_compact_log_tail(
    app: &ProxifierApp,
    cx: &Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let tail: Vec<_> = app.state.logs.iter().rev().take(20).cloned().collect();

    v_flex()
        .size_full()
        .p_2()
        .gap_1()
        .children(tail.into_iter().map(|entry| {
            h_flex()
                .w_full()
                .gap_2()
                .items_center()
                .text_xs()
                .child(level_tag(&entry.level))
                .child(
                    div()
                        .text_color(theme.muted_foreground)
                        .child(format!("{}", entry.timestamp_ms)),
                )
                .child(div().flex_1().overflow_hidden().child(entry.message))
        }))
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
        .rev()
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
                .child("No log entries recorded yet.")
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
                            h_flex()
                                .w_full()
                                .h(px(28.0))
                                .px_3()
                                .gap_2()
                                .items_center()
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .child(level_tag(&entry.level))
                                .child(
                                    div()
                                        .w(px(120.0))
                                        .text_color(theme.muted_foreground)
                                        .child(format!("{}", entry.timestamp_ms)),
                                )
                                .child(div().flex_1().overflow_hidden().child(entry.message.clone()))
                        })
                        .collect()
                }),
            )
            .flex_1()
            .w_full()
            .into_any_element()
        })
}

fn level_tag(level: &str) -> Tag {
    if level.eq_ignore_ascii_case("error") {
        Tag::danger().xsmall().child("ERROR")
    } else if level.eq_ignore_ascii_case("warn") {
        Tag::warning().xsmall().child("WARN")
    } else {
        Tag::info().xsmall().child("INFO")
    }
}
