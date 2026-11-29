use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Icon, Sizable};
use gpui_kit::{
    div, px, uniform_list, ClipboardItem, Context, Hsla, InteractiveElement, IntoElement,
    MouseButton, ParentElement, SharedString, StatefulInteractiveElement, Styled, Window,
};

use crate::state::{format_log_timestamp, LogFontSize, LogVerbosity, NotificationKind};
use crate::views::ProxifierApp;

fn visible_log_indices(app: &ProxifierApp, max_tail: Option<usize>) -> Vec<usize> {
    let mut indices: Vec<usize> = app
        .state
        .logs
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            app.log_verbosity.matches_level(&l.level)
                && app
                    .log_level_filter
                    .as_deref()
                    .is_none_or(|lvl| l.level.eq_ignore_ascii_case(lvl))
        })
        .map(|(i, _)| i)
        .collect();
    if let Some(limit) = max_tail
        && indices.len() > limit
    {
        indices.drain(0..(indices.len() - limit));
    }
    indices
}

#[allow(clippy::too_many_arguments)]
fn build_log_context_menu(
    menu: PopupMenu,
    app_entity: gpui_kit::WeakEntity<ProxifierApp>,
    lang: crate::i18n::Lang,
    cur_verbosity: LogVerbosity,
    cur_font: LogFontSize,
    max_tail: Option<usize>,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let e_copy = app_entity.clone();
    let e_select_all = app_entity.clone();
    let e_clear = app_entity.clone();
    let e_verb = app_entity.clone();
    let e_font = app_entity;

    menu.item(
        PopupMenuItem::new(lang.t("复制", "Copy"))
            .icon(Icon::new(IconName::Copy))
            .on_click(move |_, _, cx| {
                let _ = e_copy.update(cx, |this, cx| {
                    let visible = visible_log_indices(this, max_tail);
                    let to_copy: Vec<usize> = if this.log_selected_indices.is_empty() {
                        visible
                    } else {
                        visible
                            .into_iter()
                            .filter(|i| this.log_selected_indices.contains(i))
                            .collect()
                    };
                    if to_copy.is_empty() {
                        return;
                    }
                    let text = to_copy
                        .iter()
                        .filter_map(|&idx| this.state.logs.get(idx))
                        .map(|e| format!("{} {}", format_log_timestamp(e.timestamp_ms), e.message))
                        .collect::<Vec<_>>()
                        .join("\n");
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    this.state.push_notification(
                        NotificationKind::Info,
                        format!(
                            "{} {} {}",
                            this.lang.t("已复制", "Copied"),
                            to_copy.len(),
                            this.lang.t("条日志", "log entries")
                        ),
                    );
                    cx.notify();
                });
            }),
    )
    .item(
        PopupMenuItem::new(lang.t("选择全部", "Select All"))
            .icon(Icon::new(IconName::CheckCheck))
            .on_click(move |_, _, cx| {
                let _ = e_select_all.update(cx, |this, cx| {
                    let visible = visible_log_indices(this, max_tail);
                    this.log_selected_indices = visible.into_iter().collect();
                    cx.notify();
                });
            }),
    )
    .item(
        PopupMenuItem::new(lang.t("清空", "Clear"))
            .icon(Icon::new(IconName::Trash))
            .on_click(move |_, _, cx| {
                let _ = e_clear.update(cx, |this, cx| {
                    this.state.logs.clear();
                    this.log_selected_indices.clear();
                    cx.notify();
                });
            }),
    )
    .separator()
    .submenu_with_icon(
        Some(Icon::new(IconName::ListFilter)),
        lang.t("日志等级", "Log Level"),
        window,
        cx,
        move |sub, _window, _cx| {
            let levels = [
                (LogVerbosity::ErrorsOnly, lang.t("仅错误", "Errors Only")),
                (LogVerbosity::Normal, "Normal"),
                (LogVerbosity::Verbose, "Verbose"),
                (LogVerbosity::Debug, "Debug"),
            ];
            let mut m = sub;
            for (lvl, label) in levels {
                let e = e_verb.clone();
                m = m.item(
                    PopupMenuItem::new(label)
                        .checked(cur_verbosity == lvl)
                        .on_click(move |_, _, cx| {
                            let _ = e.update(cx, |this, cx| {
                                this.log_verbosity = lvl;
                                this.log_selected_indices.clear();
                                cx.notify();
                            });
                        }),
                );
            }
            m
        },
    )
    .submenu_with_icon(
        Some(Icon::new(IconName::ALargeSmall)),
        lang.t("字体大小", "Font Size"),
        window,
        cx,
        move |sub, _window, _cx| {
            let sizes = [
                (LogFontSize::Small, lang.t("小", "Small")),
                (LogFontSize::Medium, lang.t("中", "Medium")),
                (LogFontSize::Large, lang.t("大", "Large")),
            ];
            let mut m = sub;
            for (sz, label) in sizes {
                let e = e_font.clone();
                m = m.item(
                    PopupMenuItem::new(label)
                        .checked(cur_font == sz)
                        .on_click(move |_, _, cx| {
                            let _ = e.update(cx, |this, cx| {
                                this.log_font_size = sz;
                                cx.notify();
                            });
                        }),
                );
            }
            m
        },
    )
}

pub fn render_compact_log_tail(
    app: &ProxifierApp,
    cx: &Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let cur_verbosity = app.log_verbosity;
    let cur_font = app.log_font_size;
    let font_px = cur_font.font_px();
    let indices = visible_log_indices(app, Some(200));
    let app_weak = cx.entity().downgrade();

    div()
        .id("dock-log-context-area")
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
                .children(indices.into_iter().filter_map(|idx| {
                    let entry = app.state.logs.get(idx)?;
                    let msg_color = level_text_color(&entry.level, &theme);
                    let selected = app.log_selected_indices.contains(&idx);
                    let row_bg = if selected {
                        theme.accent.opacity(0.28)
                    } else {
                        theme.transparent
                    };
                    let app_click = app_weak.clone();
                    Some(
                        h_flex()
                            .id(SharedString::from(format!("dock-log-row-{idx}")))
                            .w_full()
                            .flex_shrink_0()
                            .px_1()
                            .rounded_sm()
                            .bg(row_bg)
                            .gap_1p5()
                            .items_center()
                            .text_size(px(font_px))
                            .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                let _ = app_click.update(cx, |this, cx| {
                                    if this.log_selected_indices.len() == 1
                                        && this.log_selected_indices.contains(&idx)
                                    {
                                        this.log_selected_indices.clear();
                                    } else {
                                        this.log_selected_indices.clear();
                                        this.log_selected_indices.insert(idx);
                                    }
                                    cx.notify();
                                });
                            })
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
                            ),
                    )
                })),
        )
        .vertical_scrollbar(&app.dock_log_scroll)
        .context_menu(move |menu, window, cx| {
            build_log_context_menu(
                menu,
                app_weak.clone(),
                lang,
                cur_verbosity,
                cur_font,
                Some(200),
                window,
                cx,
            )
        })
}

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let cur_verbosity = app.log_verbosity;
    let cur_font = app.log_font_size;
    let font_px = cur_font.font_px();
    let row_h = cur_font.row_height_px();
    let filtered = visible_log_indices(app, None);
    let count = filtered.len();
    let app_weak = cx.entity().downgrade();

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
                            this.log_selected_indices.clear();
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("logs-page-context-area")
                .relative()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .child(if count == 0 {
                    div()
                        .size_full()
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
                                    let idx = filtered_clone[row];
                                    let entry = &this.state.logs[idx];
                                    let msg_color = level_text_color(&entry.level, &theme);
                                    let selected = this.log_selected_indices.contains(&idx);
                                    let row_bg = if selected {
                                        theme.accent.opacity(0.28)
                                    } else {
                                        theme.transparent
                                    };
                                    h_flex()
                                        .id(SharedString::from(format!("log-row-{idx}")))
                                        .w_full()
                                        .h(px(row_h))
                                        .px_3()
                                        .bg(row_bg)
                                        .gap_1p5()
                                        .items_center()
                                        .text_size(px(font_px))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                if this.log_selected_indices.len() == 1
                                                    && this.log_selected_indices.contains(&idx)
                                                {
                                                    this.log_selected_indices.clear();
                                                } else {
                                                    this.log_selected_indices.clear();
                                                    this.log_selected_indices.insert(idx);
                                                }
                                                cx.notify();
                                            }),
                                        )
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
                    .size_full()
                    .into_any_element()
                })
                .vertical_scrollbar(&app.logs_list_scroll)
                .context_menu(move |menu, window, cx| {
                    build_log_context_menu(
                        menu,
                        app_weak.clone(),
                        lang,
                        cur_verbosity,
                        cur_font,
                        None,
                        window,
                        cx,
                    )
                }),
        )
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
