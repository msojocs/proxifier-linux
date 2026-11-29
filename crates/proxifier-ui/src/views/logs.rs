use std::ops::Range;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::input::{Textarea, TextareaState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Icon, Sizable};
use gpui_kit::{
    div, px, relative, ClipboardItem, Context, Entity, InteractiveElement, IntoElement,
    ParentElement, Styled, Window,
};

use crate::state::{format_log_timestamp, LogFontSize, LogVerbosity, NotificationKind};
use crate::views::ProxifierApp;

pub fn format_visible_logs_text(app: &ProxifierApp, max_tail: Option<usize>) -> String {
    let mut lines: Vec<String> = app
        .state
        .logs
        .iter()
        .filter(|l| {
            app.log_verbosity.matches_level(&l.level)
                && app
                    .log_level_filter
                    .as_deref()
                    .is_none_or(|lvl| l.level.eq_ignore_ascii_case(lvl))
        })
        .map(|e| format!("{} {}", format_log_timestamp(e.timestamp_ms), e.message))
        .collect();
    if let Some(limit) = max_tail
        && lines.len() > limit
    {
        lines.drain(0..(lines.len() - limit));
    }
    lines.join("\n")
}

fn is_within_bottom_line(
    scroll_y: f64,
    content_height: f64,
    viewport_height: f64,
    line_height: f64,
) -> bool {
    if viewport_height <= 0.0 || content_height <= viewport_height {
        return true;
    }
    let max_scroll = (content_height - viewport_height).max(0.0);
    (max_scroll + scroll_y) <= line_height + 6.0
}

fn is_editor_at_bottom(s: &TextareaState) -> bool {
    let viewport_h = f64::from(f32::from(s.input_bounds().size.height));
    let content_h = s.content_height_f64();
    let scroll_y = s.scroll_y_f64();
    let line_h = s
        .line_height()
        .map(|h| f64::from(f32::from(h)))
        .unwrap_or(20.0);
    is_within_bottom_line(scroll_y, content_h, viewport_h, line_h)
}

fn adjust_selection_after_update(
    old_text: &str,
    new_text: &str,
    prev_sel: Range<usize>,
) -> Option<Range<usize>> {
    if prev_sel.is_empty() || prev_sel.end > old_text.len() {
        return None;
    }
    // Pure append: exact byte range remains valid.
    if new_text.starts_with(old_text) {
        return Some(prev_sel);
    }
    // Ring-buffer eviction from front: locate the previously selected substring near its old offset.
    let selected_slice = old_text.get(prev_sel.clone())?;
    let start = new_text.find(selected_slice)?;
    let end = start + selected_slice.len();
    if new_text.is_char_boundary(start) && new_text.is_char_boundary(end) {
        Some(start..end)
    } else {
        None
    }
}

pub fn sync_readonly_log_editor(
    editor: &Entity<TextareaState>,
    new_text: String,
    force_bottom: bool,
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) {
    editor.update(cx, |s, cx| {
        let old_text = s.value().to_string();
        if old_text == new_text {
            if force_bottom {
                s.set_scroll_y_f64(-1e9, cx);
            }
            return;
        }

        let prev_sel = s.selected_range();
        let prev_rev = s.is_selection_reversed();
        let prev_scroll = s.scroll_offset();
        let at_bottom = is_editor_at_bottom(s);
        let restored_sel = adjust_selection_after_update(&old_text, &new_text, prev_sel);

        s.set_value(new_text, window, cx);

        if let Some(sel) = restored_sel {
            s.set_selected_range_with_direction(sel, prev_rev, cx);
            s.set_scroll_offset(prev_scroll, cx);
        } else if force_bottom || at_bottom {
            s.set_scroll_y_f64(-1e9, cx);
        } else {
            s.set_scroll_offset(prev_scroll, cx);
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn build_log_context_menu(
    menu: PopupMenu,
    app_entity: gpui_kit::WeakEntity<ProxifierApp>,
    editor: Entity<TextareaState>,
    lang: crate::i18n::Lang,
    cur_verbosity: LogVerbosity,
    cur_font: LogFontSize,
    window: &mut Window,
    cx: &mut Context<PopupMenu>,
) -> PopupMenu {
    let e_copy = app_entity.clone();
    let e_select_all = editor.clone();
    let e_clear = app_entity.clone();
    let e_verb = app_entity.clone();
    let e_font = app_entity;
    let editor_copy = editor;

    menu.item(
        PopupMenuItem::new(lang.t("复制", "Copy"))
            .icon(Icon::new(IconName::Copy))
            .on_click(move |_, _, cx| {
                let selected = editor_copy.read(cx).selected_value().to_string();
                let text = if !selected.is_empty() {
                    selected
                } else {
                    editor_copy.read(cx).value().to_string()
                };
                if text.is_empty() {
                    return;
                }
                cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
                let line_count = text.lines().count().max(1);
                let _ = e_copy.update(cx, |this, cx| {
                    this.state.push_notification(
                        NotificationKind::Info,
                        format!(
                            "{} {} {}",
                            this.lang.t("已复制", "Copied"),
                            line_count,
                            this.lang.t("行日志", "log lines")
                        ),
                    );
                    cx.notify();
                });
            }),
    )
    .item(
        PopupMenuItem::new(lang.t("选择全部", "Select All"))
            .icon(Icon::new(IconName::CheckCheck))
            .on_click(move |_, window, cx| {
                e_select_all.update(cx, |s, cx| {
                    s.select_all(window, cx);
                });
            }),
    )
    .item(
        PopupMenuItem::new(lang.t("清空", "Clear"))
            .icon(Icon::new(IconName::Trash))
            .on_click(move |_, _, cx| {
                let _ = e_clear.update(cx, |this, cx| {
                    this.state.logs.clear();
                    this.mark_logs_dirty(false);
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
                                this.mark_logs_dirty(true);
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
    let lang = app.lang;
    let cur_verbosity = app.log_verbosity;
    let cur_font = app.log_font_size;
    let font_px = cur_font.font_px();
    let app_weak = cx.entity().downgrade();
    let editor = app.dock_log_editor.clone();

    div()
        .id("dock-log-context-area")
        .size_full()
        .overflow_hidden()
        .child(
            Textarea::new(&app.dock_log_editor)
                .appearance(false)
                .bordered(false)
                .readonly(true)
                .h(relative(1.0))
                .w_full()
                .p_1()
                .text_size(px(font_px)),
        )
        .context_menu(move |menu, window, cx| {
            build_log_context_menu(
                menu,
                app_weak.clone(),
                editor.clone(),
                lang,
                cur_verbosity,
                cur_font,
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
    let app_weak = cx.entity().downgrade();
    let editor = app.page_log_editor.clone();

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
                                    this.mark_logs_dirty(true);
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
                            this.mark_logs_dirty(false);
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("logs-page-context-area")
                .flex_1()
                .w_full()
                .overflow_hidden()
                .child(
                    Textarea::new(&app.page_log_editor)
                        .appearance(false)
                        .bordered(false)
                        .readonly(true)
                        .h(relative(1.0))
                        .w_full()
                        .p_2()
                        .text_size(px(font_px)),
                )
                .context_menu(move |menu, window, cx| {
                    build_log_context_menu(
                        menu,
                        app_weak.clone(),
                        editor.clone(),
                        lang,
                        cur_verbosity,
                        cur_font,
                        window,
                        cx,
                    )
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_editor_bottom_threshold() {
        assert!(is_within_bottom_line(0.0, 100.0, 200.0, 20.0));
        assert!(is_within_bottom_line(-300.0, 500.0, 200.0, 20.0));
        assert!(is_within_bottom_line(-285.0, 500.0, 200.0, 20.0));
        assert!(!is_within_bottom_line(-200.0, 500.0, 200.0, 20.0));
    }

    #[test]
    fn preserves_partial_selection_on_append_and_eviction() {
        let old = "12:00:01 line one\n12:00:02 github.com:443 open";
        let appended = "12:00:01 line one\n12:00:02 github.com:443 open\n12:00:03 next";
        // Select "github.com:443"
        let start = old.find("github.com:443").unwrap();
        let sel = start..(start + "github.com:443".len());

        let after_append = adjust_selection_after_update(old, appended, sel.clone()).unwrap();
        assert_eq!(&appended[after_append], "github.com:443");

        let evicted = "12:00:02 github.com:443 open\n12:00:03 next";
        let after_evict = adjust_selection_after_update(old, evicted, sel).unwrap();
        assert_eq!(&evicted[after_evict], "github.com:443");
    }
}
