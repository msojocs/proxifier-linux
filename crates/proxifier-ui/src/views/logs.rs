use std::collections::VecDeque;

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::input::{Textarea, TextareaState};
use gpui_kit::component::menu::{ContextMenuExt, PopupMenu, PopupMenuItem};
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Icon, Sizable};
use gpui_kit::{
    div, px, relative, AppContext, ClipboardItem, Context, Entity, Focusable,
    InteractiveElement, IntoElement, ParentElement, Styled, Window,
};

use crate::state::{CachedLog, LogFontSize, LogVerbosity, NotificationKind};
use crate::views::ProxifierApp;

/// Maximum lines rendered in the bottom Live Logs dock.
pub const DOCK_LOG_TAIL_LINES: usize = 200;
/// Maximum lines rendered in the full Logs page (matches the retained buffer).
pub const PAGE_LOG_MAX_LINES: usize = crate::state::MAX_UI_LOGS;

/// A line already present in an editor's document.
#[derive(Debug, Clone, Copy)]
struct RenderedLine {
    /// `CachedLog::seq` of the line.
    seq: u64,
    /// Byte length of the line itself (no newline separator).
    len: usize,
}

/// Bookkeeping for one read-only log editor. The editor's document is modelled
/// as `lines.join("\n")`; line metadata is kept so a refresh can tell an
/// unchanged document from one that moved the ring buffer, without re-formatting
/// anything.
#[derive(Debug)]
pub struct LogTextViewState {
    initialized: bool,
    epoch: u64,
    verbosity: LogVerbosity,
    level_filter: Option<String>,
    lines: VecDeque<RenderedLine>,
    /// Byte length of the editor's current document.
    bytes: usize,
}

impl LogTextViewState {
    pub fn new() -> Self {
        Self {
            initialized: false,
            epoch: 0,
            verbosity: LogVerbosity::Normal,
            level_filter: None,
            lines: VecDeque::new(),
            bytes: 0,
        }
    }
}

impl Default for LogTextViewState {
    fn default() -> Self {
        Self::new()
    }
}

enum LogSyncPlan {
    /// Nothing changed.
    Noop,
    /// Replace the whole document in one `set_value` call on a fresh editor.
    ///
    /// This is deliberately also used for ring-buffer evolution: without soft
    /// wrap (see [`new_log_editor`]) a fresh editor's first layout only shapes
    /// the visible rows, so a rebuild costs about as much as an incremental
    /// edit and needs no byte offsets into the editor's document.
    ///
    /// `shift` is `Some(bytes)` when the change is ordinary ring-buffer
    /// evolution and the existing caret/selection should be shifted left by the
    /// bytes evicted from the front. It is `None` for filter/epoch/editor-drift
    /// rebuilds, where preserving the old selection would point at unrelated
    /// text.
    Rebuild {
        text: String,
        lines: Vec<RenderedLine>,
        shift: Option<usize>,
    },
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

/// Collects the last `max_lines` entries matching the active filters.
fn collect_visible<'a>(
    logs: &'a VecDeque<CachedLog>,
    verbosity: LogVerbosity,
    level: Option<&str>,
    max_lines: usize,
) -> Vec<&'a CachedLog> {
    let mut visible: Vec<&CachedLog> = logs
        .iter()
        .rev()
        .filter(|l| l.matches(verbosity, level))
        .take(max_lines)
        .collect();
    visible.reverse();
    visible
}

/// Decides how to bring `view`'s editor document up to date without re-formatting
/// the log lines themselves. `editor_bytes` is the editor's actual document
/// length; if it ever disagrees with the bookkeeping we rebuild instead of
/// applying an offset that would corrupt the document.
fn plan_log_sync(
    view: &LogTextViewState,
    editor_bytes: usize,
    logs: &VecDeque<CachedLog>,
    verbosity: LogVerbosity,
    level_filter: Option<&str>,
    max_lines: usize,
    epoch: u64,
) -> LogSyncPlan {
    let desired = collect_visible(logs, verbosity, level_filter, max_lines);

    let filter_changed = view.initialized
        && (view.verbosity != verbosity || view.level_filter.as_deref() != level_filter);
    let stale =
        !view.initialized || filter_changed || view.epoch != epoch || view.bytes != editor_bytes;
    let desired_last = desired.last().map(|l| l.seq);

    // A previously rendered tail that is no longer the newest tail (or a
    // wholesale mismatch) cannot be expressed as prefix-removal + append.
    let divergent = match (view.lines.back(), desired_last) {
        (Some(rendered), Some(desired)) => desired < rendered.seq,
        (Some(_), None) => true,
        _ => false,
    };

    if stale || divergent {
        return rebuild_plan(desired, None);
    }

    let desired_first = desired.first().map(|l| l.seq);
    let removed_lines = match desired_first {
        Some(first) => view.lines.iter().take_while(|l| l.seq < first).count(),
        // `desired` being empty while lines exist was caught as divergent above.
        None => view.lines.len(),
    };

    // Each removed line also drops its trailing newline separator.
    let remove_prefix_bytes = if removed_lines == 0 {
        0
    } else if removed_lines == view.lines.len() {
        view.bytes
    } else {
        view.lines
            .iter()
            .take(removed_lines)
            .map(|l| l.len)
            .sum::<usize>()
            + removed_lines
    };

    let first_new = match view.lines.back() {
        Some(last) => desired
            .iter()
            .position(|l| l.seq > last.seq)
            .unwrap_or(desired.len()),
        None => 0,
    };

    if removed_lines == 0 && first_new == desired.len() {
        LogSyncPlan::Noop
    } else {
        // Evict + append is applied as a rebuild on a fresh editor (see
        // `LogSyncPlan::Rebuild`).
        rebuild_plan(desired, Some(remove_prefix_bytes))
    }
}

fn rebuild_plan(desired: Vec<&CachedLog>, shift: Option<usize>) -> LogSyncPlan {
    let text = desired
        .iter()
        .map(|l| l.display.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let lines = desired
        .iter()
        .map(|l| RenderedLine {
            seq: l.seq,
            len: l.display.len(),
        })
        .collect();
    LogSyncPlan::Rebuild { text, lines, shift }
}

/// Creates a read-only log editor.
///
/// Soft wrap stays off. On its first layout a soft-wrapped `gpui-base` editor
/// measures every line of the document to find its wrap points, shaping several
/// prefixes per line (its monospace lookup never applies on Linux, where shaped
/// widths drift from the lookup table). For the 2000-line page that froze the
/// first frame for ~3.7 s in a debug build (~370 ms release) on every fresh
/// editor. Unwrapped, the first layout only splits lines and paint shapes the
/// visible rows (~175 ms debug, ~50 ms release); long lines scroll sideways.
///
/// Callers replace the editor with a fresh one whenever the document content
/// changes (see [`LogSyncPlan::Rebuild`]).
pub fn new_log_editor(
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) -> Entity<TextareaState> {
    cx.new(|cx| {
        TextareaState::new(window, cx)
            .soft_wrap(false)
            .context_menu(false)
    })
}

/// Brings one read-only log editor up to date. Unchanged content only restores
/// auto-follow; a changed document is assigned to a freshly created editor (see
/// [`new_log_editor`]) and returned so the caller can swap it in.
#[allow(clippy::too_many_arguments)]
pub fn sync_log_view(
    editor: &Entity<TextareaState>,
    view: &mut LogTextViewState,
    logs: &VecDeque<CachedLog>,
    verbosity: LogVerbosity,
    level_filter: Option<&str>,
    max_lines: usize,
    epoch: u64,
    force_bottom: bool,
    window: &mut Window,
    cx: &mut Context<ProxifierApp>,
) -> Option<Entity<TextareaState>> {
    let editor_bytes = editor.read(cx).value().len();
    let plan = plan_log_sync(
        view,
        editor_bytes,
        logs,
        verbosity,
        level_filter,
        max_lines,
        epoch,
    );

    let new_editor = match plan {
        LogSyncPlan::Noop => {
            if force_bottom {
                editor.update(cx, |s, cx| s.set_scroll_y_f64(-1e9, cx));
            }
            None
        }
        LogSyncPlan::Rebuild { text, lines, shift } => {
            let (prev_sel, prev_rev, prev_scroll, at_bottom, was_focused) = {
                let s = editor.read(cx);
                (
                    s.selected_range(),
                    s.is_selection_reversed(),
                    s.scroll_offset(),
                    is_editor_at_bottom(s),
                    s.focus_handle(cx).is_focused(window),
                )
            };
            let new_len = text.len();
            let new_editor = new_log_editor(window, cx);
            new_editor.update(cx, |s, cx| {
                s.set_value(text.as_str(), window, cx);
                if let Some(shift) = shift {
                    // Preserve the caret/selection across eviction, matching
                    // the old incremental behaviour.
                    let start = prev_sel.start.saturating_sub(shift).min(new_len);
                    let end = prev_sel.end.saturating_sub(shift).min(new_len);
                    if start <= end {
                        s.set_selected_range_with_direction(start..end, prev_rev, cx);
                    }
                }
                if shift.is_some() {
                    // Keeps the horizontal offset too, which matters now that
                    // long lines scroll sideways instead of wrapping.
                    s.set_scroll_offset(prev_scroll, cx);
                }
                if force_bottom || at_bottom {
                    // Only moves y; a deferred x from above is kept.
                    s.set_scroll_y_f64(-1e9, cx);
                }
            });
            if was_focused {
                let handle = new_editor.read(cx).focus_handle(cx).clone();
                window.focus(&handle, cx);
            }

            view.lines = lines.into_iter().collect();
            view.bytes = new_len;
            Some(new_editor)
        }
    };

    view.initialized = true;
    view.epoch = epoch;
    view.verbosity = verbosity;
    view.level_filter = level_filter.map(str::to_string);

    new_editor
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
            .on_click(move |_, window, cx| {
                let _ = e_clear.update(cx, |this, cx| {
                    this.state.clear_logs();
                    this.mark_logs_dirty(false);
                    this.sync_visible_logs(window, cx);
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
                        .on_click(move |_, window, cx| {
                            let _ = e.update(cx, |this, cx| {
                                this.log_verbosity = lvl;
                                this.mark_logs_dirty(true);
                                this.sync_visible_logs(window, cx);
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
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.log_level_filter = lvl_owned.clone();
                                    this.mark_logs_dirty(true);
                                    this.sync_visible_logs(window, cx);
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
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.state.clear_logs();
                            this.mark_logs_dirty(false);
                            this.sync_visible_logs(window, cx);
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

    fn cached(seq: u64) -> CachedLog {
        CachedLog {
            seq,
            level: "INFO".into(),
            display: format!("l{seq}"),
        }
    }

    fn logs(range: std::ops::Range<u64>) -> VecDeque<CachedLog> {
        range.map(cached).collect()
    }

    fn view_with(range: std::ops::Range<u64>) -> LogTextViewState {
        let lines: VecDeque<RenderedLine> = range
            .map(|seq| RenderedLine {
                seq,
                len: cached(seq).display.len(),
            })
            .collect();
        let bytes = lines.iter().map(|l| l.len).sum::<usize>() + lines.len().saturating_sub(1);
        LogTextViewState {
            initialized: true,
            epoch: 0,
            verbosity: LogVerbosity::Normal,
            level_filter: None,
            lines,
            bytes,
        }
    }

    #[test]
    fn checks_editor_bottom_threshold() {
        assert!(is_within_bottom_line(0.0, 100.0, 200.0, 20.0));
        assert!(is_within_bottom_line(-300.0, 500.0, 200.0, 20.0));
        assert!(is_within_bottom_line(-285.0, 500.0, 200.0, 20.0));
        assert!(!is_within_bottom_line(-200.0, 500.0, 200.0, 20.0));
    }

    #[test]
    fn first_sync_rebuilds_with_truncated_tail() {
        let logs = logs(0..10);
        let view = LogTextViewState::new();
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 3, 0);
        match plan {
            LogSyncPlan::Rebuild { text, lines, shift } => {
                assert_eq!(text, "l7\nl8\nl9");
                assert_eq!(lines.len(), 3);
                assert_eq!(lines[0].seq, 7);
                assert_eq!(shift, None);
            }
            _ => panic!("expected rebuild"),
        }
    }

    #[test]
    fn steady_state_rewrites_document_in_one_call() {
        let logs = logs(0..6);
        let view = view_with(0..3);
        // Old document: l0\nl1\nl2 (8 bytes).
        assert_eq!(view.bytes, 8);
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 10, 0);
        match plan {
            LogSyncPlan::Rebuild { text, lines, shift } => {
                assert_eq!(text, "l0\nl1\nl2\nl3\nl4\nl5");
                assert_eq!(lines.len(), 6);
                // Append-only change keeps the existing selection in place.
                assert_eq!(shift, Some(0));
            }
            _ => panic!("expected rebuild"),
        }
    }

    #[test]
    fn eviction_shifts_selection_by_removed_prefix() {
        let logs = logs(2..8);
        let view = view_with(0..3);
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 10, 0);
        match plan {
            LogSyncPlan::Rebuild { text, lines, shift } => {
                assert_eq!(text, "l2\nl3\nl4\nl5\nl6\nl7");
                assert_eq!(lines.len(), 6);
                // Two evicted lines of 2 bytes plus their newline separators.
                assert_eq!(shift, Some(6));
            }
            _ => panic!("expected rebuild"),
        }
    }

    #[test]
    fn hidden_then_shown_with_unchanged_logs_is_a_noop() {
        // The view was rendered before hiding; showing it again with the same
        // ring-buffer content must not rebuild or touch the editor.
        let logs = logs(2..6);
        let view = view_with(2..6);
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 4, 0);
        assert!(matches!(plan, LogSyncPlan::Noop));
    }

    #[test]
    fn full_rotation_at_cap_is_a_single_rebuild() {
        // While hidden the ring buffer can rotate completely. The stale
        // document cannot be expressed as a cheap append, so one rebuild is
        // expected (applied to a fresh editor, see `new_log_editor`).
        let logs = logs(2..8);
        let view = view_with(0..4);
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 4, 0);
        match plan {
            LogSyncPlan::Rebuild { text, lines, shift } => {
                assert_eq!(text, "l4\nl5\nl6\nl7");
                assert_eq!(lines.len(), 4);
                // All four old lines (2 bytes each + separator, no trailing
                // newline) were evicted.
                assert_eq!(shift, Some(11));
            }
            _ => panic!("expected rebuild"),
        }
    }

    #[test]
    fn filter_or_epoch_change_rebuilds() {
        let logs = logs(0..3);
        let view = view_with(0..3);
        let plan = plan_log_sync(
            &view,
            view.bytes,
            &logs,
            LogVerbosity::ErrorsOnly,
            None,
            10,
            0,
        );
        assert!(matches!(plan, LogSyncPlan::Rebuild { .. }));

        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 10, 1);
        assert!(matches!(plan, LogSyncPlan::Rebuild { .. }));
    }

    #[test]
    fn no_change_is_a_noop() {
        let logs = logs(0..3);
        let view = view_with(0..3);
        let plan = plan_log_sync(&view, view.bytes, &logs, LogVerbosity::Normal, None, 10, 0);
        assert!(matches!(plan, LogSyncPlan::Noop));
    }

    #[test]
    fn editor_length_mismatch_forces_rebuild() {
        let logs = logs(0..3);
        let view = view_with(0..3);
        // e.g. the editor normalized the document or an edit bypassed us.
        let plan = plan_log_sync(
            &view,
            view.bytes - 1,
            &logs,
            LogVerbosity::Normal,
            None,
            10,
            0,
        );
        assert!(matches!(plan, LogSyncPlan::Rebuild { .. }));
    }
}
