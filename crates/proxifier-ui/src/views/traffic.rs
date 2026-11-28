use gpui_kit::component::chart::AreaChart;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme};
use gpui_kit::{div, px, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled};

use crate::state::{format_bytes, format_rate};
use crate::views::ProxifierApp;

#[derive(Clone)]
struct ChartPoint {
    label: SharedString,
    rx_kbps: f64,
    tx_kbps: f64,
}

fn build_chart_points(app: &ProxifierApp) -> Vec<ChartPoint> {
    if app.state.traffic_samples.is_empty() {
        return (0..12)
            .map(|i| ChartPoint {
                label: SharedString::from(format!("-{}s", 12 - i)),
                rx_kbps: 0.0,
                tx_kbps: 0.0,
            })
            .collect();
    }
    let total = app.state.traffic_samples.len();
    app.state
        .traffic_samples
        .iter()
        .enumerate()
        .map(|(i, s)| ChartPoint {
            label: SharedString::from(format!("-{}s", total.saturating_sub(i))),
            rx_kbps: (s.rx_bps as f64) / 1024.0,
            tx_kbps: (s.tx_bps as f64) / 1024.0,
        })
        .collect()
}

pub fn render_compact_traffic_chart(
    app: &ProxifierApp,
    cx: &Context<ProxifierApp>,
) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let points = build_chart_points(app);
    let (tx_bps, rx_bps) = app.state.latest_rates();

    v_flex()
        .size_full()
        .p_2()
        .gap_1()
        .child(
            h_flex()
                .justify_between()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(format!(
                    "{} — {}: {}  |  {}: {}",
                    lang.t("实时吞吐 (KB/s)", "Real-Time Throughput (KB/s)"),
                    lang.t("下行", "DOWN"),
                    format_rate(rx_bps),
                    lang.t("上行", "UP"),
                    format_rate(tx_bps)
                ))
                .child(format!(
                    "{}: {}",
                    lang.t("采样点", "Samples"),
                    app.state.traffic_samples.len()
                )),
        )
        .child(
            div().flex_1().w_full().child(
                AreaChart::new(points)
                    .x(|p| p.label.clone())
                    .y(|p| p.rx_kbps)
                    .stroke(theme.chart_1)
                    .fill(theme.chart_1.opacity(0.25))
                    .y(|p| p.tx_kbps)
                    .stroke(theme.chart_2)
                    .fill(theme.chart_2.opacity(0.20))
                    .natural()
                    .grid(true)
                    .y_axis(true)
                    .x_axis(false)
                    .appear(false),
            ),
        )
}

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let app_stats = app.state.app_statistics();
    let via_stats = app.state.via_statistics();

    v_flex()
        .size_full()
        .p_4()
        .gap_4()
        .child(
            div()
                .w_full()
                .h(px(230.0))
                .flex_shrink_0()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(render_compact_traffic_chart(app, cx)),
        )
        .child(
            h_flex()
                .flex_1()
                .w_full()
                .gap_4()
                .child(
                    // Per-App statistics
                    v_flex()
                        .flex_1()
                        .h_full()
                        .rounded_md()
                        .border_1()
                        .border_color(theme.border)
                        .overflow_hidden()
                        .child(
                            div()
                                .px_3()
                                .py_2()
                                .bg(theme.secondary)
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(lang.t("按应用统计流量", "Traffic by Application")),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_1()
                                .overflow_y_scrollbar()
                                .children(app_stats.into_iter().map(|row| {
                                    h_flex()
                                        .w_full()
                                        .flex_shrink_0()
                                        .justify_between()
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(theme.secondary.opacity(0.4))
                                        .text_xs()
                                        .child(
                                            div()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(format!(
                                                    "{} ({} {}, {} {})",
                                                    row.app_name,
                                                    row.total_conns,
                                                    lang.t("连接", "conns"),
                                                    row.active_conns,
                                                    lang.t("活跃", "active")
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "{} {} / {} {}",
                                                    lang.t("上行", "UP"),
                                                    format_bytes(row.tx_bytes),
                                                    lang.t("下行", "DOWN"),
                                                    format_bytes(row.rx_bytes)
                                                )),
                                        )
                                })),
                        ),
                )
                .child(
                    // Per-Proxy / Route statistics
                    v_flex()
                        .flex_1()
                        .h_full()
                        .rounded_md()
                        .border_1()
                        .border_color(theme.border)
                        .overflow_hidden()
                        .child(
                            div()
                                .px_3()
                                .py_2()
                                .bg(theme.secondary)
                                .border_b_1()
                                .border_color(theme.border)
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(lang.t("按代理 / 路由统计流量", "Traffic by Proxy / Route")),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_1()
                                .overflow_y_scrollbar()
                                .children(via_stats.into_iter().map(|row| {
                                    h_flex()
                                        .w_full()
                                        .flex_shrink_0()
                                        .justify_between()
                                        .px_2()
                                        .py_1()
                                        .rounded_sm()
                                        .bg(theme.secondary.opacity(0.4))
                                        .text_xs()
                                        .child(
                                            div()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(format!(
                                                    "{} ({} {})",
                                                    row.via,
                                                    row.total_conns,
                                                    lang.t("连接", "conns")
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "{} {} / {} {}",
                                                    lang.t("上行", "UP"),
                                                    format_bytes(row.tx_bytes),
                                                    lang.t("下行", "DOWN"),
                                                    format_bytes(row.rx_bytes)
                                                )),
                                        )
                                })),
                        ),
                ),
        )
}
