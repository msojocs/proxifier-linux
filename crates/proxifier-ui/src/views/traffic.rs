use gpui_kit::component::chart::AreaChart;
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
                    "Real-Time Throughput (KB/s) — DOWN: {}  |  UP: {}",
                    format_rate(rx_bps),
                    format_rate(tx_bps)
                ))
                .child(format!("Samples: {}", app.state.traffic_samples.len())),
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
                                .child("Traffic by Application"),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_1()
                                .children(app_stats.into_iter().take(15).map(|row| {
                                    h_flex()
                                        .w_full()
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
                                                    "{} ({} conns, {} active)",
                                                    row.app_name, row.total_conns, row.active_conns
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "UP {} / DOWN {}",
                                                    format_bytes(row.tx_bytes),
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
                                .child("Traffic by Proxy / Route"),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_1()
                                .children(via_stats.into_iter().take(15).map(|row| {
                                    h_flex()
                                        .w_full()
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
                                                    "{} ({} conns)",
                                                    row.via, row.total_conns
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "UP {} / DOWN {}",
                                                    format_bytes(row.tx_bytes),
                                                    format_bytes(row.rx_bytes)
                                                )),
                                        )
                                })),
                        ),
                ),
        )
}
