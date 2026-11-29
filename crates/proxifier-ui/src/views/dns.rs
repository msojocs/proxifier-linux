use gpui_kit::component::button::{Button, ButtonVariant, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::{
    div, px, uniform_list, Context, FontWeight, IntoElement, ParentElement, Styled,
};
use proxifier_core::config::DnsMode;

use crate::ipc_bridge::UiCommand;
use crate::views::ProxifierApp;

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
    let dns_cfg = app
        .state
        .profile
        .as_ref()
        .map(|p| p.dns.clone())
        .unwrap_or_default();
    let entries_len = app.state.fake_ip_entries.len();

    v_flex()
        .size_full()
        .p_3()
        .gap_3()
        .child(
            v_flex()
                .w_full()
                .p_3()
                .gap_3()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(
                            h_flex()
                                .gap_3()
                                .items_center()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(lang.t(
                                            "域名解析（内置 DNS 与 Fake-IP 引擎）",
                                            "Name Resolution (Built-in DNS & Fake-IP)",
                                        )),
                                )
                                .child(
                                    Switch::new("dns-enabled-switch")
                                        .cursor_pointer()
                                        .checked(dns_cfg.enabled)
                                        .label(if dns_cfg.enabled {
                                            lang.t("DNS 拦截已开启", "DNS Interception ON")
                                        } else {
                                            lang.t("DNS 拦截已关闭", "DNS Interception OFF")
                                        })
                                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                            let val = *checked;
                                            this.save_profile_mutation(|p| p.dns.enabled = val);
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            h_flex().gap_2().children(
                                [
                                    (DnsMode::Proxy, "Proxy (Fake-IP)"),
                                    (DnsMode::Local, "Local DNS"),
                                    (DnsMode::Auto, "Auto Detect"),
                                ]
                                .into_iter()
                                .map(|(mode, label)| {
                                    let active = dns_cfg.mode == mode;
                                    Button::new(format!("dns-mode-{mode:?}"))
                                        .cursor_pointer()
                                        .small()
                                        .with_variant(if active {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        })
                                        .label(label)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.save_profile_mutation(|p| p.dns.mode = mode);
                                            cx.notify();
                                        }))
                                }),
                            ),
                        ),
                )
                .child(
                    h_flex()
                        .gap_4()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!("Fake-IP v4 Pool: {}", dns_cfg.fake_ip_v4_cidr))
                        .child(format!("Fake-IP v6 Pool: {}", dns_cfg.fake_ip_v6_cidr))
                        .child(format!("TTL: {}s", dns_cfg.fake_ip_ttl_secs))
                        .child(format!("Upstreams: {}", dns_cfg.upstream_servers.join(", "))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .child("Exclusion List:"),
                        )
                        .children(
                            dns_cfg
                                .exclusion_list
                                .iter()
                                .map(|pat| Tag::secondary().xsmall().child(pat.clone())),
                        ),
                ),
        )
        .child(
            // Live Fake-IP mapping table
            v_flex()
                .flex_1()
                .w_full()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .overflow_hidden()
                .child(
                    h_flex()
                        .w_full()
                        .h(px(34.0))
                        .px_3()
                        .items_center()
                        .justify_between()
                        .bg(theme.secondary)
                        .border_b_1()
                        .border_color(theme.border)
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!(
                                    "{} ({entries_len})",
                                    lang.t("当前 Fake-IP 映射", "Active Fake-IP Mappings")
                                )),
                        )
                        .child(
                            Button::new("dns-refresh-cache")
                                .cursor_pointer()
                                .xsmall()
                                .outline()
                                .label(lang.t("刷新缓存", "Refresh"))
                                .on_click(cx.listener(|this, _, _, _| {
                                    this.bridge.send(UiCommand::RefreshDnsCache);
                                })),
                        ),
                )
                .child(if entries_len == 0 {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(lang.t(
                            "暂未分配 Fake-IP 映射记录。",
                            "No Fake-IP entries allocated yet.",
                        ))
                        .into_any_element()
                } else {
                    div()
                        .relative()
                        .flex_1()
                        .w_full()
                        .overflow_hidden()
                        .child(
                            uniform_list(
                                "fake-ip-list",
                                entries_len,
                                cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                                    let theme = cx.theme().clone();
                                    range
                                        .map(|idx| {
                                            let entry = &this.state.fake_ip_entries[idx];
                                            h_flex()
                                                .w_full()
                                                .h(px(28.0))
                                                .px_3()
                                                .gap_4()
                                                .items_center()
                                                .border_b_1()
                                                .border_color(theme.border)
                                                .text_xs()
                                                .child(
                                                    div()
                                                        .w(px(220.0))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .child(entry.ip.to_string()),
                                                )
                                                .child(div().flex_1().child(entry.domain.clone()))
                                        })
                                        .collect()
                                }),
                            )
                            .track_scroll(&app.dns_v_scroll)
                            .size_full(),
                        )
                        .vertical_scrollbar(&app.dns_v_scroll)
                        .into_any_element()
                }),
        )
}
