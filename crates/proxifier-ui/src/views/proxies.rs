use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{
    div, px, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled,
};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::{ProxyAuthConfig, ProxyProtocol, ProxyServerConfig};

use crate::ipc_bridge::UiCommand;
use crate::views::ProxifierApp;

fn next_protocol(p: ProxyProtocol) -> ProxyProtocol {
    match p {
        ProxyProtocol::Socks5 => ProxyProtocol::HttpConnect,
        ProxyProtocol::HttpConnect => ProxyProtocol::Socks4a,
        ProxyProtocol::Socks4a => ProxyProtocol::Socks4,
        ProxyProtocol::Socks4 => ProxyProtocol::Socks5,
    }
}

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let proxies = app
        .state
        .profile
        .as_ref()
        .map(|p| p.proxies.clone())
        .unwrap_or_default();
    let chains = app
        .state
        .profile
        .as_ref()
        .map(|p| p.chains.clone())
        .unwrap_or_default();

    v_flex()
        .size_full()
        .p_3()
        .gap_3()
        .child(
            // Quick Add Proxy bar + Check All button
            h_flex()
                .w_full()
                .p_3()
                .gap_2()
                .items_center()
                .rounded_md()
                .border_1()
                .border_color(theme.border)
                .child(div().w(px(120.0)).child(Input::new(&app.new_proxy_id).small()))
                .child(div().flex_1().child(Input::new(&app.new_proxy_addr).small()))
                .child(div().w(px(76.0)).child(Input::new(&app.new_proxy_port).small()))
                .child(div().w(px(110.0)).child(Input::new(&app.new_proxy_iface).small()))
                .child(div().w(px(130.0)).child(Input::new(&app.new_proxy_cred_ref).small()))
                .child(
                    Button::new("new-proxy-proto")
                        .cursor_pointer()
                        .small()
                        .secondary()
                        .label(format!("{:?}", app.new_proxy_proto))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.new_proxy_proto = next_protocol(this.new_proxy_proto);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("new-proxy-add")
                        .cursor_pointer()
                        .small()
                        .primary()
                        .label("Add Proxy")
                        .on_click(cx.listener(|this, _, window, cx| {
                            let id = this.new_proxy_id.read(cx).value().trim().to_string();
                            let addr = this.new_proxy_addr.read(cx).value().trim().to_string();
                            let port: u16 = this
                                .new_proxy_port
                                .read(cx)
                                .value()
                                .trim()
                                .parse()
                                .unwrap_or(1080);
                            let iface_raw = this.new_proxy_iface.read(cx).value().trim().to_string();
                            let cred_raw = this.new_proxy_cred_ref.read(cx).value().trim().to_string();
                            if id.is_empty() || addr.is_empty() || port == 0 {
                                this.state.last_error =
                                    Some("Proxy ID, address, and valid port are required".into());
                                cx.notify();
                                return;
                            }
                            let auth = (!cred_raw.is_empty()).then(|| ProxyAuthConfig {
                                username: String::new(),
                                password: String::new(),
                                credential_ref: Some(cred_raw),
                            });
                            let cfg = ProxyServerConfig {
                                id,
                                protocol: this.new_proxy_proto,
                                address: addr,
                                port,
                                auth,
                                label: None,
                                interface: (!iface_raw.is_empty()).then_some(iface_raw),
                            };
                            this.save_profile_mutation(|p| p.proxies.push(cfg));
                            this.new_proxy_id.update(cx, |s, cx| s.set_value("", window, cx));
                            this.new_proxy_addr.update(cx, |s, cx| s.set_value("", window, cx));
                            this.new_proxy_port.update(cx, |s, cx| s.set_value("", window, cx));
                            this.new_proxy_iface.update(cx, |s, cx| s.set_value("", window, cx));
                            this.new_proxy_cred_ref.update(cx, |s, cx| s.set_value("", window, cx));
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("check-all-proxies")
                        .cursor_pointer()
                        .small()
                        .outline()
                        .label(if app.state.checker_running {
                            "Checking..."
                        } else {
                            "Check All"
                        })
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.checker_running = true;
                            this.bridge.send(UiCommand::CheckProxies {
                                proxy_id: None,
                                options: ProxyCheckOptions::default(),
                            });
                            cx.notify();
                        })),
                ),
        )
        .child(
            // Split: Proxy Servers (left) + Proxy Chains (right)
            h_flex()
                .flex_1()
                .w_full()
                .gap_3()
                .child(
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
                                .child(format!("Proxy Servers ({})", proxies.len())),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_2()
                                .children(proxies.into_iter().map(|p| {
                                    let pid = p.id.clone();
                                    let pid_test = pid.clone();
                                    let pid_del = pid.clone();
                                    let health_tag = match app.state.is_proxy_healthy(&pid) {
                                        Some(true) => Tag::success().xsmall().child("Healthy"),
                                        Some(false) => Tag::danger().xsmall().child("FAILED"),
                                        None => Tag::secondary().xsmall().child("Unknown"),
                                    };

                                    h_flex()
                                        .w_full()
                                        .p_2()
                                        .gap_2()
                                        .items_center()
                                        .justify_between()
                                        .rounded_md()
                                        .border_1()
                                        .border_color(theme.border)
                                        .child(
                                            v_flex()
                                                .gap_1()
                                                .child(
                                                    h_flex()
                                                        .gap_2()
                                                        .items_center()
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(pid.clone()),
                                                        )
                                                        .child(
                                                            Tag::info()
                                                                .xsmall()
                                                                .child(format!("{:?}", p.protocol)),
                                                        )
                                                        .child(health_tag),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .child({
                                                            let mut meta = format!("{}:{}", p.address, p.port);
                                                            if let Some(ref iface) = p.interface {
                                                                meta.push_str(&format!(" | nic:{iface}"));
                                                            }
                                                            if let Some(ref auth) = p.auth
                                                                && let Some(ref cref) = auth.credential_ref
                                                            {
                                                                meta.push_str(&format!(" | cred:{cref}"));
                                                            }
                                                            meta
                                                        }),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "test-{pid}"
                                                    )))
                                                    .cursor_pointer()
                                                    .xsmall()
                                                    .secondary()
                                                    .label("Check")
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.checker_running = true;
                                                        this.bridge.send(UiCommand::CheckProxies {
                                                            proxy_id: Some(pid_test.clone()),
                                                            options: ProxyCheckOptions::default(),
                                                        });
                                                        cx.notify();
                                                    })),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "del-proxy-{pid}"
                                                    )))
                                                    .cursor_pointer()
                                                    .xsmall()
                                                    .danger()
                                                    .label("Del")
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.save_profile_mutation(|prof| {
                                                            prof.proxies
                                                                .retain(|x| x.id != pid_del);
                                                        });
                                                        cx.notify();
                                                    })),
                                                ),
                                        )
                                })),
                        ),
                )
                .child(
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
                                .child(format!("Proxy Chains ({})", chains.len())),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_2()
                                .children(chains.into_iter().enumerate().map(|(c_idx, chain)| {
                                    v_flex()
                                        .w_full()
                                        .p_2()
                                        .gap_2()
                                        .rounded_md()
                                        .border_1()
                                        .border_color(theme.border)
                                        .child(
                                            h_flex()
                                                .justify_between()
                                                .items_center()
                                                .child(
                                                    h_flex()
                                                        .gap_2()
                                                        .items_center()
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(chain.id.clone()),
                                                        )
                                                        .child(
                                                            Tag::primary()
                                                                .xsmall()
                                                                .child(format!(
                                                                    "{:?}",
                                                                    chain.chain_type
                                                                )),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .child(format!(
                                                            "recheck={}s fallback_direct={}",
                                                            chain.recheck_interval_secs,
                                                            chain.fallback_direct
                                                        )),
                                                ),
                                        )
                                        .child(h_flex().gap_1().flex_wrap().children(
                                            chain.members.into_iter().enumerate().map(
                                                |(m_idx, m)| {
                                                    let label = if m.enabled {
                                                        format!("{} (w={})", m.proxy_id, m.weight)
                                                    } else {
                                                        format!("{} [OFF]", m.proxy_id)
                                                    };
                                                    Button::new(SharedString::from(format!(
                                                        "chain-{c_idx}-m-{m_idx}"
                                                    )))
                                                    .cursor_pointer()
                                                    .xsmall()
                                                    .with_variant(if m.enabled {
                                                        gpui_kit::component::button::ButtonVariant::Secondary
                                                    } else {
                                                        gpui_kit::component::button::ButtonVariant::Ghost
                                                    })
                                                    .label(label)
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            this.save_profile_mutation(|prof| {
                                                                if let Some(c) =
                                                                    prof.chains.get_mut(c_idx)
                                                                    && let Some(mem) =
                                                                        c.members.get_mut(m_idx)
                                                                {
                                                                    mem.enabled = !mem.enabled;
                                                                }
                                                            });
                                                            cx.notify();
                                                        },
                                                    ))
                                                },
                                            ),
                                        ))
                                })),
                        ),
                ),
        )
        .when(!app.state.checker_results.is_empty(), |el| {
            el.child(
                // Built-in Proxy Checker results panel
                v_flex()
                    .w_full()
                    .p_3()
                    .gap_2()
                    .rounded_md()
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.secondary.opacity(0.3))
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Proxy Checker Diagnostics"),
                            )
                            .child(
                                Button::new("clear-check-results")
                                    .cursor_pointer()
                                    .xsmall()
                                    .ghost()
                                    .label("Dismiss")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.checker_results.clear();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .children(app.state.checker_results.iter().map(|r| {
                        v_flex()
                            .gap_1()
                            .p_2()
                            .rounded_sm()
                            .border_1()
                            .border_color(theme.border)
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .text_xs()
                                    .child(if r.success {
                                        Tag::success().xsmall().child("PASS")
                                    } else {
                                        Tag::danger().xsmall().child("FAIL")
                                    })
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!("{} ({})", r.proxy_id, r.endpoint)),
                                    )
                                    .child(div().text_color(theme.muted_foreground).child(format!(
                                        "total={}ms tcp={:?}ms hs={:?}ms remote_dns={}",
                                        r.total_rtt_ms,
                                        r.tcp_rtt_ms,
                                        r.handshake_rtt_ms,
                                        r.remote_dns_supported
                                    ))),
                            )
                            .children(r.diagnostics.iter().map(|line| {
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!("  - {line}"))
                            }))
                    })),
            )
        })
}
