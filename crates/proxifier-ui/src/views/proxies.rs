use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, ColorName, Sizable};
use gpui_kit::{
    div, Context, FontWeight, IntoElement, ParentElement, SharedString, Styled,
};
use proxifier_core::checker::ProxyCheckOptions;
use proxifier_core::config::RuleAction;

use crate::ipc_bridge::UiCommand;
use crate::state::{ActiveModal, NotificationKind};
use crate::views::ProxifierApp;

pub fn render(app: &mut ProxifierApp, cx: &mut Context<ProxifierApp>) -> impl IntoElement {
    let theme = cx.theme().clone();
    let lang = app.lang;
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
            // Clean Toolbar — Add / Edit / Check open Modal Dialogs
            h_flex()
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t("代理服务器与代理链", "Proxy Servers & Chains")),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("proxies-open-add")
                                .cursor_pointer()
                                .small()
                                .primary()
                                .label(lang.t("+ 添加代理", "+ Add Proxy"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_proxy_editor(None, window, cx);
                                })),
                        )
                        .child(
                            Button::new("proxies-open-add-chain")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(lang.t("+ 添加代理链", "+ Add Chain"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_chain_editor(None, window, cx);
                                })),
                        )
                        .child(
                            Button::new("check-all-proxies")
                                .cursor_pointer()
                                .small()
                                .secondary()
                                .label(if app.state.checker_running {
                                    lang.t("检测中...", "Checking...")
                                } else {
                                    lang.t("代理连通性检测", "Proxy Checker")
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.checker_running = true;
                                    this.active_modal = Some(ActiveModal::ProxyChecker);
                                    this.bridge.send(UiCommand::CheckProxies {
                                        proxy_id: None,
                                        options: ProxyCheckOptions::default(),
                                    });
                                    cx.notify();
                                })),
                        ),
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
                                .child(format!(
                                    "{} ({})",
                                    lang.t("代理服务器", "Proxy Servers"),
                                    proxies.len()
                                )),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_2()
                                .overflow_y_scrollbar()
                                .children(proxies.into_iter().enumerate().map(|(idx, p)| {
                                    let pid = p.id.clone();
                                    let pid_test = pid.clone();
                                    let pid_del = pid.clone();
                                    let health_tag = match app.state.is_proxy_healthy(&pid) {
                                        Some(true) => Tag::color(ColorName::Green)
                                            .xsmall()
                                            .child(lang.t("健康", "Healthy")),
                                        Some(false) => Tag::color(ColorName::Red)
                                            .xsmall()
                                            .child(lang.t("故障", "Failed")),
                                        None => Tag::secondary()
                                            .xsmall()
                                            .child(lang.t("待检测", "Pending")),
                                    };

                                    h_flex()
                                        .w_full()
                                        .flex_shrink_0()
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
                                                            Tag::color(ColorName::Blue)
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
                                                            let mut meta =
                                                                format!("{}:{}", p.address, p.port);
                                                            if let Some(ref iface) = p.interface {
                                                                meta.push_str(&format!(
                                                                    " | nic:{iface}"
                                                                ));
                                                            }
                                                            if let Some(ref auth) = p.auth
                                                                && let Some(ref cref) =
                                                                    auth.credential_ref
                                                            {
                                                                meta.push_str(&format!(
                                                                    " | cred:{cref}"
                                                                ));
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
                                                        "edit-proxy-{pid}"
                                                    )))
                                                    .cursor_pointer()
                                                    .xsmall()
                                                    .outline()
                                                    .label(lang.t("编辑", "Edit"))
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.open_proxy_editor(
                                                                Some(idx),
                                                                window,
                                                                cx,
                                                            );
                                                        },
                                                    )),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "test-{pid}"
                                                    )))
                                                    .cursor_pointer()
                                                    .xsmall()
                                                    .secondary()
                                                    .label(lang.t("检测", "Check"))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.checker_running = true;
                                                        this.active_modal =
                                                            Some(ActiveModal::ProxyChecker);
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
                                                    .label(lang.t("删", "Del"))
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
                                .child(format!(
                                    "{} ({})",
                                    lang.t("代理链", "Proxy Chains"),
                                    chains.len()
                                )),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .p_2()
                                .gap_2()
                                .overflow_y_scrollbar()
                                .children(chains.into_iter().enumerate().map(|(c_idx, chain)| {
                                    let cid = chain.id.clone();
                                    let cid_del = cid.clone();
                                    v_flex()
                                        .w_full()
                                        .flex_shrink_0()
                                        .p_2()
                                        .gap_2()
                                        .rounded_md()
                                        .border_1()
                                        .border_color(theme.border)
                                        .child(
                                            h_flex()
                                                .justify_between()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    h_flex()
                                                        .gap_2()
                                                        .items_center()
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(cid.clone()),
                                                        )
                                                        .child(
                                                            Tag::color(ColorName::Blue)
                                                                .xsmall()
                                                                .child(format!(
                                                                    "{:?}",
                                                                    chain.chain_type
                                                                )),
                                                        ),
                                                )
                                                .child(
                                                    h_flex()
                                                        .gap_1()
                                                        .items_center()
                                                        .child(
                                                            Button::new(SharedString::from(
                                                                format!("edit-chain-{cid}"),
                                                            ))
                                                            .cursor_pointer()
                                                            .xsmall()
                                                            .outline()
                                                            .label(lang.t("编辑", "Edit"))
                                                            .on_click(cx.listener(
                                                                move |this, _, window, cx| {
                                                                    this.open_chain_editor(
                                                                        Some(c_idx),
                                                                        window,
                                                                        cx,
                                                                    );
                                                                },
                                                            )),
                                                        )
                                                        .child(
                                                            Button::new(SharedString::from(
                                                                format!("del-chain-{cid}"),
                                                            ))
                                                            .cursor_pointer()
                                                            .xsmall()
                                                            .danger()
                                                            .label(lang.t("删", "Del"))
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    let in_use = this
                                                                        .state
                                                                        .profile
                                                                        .as_ref()
                                                                        .is_some_and(|prof| {
                                                                            matches!(
                                                                                &prof.default_action,
                                                                                RuleAction::Chain { chain_id } if chain_id == &cid_del
                                                                            ) || prof.rules.iter().any(|r| {
                                                                                matches!(
                                                                                    &r.action,
                                                                                    RuleAction::Chain { chain_id } if chain_id == &cid_del
                                                                                )
                                                                            })
                                                                        });
                                                                    if in_use {
                                                                        this.state.push_notification(
                                                                            NotificationKind::Error,
                                                                            this.lang.t(
                                                                                "该代理链正被规则引用，请先修改相关规则",
                                                                                "This chain is referenced by a rule; update the rule first",
                                                                            ),
                                                                        );
                                                                        cx.notify();
                                                                        return;
                                                                    }
                                                                    this.save_profile_mutation(
                                                                        |prof| {
                                                                            prof.chains.retain(
                                                                                |x| x.id != cid_del,
                                                                            );
                                                                        },
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "recheck={}s  fallback_direct={}{}",
                                                    chain.recheck_interval_secs,
                                                    chain.fallback_direct,
                                                    chain
                                                        .connect_timeout_secs
                                                        .map(|t| format!("  timeout={t}s"))
                                                        .unwrap_or_default()
                                                )),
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
}
