mod appearance;
mod autostart;
mod i18n;
mod icon;
mod ipc_bridge;
mod state;
mod tray;
mod updater;
mod views;
mod wayland_activation;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use gpui_kit::component::{ThemeMode, TitleBar};
use gpui_kit::{px, size, App, AppContext, Bounds, QuitMode, WindowBounds, WindowOptions};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::appearance::Appearance;
use crate::i18n::Lang;
use crate::icon::application_icon;
use crate::ipc_bridge::{spawn_ipc_bridge, BridgeUpdate, IpcBridgeHandle, UiCommand};
use crate::tray::{spawn_system_tray, TrayHandles};
use crate::views::{ProxifierApp, SharedUpdatesReceiver};

#[derive(Debug, Parser)]
#[command(
    name = "proxifier-ui",
    version,
    about = "Native Linux Proxifier desktop client built with Rust + gpui-kit"
)]
struct Cli {
    /// Path to proxifierd Unix Domain Socket
    #[arg(short, long, default_value = "/run/proxifier/daemon.sock")]
    socket: PathBuf,

    /// Disable StatusNotifierItem system tray integration
    #[arg(long)]
    no_tray: bool,

    /// Start in light theme, overriding the saved appearance for this session
    #[arg(long)]
    light: bool,

    /// Start silently in the system tray without opening the main window
    #[arg(long, alias = "minimized")]
    silent: bool,
}

#[derive(Clone)]
struct MainWindowContext {
    socket_display: String,
    bridge: IpcBridgeHandle,
    updates_rx: SharedUpdatesReceiver,
    tray_handles: Option<TrayHandles>,
    initial_lang: Lang,
}

fn open_main_window(
    cx: &mut App,
    context: MainWindowContext,
    activation_token: Option<String>,
) {
    let bridge = context.bridge.clone();
    let bounds = Bounds::centered(None, size(px(1240.0), px(800.0)), cx);
    let mut titlebar = TitleBar::title_bar_options();
    titlebar.title = Some("Proxifier for Linux".into());
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(titlebar),
        // Match the installed desktop-file ID so Wayland compositors can
        // associate this window with the launcher entry.
        app_id: Some("proxifier-ui".into()),
        icon: application_icon(),
        ..TitleBar::window_options()
    };

    let open_task = gpui_kit::open_window(options, cx, move |window, cx| {
        window.set_window_title("Proxifier for Linux");
        cx.new(move |cx| {
            let lang = context
                .tray_handles
                .as_ref()
                .map(|tray| tray.lang())
                .unwrap_or(context.initial_lang);
            ProxifierApp::new(
                context.socket_display,
                context.bridge,
                context.updates_rx,
                context.tray_handles,
                lang,
                window,
                cx,
            )
        })
    });

    cx.spawn(async move |cx| match open_task.await {
        Ok((window_handle, _)) => {
            if let Some(token) = activation_token {
                let _ = window_handle.update(cx, |_, window, _| {
                    wayland_activation::activate_window_with_token(window, &token);
                });
            }
            bridge.send(UiCommand::RefreshAll);
        }
        Err(err) => {
            tracing::error!("failed to open Proxifier main window: {err:#}");
        }
    })
    .detach();
}

fn main() {
    let cli = Cli::parse();

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let start_silent = if cli.silent && cli.no_tray {
        warn!("--silent ignored because --no-tray is set");
        false
    } else {
        cli.silent
    };

    let initial_lang = Lang::detect();
    let (bridge, updates_rx) = spawn_ipc_bridge(cli.socket.clone());
    let tray_handles = if cli.no_tray {
        None
    } else {
        Some(spawn_system_tray(bridge.clone(), initial_lang))
    };

    let socket_display = cli.socket.display().to_string();
    let mut appearance = Appearance::load();
    if cli.light {
        appearance.mode = ThemeMode::Light;
    }

    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            appearance.apply(cx);
            // Closing the main window must leave the tray process alive. Exit is
            // requested explicitly by `--no-tray` close handling or the tray menu.
            cx.set_quit_mode(QuitMode::Explicit);

            let context = MainWindowContext {
                socket_display,
                bridge,
                updates_rx: Arc::new(Mutex::new(updates_rx)),
                tray_handles,
                initial_lang,
            };

            if let Some(tray) = context.tray_handles.as_ref() {
                let tray_for_restore = tray.clone();
                let restore_context = context.clone();
                cx.spawn(async move |cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(150))
                            .await;
                        let show_requested = tray_for_restore
                            .show_window_requested
                            .swap(false, Ordering::SeqCst);
                        let activation_token = if show_requested {
                            tray_for_restore.take_activation_token()
                        } else {
                            None
                        };

                        cx.update(|cx| {
                            let has_window = !cx.windows().is_empty();
                            if !has_window
                                && let Ok(rx) = restore_context.updates_rx.lock()
                            {
                                // Drain IPC updates while running headlessly in the tray so
                                // messages do not accumulate and tray state stays synced.
                                for msg in rx.try_iter() {
                                    if let BridgeUpdate::FullSnapshot { status, .. } = msg {
                                        tray_for_restore.set_enabled(status.enabled);
                                    }
                                }
                            }

                            if !show_requested {
                                return;
                            }

                            if let Some(handle) = cx.windows().first() {
                                let _ = handle.update(cx, |_, window, _| {
                                    let activated = activation_token.as_deref().is_some_and(
                                        |token| {
                                            wayland_activation::activate_window_with_token(
                                                window, token,
                                            )
                                        },
                                    );
                                    if !activated {
                                        window.activate_window();
                                    }
                                });
                            } else {
                                open_main_window(cx, restore_context.clone(), activation_token);
                            }
                        });
                    }
                })
                .detach();
            }

            if start_silent {
                info!("started silently in system tray (main window hidden)");
            } else {
                open_main_window(cx, context, None);
            }
        });
}
