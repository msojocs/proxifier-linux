mod i18n;
mod icon;
mod ipc_bridge;
mod state;
mod tray;
mod views;

use std::path::PathBuf;

use clap::Parser;
use gpui_kit::component::{Theme, ThemeMode, TitleBar};
use gpui_kit::{px, size, AppContext, Bounds, WindowBounds, WindowOptions};
use tracing_subscriber::EnvFilter;

use crate::i18n::Lang;
use crate::icon::application_icon;
use crate::ipc_bridge::spawn_ipc_bridge;
use crate::tray::spawn_system_tray;
use crate::views::ProxifierApp;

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

    /// Start in light theme instead of dark theme
    #[arg(long)]
    light: bool,
}

fn main() {
    let cli = Cli::parse();

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let initial_lang = Lang::detect();
    let (bridge, updates_rx) = spawn_ipc_bridge(cli.socket.clone());
    let tray_handles = if cli.no_tray {
        None
    } else {
        Some(spawn_system_tray(bridge.clone(), initial_lang))
    };

    let socket_display = cli.socket.display().to_string();
    let initial_mode = if cli.light {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    };

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            Theme::change(initial_mode, None, cx);

            let bounds = Bounds::centered(None, size(px(1240.0), px(800.0)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                // Match the installed desktop-file ID so Wayland compositors can
                // associate this window with the launcher entry.
                app_id: Some("proxifier-ui".into()),
                icon: application_icon(),
                ..TitleBar::window_options()
            };

            let bridge = bridge.clone();
            let tray_handles = tray_handles.clone();
            let socket_display = socket_display.clone();

            gpui_kit::open_window(options, cx, move |window, cx| {
                window.set_window_title("Proxifier for Linux");
                cx.new(|cx| {
                    ProxifierApp::new(
                        socket_display,
                        bridge,
                        updates_rx,
                        tray_handles,
                        initial_lang,
                        initial_mode == ThemeMode::Dark,
                        window,
                        cx,
                    )
                })
            })
            .expect("failed to open Proxifier main window");
        });
}
