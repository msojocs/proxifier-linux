use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{MenuItem, Tray};
use tracing::{debug, info};

use crate::ipc_bridge::{IpcBridgeHandle, UiCommand};

/// Shared atomic handles connecting the `ksni` system tray thread with the GPUI main window.
#[derive(Clone)]
pub struct TrayHandles {
    pub enabled: Arc<AtomicBool>,
    pub show_window_requested: Arc<AtomicBool>,
}

struct ProxifierTray {
    bridge: IpcBridgeHandle,
    handles: TrayHandles,
}

impl Tray for ProxifierTray {
    fn id(&self) -> String {
        "proxifier-linux".into()
    }

    fn title(&self) -> String {
        "Proxifier for Linux".into()
    }

    fn icon_name(&self) -> String {
        if self.handles.enabled.load(Ordering::Relaxed) {
            "network-vpn".into()
        } else {
            "network-offline".into()
        }
    }

    /// Left-clicking the tray icon requests the GPUI window to restore and activate.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.handles
            .show_window_requested
            .store(true, Ordering::SeqCst);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let is_enabled = self.handles.enabled.load(Ordering::Relaxed);
        vec![
            StandardItem {
                label: "Show Proxifier Window / 显示主窗口".into(),
                activate: Box::new(|this: &mut Self| {
                    this.handles
                        .show_window_requested
                        .store(true, Ordering::SeqCst);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            CheckmarkItem {
                label: "Enable Interception / 启用拦截".into(),
                checked: is_enabled,
                activate: Box::new(|this: &mut Self| {
                    let next = !this.handles.enabled.load(Ordering::Relaxed);
                    this.handles.enabled.store(next, Ordering::Relaxed);
                    this.bridge.send(UiCommand::SetEnabled(next));
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Reload Active Profile / 重载配置".into(),
                activate: Box::new(|this: &mut Self| {
                    this.bridge.send(UiCommand::ReloadProfile);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit Proxifier UI / 退出".into(),
                activate: Box::new(|_: &mut Self| {
                    std::process::exit(0);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Spawns a Linux StatusNotifierItem system tray icon (`ksni`) on a background thread.
/// Gracefully no-ops in headless / non-D-Bus environments.
pub fn spawn_system_tray(bridge: IpcBridgeHandle) -> TrayHandles {
    let handles = TrayHandles {
        enabled: Arc::new(AtomicBool::new(true)),
        show_window_requested: Arc::new(AtomicBool::new(false)),
    };
    let handles_clone = handles.clone();

    std::thread::Builder::new()
        .name("proxifier-tray".into())
        .spawn(move || {
            let tray = ProxifierTray {
                bridge,
                handles: handles_clone,
            };
            match tray.spawn() {
                Ok(_handle) => {
                    info!("StatusNotifierItem system tray initialized");
                    loop {
                        std::thread::park();
                    }
                }
                Err(err) => {
                    debug!("system tray unavailable (no D-Bus StatusNotifierWatcher): {err}");
                }
            }
        })
        .ok();

    handles
}
