use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{MenuItem, Tray};
use tracing::{debug, info};

use crate::ipc_bridge::{IpcBridgeHandle, UiCommand};

struct ProxifierTray {
    bridge: IpcBridgeHandle,
    enabled: Arc<AtomicBool>,
}

impl Tray for ProxifierTray {
    fn id(&self) -> String {
        "proxifier-linux".into()
    }

    fn title(&self) -> String {
        "Proxifier for Linux".into()
    }

    fn icon_name(&self) -> String {
        if self.enabled.load(Ordering::Relaxed) {
            "network-vpn".into()
        } else {
            "network-offline".into()
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let is_enabled = self.enabled.load(Ordering::Relaxed);
        vec![
            CheckmarkItem {
                label: "Enable Interception".into(),
                checked: is_enabled,
                activate: Box::new(|this: &mut Self| {
                    let next = !this.enabled.load(Ordering::Relaxed);
                    this.enabled.store(next, Ordering::Relaxed);
                    this.bridge.send(UiCommand::SetEnabled(next));
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Reload Active Profile".into(),
                activate: Box::new(|this: &mut Self| {
                    this.bridge.send(UiCommand::ReloadProfile);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit Proxifier UI".into(),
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
pub fn spawn_system_tray(bridge: IpcBridgeHandle) -> Arc<AtomicBool> {
    let enabled_flag = Arc::new(AtomicBool::new(true));
    let flag_clone = Arc::clone(&enabled_flag);

    std::thread::Builder::new()
        .name("proxifier-tray".into())
        .spawn(move || {
            let tray = ProxifierTray {
                bridge,
                enabled: flag_clone,
            };
            match tray.spawn() {
                Ok(_handle) => {
                    info!("StatusNotifierItem system tray initialized");
                    // Keep tray handle alive for process lifetime.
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

    enabled_flag
}
