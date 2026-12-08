use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{MenuItem, Tray};
use tracing::{debug, info};

use crate::i18n::Lang;
use crate::icon::application_icon;
use crate::ipc_bridge::{IpcBridgeHandle, UiCommand};

/// Shared atomic handles connecting the `ksni` system tray thread with the GPUI main window.
#[derive(Clone)]
pub struct TrayHandles {
    pub enabled: Arc<AtomicBool>,
    pub show_window_requested: Arc<AtomicBool>,
    pending_activation_token: Arc<Mutex<Option<String>>>,
    lang_is_zh: Arc<AtomicBool>,
    refresh_tx: mpsc::Sender<()>,
}

impl TrayHandles {
    pub fn lang(&self) -> Lang {
        if self.lang_is_zh.load(Ordering::Relaxed) {
            Lang::Zh
        } else {
            Lang::En
        }
    }

    pub fn set_lang(&self, lang: Lang) {
        self.lang_is_zh.store(lang == Lang::Zh, Ordering::Relaxed);
        let _ = self.refresh_tx.send(());
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        let _ = self.refresh_tx.send(());
    }

    pub fn request_show_window(&self, activation_token: Option<String>) {
        if let Some(token) = activation_token
            && let Ok(mut slot) = self.pending_activation_token.lock()
        {
            *slot = Some(token);
        }
        self.show_window_requested.store(true, Ordering::SeqCst);
    }

    pub fn take_activation_token(&self) -> Option<String> {
        self.pending_activation_token
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }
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
        "proxifier-linux".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let Some(icon) = application_icon() else {
            return Vec::new();
        };
        let mut data = icon.as_raw().clone();
        for pixel in data.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1);
        }
        vec![ksni::Icon {
            width: icon.width() as i32,
            height: icon.height() as i32,
            data,
        }]
    }

    /// Left-clicking the tray icon requests the GPUI window to restore and activate.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.handles
            .request_show_window(ksni::current_xdg_activation_token());
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let is_enabled = self.handles.enabled.load(Ordering::Relaxed);
        let lang = self.handles.lang();
        vec![
            StandardItem {
                label: lang.t("显示主窗口", "Show Proxifier Window").into(),
                activate: Box::new(|this: &mut Self| {
                    this.handles
                        .request_show_window(ksni::current_xdg_activation_token());
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            CheckmarkItem {
                label: lang.t("启用拦截", "Enable Interception").into(),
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
                label: lang.t("重载配置", "Reload Active Profile").into(),
                activate: Box::new(|this: &mut Self| {
                    this.bridge.send(UiCommand::ReloadProfile);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: lang.t("退出", "Quit Proxifier UI").into(),
                activate: Box::new(|this: &mut Self| {
                    this.handles.enabled.store(false, Ordering::Relaxed);
                    this.bridge
                        .shutdown_blocking(std::time::Duration::from_millis(1500));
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
pub fn spawn_system_tray(bridge: IpcBridgeHandle, initial_lang: Lang) -> TrayHandles {
    let (refresh_tx, refresh_rx) = mpsc::channel();
    let handles = TrayHandles {
        enabled: Arc::new(AtomicBool::new(true)),
        show_window_requested: Arc::new(AtomicBool::new(false)),
        pending_activation_token: Arc::new(Mutex::new(None)),
        lang_is_zh: Arc::new(AtomicBool::new(initial_lang == Lang::Zh)),
        refresh_tx,
    };
    let handles_clone = handles.clone();

    std::thread::Builder::new()
        .name("proxifier-tray".into())
        .spawn(move || {
            // Give the main GPUI window a moment to map first so GNOME's
            // `ubuntu-appindicators` resolves this PID to `proxifier-ui.desktop`
            // instead of creating a fallback gear-icon AppInfo.
            std::thread::sleep(Duration::from_millis(500));
            let tray = ProxifierTray {
                bridge,
                handles: handles_clone,
            };
            match tray.spawn() {
                Ok(handle) => {
                    info!("StatusNotifierItem system tray initialized");
                    while refresh_rx.recv().is_ok() {
                        while refresh_rx.try_recv().is_ok() {}
                        handle.update(|_| {});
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
