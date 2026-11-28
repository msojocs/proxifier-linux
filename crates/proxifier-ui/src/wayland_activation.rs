use std::ffi::c_void;

use gpui_kit::Window;
use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use tracing::debug;
use wayland_backend::client::ObjectId;
use wayland_backend::sys::client::Backend;
use wayland_client::protocol::{wl_registry, wl_surface};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, delegate_noop};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1;

struct ActivationState {
    activation: Option<xdg_activation_v1::XdgActivationV1>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for ActivationState {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
            && interface == xdg_activation_v1::XdgActivationV1::interface().name
        {
            state.activation = Some(registry.bind::<xdg_activation_v1::XdgActivationV1, _, _>(
                name,
                version.min(1),
                qh,
                (),
            ));
        }
    }
}

delegate_noop!(ActivationState: ignore xdg_activation_v1::XdgActivationV1);

/// Consumes an XDG activation token (for example, provided by GNOME's
/// `ubuntu-appindicators` via StatusNotifierItem `ProvideXdgActivationToken`)
/// on the GPUI window's native Wayland surface.
///
/// Sending `xdg_activation_v1.activate(token, surface)` on GPUI's existing
/// Wayland connection both grants focus to the window and immediately ends the
/// compositor's startup-notification feedback (spinning cursor / dock icon).
pub fn activate_window_with_token(window: &Window, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }

    let Ok(display_handle) = HasDisplayHandle::display_handle(window) else {
        return false;
    };
    let Ok(window_handle) = HasWindowHandle::window_handle(window) else {
        return false;
    };

    let (RawDisplayHandle::Wayland(wayland_display), RawWindowHandle::Wayland(wayland_window)) =
        (display_handle.as_raw(), window_handle.as_raw())
    else {
        return false;
    };

    let display_ptr = wayland_display.display.as_ptr();
    let surface_ptr = wayland_window.surface.as_ptr();

    // SAFETY: `display_ptr` and `surface_ptr` are borrowed from the live GPUI
    // Wayland window for the duration of this call. `from_foreign_display`
    // enters guest mode (never closes the display on drop), and `ObjectId::from_ptr`
    // references the existing `wl_surface` without taking ownership or destroying it.
    let result = unsafe { send_activation(display_ptr, surface_ptr, token) };
    if !result {
        debug!("failed to send xdg_activation_v1.activate for tray token");
    }
    result
}

unsafe fn send_activation(
    display_ptr: *mut c_void,
    surface_ptr: *mut c_void,
    token: &str,
) -> bool {
    let backend = unsafe { Backend::from_foreign_display(display_ptr.cast()) };
    let conn = Connection::from_backend(backend);

    let Ok(surface_id) =
        (unsafe { ObjectId::from_ptr(wl_surface::WlSurface::interface(), surface_ptr.cast()) })
    else {
        return false;
    };
    let Ok(surface) = wl_surface::WlSurface::from_id(&conn, surface_id) else {
        return false;
    };

    let mut event_queue = conn.new_event_queue::<ActivationState>();
    let qh = event_queue.handle();
    let _registry = conn.display().get_registry(&qh, ());

    let mut state = ActivationState { activation: None };
    if event_queue.roundtrip(&mut state).is_err() {
        return false;
    }

    let Some(activation) = state.activation.take() else {
        return false;
    };

    activation.activate(token.to_owned(), &surface);
    activation.destroy();
    let _ = conn.flush();
    true
}
