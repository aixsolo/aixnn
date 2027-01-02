//! Best-effort local UI preferences, separate from installation/security state.
mod layout;

use layout::{Bounds, WorkArea};
use serde::{Deserialize, Serialize};
#[cfg(desktop)]
use std::{
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};
#[cfg(desktop)]
use tauri::{Manager, WindowEvent};

#[derive(Clone, Copy, Deserialize, Serialize)]
struct SavedBounds {
    x: i32,
    y: i32,
    width: f64,
    height: f64,
    scale: f64,
}

impl From<SavedBounds> for Bounds {
    fn from(saved: SavedBounds) -> Self {
        Self {
            x: saved.x,
            y: saved.y,
            width: saved.width,
            height: saved.height,
            scale: saved.scale,
        }
    }
}

impl From<Bounds> for SavedBounds {
    fn from(bounds: Bounds) -> Self {
        Self {
            x: bounds.x,
            y: bounds.y,
            width: bounds.width,
            height: bounds.height,
            scale: bounds.scale,
        }
    }
}

#[cfg(desktop)]
struct Store {
    path: PathBuf,
    bounds: Option<Bounds>,
}

#[cfg(desktop)]
impl Store {
    fn write(&self) {
        let Some(bounds) = self.bounds else { return };
        let Some(parent) = self.path.parent() else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(&SavedBounds::from(bounds)) else {
            return;
        };
        // A damaged preference file only resets the UI layout. Never prevent startup
        // or resizing because this directory is read-only or unavailable.
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        let temporary = self.path.with_extension("json.tmp");
        if std::fs::write(&temporary, bytes).is_ok() {
            let _ = std::fs::rename(&temporary, &self.path);
        }
    }
}

#[cfg(desktop)]
pub(crate) struct WindowGeometry(Arc<Mutex<Store>>);

pub(crate) fn flush(app: &tauri::AppHandle) {
    #[cfg(desktop)]
    if let Some(state) = app.try_state::<WindowGeometry>() {
        if let Ok(store) = state.0.lock() {
            store.write();
        }
    }
    #[cfg(not(desktop))]
    let _ = app;
}

#[cfg(desktop)]
fn capture(window: &tauri::WebviewWindow) -> Option<Bounds> {
    // Maximized/fullscreen/minimized rectangles must not replace the last user
    // chosen normal rectangle (Windows can move minimized windows off-screen).
    if window.is_minimized().ok()? || window.is_maximized().ok()? || window.is_fullscreen().ok()? {
        return None;
    }
    let position = window.outer_position().ok()?;
    let size = window.inner_size().ok()?;
    let scale = window.scale_factor().ok()?;
    let bounds = Bounds {
        x: position.x,
        y: position.y,
        width: size.width as f64 / scale,
        height: size.height as f64 / scale,
        scale,
    };
    bounds.valid().then_some(bounds)
}

#[cfg(not(desktop))]
pub(crate) fn restore(_app: &mut tauri::App) {}

#[cfg(desktop)]
pub(crate) fn restore(app: &mut tauri::App) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let path = app
        .path()
        .app_config_dir()
        .ok()
        .map(|path| path.join("window-geometry.json"));
    let saved = path
        .as_ref()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice::<SavedBounds>(&bytes).ok())
        .map(Bounds::from)
        .filter(|bounds| bounds.valid());
    let monitors = window.available_monitors().unwrap_or_default();
    let primary_position = window
        .primary_monitor()
        .ok()
        .flatten()
        .map(|monitor| *monitor.position());
    let primary = monitors
        .iter()
        .position(|monitor| Some(*monitor.position()) == primary_position)
        .unwrap_or(0);
    let areas: Vec<_> = monitors
        .iter()
        .map(|monitor| {
            let area = monitor.work_area();
            WorkArea {
                x: area.position.x,
                y: area.position.y,
                width: area.size.width,
                height: area.size.height,
                scale: monitor.scale_factor(),
            }
        })
        .collect();
    let restored = layout::resolve(saved, &areas, primary).map(|(bounds, index)| {
        let (minimum_width, minimum_height) = areas[index].minimum();
        // Move first so native logical-to-physical sizing uses the destination
        // monitor's DPI. Windows may retain the old physical size during a DPI
        // transition when "Show window contents while dragging" is disabled.
        let _ = window.set_position(tauri::PhysicalPosition::new(bounds.x, bounds.y));
        let _ = window.set_min_size(Some(tauri::LogicalSize::new(minimum_width, minimum_height)));
        let _ = window.set_size(tauri::LogicalSize::new(bounds.width, bounds.height));
        // Resizing can cause the window manager to adjust the origin.
        let _ = window.set_position(tauri::PhysicalPosition::new(bounds.x, bounds.y));
        bounds
    });
    let Some(path) = path else { return };
    let store = Arc::new(Mutex::new(Store {
        path,
        bounds: restored.or(saved),
    }));
    app.manage(WindowGeometry(store.clone()));
    let (sender, receiver) = mpsc::sync_channel::<()>(1);
    let writer = store.clone();
    // Coalesce continuous dragging/resizing without filesystem writes on the UI
    // event path. Closing/hiding or exiting also synchronously flushes the latest.
    let _ = std::thread::Builder::new()
        .name("window-preferences".into())
        .spawn(move || {
            while receiver.recv().is_ok() {
                while receiver.recv_timeout(Duration::from_millis(250)).is_ok() {}
                if let Ok(store) = writer.lock() {
                    store.write();
                }
            }
        });
    let observed = window.clone();
    window.on_window_event(move |event| {
        if matches!(
            event,
            WindowEvent::Moved(_)
                | WindowEvent::Resized(_)
                | WindowEvent::ScaleFactorChanged { .. }
        ) {
            if let Some(bounds) = capture(&observed) {
                if let Ok(mut store) = store.lock() {
                    store.bounds = Some(bounds);
                }
                let _ = sender.try_send(());
            }
        } else if matches!(
            event,
            WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed
        ) {
            if let Ok(mut store) = store.lock() {
                if let Some(bounds) = capture(&observed) {
                    store.bounds = Some(bounds);
                }
                store.write();
            }
        }
    });
}
