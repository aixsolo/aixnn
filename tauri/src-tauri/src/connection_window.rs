//! Desktop-owned incoming invitation and session panel; independent of the main webview.
use crate::{direct_offer_agent::DirectOfferStatus, DirectOfferState};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
#[cfg(desktop)]
use tauri::Manager;

pub(crate) const LABEL: &str = "connection-controls";
pub(crate) const FAB_LABEL: &str = "session-settings-fab";

#[derive(Default)]
pub(crate) struct PanelState(Mutex<PanelInner>);

#[derive(Default)]
struct PanelInner {
    collapsed: bool,
    detail_expanded: bool,
    pending: Option<String>,
    layout: Option<Layout>,
    visible: bool,
    fab_expanded: bool,
    fab_auto_hide_disabled: bool,
    fab_layout: Option<Layout>,
    fab_visible: bool,
    activity_revision: u64,
    usb_lock_alert_ids: Vec<String>,
    active_sessions: Vec<String>,
    auto_hide_disabled: bool,
    positions: Positions,
    positions_loaded: bool,
}

#[derive(Serialize)]
pub(crate) struct Presentation {
    pub collapsed: bool,
    pub detail_expanded: bool,
    pub auto_hide: bool,
    pub dock_edge: &'static str,
    pub device_id: Option<String>,
    pub app_version: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Layout {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Position {
    x: f64,
    y: f64,
}
#[derive(Default, Serialize, Deserialize)]
struct Positions {
    fab: Option<Position>,
    panel: Option<Position>,
}
impl Position {
    fn valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && (0.0..=1.0).contains(&self.x)
            && (0.0..=1.0).contains(&self.y)
    }
}
fn dock_edge(position: Option<Position>, default_left: bool) -> &'static str {
    match position {
        Some(point) if point.x <= 0.00001 => "left",
        Some(point) if point.x >= 0.99999 => "right",
        Some(_) => "none",
        None if default_left => "left",
        None => "right",
    }
}
/// 顶部悬浮工具栏的停靠方向判定：默认与贴顶拖拽时返回 `"top"`，贴左右边时返回 `"left"`/`"right"`。
fn fab_dock_edge(position: Option<Position>) -> &'static str {
    match position {
        None => "top",
        Some(point) if point.y <= 0.00001 => "top",
        Some(point) if point.x <= 0.00001 => "left",
        Some(point) if point.x >= 0.99999 => "right",
        Some(_) => "none",
    }
}
/// 计算顶部居中悬浮工具栏（收起态窄胶囊 / 展开态分类下拉卡）的物理像素坐标，兼容多屏负坐标与高分屏。
fn top_center_layout(
    area: (i32, i32, u32, u32),
    scale: f64,
    size: (f64, f64),
    collapsed: bool,
) -> Layout {
    let (x, y, area_width, area_height) = area;
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let margin_x = ((8.0 * scale).round() as u32).min(area_width.saturating_sub(1) / 2);
    let top_margin = if collapsed {
        0
    } else {
        ((4.0 * scale).round() as u32).min(area_height.saturating_sub(1) / 2)
    };
    let width = ((size.0 * scale).round() as u32)
        .min(area_width.saturating_sub(margin_x * 2))
        .max(1);
    let height = ((size.1 * scale).round() as u32)
        .min(area_height.saturating_sub(top_margin))
        .max(1);
    Layout {
        x: (i64::from(x) + i64::from(area_width.saturating_sub(width) / 2))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        y: (i64::from(y) + i64::from(top_margin))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        width,
        height,
    }
}
fn fab_positioned_layout(
    area: (i32, i32, u32, u32),
    scale: f64,
    size: (f64, f64),
    collapsed: bool,
    position: Option<Position>,
) -> Layout {
    let mut next = top_center_layout(area, scale, size, collapsed);
    if let Some(point) = position.filter(|point| point.valid()) {
        next.x = (i64::from(area.0)
            + (f64::from(area.2.saturating_sub(next.width)) * point.x).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        next.y = (i64::from(area.1)
            + (f64::from(area.3.saturating_sub(next.height)) * point.y).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    }
    next
}
fn positioned_layout(
    area: (i32, i32, u32, u32),
    scale: f64,
    size: (f64, f64),
    left: bool,
    collapsed: bool,
    position: Option<Position>,
) -> Layout {
    let mut next = surface_layout(area, scale, size, left, collapsed);
    if let Some(point) = position.filter(|point| point.valid()) {
        next.x = (i64::from(area.0)
            + (f64::from(area.2.saturating_sub(next.width)) * point.x).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        next.y = (i64::from(area.1)
            + (f64::from(area.3.saturating_sub(next.height)) * point.y).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    }
    next
}
fn moved_position(
    area: (i32, i32, u32, u32),
    current: Layout,
    dx: f64,
    dy: f64,
    scale: f64,
    snap: bool,
    snap_top: bool,
) -> Position {
    let width = f64::from(area.2.saturating_sub(current.width));
    let height = f64::from(area.3.saturating_sub(current.height));
    let mut x = (f64::from(current.x) - f64::from(area.0) + dx * scale).clamp(0.0, width);
    let mut y = (f64::from(current.y) - f64::from(area.1) + dy * scale).clamp(0.0, height);
    if snap {
        if x <= 20.0 * scale {
            x = 0.0;
        } else if width - x <= 20.0 * scale {
            x = width;
        }
        if snap_top && y <= 20.0 * scale {
            y = 0.0;
        }
    }
    Position {
        x: x / width.max(1.0),
        y: y / height.max(1.0),
    }
}
#[cfg(desktop)]
fn load_positions(app: &tauri::AppHandle, inner: &mut PanelInner) {
    if inner.positions_loaded {
        return;
    }
    inner.positions_loaded = true;
    if let Ok(directory) = app.path().app_config_dir() {
        if let Ok(bytes) = std::fs::read(directory.join("floating-positions.json")) {
            if let Ok(mut positions) = serde_json::from_slice::<Positions>(&bytes) {
                positions.fab = positions.fab.filter(|point| point.valid());
                positions.panel = positions.panel.filter(|point| point.valid());
                inner.positions = positions;
            }
        }
    }
}

/// Only the calling floating window moves. Persist normalized positions on release.
pub(crate) fn move_surface(
    app: &tauri::AppHandle,
    window: &tauri::WebviewWindow,
    dx: f64,
    dy: f64,
    finished: bool,
    snap: bool,
) -> Result<&'static str, String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, window, dx, dy, finished, snap);
        return Err("Floating windows are desktop-only".into());
    }
    #[cfg(desktop)]
    {
    let fab = match window.label() {
        FAB_LABEL => true,
        LABEL => false,
        _ => return Err("Only floating windows can move themselves".into()),
    };
    if !dx.is_finite() || !dy.is_finite() || dx.abs() > 100_000.0 || dy.abs() > 100_000.0 {
        return Err("Invalid movement".into());
    }
    let state = app.state::<PanelState>();
    let mut inner = state
        .0
        .lock()
        .map_err(|_| "Floating position unavailable")?;
    load_positions(app, &mut inner);
    let monitor = window
        .current_monitor()
        .map_err(|e| e.to_string())?
        .or(app.primary_monitor().map_err(|e| e.to_string())?)
        .ok_or("No display available")?;
    let work = monitor.work_area();
    let area = (
        work.position.x,
        work.position.y,
        work.size.width,
        work.size.height,
    );
    let current =
        if fab { inner.fab_layout } else { inner.layout }.ok_or("Floating window is not ready")?;
    let position = moved_position(area, current, dx, dy, monitor.scale_factor(), snap, fab);
    let next = Layout {
        x: (i64::from(area.0)
            + (f64::from(area.2.saturating_sub(current.width)) * position.x).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        y: (i64::from(area.1)
            + (f64::from(area.3.saturating_sub(current.height)) * position.y).round() as i64)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        ..current
    };
    apply_layout(window, next)?;
    if fab {
        inner.positions.fab = Some(position);
        inner.fab_layout = Some(next);
    } else {
        inner.positions.panel = Some(position);
        inner.layout = Some(next);
    }
    if finished {
        let directory = app.path().app_config_dir().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        std::fs::write(
            directory.join("floating-positions.json"),
            serde_json::to_vec(&inner.positions).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(if fab {
        fab_dock_edge(Some(position))
    } else {
        dock_edge(Some(position), false)
    })
    }
}

/// Keep all coordinate arithmetic physical, including negative monitor origins.
fn layout(area: (i32, i32, u32, u32), scale: f64, size: (f64, f64)) -> Layout {
    let (x, y, area_width, area_height) = area;
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let margin = (12.0 * scale).round() as u32;
    let margin_x = margin.min(area_width.saturating_sub(1) / 2);
    let margin_y = margin.min(area_height.saturating_sub(1) / 2);
    let width = ((size.0 * scale).round() as u32)
        .min(area_width.saturating_sub(margin_x * 2))
        .max(1);
    let height = ((size.1 * scale).round() as u32)
        .min(area_height.saturating_sub(margin_y * 2))
        .max(1);
    Layout {
        x: (i64::from(x) + i64::from(area_width) - i64::from(margin_x) - i64::from(width))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        y: (i64::from(y) + i64::from(area_height) - i64::from(margin_y) - i64::from(height))
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
        width,
        height,
    }
}

/// 剥离 Windows 原生标题栏与边框样式位，强制悬浮窗作为无边框置顶 ToolWindow/Popup 呈现，
/// 防止 Tao 初始创建的 `WS_CAPTION | WS_SYSMENU` 在无激活显示或局部重绘时画出顶部菜单栏与“— □ ×”按钮。
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn frameless_popup_styles(style: u32, ex_style: u32) -> (u32, u32) {
    const WS_BORDER_MASK: u32 = 0x0080_0000;
    const WS_DLGFRAME_MASK: u32 = 0x0040_0000;
    const WS_CAPTION_MASK: u32 = 0x00C0_0000;
    const WS_THICKFRAME_MASK: u32 = 0x0004_0000;
    const WS_MINIMIZEBOX_MASK: u32 = 0x0002_0000;
    const WS_MAXIMIZEBOX_MASK: u32 = 0x0001_0000;
    const WS_SYSMENU_MASK: u32 = 0x0008_0000;
    const WS_POPUP_MASK: u32 = 0x8000_0000;
    const WS_CLIPSIBLINGS_MASK: u32 = 0x0400_0000;
    const WS_CLIPCHILDREN_MASK: u32 = 0x0200_0000;

    const WS_EX_DLGMODALFRAME_MASK: u32 = 0x0000_0001;
    const WS_EX_WINDOWEDGE_MASK: u32 = 0x0000_0100;
    const WS_EX_CLIENTEDGE_MASK: u32 = 0x0000_0200;
    const WS_EX_STATICEDGE_MASK: u32 = 0x0002_0000;
    const WS_EX_APPWINDOW_MASK: u32 = 0x0004_0000;
    const WS_EX_TOOLWINDOW_MASK: u32 = 0x0000_0080;
    const WS_EX_TOPMOST_MASK: u32 = 0x0000_0008;

    let strip_style = WS_CAPTION_MASK
        | WS_THICKFRAME_MASK
        | WS_MINIMIZEBOX_MASK
        | WS_MAXIMIZEBOX_MASK
        | WS_SYSMENU_MASK
        | WS_BORDER_MASK
        | WS_DLGFRAME_MASK;
    let next_style =
        (style & !strip_style) | WS_POPUP_MASK | WS_CLIPSIBLINGS_MASK | WS_CLIPCHILDREN_MASK;

    let strip_ex_style = WS_EX_DLGMODALFRAME_MASK
        | WS_EX_CLIENTEDGE_MASK
        | WS_EX_STATICEDGE_MASK
        | WS_EX_WINDOWEDGE_MASK
        | WS_EX_APPWINDOW_MASK;
    let next_ex_style =
        (ex_style & !strip_ex_style) | WS_EX_TOOLWINDOW_MASK | WS_EX_TOPMOST_MASK;

    (next_style, next_ex_style)
}

#[cfg(target_os = "windows")]
fn enforce_frameless_popup(window: &tauri::WebviewWindow) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_EXSTYLE, GWL_STYLE, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER,
    };
    let handle = window.hwnd().map_err(|error| error.to_string())?.0 as isize;
    // SAFETY: Tauri owns this live HWND. Clearing WS_CAPTION/WS_SYSMENU and forcing
    // WS_POPUP + WS_EX_TOOLWINDOW + SWP_FRAMECHANGED ensures Windows never draws a
    // native titlebar or control box above the webview client area.
    unsafe {
        let style = GetWindowLongW(handle, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(handle, GWL_EXSTYLE) as u32;
        let (next_style, next_ex_style) = frameless_popup_styles(style, ex_style);
        if next_style != style {
            SetWindowLongW(handle, GWL_STYLE, next_style as i32);
        }
        if next_ex_style != ex_style {
            SetWindowLongW(handle, GWL_EXSTYLE, next_ex_style as i32);
        }
        SetWindowPos(
            handle,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE
                | SWP_NOSIZE
                | SWP_NOZORDER
                | SWP_NOOWNERZORDER
                | SWP_NOACTIVATE
                | SWP_FRAMECHANGED,
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn show_without_activation(window: &tauri::WebviewWindow) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_SHOWNOACTIVATE};
    enforce_frameless_popup(window)?;
    let handle = window.hwnd().map_err(|error| error.to_string())?.0 as isize;
    // SAFETY: Tauri owns this live HWND. Unlike show(), this command does not
    // activate the window and leaves it available for an explicit user click.
    unsafe { ShowWindow(handle, SW_SHOWNOACTIVATE) };
    Ok(())
}

#[cfg(target_os = "windows")]
fn hide(window: &tauri::WebviewWindow) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
    let handle = window.hwnd().map_err(|error| error.to_string())?.0 as isize;
    // SAFETY: Tauri owns this HWND. Pair raw hide with raw show, since Tao's
    // cached VISIBLE flag deliberately remains false for this auxiliary window.
    unsafe { ShowWindow(handle, SW_HIDE) };
    Ok(())
}

#[cfg(target_os = "macos")]
fn hide(window: &tauri::WebviewWindow) -> Result<(), String> {
    use std::ffi::{c_char, c_void};

    #[link(name = "objc")]
    extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        #[link_name = "objc_msgSend"]
        fn order_out(receiver: *mut c_void, selector: *mut c_void, sender: *mut c_void);
    }

    let _ = window.hide();
    let native_owner = window.clone();
    let (done, completed) = std::sync::mpsc::sync_channel(1);
    window
        .run_on_main_thread(move || {
            // SAFETY: ns_window is a live NSWindow owned by the cached Tauri
            // window. Pair orderOut: on the main thread with orderFront:.
            let result = native_owner
                .ns_window()
                .map_err(|error| error.to_string())
                .map(|native_window| unsafe {
                    let selector = sel_registerName(c"orderOut:".as_ptr());
                    order_out(native_window, selector, std::ptr::null_mut());
                });
            let _ = done.send(result);
        })
        .map_err(|error| error.to_string())?;
    completed
        .recv()
        .map_err(|_| "Connection panel hide interrupted".to_string())?
}

#[cfg(all(desktop, not(any(target_os = "macos", target_os = "windows"))))]
fn hide(window: &tauri::WebviewWindow) -> Result<(), String> {
    window.hide().map_err(|error| error.to_string())
}

#[cfg(target_os = "windows")]
fn apply_layout(window: &tauri::WebviewWindow, layout: Layout) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOOWNERZORDER, SWP_NOZORDER,
    };
    let handle = window.hwnd().map_err(|error| error.to_string())?.0 as isize;
    // SAFETY: this undecorated HWND belongs to the live Tauri window. Native
    // geometry with SWP_FRAMECHANGED avoids Tao reapplying its cached invisible flag
    // and keeps WebView2 aligned with the frameless client rect on resize.
    let applied = unsafe {
        SetWindowPos(
            handle,
            0,
            layout.x,
            layout.y,
            layout.width as i32,
            layout.height as i32,
            SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_NOZORDER | SWP_FRAMECHANGED,
        )
    };
    if applied == 0 {
        Err("Connection panel positioning failed".into())
    } else {
        Ok(())
    }
}

#[cfg(all(desktop, not(target_os = "windows")))]
fn apply_layout(window: &tauri::WebviewWindow, layout: Layout) -> Result<(), String> {
    window
        .set_size(tauri::PhysicalSize::new(layout.width, layout.height))
        .map_err(|error| error.to_string())?;
    window
        .set_position(tauri::PhysicalPosition::new(layout.x, layout.y))
        .map_err(|error| error.to_string())
}

#[cfg(target_os = "macos")]
fn show_without_activation(window: &tauri::WebviewWindow) -> Result<(), String> {
    use std::ffi::{c_char, c_void};

    #[link(name = "objc")]
    extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        #[link_name = "objc_msgSend"]
        fn order_front(receiver: *mut c_void, selector: *mut c_void, sender: *mut c_void);
    }

    let native_owner = window.clone();
    let (done, completed) = std::sync::mpsc::sync_channel(1);
    window
        .run_on_main_thread(move || {
            // SAFETY: ns_window is a live NSWindow owned by the cached Tauri
            // window. AppKit is accessed on its main thread. orderFront: takes
            // one nullable sender and does not make the window key or activate
            // the app, unlike Tauri's macOS show().
            let result = native_owner
                .ns_window()
                .map_err(|error| error.to_string())
                .map(|native_window| unsafe {
                    let selector = sel_registerName(c"orderFront:".as_ptr());
                    order_front(native_window, selector, std::ptr::null_mut());
                });
            let _ = done.send(result);
        })
        .map_err(|error| error.to_string())?;
    completed
        .recv()
        .map_err(|_| "Connection panel presentation interrupted".to_string())?
}

#[cfg(all(desktop, not(any(target_os = "macos", target_os = "windows"))))]
fn show_without_activation(window: &tauri::WebviewWindow) -> Result<(), String> {
    window.show().map_err(|error| error.to_string())
}

pub(crate) fn presentation(app: &tauri::AppHandle) -> Result<Presentation, String> {
    #[cfg(not(desktop))]
    {
        let _ = app;
        return Ok(Presentation {
            collapsed: false,
            detail_expanded: false,
            auto_hide: true,
            dock_edge: "right",
            device_id: None,
            app_version: env!("CARGO_PKG_VERSION"),
        });
    }
    #[cfg(desktop)]
    {
        let state = app.state::<PanelState>();
        let inner = state.0.lock().map_err(|_| "Connection panel unavailable")?;
        let device_id = crate::local_device_id(app);
        Ok(Presentation {
            collapsed: inner.collapsed,
            detail_expanded: inner.detail_expanded,
            auto_hide: !inner.auto_hide_disabled,
            dock_edge: dock_edge(inner.positions.panel, false),
            device_id,
            app_version: env!("CARGO_PKG_VERSION"),
        })
    }
}

pub(crate) fn configure_dock(app: &tauri::AppHandle, auto_hide: bool) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, auto_hide);
        return Ok(());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<PanelState>();
        let mut inner = state.0.lock().map_err(|_| "Connection panel unavailable")?;
        inner.auto_hide_disabled = !auto_hide;
        Ok(())
    }
}

#[derive(Serialize)]
pub(crate) struct FabPresentation {
    pub visible: bool,
    pub expanded: bool,
    pub auto_hide: bool,
    pub dock_edge: &'static str,
}
pub(crate) fn fab_presentation(app: &tauri::AppHandle) -> Result<FabPresentation, String> {
    #[cfg(not(desktop))]
    {
        let _ = app;
        return Ok(FabPresentation {
            visible: false,
            expanded: false,
            auto_hide: true,
            dock_edge: "top",
        });
    }
    #[cfg(desktop)]
    {
        let state = app.state::<PanelState>();
        let inner = state.0.lock().map_err(|_| "Settings FAB unavailable")?;
        Ok(FabPresentation {
            visible: inner.visible && inner.fab_visible,
            expanded: inner.fab_expanded,
            auto_hide: !inner.fab_auto_hide_disabled,
            dock_edge: fab_dock_edge(inner.positions.fab),
        })
    }
}
pub(crate) fn configure_fab(
    app: &tauri::AppHandle,
    expanded: Option<bool>,
    auto_hide: Option<bool>,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, expanded, auto_hide);
        return Ok(());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<PanelState>();
        let mut inner = state.0.lock().map_err(|_| "Settings FAB unavailable")?;
        if let Some(expanded) = expanded {
            inner.fab_expanded = expanded;
        }
        if let Some(auto_hide) = auto_hide {
            inner.fab_auto_hide_disabled = !auto_hide;
        }
        let show = inner.visible && !inner.active_sessions.is_empty();
        synchronize_fab(app, &mut inner, show)
    }
}
pub(crate) fn close_fab(app: &tauri::AppHandle) {
    #[cfg(not(desktop))]
    let _ = app;
    #[cfg(desktop)]
    {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let _ = configure_fab(&app, Some(false), None);
        });
    }
}

fn surface_layout(
    area: (i32, i32, u32, u32),
    scale: f64,
    size: (f64, f64),
    left: bool,
    collapsed: bool,
) -> Layout {
    let mut next = layout(area, scale, size);
    if collapsed {
        next.x = if left {
            area.0
        } else {
            (i64::from(area.0) + i64::from(area.2) - i64::from(next.width))
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
        };
    } else if left {
        next.x =
            (2 * i64::from(area.0) + i64::from(area.2) - i64::from(next.x) - i64::from(next.width))
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    }
    next
}

fn incoming_sessions(status: &DirectOfferStatus) -> (Option<&String>, Vec<String>) {
    let pending = status.pending_direct_session.as_ref();
    let mut active_sessions: Vec<String> = status
        .active_connections
        .iter()
        .filter(|connection| connection.capability == "device.connect")
        .map(|connection| connection.session_id.clone())
        .collect();
    if active_sessions.is_empty() && status.capability.as_deref() == Some("device.connect") {
        if let Some(session_id) = status.active_direct_session.as_ref() {
            active_sessions.push(session_id.clone());
        }
    }
    active_sessions.sort();
    (pending, active_sessions)
}

#[cfg(desktop)]
fn synchronize_fab(
    app: &tauri::AppHandle,
    inner: &mut PanelInner,
    show: bool,
) -> Result<(), String> {
    if !show {
        if let Some(window) = app.get_webview_window(FAB_LABEL) {
            hide(&window)?;
        }
        inner.fab_visible = false;
        inner.fab_expanded = false;
        inner.fab_layout = None;
        return Ok(());
    }
    let size = if inner.fab_expanded {
        (368.0, 420.0)
    } else {
        (152.0, 28.0)
    };
    let window = match app.get_webview_window(FAB_LABEL) {
        Some(window) => window,
        None => {
            let created = tauri::WebviewWindowBuilder::new(
                app,
                FAB_LABEL,
                tauri::WebviewUrl::App("index.html#session-settings-fab".into()),
            )
            .title("aixnn session settings")
            .inner_size(size.0, size.1)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .resizable(false)
            .minimizable(false)
            .maximizable(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .focused(false)
            .visible(false)
            .build()
            .map_err(|e| e.to_string())?;
            #[cfg(target_os = "windows")]
            enforce_frameless_popup(&created)?;
            created
        }
    };
    let monitor = window
        .current_monitor()
        .map_err(|e| e.to_string())?
        .or(app.primary_monitor().map_err(|e| e.to_string())?);
    if let Some(monitor) = monitor {
        let area = monitor.work_area();
        let next = fab_positioned_layout(
            (
                area.position.x,
                area.position.y,
                area.size.width,
                area.size.height,
            ),
            monitor.scale_factor(),
            size,
            !inner.fab_expanded,
            inner.positions.fab,
        );
        if inner.fab_layout != Some(next) {
            apply_layout(&window, next)?;
            inner.fab_layout = Some(next);
        }
    }
    if !inner.fab_visible || !window.is_visible().map_err(|e| e.to_string())? {
        show_without_activation(&window)?;
    }
    inner.fab_visible = true;
    Ok(())
}

#[cfg(test)]
fn surface_visibility(status: &DirectOfferStatus) -> (bool, bool) {
    let (pending, active_sessions) = incoming_sessions(status);
    // 顶部悬浮工具栏仅保留在远程主控端窗口展示；被控端仅保留右侧贴边连接控制卡。
    let _ = active_sessions;
    (pending.is_some() || !active_sessions.is_empty(), false)
}

/// 计算被控端右下角控制浮窗在收起状态下的逻辑尺寸：
/// - 常规态仅保留纯贴边半球按钮，避免遮挡桌面工作区；
/// - 当存在 USB 锁盘确认提醒时优先扩展至可完整展示原因与确认按钮的尺寸；
/// - 当仅存在敏感操作黄色小提示时向上方紧凑延展，5 秒后自动回缩为纯半球。
fn collapsed_panel_size(has_active_alert: bool, has_usb_lock: bool) -> (f64, f64) {
    if has_usb_lock {
        (324.0, 218.0)
    } else if has_active_alert {
        (272.0, 146.0)
    } else {
        (34.0, 60.0)
    }
}

/// 计算已连接状态下面板的逻辑尺寸：
/// - 默认紧凑态 (`detail_expanded = false`) 对标 ToDesk 右下角详情卡片，无需滚动条即可一屏完整展示
///   连接方、模式徽标、设备代码、版本号、一键断开与快捷开关；
/// - 展开态 (`detail_expanded = true`) 向上延展，完整呈现权限网格、会话详情与传输/敏感操作记录。
fn active_panel_size(detail_expanded: bool, has_active_alert: bool, has_usb_lock: bool) -> (f64, f64) {
    match (detail_expanded, has_active_alert, has_usb_lock) {
        (false, _, true) => (404.0, 386.0),
        (true, _, true) => (404.0, 588.0),
        (false, false, false) => (404.0, 214.0),
        (false, true, false) => (404.0, 326.0),
        (true, false, false) => (404.0, 492.0),
        (true, true, false) => (404.0, 560.0),
    }
}

/// 独立 USB 锁盘提示尺寸（无 `device.connect` 会话时单独弹出，例如纯 `usb.control` 映射请求被锁盘）。
fn standalone_usb_lock_panel_size() -> (f64, f64) {
    (340.0, 232.0)
}

/// Called off the event-loop thread; building on the event loop can deadlock on Windows.
pub(crate) fn synchronize(
    app: &tauri::AppHandle,
    _status: &DirectOfferStatus,
    collapsed: Option<bool>,
    detail_expanded: Option<bool>,
) -> Result<bool, String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, _status, collapsed, detail_expanded);
        return Ok(false);
    }
    #[cfg(desktop)]
    {
    let state = app.state::<PanelState>();
    let mut inner = state.0.lock().map_err(|_| "Connection panel unavailable")?;
    load_positions(app, &mut inner);
    // Serialize first, then read authoritative state. A watcher snapshot queued
    // behind an accept/reject action must not restore an already handled invite.
    let status = app
        .state::<DirectOfferState>()
        .0
        .status()
        .map_err(|error| error.to_string())?;
    let (pending, active_sessions) = incoming_sessions(&status);
    let activity = crate::connection_activity::snapshot();
    let has_usb_lock = !activity.usb_lock_alerts.is_empty();
    let usb_lock_ids: Vec<String> = activity
        .usb_lock_alerts
        .iter()
        .map(|item| item.id.clone())
        .collect();
    let has_new_usb_lock = usb_lock_ids
        .iter()
        .any(|id| !inner.usb_lock_alert_ids.contains(id));
    if pending.is_none() && active_sessions.is_empty() && !has_usb_lock {
        let label_hide = if let Some(window) = app.get_webview_window(LABEL) {
            hide(&window)
        } else {
            Ok(())
        };
        inner.visible = false;
        inner.collapsed = false;
        inner.detail_expanded = false;
        inner.pending = None;
        inner.layout = None;
        inner.usb_lock_alert_ids.clear();
        inner.active_sessions.clear();
        let fab_hide = synchronize_fab(app, &mut inner, false);
        label_hide?;
        fab_hide?;
        return Ok(false);
    }
    if pending.is_some() && pending != inner.pending.as_ref() {
        inner.collapsed = false;
        inner.detail_expanded = false;
    } else if has_new_usb_lock {
        // 新的 USB 锁盘需要被控端用户显式确认，自动展开浮窗确保不会被折叠把手遮蔽。
        inner.collapsed = false;
    } else if pending.is_none()
        && !active_sessions.is_empty()
        && (!inner.visible || inner.pending.is_some())
    {
        // 新建连进入活跃态时默认打开紧凑详情卡片，直接展示连接人、设备代码、版本与一键断开。
        inner.collapsed = false;
        inner.detail_expanded = false;
    }
    inner.active_sessions = active_sessions;
    inner.pending = pending.cloned();
    inner.activity_revision = activity.revision;
    inner.usb_lock_alert_ids = usb_lock_ids;
    if let Some(collapsed) = collapsed {
        inner.collapsed = collapsed;
        if collapsed {
            inner.detail_expanded = false;
        }
    }
    if let Some(detail_expanded) = detail_expanded {
        inner.detail_expanded = detail_expanded;
        if detail_expanded {
            inner.collapsed = false;
        }
    }
    let has_active_alert = !activity.active_alerts.is_empty();
    let size = if inner.collapsed {
        collapsed_panel_size(has_active_alert, has_usb_lock)
    } else if pending.is_some() {
        (404.0, if has_usb_lock { 560.0 } else { 456.0 })
    } else if inner.active_sessions.is_empty() && has_usb_lock {
        standalone_usb_lock_panel_size()
    } else {
        active_panel_size(inner.detail_expanded, has_active_alert, has_usb_lock)
    };
    let window = match app.get_webview_window(LABEL) {
        Some(window) => window,
        None => {
            let created = tauri::WebviewWindowBuilder::new(
                app,
                LABEL,
                tauri::WebviewUrl::App("index.html#connection-controls".into()),
            )
            .title("aixnn connection controls")
            .inner_size(size.0, size.1)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .resizable(false)
            .minimizable(false)
            .maximizable(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .focused(false)
            .visible(false)
            .build()
            .map_err(|error| error.to_string())?;
            #[cfg(target_os = "windows")]
            enforce_frameless_popup(&created)?;
            created
        }
    };
    let monitor = window
        .current_monitor()
        .map_err(|error| error.to_string())?
        .or(app.primary_monitor().map_err(|error| error.to_string())?);
    if let Some(monitor) = monitor {
        let area = monitor.work_area();
        let next = positioned_layout(
            (
                area.position.x,
                area.position.y,
                area.size.width,
                area.size.height,
            ),
            monitor.scale_factor(),
            size,
            false,
            inner.collapsed,
            inner.positions.panel,
        );
        if inner.layout != Some(next) {
            apply_layout(&window, next)?;
            inner.layout = Some(next);
        }
    }
    if !inner.visible || !window.is_visible().map_err(|error| error.to_string())? {
        // Never focus or unminimize the main window for an incoming request.
        show_without_activation(&window)?;
    }
    inner.visible = true;
    // 顶部悬浮工具栏仅在控制端（主控窗口）展示；被控端仅显示右侧贴边半球按钮与连接控制卡，避免冗余浮窗。
    let show_fab = false;
    synchronize_fab(app, &mut inner, show_fab)?;
    Ok(true)
    }
}

pub(crate) fn sync_now(app: &tauri::AppHandle) {
    #[cfg(not(desktop))]
    let _ = app;
    #[cfg(desktop)]
    {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            if let Ok(status) = app.state::<DirectOfferState>().0.status() {
                let _ = synchronize(&app, &status, None, None);
            }
        });
    }
}

pub(crate) fn start(app: tauri::AppHandle) {
    #[cfg(not(desktop))]
    let _ = app;
    #[cfg(desktop)]
    tauri::async_runtime::spawn(async move {
        let mut timer = tokio::time::interval(std::time::Duration::from_millis(300));
        loop {
            timer.tick().await;
            let handle = app.clone();
            if tauri::async_runtime::spawn_blocking(move || {
                if let Ok(status) = handle.state::<DirectOfferState>().0.status() {
                    let _ = synchronize(&handle, &status, None, None);
                }
            })
            .await
            .is_err()
            {
                break;
            }
        }
    });
}

pub(crate) fn close(app: &tauri::AppHandle) {
    #[cfg(not(desktop))]
    let _ = app;
    #[cfg(desktop)]
    {
        let app = app.clone();
        // CloseRequested runs on the event loop; do not wait there for a panel lock
        // held by an IPC task waiting for native window creation or geometry reads.
        tauri::async_runtime::spawn_blocking(move || {
            if let Ok(status) = app.state::<DirectOfferState>().0.status() {
                let _ = synchronize(&app, &status, Some(true), Some(false));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_movement_and_edge_snap_use_physical_work_area() {
        let area = (-1920, 40, 1920, 1040);
        let start = surface_layout(area, 2.0, (64.0, 64.0), true, true);
        let position = moved_position(area, start, 300.0, -200.0, 2.0, false, false);
        let moved = positioned_layout(area, 2.0, (64.0, 64.0), true, true, Some(position));
        assert_eq!(moved.x, start.x + 600);
        assert_eq!(moved.y, start.y - 400);
        assert_eq!(dock_edge(Some(position), true), "none");
        let right = moved_position(area, moved, 5000.0, -5000.0, 2.0, true, false);
        assert_eq!(right.x, 1.0);
        assert_eq!(right.y, 0.0);
        assert_eq!(dock_edge(Some(right), true), "right");
        // Keyboard nudges must be able to leave an edge without snapping back.
        let nudge = moved_position(area, start, 8.0, 0.0, 2.0, false, false);
        assert!(nudge.x > 0.0);
    }

    #[test]
    fn saved_positions_survive_resize_expand_and_remain_independent() {
        let positions = Positions {
            fab: Some(Position { x: 0.3, y: 0.4 }),
            panel: Some(Position { x: 0.9, y: 0.6 }),
        };
        let restored: Positions =
            serde_json::from_slice(&serde_json::to_vec(&positions).unwrap()).unwrap();
        assert_eq!(restored.fab.unwrap().x, 0.3);
        assert_eq!(restored.panel.unwrap().x, 0.9);
        let area = (0, 0, 320, 400);
        let expanded = positioned_layout(area, 1.0, (360.0, 520.0), true, false, restored.fab);
        assert!(expanded.x >= 0 && expanded.x + expanded.width as i32 <= 320);
        assert!(expanded.y >= 0 && expanded.y + expanded.height as i32 <= 400);
        assert!(!Position {
            x: f64::NAN,
            y: 0.5
        }
        .valid());
        assert!(!Position { x: 1.1, y: 0.5 }.valid());
    }

    #[test]
    fn independent_surfaces_anchor_to_opposite_edges() {
        let area = (-2560, -200, 2560, 1400);
        let fab = surface_layout(area, 2.0, (64.0, 64.0), true, true);
        let tab = surface_layout(area, 2.0, (64.0, 112.0), false, true);
        assert_eq!(fab.x, -2560);
        assert_eq!(tab.x + tab.width as i32, 0);
        let expanded_fab = surface_layout(area, 2.0, (360.0, 520.0), true, false);
        assert_eq!(expanded_fab.x, -2536);
        assert!(expanded_fab.x + expanded_fab.width as i32 <= tab.x);
        let small = surface_layout((0, 0, 200, 300), 1.0, (360.0, 520.0), true, false);
        assert!(small.x >= 0 && small.x + small.width as i32 <= 200);
    }

    #[test]
    fn panel_anchors_inside_work_area_with_negative_origin_and_high_dpi() {
        assert_eq!(
            layout((-2560, -200, 2560, 1400), 2.0, (380.0, 520.0)),
            Layout {
                x: -784,
                y: 136,
                width: 760,
                height: 1040,
            }
        );
    }

    #[test]
    fn panel_fits_small_work_area_and_fab_uses_logical_size() {
        assert_eq!(
            layout((0, 40, 320, 400), 1.0, (400.0, 440.0)),
            Layout {
                x: 12,
                y: 52,
                width: 296,
                height: 376,
            }
        );
        assert_eq!(
            layout((0, 0, 1920, 1040), 1.5, (64.0, 64.0)),
            Layout {
                x: 1806,
                y: 926,
                width: 96,
                height: 96,
            }
        );
    }

    #[test]
    fn surfaces_remain_hidden_until_device_is_connected() {
        use crate::direct_offer_agent::ActiveConnectionStatus;
        use chrono::Utc;

        let base = DirectOfferStatus {
            active_connections: vec![],
            connection_permissions: None,
            pending_requester: None,
            active_requester: None,
            running: true,
            ready: true,
            active_direct_session: None,
            pending_direct_session: None,
            pending_capability: None,
            pending_requested_tool: None,
            pending_one_time_invitation: false,
            pending_remember_device_id: None,
            pending_remember_device_name: None,
            pending_expires_at: None,
            capability: None,
            expires_at: None,
            transport: "direct",
            desktop_consent: false,
            clipboard_consent: false,
            unattended_access_enabled: false,
        };
        let (pending, active) = incoming_sessions(&base);
        assert!(pending.is_none() && active.is_empty());
        assert_eq!(surface_visibility(&base), (false, false));

        let unrelated = DirectOfferStatus {
            active_connections: vec![ActiveConnectionStatus {
                session_id: "usb-1".into(),
                requester: Some("USB".into()),
                capability: "usb.control".into(),
                requested_tool: None,
                expires_at: Utc::now(),
                connection_permissions: None,
            }],
            ..base.clone()
        };
        let (pending, active) = incoming_sessions(&unrelated);
        assert!(pending.is_none() && active.is_empty());
        assert_eq!(surface_visibility(&unrelated), (false, false));

        let invited = DirectOfferStatus {
            pending_direct_session: Some("invite-1".into()),
            ..base.clone()
        };
        let (pending, active) = incoming_sessions(&invited);
        assert_eq!(pending.map(String::as_str), Some("invite-1"));
        assert!(active.is_empty());
        assert_eq!(surface_visibility(&invited), (true, false));

        let connected = DirectOfferStatus {
            active_connections: vec![ActiveConnectionStatus {
                session_id: "conn-1".into(),
                requester: Some("alice@example.com".into()),
                capability: "device.connect".into(),
                requested_tool: None,
                expires_at: Utc::now(),
                connection_permissions: None,
            }],
            ..base
        };
        let (pending, active) = incoming_sessions(&connected);
        assert!(pending.is_none());
        assert_eq!(active, vec!["conn-1".to_string()]);
        assert_eq!(surface_visibility(&connected), (true, false));
    }

    #[test]
    fn collapsed_panel_expands_upward_for_sensitive_alert_and_stays_in_work_area() {
        let area = (0, 0, 1920, 1080);
        let idle = surface_layout(area, 1.0, collapsed_panel_size(false, false), false, true);
        let alert = surface_layout(area, 1.0, collapsed_panel_size(true, false), false, true);
        let usb_lock = surface_layout(area, 1.0, collapsed_panel_size(false, true), false, true);
        // 两种尺寸下右边缘与底部位置一致，敏感提醒从右下角向上生长而非遮挡底栏之外的区域。
        assert_eq!(idle.x + idle.width as i32, 1920);
        assert_eq!(alert.x + alert.width as i32, 1920);
        assert_eq!(usb_lock.x + usb_lock.width as i32, 1920);
        assert_eq!(idle.y + idle.height as i32, alert.y + alert.height as i32);
        assert_eq!(idle.y + idle.height as i32, usb_lock.y + usb_lock.height as i32);
        assert!(alert.y < idle.y);
        assert!(usb_lock.y < alert.y);

        // 小屏工作区下依然能安全裁剪在可见范围内部。
        let small = positioned_layout(
            (0, 0, 300, 220),
            1.0,
            collapsed_panel_size(true, false),
            false,
            true,
            None,
        );
        assert!(small.x >= 0 && small.x + small.width as i32 <= 300);
        assert!(small.y >= 0 && small.y + small.height as i32 <= 220);
    }

    #[test]
    fn frameless_popup_strips_windows_titlebar_and_active_sizes_scale_cleanly() {
        // 模拟 Tao 默认带出的 WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX
        let initial_style = 0x00C0_0000 | 0x0008_0000 | 0x0004_0000 | 0x0002_0000 | 0x0001_0000;
        let initial_ex_style = 0x0000_0100 | 0x0004_0000;
        let (style, ex_style) = frameless_popup_styles(initial_style, initial_ex_style);
        assert_eq!(style & 0x00CF_0000, 0, "must strip caption, thickframe, sysmenu, min/max boxes");
        assert_ne!(style & 0x8000_0000, 0, "must apply WS_POPUP");
        assert_eq!(ex_style & 0x0004_0301, 0, "must strip appwindow/windowedge/clientedge/dlgmodalframe");
        assert_ne!(ex_style & 0x0000_0088, 0, "must set WS_EX_TOOLWINDOW | WS_EX_TOPMOST");

        assert_eq!(active_panel_size(false, false, false), (404.0, 214.0));
        assert_eq!(active_panel_size(false, true, false), (404.0, 326.0));
        assert_eq!(active_panel_size(true, false, false), (404.0, 492.0));
        assert_eq!(active_panel_size(true, true, false), (404.0, 560.0));
        assert_eq!(active_panel_size(false, false, true), (404.0, 386.0));
        assert_eq!(active_panel_size(true, false, true), (404.0, 588.0));
        assert_eq!(standalone_usb_lock_panel_size(), (340.0, 232.0));
    }

    #[test]
    fn top_center_fab_anchors_at_top_edge_with_negative_origin_and_high_dpi() {
        let area = (-2560, 40, 2560, 1360);
        let pill = top_center_layout(area, 2.0, (152.0, 28.0), true);
        assert_eq!(pill.width, 304);
        assert_eq!(pill.height, 56);
        assert_eq!(pill.y, 40);
        assert_eq!(pill.x, -2560 + (2560 - 304) / 2);

        let expanded = fab_positioned_layout(area, 2.0, (368.0, 420.0), false, None);
        assert_eq!(expanded.width, 736);
        assert_eq!(expanded.height, 840);
        assert_eq!(expanded.y, 48);
        assert_eq!(fab_dock_edge(None), "top");
        assert_eq!(fab_dock_edge(Some(Position { x: 0.4, y: 0.0 })), "top");
        assert_eq!(fab_dock_edge(Some(Position { x: 0.0, y: 0.5 })), "left");
        assert_eq!(fab_dock_edge(Some(Position { x: 1.0, y: 0.5 })), "right");
        assert_eq!(fab_dock_edge(Some(Position { x: 0.5, y: 0.5 })), "none");
    }
}
