//! Native ownership transfer of an established remote session into its workspace.
use crate::{
    AppState, ClosedRemoteCtun, ControlPlaneState, RemoteCtunSessionState, RemoteCtunState,
    RemoteForwardState,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};
#[cfg(desktop)]
use std::time::{Duration, Instant};
#[cfg(desktop)]
use tauri::{Emitter, Manager};

pub(crate) const PREFIX: &str = "remote-session-";
pub(crate) const REMOTE_CONTROL_HUB_LABEL: &str = "remote-session-control-hub";

#[derive(Default)]
pub(crate) struct WindowState(Mutex<HashMap<String, Workspace>>);

struct Workspace {
    tabbed: bool,
    tabs: Vec<TabContext>,
    active_tab_id: String,
    handles: HashSet<String>,
}

impl Workspace {
    fn single(context: Context) -> Self {
        let tab_id = context.session.id.clone();
        Self {
            tabbed: context.tabbed,
            tabs: vec![TabContext {
                pending: true,
                tab_id: tab_id.clone(),
                device_id: context.device_id,
                device_name: context.device_name,
                tool: context.tool,
                session: context.session,
            }],
            active_tab_id: tab_id.clone(),
            handles: HashSet::from([tab_id]),
        }
    }

    fn acknowledge(&mut self, id: &str) -> Result<(), String> {
        let tab = self
            .tabs
            .iter_mut()
            .find(|tab| tab.session.id == id)
            .ok_or("Remote workspace session changed")?;
        if tab.pending {
            tab.pending = false;
            self.active_tab_id = tab.tab_id.clone();
        }
        Ok(())
    }

    fn active_tab(&self) -> Option<&TabContext> {
        self.tabs
            .iter()
            .find(|tab| tab.tab_id == self.active_tab_id)
            .or_else(|| self.tabs.first())
    }

    fn to_context(&self) -> Option<Context> {
        let active = self.active_tab()?.clone();
        Some(Context {
            device_id: active.device_id,
            device_name: active.device_name,
            tool: active.tool,
            session: active.session,
            tabbed: self.tabbed,
            active_tab_id: active.tab_id,
            tabs: self.tabs.clone(),
        })
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct TabContext {
    // The webview may subscribe while hidden. Only a painted frame can
    // complete a desktop/view handoff from the main window.
    pub pending: bool,
    pub tab_id: String,
    pub device_id: String,
    pub device_name: String,
    pub tool: String,
    pub session: RemoteCtunSessionState,
}

#[derive(Clone, Serialize)]
pub(crate) struct Context {
    pub device_id: String,
    pub device_name: String,
    pub tool: String,
    pub session: RemoteCtunSessionState,
    pub tabbed: bool,
    pub active_tab_id: String,
    pub tabs: Vec<TabContext>,
}

/// 远程控制与观看模式统一归入多标签页主控窗口，文件管理/镜像屏/摄像头等保持独立窗口。
pub(crate) fn is_tabbed_control_tool(tool: &str) -> bool {
    matches!(tool, "desktop" | "view")
}

// Enforce canonical 12-digit numeric device IDs (allowing leading zeros for
// legacy 6-11 digit numeric IDs zero-padded on the left).
fn valid_device_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}

fn valid_tool(tool: &str) -> bool {
    matches!(
        tool,
        "desktop"
            | "view"
            | "files"
            | "terminal"
            | "camera"
            | "microphone"
            | "mirror"
            | "voice"
            | "usb"
    )
}

fn label(device_id: &str) -> String {
    static GENERATION: AtomicU64 = AtomicU64::new(1);
    format!(
        "{PREFIX}{:x}-{}",
        Sha256::digest(device_id.as_bytes()),
        GENERATION.fetch_add(1, Ordering::Relaxed)
    )
}

/// 根据工具类型与设备展示名生成独立窗口标题，便于在系统任务栏与窗口切换器中区分多会话窗口。
fn window_title(tool: &str, device_name: &str, device_id: &str) -> String {
    let target = if device_name.trim().is_empty() {
        device_id
    } else {
        device_name.trim()
    };
    let tool_label = match tool {
        "desktop" => "Remote control",
        "files" => "Files",
        "view" => "View only",
        "mirror" => "Wireless cast",
        "camera" => "Camera",
        "usb" => "Remote USB",
        _ => "Remote session",
    };
    format!("aixnn · {tool_label} · {target}")
}

/// 为不同独立窗口工具分配更合适的默认尺寸与最小尺寸，文件管理与多标签主控窗口需要更宽敞的初始空间。
fn window_dimensions(tool: &str) -> ((f64, f64), (f64, f64)) {
    match tool {
        "files" => ((1120.0, 740.0), (640.0, 440.0)),
        "desktop" | "view" => ((1160.0, 760.0), (520.0, 360.0)),
        // 无线投屏默认以紧凑竖向等待窗启动，收到手机帧后再按投影设备真实宽高比等比缩放。
        "mirror" => ((420.0, 560.0), (220.0, 220.0)),
        _ => ((1080.0, 720.0), (320.0, 200.0)),
    }
}

/// 根据被控端投屏设备的真实分辨率计算窗口逻辑尺寸，严格保持宽高比并限制在当前显示器安全范围内。
fn compute_proportional_cast_window_size(
    frame_width: u32,
    frame_height: u32,
    max_width: f64,
    max_height: f64,
) -> Result<(f64, f64), String> {
    if frame_width == 0 || frame_height == 0 || frame_width > 8192 || frame_height > 8192 {
        return Err("Invalid cast frame dimensions".into());
    }
    let cap_w = max_width.max(240.0);
    let cap_h = max_height.max(240.0);
    let aspect = frame_width as f64 / frame_height as f64;
    let (mut w, mut h) = if frame_height > frame_width {
        let target_h = cap_h.min(760.0);
        (target_h * aspect, target_h)
    } else {
        let target_w = cap_w.min(960.0);
        let candidate_h = target_w / aspect;
        if candidate_h > cap_h.min(720.0) {
            let capped_h = cap_h.min(720.0);
            (capped_h * aspect, capped_h)
        } else {
            (target_w, candidate_h)
        }
    };
    if w > cap_w {
        w = cap_w;
        h = w / aspect;
    }
    if h > cap_h {
        h = cap_h;
        w = h * aspect;
    }
    let min_side = w.min(h);
    if min_side < 240.0 {
        let boost = 240.0 / min_side;
        if w * boost <= cap_w && h * boost <= cap_h {
            w *= boost;
            h *= boost;
        }
    }
    Ok((w.round().max(220.0), h.round().max(220.0)))
}

fn is_session_live(
    remote: &HashMap<String, crate::RemoteCtunConnection>,
    window_label: &str,
    ctun_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    remote.get(ctun_id).is_some_and(|entry| {
        entry.owner_window == window_label
            && entry.session.is_active()
            && entry.expires_at > now
            && !entry.connection.is_closed()
    })
}

/// 清理非多标签独立窗口中已断开或原生 Webview 窗口句柄已失效的旧条目，
/// 确保关闭无线投屏等独立窗口后再次发起不会因 WindowState 残留而报错阻断。
fn prune_stale_standalone_entries<F>(
    entries: &mut HashMap<String, Workspace>,
    remote: &HashMap<String, crate::RemoteCtunConnection>,
    device_id: &str,
    tool: &str,
    now: chrono::DateTime<chrono::Utc>,
    window_exists: F,
) where
    F: Fn(&str) -> bool,
{
    entries.retain(|win_label, workspace| {
        if workspace.tabbed
            || !workspace
                .tabs
                .iter()
                .any(|tab| tab.device_id == device_id && tab.tool == tool)
        {
            return true;
        }
        window_exists(win_label)
            && workspace
                .tabs
                .iter()
                .any(|tab| is_session_live(remote, win_label, &tab.session.id, now))
    });
}

/// 清理已无原生 Webview 句柄的多标签主控窗口幽灵登记，防止 `WindowState` 残留导致
/// `reserve()` 返回 `create = false` 并死锁在 `Remote workspace was closed`。
fn prune_stale_hub_entry<F>(entries: &mut HashMap<String, Workspace>, window_exists: F)
where
    F: Fn(&str) -> bool,
{
    if entries.contains_key(REMOTE_CONTROL_HUB_LABEL) && !window_exists(REMOTE_CONTROL_HUB_LABEL)
    {
        entries.remove(REMOTE_CONTROL_HUB_LABEL);
    }
}

/// 查找同一设备及工具对应的活跃独立窗口或标签页，确保重复点击时直接置前聚焦并激活对应标签。
fn find_live_window_target(
    entries: &HashMap<String, Workspace>,
    remote: &HashMap<String, crate::RemoteCtunConnection>,
    device_id: &str,
    tool: &str,
) -> Option<(String, String)> {
    let now = chrono::Utc::now();
    entries.iter().find_map(|(win_label, workspace)| {
        workspace.tabs.iter().find_map(|tab| {
            if tab.pending || tab.device_id != device_id || tab.tool != tool {
                return None;
            }
            is_session_live(remote, win_label, &tab.session.id, now)
                .then(|| (win_label.clone(), tab.tab_id.clone()))
        })
    })
}

#[cfg(test)]
fn find_live_window_label(
    entries: &HashMap<String, Workspace>,
    remote: &HashMap<String, crate::RemoteCtunConnection>,
    device_id: &str,
    tool: &str,
) -> Option<String> {
    find_live_window_target(entries, remote, device_id, tool).map(|(label, _)| label)
}

#[derive(Clone, Serialize)]
pub(crate) struct ActiveRemoteSession {
    pub device_id: String,
    pub tool: String,
}

/// 收集当前所有拥有活跃原生会话的远端设备 ID，供主窗口设备列表展示连接状态。
fn collect_active_device_ids(
    entries: &HashMap<String, Workspace>,
    remote: &HashMap<String, crate::RemoteCtunConnection>,
) -> Vec<String> {
    let now = chrono::Utc::now();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (win_label, workspace) in entries {
        for tab in &workspace.tabs {
            if !tab.pending
                && is_session_live(remote, win_label, &tab.session.id, now)
                && seen.insert(tab.device_id.clone())
            {
                out.push(tab.device_id.clone());
            }
        }
    }
    out
}

/// 收集当前所有活跃远端窗口/标签的 `(device_id, tool)` 组合，让设备列表按功能区分 SSH / FTP / 远程控制徽标。
fn collect_active_sessions(
    entries: &HashMap<String, Workspace>,
    remote: &HashMap<String, crate::RemoteCtunConnection>,
) -> Vec<ActiveRemoteSession> {
    let now = chrono::Utc::now();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (win_label, workspace) in entries {
        for tab in &workspace.tabs {
            if !tab.pending
                && is_session_live(remote, win_label, &tab.session.id, now)
                && seen.insert((tab.device_id.clone(), tab.tool.clone()))
            {
                out.push(ActiveRemoteSession {
                    device_id: tab.device_id.clone(),
                    tool: tab.tool.clone(),
                });
            }
        }
    }
    out
}

#[cfg(desktop)]
fn emit_active_devices_to_main(app: &tauri::AppHandle) {
    let (device_ids, sessions) = {
        let state = app.state::<WindowState>();
        let Ok(entries) = state.0.lock() else {
            return;
        };
        let remote = app.state::<RemoteCtunState>();
        let Ok(remote) = remote.0.lock() else {
            return;
        };
        (
            collect_active_device_ids(&entries, &remote),
            collect_active_sessions(&entries, &remote),
        )
    };
    let _ = app.emit_to("main", "aixnn-active-remote-windows-changed", device_ids);
    let _ = app.emit_to("main", "aixnn-active-remote-sessions-changed", sessions);
}

#[cfg(desktop)]
fn emit_tabs_updated(app: &tauri::AppHandle, win_label: &str, context: &Context) {
    let _ = app.emit_to(win_label, "aixnn-remote-tabs-updated", context.clone());
}

/// Reservation and owner assignment happen while both native registries are locked.
fn reserve(
    entries: &mut HashMap<String, Workspace>,
    context: Context,
    owner: &mut String,
    usable: bool,
) -> Result<(String, bool), String> {
    if !usable {
        return Err("The remote connection is no longer active".into());
    }
    let tabbed = is_tabbed_control_tool(&context.tool);
    let new_tab = TabContext {
        pending: true,
        tab_id: context.session.id.clone(),
        device_id: context.device_id.clone(),
        device_name: context.device_name.clone(),
        tool: context.tool.clone(),
        session: context.session.clone(),
    };

    if tabbed {
        if let Some(hub) = entries.get_mut(REMOTE_CONTROL_HUB_LABEL) {
            if let Some(existing) = hub.tabs.iter().find(|tab| {
                tab.device_id == new_tab.device_id && tab.tool == new_tab.tool
            }) {
                if existing.session.id == new_tab.session.id && owner == REMOTE_CONTROL_HUB_LABEL {
                    if !existing.pending {
                        hub.active_tab_id = existing.tab_id.clone();
                    }
                    return Ok((REMOTE_CONTROL_HUB_LABEL.to_owned(), false));
                }
                return Err(
                    "This device already has a remote window for this tool. Close it before opening another"
                        .into(),
                );
            }
            if owner != "main" {
                return Err("This remote connection belongs to another window".into());
            }
            *owner = REMOTE_CONTROL_HUB_LABEL.to_owned();
            // Keep the previous device visible while the new tab decodes.
            if !hub.tabs.iter().any(|tab| !tab.pending) {
                hub.active_tab_id = new_tab.tab_id.clone();
            }
            hub.handles.insert(new_tab.session.id.clone());
            hub.tabs.push(new_tab);
            return Ok((REMOTE_CONTROL_HUB_LABEL.to_owned(), false));
        }
        if owner != "main" {
            return Err("This remote connection belongs to another window".into());
        }
        *owner = REMOTE_CONTROL_HUB_LABEL.to_owned();
        let mut ctx = context;
        ctx.tabbed = true;
        ctx.active_tab_id = new_tab.tab_id.clone();
        ctx.tabs = vec![new_tab];
        entries.insert(REMOTE_CONTROL_HUB_LABEL.to_owned(), Workspace::single(ctx));
        return Ok((REMOTE_CONTROL_HUB_LABEL.to_owned(), true));
    }

    if let Some((label, entry)) = entries.iter().find(|(_, entry)| {
        entry
            .tabs
            .iter()
            .any(|tab| tab.device_id == context.device_id && tab.tool == context.tool)
    }) {
        if entry
            .tabs
            .iter()
            .any(|tab| tab.session.id == context.session.id)
            && owner == label
        {
            return Ok((label.clone(), false));
        }
        return Err(
            "This device already has a remote window for this tool. Close it before opening another"
                .into(),
        );
    }
    if owner != "main" {
        return Err("This remote connection belongs to another window".into());
    }
    let label = label(&context.device_id);
    *owner = label.clone();
    let mut ctx = context;
    ctx.tabbed = false;
    entries.insert(label.clone(), Workspace::single(ctx));
    Ok((label, true))
}

#[cfg(desktop)]
fn rollback(app: &tauri::AppHandle, label: &str) {
    let state = app.state::<WindowState>();
    if let Ok(mut entries) = state.0.lock() {
        if let Some(workspace) = entries.remove(label) {
            if let Ok(mut remote) = app.state::<RemoteCtunState>().0.lock() {
                for handle in workspace.handles {
                    if let Some(entry) = remote.get_mut(&handle) {
                        if entry.owner_window == label {
                            entry.owner_window = "main".into();
                        }
                    }
                }
            }
        }
    }
    if let Some(window) = app.get_webview_window(label) {
        let _ = window.destroy();
    }
    emit_active_devices_to_main(app);
}

/// A second reservation may have joined even a newly created hub.
/// On timeout, release only the failing session back to the main window.
#[cfg(desktop)]
fn rollback_tab(app: &tauri::AppHandle, label: &str, ctun_id: &str) {
    let state = app.state::<WindowState>();
    let (updated, empty) = {
        let Ok(mut entries) = state.0.lock() else {
            return;
        };
        let Ok((Some(_), updated, empty)) = remove_tab(&mut entries, label, ctun_id) else {
            return;
        };
        if let Ok(mut remote) = app.state::<RemoteCtunState>().0.lock() {
            if let Some(entry) = remote.get_mut(ctun_id) {
                if entry.owner_window == label {
                    entry.owner_window = "main".into();
                }
            }
        }
        (updated, empty)
    };
    if let Some(ctx) = updated {
        emit_tabs_updated(app, label, &ctx);
    } else if empty {
        if let Some(window) = app.get_webview_window(label) {
            let _ = window.destroy();
        }
    }
    emit_active_devices_to_main(app);
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_remote_session_window(
    ctun_id: String,
    device_id: String,
    device_name: String,
    tool: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (ctun_id, device_id, device_name, tool, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if window.label() != "main" {
            return Err("Open remote workspaces from the main window".into());
        }
        if !valid_device_id(&device_id)
            || !valid_tool(&tool)
            || crate::lock(&app.state::<AppState>())?.device.id.0 == device_id
        {
            return Err("Choose a valid connected remote device and tool".into());
        }
        let ((label, create), updated_context) = {
            let reserve_result: Result<_, String> = (|| {
                let state = app.state::<WindowState>();
                let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
                let remote = app.state::<RemoteCtunState>();
                let mut remote = remote
                    .0
                    .lock()
                    .map_err(|_| "Remote connection unavailable")?;
                let now = chrono::Utc::now();

                // 若标签页里残留同一设备已断开或已关闭原生窗口的旧条目，允许用新连接重建。
                if is_tabbed_control_tool(&tool) {
                    prune_stale_hub_entry(&mut entries, |win_label| {
                        app.get_webview_window(win_label).is_some()
                    });
                    if let Some(hub) = entries.get_mut(REMOTE_CONTROL_HUB_LABEL) {
                        let stale_ids: Vec<String> = hub
                            .tabs
                            .iter()
                            .filter(|tab| {
                                tab.device_id == device_id
                                    && tab.tool == tool
                                    && tab.session.id != ctun_id
                                    && !is_session_live(
                                        &remote,
                                        REMOTE_CONTROL_HUB_LABEL,
                                        &tab.session.id,
                                        now,
                                    )
                            })
                            .map(|tab| tab.session.id.clone())
                            .collect();
                        if !stale_ids.is_empty() {
                            hub.tabs.retain(|tab| !stale_ids.contains(&tab.session.id));
                            for id in stale_ids {
                                hub.handles.remove(&id);
                            }
                        }
                    }
                } else {
                    // 非多标签独立窗口（如无线投屏/文件管理）打开前同样清理已断开或已销毁窗口句柄的旧条目。
                    prune_stale_standalone_entries(
                        &mut entries,
                        &remote,
                        &device_id,
                        &tool,
                        now,
                        |win_label| app.get_webview_window(win_label).is_some(),
                    );
                }

                let entry = remote
                    .get_mut(&ctun_id)
                    .ok_or("The remote connection is no longer active")?;
                let usable = entry.material.device_id == device_id
                    && entry.capability == "device.connect"
                    && entry.expires_at > now
                    && entry.session.is_active()
                    && !entry.connection.is_closed();
                let context = Context {
                    device_id: device_id.clone(),
                    device_name: device_name.chars().take(120).collect(),
                    tool: tool.clone(),
                    session: RemoteCtunSessionState {
                        id: ctun_id.clone(),
                        state: entry.session.transport,
                        path_attempts: entry.session.path_attempts.clone(),
                    },
                    tabbed: is_tabbed_control_tool(&tool),
                    active_tab_id: ctun_id.clone(),
                    tabs: Vec::new(),
                };
                let reserved = reserve(&mut entries, context, &mut entry.owner_window, usable)?;
                let updated_context = entries.get(&reserved.0).and_then(Workspace::to_context);
                Ok((reserved, updated_context))
            })();
            match reserve_result {
                Ok(pair) => pair,
                Err(err) => {
                    crate::desktop_control::append_desktop_stream_diag(&format!(
                        "open_remote_window stage=reserve create=false tool={tool} err={err}"
                    ));
                    return Err(err);
                }
            }
        };
        if create {
            // 若同名原生窗口仍处于 Win32 异步销毁尾期，先强制销毁并短等其完全注销，防止 duplicate label 建窗失败。
            if let Some(existing) = app.get_webview_window(&label) {
                let _ = existing.destroy();
                let wait_until = Instant::now() + Duration::from_millis(1000);
                while app.get_webview_window(&label).is_some() && Instant::now() < wait_until {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
            let title = updated_context
                .as_ref()
                .map(|entry| window_title(&entry.tool, &entry.device_name, &entry.device_id))
                .unwrap_or_else(|| "aixnn · Remote session".to_owned());
            let ((width, height), (min_width, min_height)) = window_dimensions(&tool);
            let mut builder = tauri::WebviewWindowBuilder::new(
                &app,
                &label,
                tauri::WebviewUrl::App("index.html#remote-session".into()),
            )
            .title(title)
            .inner_size(width, height)
            .min_inner_size(min_width, min_height)
            .center()
            .fullscreen(false)
            .resizable(true)
            // 禁用 Tauri 原生拖拽拦截，使访达/资源管理器拖入的文件能直接送达 Webview 的 HTML5 onDrop 事件。
            .disable_drag_drop_handler()
            .visible(false);

            if is_tabbed_control_tool(&tool) {
                #[cfg(target_os = "macos")]
                {
                    // macOS 使用 Overlay 标题栏让系统交通灯按钮与顶部远程标签栏无缝融合，同时保留原生 Spaces 全屏能力。
                    builder = builder
                        .decorations(true)
                        .title_bar_style(tauri::TitleBarStyle::Overlay)
                        .hidden_title(true);
                }
                #[cfg(not(target_os = "macos"))]
                {
                    // Windows/Linux 关闭原生标题栏，避免与自绘远程控制标签栏产生双层顶栏。
                    builder = builder.decorations(false);
                }
            } else {
                builder = builder.decorations(true);
            }

            if let Err(error) = builder.build() {
                let err = error.to_string();
                crate::desktop_control::append_desktop_stream_diag(&format!(
                    "open_remote_window stage=build create=true tool={tool} err={err}"
                ));
                rollback(&app, &label);
                return Err(err);
            }
        }
        // A running hub needs the pending tab before it can decode that
        // session. A previous tab's acknowledgement must never satisfy it.
        if !create {
            if let Some(ctx) = &updated_context {
                emit_tabs_updated(&app, &label, ctx);
            }
        }
        // A desktop acknowledges actual paint. Allow time for a cold QUIC
        // subscription and a complete fallback RPC, including a retry.
        let started = Instant::now();
        let deadline = started + Duration::from_secs(if is_tabbed_control_tool(&tool) { 45 } else { 15 });
        loop {
            let ready = {
                let state = app.state::<WindowState>();
                let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
                entries.get(&label).and_then(|entry| {
                    entry
                        .tabs
                        .iter()
                        .find(|tab| tab.session.id == ctun_id)
                        .map(|tab| !tab.pending)
                })
            };
            match ready {
                Some(true) => break,
                None => {
                    let err = "Remote workspace was closed".to_owned();
                    crate::desktop_control::append_desktop_stream_diag(&format!(
                        "open_remote_window stage=ack_closed create={create} tool={tool} err={err}"
                    ));
                    // Cancellation may have removed just one tab. Never
                    // destroy a surviving hub (or a new window with this label).
                    return Err(err);
                }
                Some(false) if Instant::now() >= deadline => {
                    let err = if is_tabbed_control_tool(&tool) {
                        "Remote desktop first picture timed out"
                    } else {
                        "Remote window did not finish loading. The connection is kept here for retry"
                    }.to_owned();
                    crate::desktop_control::append_desktop_stream_diag(&format!(
                        "open_remote_window stage=ack_timeout create={create} tool={tool} elapsed_ms={} err={err}", started.elapsed().as_millis()
                    ));
                    rollback_tab(&app, &label, &ctun_id);
                    return Err(err);
                }
                Some(false) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
        let result = app
            .get_webview_window(&label)
            .ok_or_else(|| "Remote workspace was closed".to_owned())
            .and_then(|window| {
                let ctx = remote_session_window_context(window.clone(), app.clone())?;
                if !create {
                    emit_tabs_updated(&app, &label, &ctx);
                }
                window.show().map_err(|e| e.to_string())?;
                let _ = window.unminimize();
                // Windows 前台窗口锁可能导致 SetForegroundWindow 失败；仅尽力置前，绝不能因此回滚销毁已就绪的远程窗口。
                let _ = window.set_focus();
                Ok(())
            });
        if let Err(ref err) = result {
            crate::desktop_control::append_desktop_stream_diag(&format!(
                "open_remote_window stage=show_or_context create={create} tool={tool} err={err}"
            ));
            rollback_tab(&app, &label, &ctun_id);
        } else {
            crate::desktop_control::append_desktop_stream_diag(&format!(
                "open_remote_window stage=shown create={create} tool={tool} elapsed_ms={}",
                started.elapsed().as_millis()
            ));
            emit_active_devices_to_main(&app);
        }
        result
    }
}

/// 在多标签主控窗口中挂载新会话标签；若指定了 `replace_tab_id`，则忽略旧会话的 `is_live` 状态原地替换并移除旧句柄，
/// 防止断线后的旧会话被后台重连 watchdog 复活导致重连标签页残留或顺序错乱。返回需要清理的旧会话 ID 列表。
fn attach_or_replace_hub_tab(
    hub: &mut Workspace,
    new_tab: TabContext,
    replace_tab_id: Option<&str>,
    is_live: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut first_replaced_idx: Option<usize> = None;
    let mut removed_session_ids: Vec<String> = Vec::new();
    let mut retained = Vec::with_capacity(hub.tabs.len());

    for (idx, tab) in hub.tabs.drain(..).enumerate() {
        let is_explicit_replace = replace_tab_id == Some(tab.tab_id.as_str())
            && tab.device_id == new_tab.device_id
            && tab.session.id != new_tab.session.id;
        let is_stale_duplicate = tab.device_id == new_tab.device_id
            && tab.tool == new_tab.tool
            && tab.session.id != new_tab.session.id
            && !is_live(&tab.session.id);
        if is_explicit_replace || is_stale_duplicate {
            if first_replaced_idx.is_none() {
                first_replaced_idx = Some(retained.len());
            }
            hub.handles.remove(&tab.session.id);
            if !removed_session_ids.contains(&tab.session.id) {
                removed_session_ids.push(tab.session.id);
            }
            let _ = idx;
        } else {
            retained.push(tab);
        }
    }
    hub.tabs = retained;

    let new_session_id = new_tab.session.id.clone();
    if !hub.tabs.iter().any(|tab| tab.session.id == new_session_id) {
        if let Some(insert_idx) = first_replaced_idx {
            let safe_idx = insert_idx.min(hub.tabs.len());
            hub.tabs.insert(safe_idx, new_tab);
        } else {
            hub.tabs.push(new_tab);
        }
    }
    hub.handles.insert(new_session_id.clone());
    hub.active_tab_id = new_session_id;
    removed_session_ids
}

/// 从已打开的远程控制多标签窗口顶部 `+` 直接挂载新建立的远程控制会话标签，或原地替换已断开的旧标签。
#[tauri::command]
pub(crate) fn attach_remote_control_tab(
    ctun_id: String,
    device_id: String,
    device_name: String,
    tool: String,
    replace_tab_id: Option<String>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<Context, String> {
    #[cfg(not(desktop))]
    {
        let _ = (
            ctun_id,
            device_id,
            device_name,
            tool,
            replace_tab_id,
            window,
            app,
        );
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if window.label() != REMOTE_CONTROL_HUB_LABEL {
            return Err("Attach tabs only inside the tabbed remote control window".into());
        }
        if !valid_device_id(&device_id)
            || !is_tabbed_control_tool(&tool)
            || crate::lock(&app.state::<AppState>())?.device.id.0 == device_id
        {
            return Err("Choose a valid connected remote device and tool".into());
        }
        let (context, removed_session_ids) = {
            let state = app.state::<WindowState>();
            let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            let remote = app.state::<RemoteCtunState>();
            let remote = remote
                .0
                .lock()
                .map_err(|_| "Remote connection unavailable")?;
            let now = chrono::Utc::now();
            let entry = remote
                .get(&ctun_id)
                .ok_or("The remote connection is no longer active")?;
            if entry.owner_window != REMOTE_CONTROL_HUB_LABEL
                || entry.material.device_id != device_id
                || entry.capability != "device.connect"
                || entry.expires_at <= now
                || !entry.session.is_active()
                || entry.connection.is_closed()
            {
                return Err("The remote connection is no longer active".into());
            }
            let hub = entries
                .get_mut(REMOTE_CONTROL_HUB_LABEL)
                .ok_or("Remote workspace is closed")?;
            let new_tab = TabContext {
                pending: false,
                tab_id: ctun_id.clone(),
                device_id,
                device_name: device_name.chars().take(120).collect(),
                tool,
                session: RemoteCtunSessionState {
                    id: ctun_id,
                    state: entry.session.transport,
                    path_attempts: entry.session.path_attempts.clone(),
                },
            };
            let removed = attach_or_replace_hub_tab(
                hub,
                new_tab,
                replace_tab_id.as_deref(),
                |sid| is_session_live(&remote, REMOTE_CONTROL_HUB_LABEL, sid, now),
            );
            let ctx = hub
                .to_context()
                .ok_or_else(|| "Remote workspace is empty".to_owned())?;
            (ctx, removed)
        };
        // 锁已全部释放：先同步注销并关闭被替换的本地 CTUN 句柄，再异步向控制面撤回，避免阻塞前端重连切换。
        if !removed_session_ids.is_empty() {
            let remote = app.state::<RemoteCtunState>();
            let forwards = app.state::<RemoteForwardState>();
            let mut closed_for_revoke = Vec::new();
            for stale_id in removed_session_ids {
                let material = remote.0.lock().ok().and_then(|entries| {
                    entries.get(&stale_id).and_then(|entry| {
                        (entry.owner_window == REMOTE_CONTROL_HUB_LABEL).then(|| ClosedRemoteCtun {
                            material: entry.material.clone(),
                            temporary_credential: entry.temporary_credential.clone(),
                        })
                    })
                });
                if let Some(material) = material {
                    let _ = crate::close_remote_ctun_cleanup_owned(
                        &stale_id,
                        &remote.0,
                        &forwards.0,
                        Some(REMOTE_CONTROL_HUB_LABEL),
                    );
                    closed_for_revoke.push(material);
                }
            }
            if !closed_for_revoke.is_empty() {
                let app_for_revoke = app.clone();
                tauri::async_runtime::spawn(async move {
                    crate::revoke_closed_remote_sessions(
                        &app_for_revoke.state::<ControlPlaneState>(),
                        &app_for_revoke.state::<RemoteCtunState>(),
                        closed_for_revoke,
                    )
                    .await;
                });
            }
        }
        emit_tabs_updated(&app, REMOTE_CONTROL_HUB_LABEL, &context);
        emit_active_devices_to_main(&app);
        Ok(context)
    }
}

/// 在多标签远程控制窗口内切换当前激活的设备标签页。
#[tauri::command]
pub(crate) fn activate_remote_session_tab(
    tab_id: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<Context, String> {
    #[cfg(not(desktop))]
    {
        let _ = (tab_id, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if !window.label().starts_with(PREFIX) {
            return Err("Activate tabs from remote session windows".into());
        }
        let state = app.state::<WindowState>();
        let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        let workspace = entries
            .get_mut(window.label())
            .ok_or("Remote workspace is closed")?;
        if !workspace
            .tabs
            .iter()
            .any(|tab| !tab.pending && tab.tab_id == tab_id)
        {
            return Err("Remote tab no longer exists".into());
        }
        workspace.active_tab_id = tab_id;
        workspace
            .to_context()
            .ok_or_else(|| "Remote workspace is closed".to_owned())
    }
}

/// 从指定窗口工作区移除单个标签页并返回待清理会话 ID、剩余上下文与工作区是否已空。
fn remove_tab(
    entries: &mut HashMap<String, Workspace>,
    label: &str,
    tab_id: &str,
) -> Result<(Option<String>, Option<Context>, bool), String> {
    let workspace = entries
        .get_mut(label)
        .ok_or("Remote workspace is closed")?;
    let Some(pos) = workspace.tabs.iter().position(|tab| tab.tab_id == tab_id) else {
        return Ok((None, workspace.to_context(), false));
    };
    let removed = workspace.tabs.remove(pos);
    workspace.handles.remove(&removed.session.id);
    if workspace.active_tab_id == removed.tab_id {
        let fallback_idx = pos.min(workspace.tabs.len().saturating_sub(1));
        workspace.active_tab_id = workspace
            .tabs
            .get(fallback_idx)
            .map(|tab| tab.tab_id.clone())
            .unwrap_or_default();
    }
    if workspace.tabs.is_empty() {
        entries.remove(label);
        Ok((Some(removed.session.id), None, true))
    } else {
        Ok((Some(removed.session.id), workspace.to_context(), false))
    }
}

/// 关闭指定标签页并仅清理该标签页对应的远端会话；若全部标签关闭则通知关闭窗口。
#[tauri::command]
pub(crate) async fn close_remote_session_tab(
    tab_id: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<Option<Context>, String> {
    #[cfg(not(desktop))]
    {
        let _ = (tab_id, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if !window.label().starts_with(PREFIX) {
            return Err("Close tabs from remote session windows".into());
        }
        let (closed_ctun, next_context, empty_window) = {
            let state = app.state::<WindowState>();
            let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            remove_tab(&mut entries, window.label(), &tab_id)?
        };
        if let Some(ctun_id) = closed_ctun {
            cleanup(&app, vec![ctun_id]).await;
        }
        emit_active_devices_to_main(&app);
        if let Some(ref context) = next_context {
            emit_tabs_updated(&app, window.label(), context);
        } else if empty_window {
            let _ = window.close();
        }
        Ok(next_context)
    }
}

/// 返回当前在独立/标签窗口中保持连接的设备 ID 列表，供主窗口设备列表展示连接状态。
#[tauri::command]
pub(crate) fn list_active_remote_device_ids(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    #[cfg(not(desktop))]
    {
        let _ = app;
        return Ok(Vec::new());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<WindowState>();
        let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        let remote = app.state::<RemoteCtunState>();
        let remote = remote
            .0
            .lock()
            .map_err(|_| "Remote connection unavailable")?;
        Ok(collect_active_device_ids(&entries, &remote))
    }
}

/// 返回当前在独立/标签窗口中保持连接的 `(device_id, tool)` 会话列表，用于区分远程控制/文件传输等图标徽标。
#[tauri::command]
pub(crate) fn list_active_remote_sessions(
    app: tauri::AppHandle,
) -> Result<Vec<ActiveRemoteSession>, String> {
    #[cfg(not(desktop))]
    {
        let _ = app;
        return Ok(Vec::new());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<WindowState>();
        let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        let remote = app.state::<RemoteCtunState>();
        let remote = remote
            .0
            .lock()
            .map_err(|_| "Remote connection unavailable")?;
        Ok(collect_active_sessions(&entries, &remote))
    }
}

/// Explicit cancellation from the initiating main-window dialog, keyed by its unique handle.
#[tauri::command]
pub(crate) async fn cancel_remote_session_handoff(
    ctun_id: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (ctun_id, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if window.label() != "main" {
            return Err("Cancel handoffs from the main window".into());
        }
        let (destroy_label, updated_hub, closed) = {
            let state = app.state::<WindowState>();
            let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            let label = entries.iter().find_map(|(label, entry)| {
                entry
                    .tabs
                    .iter()
                    .any(|tab| tab.session.id == ctun_id)
                    .then(|| label.clone())
            });
            let remote = app.state::<RemoteCtunState>();
            let snapshot = {
                let remote = remote
                    .0
                    .lock()
                    .map_err(|_| "Remote connection unavailable")?;
                remote.get(&ctun_id).map(|entry| {
                    (
                        entry.owner_window.clone(),
                        ClosedRemoteCtun {
                            material: entry.material.clone(),
                            temporary_credential: entry.temporary_credential.clone(),
                        },
                    )
                })
            };
            let closed = match snapshot {
                Some((owner, material)) => {
                    if owner != "main" && !owner.starts_with(PREFIX) {
                        return Err("Remote connection belongs to another window".into());
                    }
                    let forwards = app.state::<RemoteForwardState>();
                    crate::close_remote_ctun_cleanup_owned(
                        &ctun_id,
                        &remote.0,
                        &forwards.0,
                        Some(&owner),
                    )?;
                    Some(material)
                }
                None => None,
            };
            let mut destroy_label = None;
            let mut updated_hub = None;
            if let Some(label) = label {
                if let Some(workspace) = entries.get_mut(&label) {
                    workspace.tabs.retain(|tab| tab.session.id != ctun_id);
                    workspace.handles.remove(&ctun_id);
                    if workspace.active_tab_id == ctun_id {
                        workspace.active_tab_id = workspace
                            .tabs
                            .last()
                            .map(|tab| tab.tab_id.clone())
                            .unwrap_or_default();
                    }
                    if workspace.tabs.is_empty() {
                        entries.remove(&label);
                        destroy_label = Some(label);
                    } else if let Some(ctx) = workspace.to_context() {
                        updated_hub = Some((label, ctx));
                    }
                }
            }
            (destroy_label, updated_hub, closed)
        };
        if let Some(label) = destroy_label {
            if let Some(window) = app.get_webview_window(&label) {
                let _ = window.destroy();
            }
        } else if let Some((label, ctx)) = updated_hub {
            emit_tabs_updated(&app, &label, &ctx);
        }
        emit_active_devices_to_main(&app);
        if let Some(closed) = closed {
            crate::revoke_closed_remote_sessions(
                &app.state::<ControlPlaneState>(),
                &app.state::<RemoteCtunState>(),
                vec![closed],
            )
            .await;
        }
        Ok(())
    }
}

#[tauri::command]
pub(crate) fn remote_session_window_context(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<Context, String> {
    #[cfg(not(desktop))]
    {
        let _ = (window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<WindowState>();
        let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        let workspace = entries
            .get(window.label())
            .ok_or("Remote workspace is closed")?;
        let remote = app.state::<RemoteCtunState>();
        let remote = remote
            .0
            .lock()
            .map_err(|_| "Remote connection unavailable")?;
        let now = chrono::Utc::now();
        let any_live = workspace
            .tabs
            .iter()
            .any(|tab| is_session_live(&remote, window.label(), &tab.session.id, now));
        if !any_live {
            return Err("The remote connection is no longer active".into());
        }
        workspace
            .to_context()
            .ok_or_else(|| "Remote workspace is closed".to_owned())
    }
}

#[tauri::command]
pub(crate) fn ack_remote_session_window_ready(
    ctun_id: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (ctun_id, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        let state = app.state::<WindowState>();
        let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        let workspace = entries
            .get_mut(window.label())
            .ok_or("Remote workspace is closed")?;
        let remote = app.state::<RemoteCtunState>();
        let remote = remote
            .0
            .lock()
            .map_err(|_| "Remote connection unavailable")?;
        if !is_session_live(&remote, window.label(), &ctun_id, chrono::Utc::now()) {
            return Err("The remote connection is no longer active".into());
        }
        workspace.acknowledge(&ctun_id)
    }
}

#[tauri::command]
pub(crate) fn show_main_from_remote_window(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if !window.label().starts_with(PREFIX) {
            return Err("Remote workspace is closed".into());
        }
        let main = app
            .get_webview_window("main")
            .ok_or("Main window unavailable")?;
        main.show().map_err(|e| e.to_string())?;
        let _ = main.unminimize();
        main.set_focus().map_err(|e| e.to_string())
    }
}

/// 若目标设备与工具的独立窗口或标签页已在运行，直接激活对应标签并置前聚焦，避免重复弹窗阻断。
#[tauri::command]
pub(crate) fn focus_remote_session_window(
    device_id: String,
    tool: String,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    #[cfg(not(desktop))]
    {
        let _ = (device_id, tool, window, app);
        return Ok(false);
    }
    #[cfg(desktop)]
    {
        if window.label() != "main" && !window.label().starts_with(PREFIX) {
            return Err("Focus remote workspaces from aixnn windows".into());
        }
        if !valid_device_id(&device_id) || !valid_tool(&tool) {
            return Err("Choose a valid connected remote device and tool".into());
        }
        let found = {
            let state = app.state::<WindowState>();
            let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            let remote = app.state::<RemoteCtunState>();
            let remote = remote
                .0
                .lock()
                .map_err(|_| "Remote connection unavailable")?;
            let hit = find_live_window_target(&entries, &remote, &device_id, &tool);
            if let Some((ref win_label, ref tab_id)) = hit {
                let updated = entries.get_mut(win_label).and_then(|workspace| {
                    if workspace.tabbed && workspace.active_tab_id != *tab_id {
                        workspace.active_tab_id = tab_id.clone();
                        return workspace.to_context();
                    }
                    None
                });
                Some((win_label.clone(), updated))
            } else {
                None
            }
        };
        let Some((label, updated_context)) = found else {
            return Ok(false);
        };
        if let Some(ctx) = updated_context {
            emit_tabs_updated(&app, &label, &ctx);
        }
        let Some(target) = app.get_webview_window(&label) else {
            // 若 WindowState 登记的窗口已不存在，顺手清理残留幽灵条目并通知主窗口同步，允许随后重新拉起新窗口。
            if let Ok(mut entries) = app.state::<WindowState>().0.lock() {
                entries.remove(&label);
            }
            emit_active_devices_to_main(&app);
            return Ok(false);
        };
        target.show().map_err(|e| e.to_string())?;
        let _ = target.unminimize();
        target.set_focus().map_err(|e| e.to_string())?;
        Ok(true)
    }
}

#[cfg(desktop)]
#[derive(Clone, Serialize)]
struct OpenRemoteToolPayload {
    device_id: String,
    device_name: String,
    tool: String,
}

/// 从已脱离的独立窗口或标签页内请求打开同一设备的另一独立工具窗口（如从远程控制打开独立文件管理）。
#[tauri::command]
pub(crate) fn request_remote_tool_window(
    tool: String,
    device_id: Option<String>,
    device_name: Option<String>,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<&'static str, String> {
    #[cfg(not(desktop))]
    {
        let _ = (tool, device_id, device_name, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        if !window.label().starts_with(PREFIX) {
            return Err(
                "Companion tool windows can only be requested from remote session windows".into(),
            );
        }
        if !valid_tool(&tool) {
            return Err("Choose a valid remote tool".into());
        }
        let context = remote_session_window_context(window, app.clone())?;
        let (target_device_id, target_device_name) = match device_id {
            Some(id) => {
                let tab = context
                    .tabs
                    .iter()
                    .find(|tab| tab.device_id == id)
                    .ok_or("Target device is not active in this window")?;
                (
                    tab.device_id.clone(),
                    device_name.unwrap_or_else(|| tab.device_name.clone()),
                )
            }
            None => (context.device_id, device_name.unwrap_or(context.device_name)),
        };
        let existing = {
            let state = app.state::<WindowState>();
            let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            let remote = app.state::<RemoteCtunState>();
            let remote = remote
                .0
                .lock()
                .map_err(|_| "Remote connection unavailable")?;
            find_live_window_target(&entries, &remote, &target_device_id, &tool)
        };
        if let Some((label, _)) = existing {
            if let Some(target) = app.get_webview_window(&label) {
                target.show().map_err(|e| e.to_string())?;
                let _ = target.unminimize();
                target.set_focus().map_err(|e| e.to_string())?;
                return Ok("focused");
            }
        }
        let main = app
            .get_webview_window("main")
            .ok_or("Main window unavailable")?;
        main.show().map_err(|e| e.to_string())?;
        let _ = main.unminimize();
        main.set_focus().map_err(|e| e.to_string())?;
        app.emit_to(
            "main",
            "aixnn-open-remote-tool",
            OpenRemoteToolPayload {
                device_id: target_device_id,
                device_name: target_device_name,
                tool,
            },
        )
        .map_err(|e| e.to_string())?;
        Ok("requested")
    }
}

/// Returns `(decorations, shadow)` for remote session windows on non-macOS platforms.
///
/// Root cause in Tao 0.37.1 on Windows: when `MARKER_DECORATIONS` remains set while
/// entering borderless fullscreen, `WM_NCCALCSIZE` delegates to `DefWindowProc` and can
/// leave non-client frame/border artifacts; disabling decorations & shadow during
/// fullscreen guarantees edge-to-edge rendering and restores them when exiting.
#[cfg(any(not(target_os = "macos"), test))]
fn fullscreen_chrome(fullscreen: bool) -> (bool, bool) {
    (!fullscreen, !fullscreen)
}

/// Applies borderless fullscreen state cleanly on remote session windows.
#[cfg(desktop)]
fn apply_remote_session_fullscreen(
    window: &tauri::WebviewWindow,
    fullscreen: bool,
) -> Result<(), String> {
    if fullscreen {
        // Unmaximize before entering fullscreen so Windows WM_NCCALCSIZE does not clamp to rcWork.
        if window.is_maximized().unwrap_or(false) {
            let _ = window.unmaximize();
        }
        // Flip fullscreen state first so any resize event observed by RemoteDesktopCanvas sees isFullscreen() == true.
        window.set_fullscreen(true).map_err(|e| e.to_string())?;
    } else {
        window.set_fullscreen(false).map_err(|e| e.to_string())?;
    }
    // Never strip NSWindowStyleMaskTitled on macOS because native Spaces fullscreen requires it.
    #[cfg(not(target_os = "macos"))]
    {
        if window.label() == REMOTE_CONTROL_HUB_LABEL {
            // 多标签窗口自带顶部标签栏且保持无系统边框，退出全屏时只恢复阴影而不重开原生标题栏。
            let _ = window.set_decorations(false);
            let _ = window.set_shadow(!fullscreen);
        } else {
            let (decorations, shadow) = fullscreen_chrome(fullscreen);
            let _ = window.set_decorations(decorations);
            let _ = window.set_shadow(shadow);
        }
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn toggle_remote_session_fullscreen(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    #[cfg(not(desktop))]
    {
        let _ = (window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        // 即使所有标签页都已断开停留在黑屏重连界面，仍允许用户切换/退出全屏，避免被远程会话存活检查锁死在全屏。
        if !window.label().starts_with(PREFIX) {
            return Err("Remote workspace is closed".into());
        }
        {
            let state = app.state::<WindowState>();
            let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            if !entries.contains_key(window.label()) {
                return Err("Remote workspace is closed".into());
            }
        }
        let fullscreen = !window.is_fullscreen().map_err(|e| e.to_string())?;
        apply_remote_session_fullscreen(&window, fullscreen)?;
        Ok(fullscreen)
    }
}

/// 独立无线投屏窗口收到或切换手机画面分辨率时，自动按真实宽高比等比缩放窗口大小。
#[tauri::command]
pub(crate) fn fit_remote_cast_window(
    width: u32,
    height: u32,
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(f64, f64), String> {
    #[cfg(not(desktop))]
    {
        let _ = (width, height, window, app);
        return Err("Multi-window workspaces are desktop-only".into());
    }
    #[cfg(desktop)]
    {
        let ctx = remote_session_window_context(window.clone(), app)?;
        if ctx.tabbed || ctx.tool != "mirror" {
            return Err("Only standalone wireless cast windows resize proportionally".into());
        }
        if window.is_fullscreen().unwrap_or(false) || window.is_maximized().unwrap_or(false) {
            let scale = window.scale_factor().unwrap_or(1.0);
            let current = window
                .inner_size()
                .map(|s| s.to_logical::<f64>(scale))
                .map_err(|e| e.to_string())?;
            return Ok((current.width, current.height));
        }
        let (max_w, max_h) = match window.current_monitor().ok().flatten() {
            Some(monitor) => {
                let scale = monitor.scale_factor();
                let logical = monitor.size().to_logical::<f64>(scale);
                ((logical.width * 0.85).max(320.0), (logical.height * 0.80).max(320.0))
            }
            None => (1632.0, 864.0),
        };
        let (target_w, target_h) = compute_proportional_cast_window_size(width, height, max_w, max_h)?;
        window
            .set_size(tauri::Size::Logical(tauri::LogicalSize::new(target_w, target_h)))
            .map_err(|e| e.to_string())?;
        Ok((target_w, target_h))
    }
}

pub(crate) fn authorize_target(
    app: &tauri::AppHandle,
    caller: &str,
    device_id: &str,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, caller, device_id);
        return Ok(());
    }
    #[cfg(desktop)]
    {
        if caller == "main" {
            return Ok(());
        }
        let state = app.state::<WindowState>();
        let entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
        if let Some(entry) = entries.get(caller) {
            // 多标签远程控制窗口允许用户在顶部 `+` 内直接向新设备发起连接。
            if entry.tabbed && caller == REMOTE_CONTROL_HUB_LABEL {
                if valid_device_id(device_id)
                    && crate::lock(&app.state::<AppState>())?.device.id.0 != device_id
                {
                    return Ok(());
                }
            } else if entry.tabs.iter().any(|tab| tab.device_id == device_id) {
                return Ok(());
            }
        }
        Err("Remote workspace is closed or targets another device".into())
    }
}

pub(crate) async fn track_connection(
    app: &tauri::AppHandle,
    caller: &str,
    ctun_id: &str,
) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
        let _ = (app, caller, ctun_id);
        return Ok(());
    }
    #[cfg(desktop)]
    {
        if caller == "main" {
            return Ok(());
        }
        let remote = app.state::<RemoteCtunState>();
        let device_id = remote
            .0
            .lock()
            .map_err(|_| "Remote connection unavailable")?
            .get(ctun_id)
            .map(|entry| entry.material.device_id.clone())
            .ok_or("Remote connection closed")?;
        let accepted = {
            let state = app.state::<WindowState>();
            let mut entries = state.0.lock().map_err(|_| "Remote workspace unavailable")?;
            track_handle(&mut entries, caller, &device_id, ctun_id)
        };
        if !accepted {
            cleanup(app, vec![ctun_id.to_owned()]).await;
            return Err("Remote workspace is closed or targets another device".into());
        }
        Ok(())
    }
}

fn track_handle(
    entries: &mut HashMap<String, Workspace>,
    caller: &str,
    device_id: &str,
    ctun_id: &str,
) -> bool {
    match entries.get_mut(caller) {
        Some(entry)
            if (entry.tabbed && caller == REMOTE_CONTROL_HUB_LABEL)
                || entry.tabs.iter().any(|tab| tab.device_id == device_id) =>
        {
            entry.handles.insert(ctun_id.to_owned());
            true
        }
        _ => false,
    }
}

#[cfg(desktop)]
async fn cleanup(app: &tauri::AppHandle, handles: Vec<String>) {
    let remote = app.state::<RemoteCtunState>();
    let forwards = app.state::<RemoteForwardState>();
    let mut closed = Vec::new();
    for id in handles {
        let material = remote.0.lock().ok().and_then(|entries| {
            entries.get(&id).map(|entry| ClosedRemoteCtun {
                material: entry.material.clone(),
                temporary_credential: entry.temporary_credential.clone(),
            })
        });
        if let Some(material) = material {
            let _ = crate::close_remote_ctun_cleanup(&id, &remote.0, &forwards.0);
            closed.push(material);
        }
    }
    crate::revoke_closed_remote_sessions(&app.state::<ControlPlaneState>(), &remote, closed).await;
}

pub(crate) fn close(app: &tauri::AppHandle, label: &str) {
    #[cfg(not(desktop))]
    let _ = (app, label);
    #[cfg(desktop)]
    {
        let handles = app
            .state::<WindowState>()
            .0
            .lock()
            .ok()
            .and_then(|mut entries| entries.remove(label))
            .map(|entry| entry.handles.into_iter().collect())
            .unwrap_or_default();
        emit_active_devices_to_main(app);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            cleanup(&app, handles).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(device: &str, id: &str) -> Context {
        Context {
            device_id: device.into(),
            device_name: "PC".into(),
            tool: "desktop".into(),
            session: RemoteCtunSessionState {
                id: id.into(),
                state: "direct_quic",
                path_attempts: Vec::new(),
            },
            tabbed: false,
            active_tab_id: id.into(),
            tabs: Vec::new(),
        }
    }

    #[test]
    fn only_live_main_owned_sessions_can_reserve_a_window() {
        let mut entries = HashMap::new();
        let mut owner = "main".to_owned();
        assert!(reserve(
            &mut entries,
            context("123456789", "expired"),
            &mut owner,
            false
        )
        .is_err());
        assert!(entries.is_empty());
        assert_eq!(owner, "main");
        owner = "another-window".into();
        assert!(reserve(
            &mut entries,
            context("123456789", "foreign"),
            &mut owner,
            true
        )
        .is_err());
        assert!(entries.is_empty());
        owner = "main".into();
        let (label, created) = reserve(
            &mut entries,
            context("123456789", "active"),
            &mut owner,
            true,
        )
        .unwrap();
        assert!(created);
        assert_eq!(label, REMOTE_CONTROL_HUB_LABEL);
        assert_eq!(owner, label);
        assert_eq!(
            reserve(
                &mut entries,
                context("123456789", "active"),
                &mut owner,
                true
            )
            .unwrap(),
            (label.clone(), false)
        );
        let mut second_owner = "main".to_owned();
        assert!(reserve(
            &mut entries,
            context("123456789", "new"),
            &mut second_owner,
            true
        )
        .is_err());
        assert_eq!(second_owner, "main");
        assert!(!entries[&label].handles.contains("new"));
    }

    #[test]
    fn only_the_pending_session_can_activate_its_tab_after_first_paint() {
        let mut entries = HashMap::new();
        let mut owner = "main".to_owned();
        reserve(
            &mut entries,
            context("111111111111", "first"),
            &mut owner,
            true,
        )
        .unwrap();
        entries
            .get_mut(&owner)
            .unwrap()
            .acknowledge("first")
            .unwrap();
        let mut second = "main".to_owned();
        reserve(
            &mut entries,
            context("222222222222", "second"),
            &mut second,
            true,
        )
        .unwrap();
        let hub = entries.get_mut(&owner).unwrap();
        assert_eq!(hub.active_tab_id, "first");
        assert!(hub.acknowledge("stale").is_err());
        hub.acknowledge("first").unwrap();
        assert!(hub.tabs[1].pending);
        hub.acknowledge("second").unwrap();
        assert!(!hub.tabs[1].pending);
        hub.acknowledge("first").unwrap();
        assert_eq!(hub.active_tab_id, "second");
        let mut third = "main".to_owned();
        reserve(
            &mut entries,
            context("333333333333", "third"),
            &mut third,
            true,
        )
        .unwrap();
        let (_, next, empty) = remove_tab(&mut entries, &owner, "third").unwrap();
        assert!(!empty);
        assert_eq!(next.unwrap().active_tab_id, "second");
        assert!(entries
            .get_mut(&owner)
            .unwrap()
            .acknowledge("third")
            .is_err());
    }

    #[test]
    fn multiple_remote_control_devices_share_tabbed_hub_and_allow_new_handles() {
        let mut entries = HashMap::new();
        let mut owner1 = "main".to_owned();
        let (label1, created1) =
            reserve(&mut entries, context("123456789", "s1"), &mut owner1, true).unwrap();
        assert!(created1);
        assert_eq!(label1, REMOTE_CONTROL_HUB_LABEL);
        assert_eq!(owner1, REMOTE_CONTROL_HUB_LABEL);

        let mut owner2 = "main".to_owned();
        let (label2, created2) =
            reserve(&mut entries, context("987654321", "s2"), &mut owner2, true).unwrap();
        assert!(!created2);
        assert_eq!(label2, REMOTE_CONTROL_HUB_LABEL);
        assert_eq!(owner2, REMOTE_CONTROL_HUB_LABEL);

        let hub = &entries[REMOTE_CONTROL_HUB_LABEL];
        assert!(hub.tabbed);
        assert_eq!(hub.tabs.len(), 2);
        assert_eq!(hub.active_tab_id, "s2");
        assert!(hub.handles.contains("s1"));
        assert!(hub.handles.contains("s2"));

        // Hub window can connect to a third device directly from its `+` launcher.
        assert!(track_handle(
            &mut entries,
            REMOTE_CONTROL_HUB_LABEL,
            "111222333",
            "s3"
        ));
        assert!(entries[REMOTE_CONTROL_HUB_LABEL].handles.contains("s3"));
    }

    #[test]
    fn closed_generation_cannot_adopt_a_late_result() {
        let mut entries = HashMap::new();
        let mut owner = "main".into();
        let mut first = context("123456789", "first");
        first.tool = "files".into();
        let (old, _) = reserve(&mut entries, first, &mut owner, true).unwrap();
        entries.remove(&old);
        owner = "main".into();
        let mut second = context("123456789", "second");
        second.tool = "files".into();
        let (new, _) = reserve(&mut entries, second, &mut owner, true).unwrap();
        assert_ne!(old, new);
        assert!(!track_handle(&mut entries, &old, "123456789", "late"));
        assert!(entries[&new].handles.contains("second"));
    }

    #[test]
    fn independent_tools_can_open_separate_windows_for_same_device() {
        let mut entries = HashMap::new();
        let mut desktop_owner = "main".to_owned();
        let (desktop_label, desktop_created) = reserve(
            &mut entries,
            context("123456789", "desktop-session"),
            &mut desktop_owner,
            true,
        )
        .unwrap();
        assert!(desktop_created);
        assert_eq!(desktop_owner, desktop_label);
        assert_eq!(desktop_label, REMOTE_CONTROL_HUB_LABEL);

        let mut files_context = context("123456789", "files-session");
        files_context.tool = "files".into();
        let mut files_owner = "main".to_owned();
        let (files_label, files_created) =
            reserve(&mut entries, files_context.clone(), &mut files_owner, true).unwrap();
        assert!(files_created);
        assert_ne!(desktop_label, files_label);
        assert_eq!(files_owner, files_label);
        assert!(!entries[&files_label].tabbed);
        assert!(!track_handle(&mut entries, &files_label, "999888777", "other-dev"));

        let mut duplicate_files = files_context;
        duplicate_files.session.id = "duplicate-files-session".into();
        let mut duplicate_owner = "main".to_owned();
        assert!(reserve(&mut entries, duplicate_files, &mut duplicate_owner, true).is_err());
        assert_eq!(duplicate_owner, "main");
    }

    #[test]
    fn workspace_identity_and_tools_are_bounded() {
        assert!(valid_device_id("123456789012"));
        assert!(valid_device_id("000878223943"));
        for invalid in [
            "123456789",
            "AX-device_123",
            "123",
            "AX-../secret",
            "https://device",
            "AX-abcde",
        ] {
            assert!(!valid_device_id(invalid));
        }
        assert!(valid_tool("desktop"));
        // 自 v0.2.82 起远程 USB 已纳入独立会话窗口支持，valid_tool("usb") 应返回 true；
        // forward/proxy/extended 仍不属于独立工具窗口。
        assert!(valid_tool("usb"));
        for separate in ["forward", "proxy", "extended"] {
            assert!(!valid_tool(separate));
        }
        assert!(is_tabbed_control_tool("desktop"));
        assert!(is_tabbed_control_tool("view"));
        assert!(!is_tabbed_control_tool("files"));
    }

    #[test]
    fn fullscreen_chrome_removes_window_borders_and_restores_on_exit() {
        assert_eq!(fullscreen_chrome(true), (false, false));
        assert_eq!(fullscreen_chrome(false), (true, true));
    }

    #[test]
    fn window_title_and_dimensions_reflect_tool_role() {
        assert_eq!(
            window_title("desktop", "Office PC", "123456789"),
            "aixnn · Remote control · Office PC"
        );
        assert_eq!(
            window_title("files", "  ", "123456789"),
            "aixnn · Files · 123456789"
        );
        assert_eq!(
            window_title("view", "Lab", "123456789"),
            "aixnn · View only · Lab"
        );
        assert_eq!(
            window_title("mirror", "Studio", "123456789"),
            "aixnn · Wireless cast · Studio"
        );
        let (files_size, files_min) = window_dimensions("files");
        let (desktop_size, _) = window_dimensions("desktop");
        assert!(files_size.0 >= 1120.0);
        assert!(desktop_size.0 >= 1160.0);
        assert!(files_min.0 >= 640.0);
    }

    #[test]
    fn find_live_window_label_matches_only_active_owned_entry() {
        let mut entries = HashMap::new();
        entries.insert(
            "remote-session-1".into(),
            Workspace::single(context("123456789", "s1")),
        );
        let remote = HashMap::new();
        assert_eq!(
            find_live_window_label(&entries, &remote, "123456789", "desktop"),
            None
        );
        assert_eq!(
            find_live_window_label(&entries, &remote, "123456789", "files"),
            None
        );
    }

    #[test]
    fn closing_tabs_preserves_remaining_tabs_until_last_tab_removes_workspace() {
        let mut entries = HashMap::new();
        let mut owner1 = "main".to_owned();
        reserve(&mut entries, context("123456789", "s1"), &mut owner1, true).unwrap();
        let mut owner2 = "main".to_owned();
        reserve(&mut entries, context("987654321", "s2"), &mut owner2, true).unwrap();
        assert_eq!(entries[REMOTE_CONTROL_HUB_LABEL].active_tab_id, "s2");

        // 关闭当前激活的 s2，仅移除 s2 并自动回退激活 s1，工作区保持存在。
        let (closed, next, empty) = remove_tab(&mut entries, REMOTE_CONTROL_HUB_LABEL, "s2").unwrap();
        assert_eq!(closed.as_deref(), Some("s2"));
        assert!(!empty);
        let ctx = next.expect("s1 remains open");
        assert_eq!(ctx.active_tab_id, "s1");
        assert_eq!(ctx.tabs.len(), 1);
        assert!(!entries[REMOTE_CONTROL_HUB_LABEL].handles.contains("s2"));
        assert!(entries[REMOTE_CONTROL_HUB_LABEL].handles.contains("s1"));

        // 关闭最后一个标签 s1 后，工作区被完全清空并标记 empty = true。
        let (closed_last, next_last, empty_last) =
            remove_tab(&mut entries, REMOTE_CONTROL_HUB_LABEL, "s1").unwrap();
        assert_eq!(closed_last.as_deref(), Some("s1"));
        assert!(next_last.is_none());
        assert!(empty_last);
        assert!(!entries.contains_key(REMOTE_CONTROL_HUB_LABEL));
    }

    #[test]
    fn proportional_cast_window_size_matches_mobile_aspect_ratios() {
        let (pw, ph) = compute_proportional_cast_window_size(720, 1280, 1600.0, 900.0).unwrap();
        assert!((pw / ph - 720.0 / 1280.0).abs() < 0.02);
        assert_eq!((pw, ph), (428.0, 760.0));

        let (tw, th) = compute_proportional_cast_window_size(540, 1200, 1600.0, 900.0).unwrap();
        assert!((tw / th - 540.0 / 1200.0).abs() < 0.02);
        assert!(th <= 760.0);

        let (lw, lh) = compute_proportional_cast_window_size(1280, 720, 1600.0, 900.0).unwrap();
        assert!((lw / lh - 1280.0 / 720.0).abs() < 0.02);
        assert_eq!((lw, lh), (960.0, 540.0));

        let (sw, sh) = compute_proportional_cast_window_size(1280, 720, 1088.0, 576.0).unwrap();
        assert!(sw <= 1088.0 && sh <= 576.0);
        assert!((sw / sh - 1280.0 / 720.0).abs() < 0.02);

        assert!(compute_proportional_cast_window_size(0, 720, 1600.0, 900.0).is_err());
    }

    #[test]
    fn active_session_summaries_ignore_non_live_entries() {
        let mut entries = HashMap::new();
        let mut owner = "main".to_owned();
        reserve(&mut entries, context("123456789", "s1"), &mut owner, true).unwrap();
        let mut files_ctx = context("123456789", "s2");
        files_ctx.tool = "files".into();
        let mut owner_files = "main".to_owned();
        reserve(&mut entries, files_ctx, &mut owner_files, true).unwrap();
        let remote = HashMap::new();
        assert!(collect_active_sessions(&entries, &remote).is_empty());
    }

    #[test]
    fn closed_standalone_mirror_window_prunes_and_allows_second_reserve() {
        let mut entries = HashMap::new();
        let mut mirror1 = context("123456789012", "mirror-s1");
        mirror1.tool = "mirror".into();
        let mut owner1 = "main".to_owned();
        let (first_label, created1) = reserve(&mut entries, mirror1, &mut owner1, true).unwrap();
        assert!(created1);
        assert_eq!(entries.len(), 1);

        // 模拟独立无线投屏窗口已关闭或会话已断开：清理后应允许同一设备与工具第二次正常 reserve。
        let remote = HashMap::new();
        let now = chrono::Utc::now();
        prune_stale_standalone_entries(
            &mut entries,
            &remote,
            "123456789012",
            "mirror",
            now,
            |label| label != first_label,
        );
        assert!(!entries.contains_key(&first_label));

        let mut mirror2 = context("123456789012", "mirror-s2");
        mirror2.tool = "mirror".into();
        let mut owner2 = "main".to_owned();
        let (second_label, created2) = reserve(&mut entries, mirror2, &mut owner2, true).unwrap();
        assert!(created2);
        assert_ne!(second_label, first_label);
    }

    #[test]
    fn closed_tabbed_hub_window_prunes_and_allows_recreate() {
        let mut entries = HashMap::new();
        let mut owner1 = "main".to_owned();
        let (first_label, created1) =
            reserve(&mut entries, context("123456789012", "s1"), &mut owner1, true).unwrap();
        assert_eq!(first_label, REMOTE_CONTROL_HUB_LABEL);
        assert!(created1);
        assert!(entries.contains_key(REMOTE_CONTROL_HUB_LABEL));

        // 模拟原生多标签窗口已销毁但 WindowState 残留幽灵条目：清理后二次 reserve 应重新走 create = true 建窗。
        prune_stale_hub_entry(&mut entries, |_| false);
        assert!(!entries.contains_key(REMOTE_CONTROL_HUB_LABEL));

        let mut owner2 = "main".to_owned();
        let (second_label, created2) =
            reserve(&mut entries, context("123456789012", "s2"), &mut owner2, true).unwrap();
        assert_eq!(second_label, REMOTE_CONTROL_HUB_LABEL);
        assert!(created2);
    }

    #[test]
    fn attach_or_replace_hub_tab_replaces_target_in_place_even_if_old_session_looks_live() {
        let mut entries = HashMap::new();
        let mut owner1 = "main".to_owned();
        reserve(&mut entries, context("111111111111", "s1"), &mut owner1, true).unwrap();
        let mut owner2 = "main".to_owned();
        reserve(&mut entries, context("222222222222", "s2"), &mut owner2, true).unwrap();

        let hub = entries.get_mut(REMOTE_CONTROL_HUB_LABEL).unwrap();
        let new_tab = TabContext {
            pending: false,
            tab_id: "s1-new".into(),
            device_id: "111111111111".into(),
            device_name: "PC".into(),
            tool: "desktop".into(),
            session: RemoteCtunSessionState {
                id: "s1-new".into(),
                state: "direct_pinned",
                path_attempts: Vec::new(),
            },
        };
        // 即使旧会话 s1 仍被判定为存活（例如 watchdog 正在恢复），显式 replace_tab_id 也应原地替换并回收旧句柄。
        let removed = attach_or_replace_hub_tab(hub, new_tab, Some("s1"), |_| true);
        assert_eq!(removed, vec!["s1".to_owned()]);
        assert_eq!(hub.tabs.len(), 2);
        assert_eq!(hub.tabs[0].tab_id, "s1-new");
        assert_eq!(hub.tabs[1].tab_id, "s2");
        assert!(!hub.handles.contains("s1"));
        assert!(hub.handles.contains("s1-new"));
        assert!(hub.handles.contains("s2"));
        assert_eq!(hub.active_tab_id, "s1-new");
    }

    #[test]
    fn attach_or_replace_hub_tab_prunes_dead_duplicate_when_no_replace_id() {
        let mut entries = HashMap::new();
        let mut owner1 = "main".to_owned();
        reserve(&mut entries, context("111111111111", "s1-dead"), &mut owner1, true).unwrap();
        let mut owner2 = "main".to_owned();
        reserve(&mut entries, context("222222222222", "s2-live"), &mut owner2, true).unwrap();

        let hub = entries.get_mut(REMOTE_CONTROL_HUB_LABEL).unwrap();
        let new_tab = TabContext {
            pending: false,
            tab_id: "s1-reborn".into(),
            device_id: "111111111111".into(),
            device_name: "PC".into(),
            tool: "desktop".into(),
            session: RemoteCtunSessionState {
                id: "s1-reborn".into(),
                state: "direct_pinned",
                path_attempts: Vec::new(),
            },
        };
        let removed = attach_or_replace_hub_tab(hub, new_tab, None, |sid| sid == "s2-live");
        assert_eq!(removed, vec!["s1-dead".to_owned()]);
        assert_eq!(hub.tabs.len(), 2);
        assert_eq!(hub.tabs[0].tab_id, "s1-reborn");
        assert_eq!(hub.tabs[1].tab_id, "s2-live");
        assert!(!hub.handles.contains("s1-dead"));
        assert!(hub.handles.contains("s1-reborn"));
        assert_eq!(hub.active_tab_id, "s1-reborn");
    }
}
