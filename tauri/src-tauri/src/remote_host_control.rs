//! 远程/本地主机系统控制与真实分辨率切换模块（Cross-platform host OS controls & CTUN RPC）。
//!
//! 职责边界：
//! 1. 定义 `AXHC1\n` 强类型控制协议，供主控端通过 `CtunStreamKind::Control` 安全下发系统操作、真实分辨率切换、
//!    被控端物理外放静音、物理键鼠屏蔽（Windows `BlockInput`）与防录屏隐私屏开关；
//! 2. 实现跨平台（macOS / Windows / Linux）真实系统 API 调用，拒绝静默假开关，能力受限时明确报错；
//! 3. 按 `GrantBinding` 维护会话级状态账本，会话断开或权限撤销时自动恢复原外放静音、解除物理键鼠屏蔽并关闭隐私屏。

use crate::ctun::GrantBinding;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, OnceLock},
};

/// Typed CTUN control-plane prefix distinguishing host control RPCs from legacy probes.
pub const HOST_CONTROL_PREFIX: &[u8] = b"AXHC1\n";
const MAX_WIRE_BYTES: usize = 32 * 1024;
const PRIVACY_SCREEN_LEGACY_LABEL: &str = "privacy-screen";
const PRIVACY_SCREEN_LABEL_PREFIX: &str = "privacy-screen-";
const MAX_VIRTUAL_DISPLAYS: u8 = 2;
const VIRTUAL_DISPLAY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(3);
const PERIPHERAL_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_PERIPHERALS_PER_CATEGORY: usize = 8;
const MAX_PERIPHERAL_NAME_CHARS: usize = 128;

#[cfg(desktop)]
static APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();

/// 记录当前已创建的全部多屏隐私遮罩窗口标签，确保关闭或异常回滚时无残留。
#[cfg(desktop)]
static ACTIVE_PRIVACY_LABELS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

#[cfg(desktop)]
fn active_privacy_labels() -> &'static Mutex<Vec<String>> {
    ACTIVE_PRIVACY_LABELS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 在桌面端应用启动时注册全局 `AppHandle`，供按需创建/销毁防录屏隐私遮罩窗口。
#[cfg(desktop)]
pub(crate) fn set_app_handle(app: tauri::AppHandle) {
    let _ = APP_HANDLE.set(app);
}

pub fn is_host_control_payload(data: &[u8]) -> bool {
    data.starts_with(HOST_CONTROL_PREFIX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModeOption {
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub refresh_hz: Option<u32>,
    #[serde(default)]
    pub current: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayModesPayload {
    pub display_index: u32,
    pub current: Option<DisplayModeOption>,
    pub modes: Vec<DisplayModeOption>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostControlCapabilities {
    pub display_mode_switch: bool,
    pub host_audio_mute: bool,
    pub host_input_block: bool,
    pub privacy_screen: bool,
    pub system_actions: bool,
    /// 是否支持物理显示器息屏（Windows SC_MONITORPOWER / macOS pmset / Linux X11 xset dpms）。
    #[serde(default)]
    pub display_power_off: bool,
    /// 是否检测到可用的真实虚拟显示器驱动（macOS BetterDisplay / Windows IDD / Linux XRandR VIRTUAL）。
    #[serde(default)]
    pub virtual_display: bool,
    #[serde(default)]
    pub virtual_display_max_count: u8,
    #[serde(default)]
    pub virtual_display_backend: String,
    #[serde(default)]
    pub virtual_display_detail: String,
    /// 是否支持会话结束自动锁屏。
    #[serde(default)]
    pub auto_lock_on_disconnect: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDisplaySlot {
    pub slot: u8,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub display_index: Option<u32>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub owned: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPeripheralDetails {
    #[serde(default)]
    pub speakers: Vec<String>,
    #[serde(default)]
    pub microphones: Vec<String>,
    #[serde(default)]
    pub cameras: Vec<String>,
    #[serde(default)]
    pub drawing_tablets: Vec<String>,
    #[serde(default)]
    pub gamepads: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostControlState {
    pub host_speaker_muted: Option<bool>,
    pub host_input_blocked: bool,
    pub privacy_screen_active: bool,
    #[serde(default)]
    pub monitor_off: bool,
    #[serde(default)]
    pub auto_lock_on_disconnect: bool,
    #[serde(default)]
    pub virtual_display_active: bool,
    #[serde(default)]
    pub virtual_display_count: u8,
    #[serde(default)]
    pub virtual_displays: Vec<VirtualDisplaySlot>,
    /// 综合隐私等级：`"poor"` / `"fair"` / `"good"` / `"high"`。
    #[serde(default)]
    pub privacy_level: String,
    pub capabilities: HostControlCapabilities,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSystemAction {
    LockScreen,
    TaskManager,
    CtrlAltDel,
    SignOut,
    Sleep,
    Restart,
    Shutdown,
    OpenDisplaySettings,
    OpenSoundSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostControlRequest {
    GetState,
    ListDisplayModes {
        display_index: u32,
    },
    SetDisplayResolution {
        display_index: u32,
        width: u32,
        height: u32,
        refresh_hz: Option<u32>,
    },
    SetHostSpeakerMute {
        muted: bool,
    },
    SetHostInputBlocked {
        blocked: bool,
    },
    SetPrivacyScreen {
        enabled: bool,
    },
    SetMonitorOff {
        off: bool,
    },
    SetVirtualDisplays {
        enabled: bool,
        count: u8,
    },
    SetAutoLockOnDisconnect {
        enabled: bool,
    },
    EnhancePrivacy,
    GetPeripherals,
    SystemAction {
        action: HostSystemAction,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostControlResponse {
    pub ok: bool,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub state: Option<HostControlState>,
    #[serde(default)]
    pub display_modes: Option<DisplayModesPayload>,
    #[serde(default)]
    pub applied_mode: Option<DisplayModeOption>,
    #[serde(default)]
    pub peripherals: Option<HostPeripheralDetails>,
}

pub fn encode_request(request: &HostControlRequest) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(HOST_CONTROL_PREFIX);
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("Host control request exceeds maximum size".into());
    }
    Ok(out)
}

pub fn decode_request(data: &[u8]) -> Result<HostControlRequest, String> {
    if !is_host_control_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed host control request frame".into());
    }
    serde_json::from_slice(&data[HOST_CONTROL_PREFIX.len()..])
        .map_err(|e| format!("Invalid host control request: {e}"))
}

pub fn encode_response(response: &HostControlResponse) -> Result<Vec<u8>, String> {
    let mut out = Vec::from(HOST_CONTROL_PREFIX);
    let body = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    out.extend_from_slice(&body);
    if out.len() > MAX_WIRE_BYTES {
        return Err("Host control response exceeds maximum size".into());
    }
    Ok(out)
}

pub fn decode_response(data: &[u8]) -> Result<HostControlResponse, String> {
    if !is_host_control_payload(data) || data.len() > MAX_WIRE_BYTES {
        return Err("Malformed host control response frame".into());
    }
    serde_json::from_slice(&data[HOST_CONTROL_PREFIX.len()..])
        .map_err(|e| format!("Invalid host control response: {e}"))
}

/// Preserve distinct refresh rates at the same resolution.
pub(crate) fn normalize_display_modes(
    display_index: u32,
    raw: Vec<DisplayModeOption>,
    current_hint: Option<DisplayModeOption>,
) -> DisplayModesPayload {
    let mut deduped: BTreeMap<(u32, u32, Option<u32>), DisplayModeOption> = BTreeMap::new();
    for item in raw {
        if item.width < 640 || item.height < 480 || item.width > 16_384 || item.height > 16_384 {
            continue;
        }
        let key = (item.width, item.height, item.refresh_hz);
        deduped.entry(key).and_modify(|m| m.current |= item.current).or_insert(item);
    }
    let mut modes: Vec<DisplayModeOption> = deduped.into_values().collect();
    if let Some(hint) = current_hint {
        for mode in &mut modes { mode.current = false; }
        if let Some(found) = modes
            .iter_mut()
            .find(|item| item.width == hint.width && item.height == hint.height
                && (hint.refresh_hz.is_none() || item.refresh_hz == hint.refresh_hz))
        {
            found.current = true;
            if found.refresh_hz.is_none() {
                found.refresh_hz = hint.refresh_hz;
            }
        } else if hint.width >= 640 && hint.height >= 480 {
            let mut inserted = hint;
            inserted.current = true;
            modes.push(inserted);
        }
    }
    modes.sort_by(|a, b| {
        let area_a = u64::from(a.width) * u64::from(a.height);
        let area_b = u64::from(b.width) * u64::from(b.height);
        area_b
            .cmp(&area_a)
            .then_with(|| b.width.cmp(&a.width))
            .then_with(|| b.refresh_hz.unwrap_or(0).cmp(&a.refresh_hz.unwrap_or(0)))
    });
    let current = modes
        .iter()
        .find(|item| item.current)
        .copied()
        .or(current_hint);
    DisplayModesPayload {
        display_index,
        current,
        modes,
    }
}

/// 计算综合隐私安全等级：仅统计当前平台实际支持的核心防护项（视觉防窥、音频静音、断开自动锁屏），
/// 避免把平台硬件/系统不支持的选项永久计为“较差”。
pub(crate) fn compute_privacy_level(state: &HostControlState) -> &'static str {
    let visual_applicable =
        state.capabilities.privacy_screen || state.capabilities.display_power_off;
    let audio_applicable = state.capabilities.host_audio_mute;
    let lock_applicable = state.capabilities.auto_lock_on_disconnect;

    let mut applicable = 0_u8;
    let mut active = 0_u8;
    if visual_applicable {
        applicable += 1;
        if state.privacy_screen_active || state.monitor_off {
            active += 1;
        }
    }
    if audio_applicable {
        applicable += 1;
        if state.host_speaker_muted == Some(true) {
            active += 1;
        }
    }
    if lock_applicable {
        applicable += 1;
        if state.auto_lock_on_disconnect {
            active += 1;
        }
    }
    if applicable == 0 || active == 0 {
        "poor"
    } else if active >= applicable {
        "high"
    } else if active == 1 {
        "fair"
    } else {
        "good"
    }
}

#[derive(Clone, Debug, Default)]
struct VirtualDisplayProbe {
    available: bool,
    max_count: u8,
    backend: String,
    detail: String,
    slots: Vec<VirtualDisplaySlot>,
}

struct CachedValue<T> {
    fetched_at: std::time::Instant,
    value: T,
}

static VIRTUAL_DISPLAY_CACHE: OnceLock<Mutex<Option<CachedValue<VirtualDisplayProbe>>>> =
    OnceLock::new();
static PERIPHERAL_CACHE: OnceLock<Mutex<Option<CachedValue<HostPeripheralDetails>>>> =
    OnceLock::new();

fn virtual_display_cache() -> &'static Mutex<Option<CachedValue<VirtualDisplayProbe>>> {
    VIRTUAL_DISPLAY_CACHE.get_or_init(|| Mutex::new(None))
}

fn peripheral_cache() -> &'static Mutex<Option<CachedValue<HostPeripheralDetails>>> {
    PERIPHERAL_CACHE.get_or_init(|| Mutex::new(None))
}

fn invalidate_virtual_display_cache() {
    if let Ok(mut guard) = virtual_display_cache().lock() {
        *guard = None;
    }
}

// A device inventory can launch PowerShell and inspect unrelated USB/audio
// drivers. Never wait for it in the session's periodic status request. This
// hint describes an inactive adapter only, never grants or actual screen state.
#[cfg(any(windows, test))]
#[derive(Default)]
struct AdapterHint {
    value: Option<CachedValue<bool>>,
    pending: Option<std::thread::JoinHandle<bool>>,
}

#[cfg(any(windows, test))]
impl AdapterHint {
    fn poll(&mut self, probe: impl FnOnce() -> bool + Send + 'static) -> bool {
        if self.pending.as_ref().is_some_and(|job| job.is_finished()) {
            if let Some(value) = self.pending.take().and_then(|job| job.join().ok()) {
                self.value = Some(CachedValue { fetched_at: std::time::Instant::now(), value });
            }
        }
        if self.pending.is_none() && self.value.as_ref().is_none_or(|v| {
            v.fetched_at.elapsed() >= std::time::Duration::from_secs(30)
        }) {
            self.pending = std::thread::Builder::new()
                .name("display-adapter-hint".into())
                .spawn(probe)
                .ok();
        }
        self.value.as_ref().is_some_and(|v| v.value)
    }
}

fn probe_virtual_displays_cached(force_refresh: bool) -> VirtualDisplayProbe {
    if !force_refresh {
        if let Ok(guard) = virtual_display_cache().lock() {
            if let Some(entry) = guard.as_ref() {
                if entry.fetched_at.elapsed() < VIRTUAL_DISPLAY_CACHE_TTL {
                    return entry.value.clone();
                }
            }
        }
    }
    let fresh = probe_virtual_displays_os();
    if let Ok(mut guard) = virtual_display_cache().lock() {
        *guard = Some(CachedValue {
            fetched_at: std::time::Instant::now(),
            value: fresh.clone(),
        });
    }
    fresh
}

pub(crate) fn platform_capabilities() -> HostControlCapabilities {
    let vd = probe_virtual_displays_cached(false);
    let display_power_off = {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            true
        }
        #[cfg(target_os = "linux")]
        {
            linux_os::supports_dpms()
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            false
        }
    };
    HostControlCapabilities {
        display_mode_switch: cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        )),
        host_audio_mute: cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        )),
        // 物理键鼠屏蔽（BlockInput）目前仅 Windows 管理员进程原生可靠支持；macOS/Linux 不伪装可用。
        host_input_block: cfg!(target_os = "windows"),
        // 隐私屏要求 OS 支持“窗口排除于屏幕捕获之外”（Windows WDA_EXCLUDEFROMCAPTURE / macOS NSWindowSharingNone），
        // 否则会把远程主控端画面一并变黑造成失控，因此 Linux 诚实上报为 false。
        privacy_screen: cfg!(any(target_os = "windows", target_os = "macos")),
        system_actions: cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        )),
        display_power_off,
        virtual_display: vd.available,
        virtual_display_max_count: vd.max_count,
        virtual_display_backend: vd.backend,
        virtual_display_detail: vd.detail,
        auto_lock_on_disconnect: cfg!(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        )),
    }
}

#[derive(Default)]
struct BindingFlags {
    speaker_muted: Option<bool>,
    input_blocked: bool,
    privacy_screen: bool,
    monitor_off: bool,
    auto_lock_on_disconnect: bool,
    virtual_display_ids: Vec<String>,
    virtual_display_extended: bool,
}

#[derive(Default)]
struct HostControlTracker {
    bindings: HashMap<GrantBinding, BindingFlags>,
    saved_speaker_muted: Option<bool>,
    host_input_blocked: bool,
    privacy_screen_active: bool,
    monitor_off: bool,
    auto_lock_on_disconnect: bool,
}

type RestoreMode = Box<dyn FnOnce() -> Result<(), String> + Send>;

struct DisplayOverride {
    owners: std::collections::HashSet<GrantBinding>,
    restore: RestoreMode,
}

type DisplayOverrides = HashMap<String, DisplayOverride>;
type RemoteChange<'a> = Option<(&'a GrantBinding, &'a mut DisplayOverrides)>;

// Snapshot and apply under the same lock as disconnect. Never replace the
// original mode on repeated changes or register an owner on a failed switch.
fn change_mode(
    remote: RemoteChange<'_>,
    key: String,
    snapshot: impl FnOnce() -> Result<RestoreMode, String>,
    apply: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let Some((binding, displays)) = remote else {
        return apply();
    };
    match displays.entry(key) {
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            apply()?;
            entry.get_mut().owners.insert(binding.clone());
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            let restore = snapshot()?;
            apply()?;
            entry.insert(DisplayOverride {
                owners: [binding.clone()].into(),
                restore,
            });
        }
    }
    Ok(())
}

#[derive(Default)]
struct DisplaySessions {
    generations: HashMap<GrantBinding, std::sync::Arc<()>>,
    displays: DisplayOverrides,
}

impl DisplaySessions {
    fn cancel(&mut self, binding: &GrantBinding) {
        self.generations.remove(binding);
        let released = self
            .displays
            .extract_if(|_, display| display.owners.remove(binding) && display.owners.is_empty());
        for (key, display) in released {
            if let Err(error) = (display.restore)() {
                eprintln!("Failed to restore display {key}: {error}");
            }
        }
    }
}

/// 跟踪会话持有的主机独占开关；当最后一个持有某项开关的会话断开时，自动回滚系统现场。
#[derive(Default)]
pub struct HostControlManager {
    tracker: Mutex<HostControlTracker>,
    displays: Mutex<DisplaySessions>,
}

impl HostControlManager {
    // spawn_blocking may run after the connection future has been dropped.
    pub fn display_ticket(&self, binding: &GrantBinding) -> std::sync::Weak<()> {
        let mut sessions = self.displays.lock().unwrap_or_else(|e| e.into_inner());
        std::sync::Arc::downgrade(sessions.generations.entry(binding.clone()).or_default())
    }

    pub fn set_remote_resolution(
        &self,
        binding: &GrantBinding,
        ticket: std::sync::Weak<()>,
        display_index: u32,
        width: u32,
        height: u32,
        refresh_hz: Option<u32>,
    ) -> Result<DisplayModeOption, String> {
        let mut sessions = self.displays.lock().map_err(|_| "Display lock poisoned")?;
        if ticket.upgrade().is_none() {
            return Err("Remote display session ended".into());
        }
        apply_resolution(
            display_index,
            width,
            height,
            refresh_hz,
            Some((binding, &mut sessions.displays)),
        )
    }

    pub fn state(&self) -> HostControlState {
        let speaker = get_host_speaker_muted().ok();
        let vd = probe_virtual_displays_cached(false);
        let (host_input_blocked, privacy_screen_active, monitor_off, auto_lock_on_disconnect) =
            match self.tracker.lock() {
                Ok(inner) => (
                    inner.host_input_blocked,
                    inner.privacy_screen_active,
                    inner.monitor_off,
                    inner.auto_lock_on_disconnect,
                ),
                Err(_) => (false, false, false, false),
            };
        let active_vd_count = vd.slots.iter().filter(|slot| slot.active).count() as u8;
        let mut state = HostControlState {
            host_speaker_muted: speaker,
            host_input_blocked,
            privacy_screen_active,
            monitor_off,
            auto_lock_on_disconnect,
            virtual_display_active: active_vd_count > 0,
            virtual_display_count: active_vd_count,
            virtual_displays: vd.slots,
            privacy_level: String::new(),
            capabilities: platform_capabilities(),
        };
        state.privacy_level = compute_privacy_level(&state).into();
        state
    }

    pub fn set_speaker_mute_for_binding(
        &self,
        binding: &GrantBinding,
        muted: bool,
    ) -> Result<HostControlState, String> {
        let prior = get_host_speaker_muted().ok();
        let applied = set_host_speaker_muted(muted)?;
        if let Ok(mut tracker) = self.tracker.lock() {
            if tracker.saved_speaker_muted.is_none() {
                tracker.saved_speaker_muted = prior;
            }
            tracker
                .bindings
                .entry(binding.clone())
                .or_default()
                .speaker_muted = Some(applied);
        }
        let mut state = self.state();
        state.host_speaker_muted = Some(applied);
        state.privacy_level = compute_privacy_level(&state).into();
        Ok(state)
    }

    /// 在被控端本地工具栏直接切换扬声器静音，无需绑定远程会话。
    pub fn set_local_speaker_mute(&self, muted: bool) -> Result<HostControlState, String> {
        let applied = set_host_speaker_muted(muted)?;
        let mut state = self.state();
        state.host_speaker_muted = Some(applied);
        state.privacy_level = compute_privacy_level(&state).into();
        Ok(state)
    }

    pub fn set_input_blocked_for_binding(
        &self,
        binding: &GrantBinding,
        blocked: bool,
    ) -> Result<HostControlState, String> {
        set_host_input_blocked_os(blocked)?;
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker
                .bindings
                .entry(binding.clone())
                .or_default()
                .input_blocked = blocked;
            tracker.host_input_blocked =
                blocked || tracker.bindings.values().any(|item| item.input_blocked);
        }
        Ok(self.state())
    }

    pub fn set_privacy_screen_for_binding(
        &self,
        binding: &GrantBinding,
        enabled: bool,
    ) -> Result<HostControlState, String> {
        set_privacy_screen_window(enabled)?;
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker
                .bindings
                .entry(binding.clone())
                .or_default()
                .privacy_screen = enabled;
            tracker.privacy_screen_active =
                enabled || tracker.bindings.values().any(|item| item.privacy_screen);
        }
        Ok(self.state())
    }

    /// 控制被控端物理显示器息屏或唤醒，并在最后一个持有息屏状态的会话结束时自动唤醒。
    pub fn set_monitor_off_for_binding(
        &self,
        binding: &GrantBinding,
        off: bool,
    ) -> Result<HostControlState, String> {
        set_monitor_off_os(off)?;
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker
                .bindings
                .entry(binding.clone())
                .or_default()
                .monitor_off = off;
            tracker.monitor_off =
                off || tracker.bindings.values().any(|item| item.monitor_off);
        }
        Ok(self.state())
    }

    /// 按会话控制被控端虚拟显示器（1–2 块），仅记录本会话创建/扩展的虚拟屏用于断开清理。
    pub fn set_virtual_displays_for_binding(
        &self,
        binding: &GrantBinding,
        enabled: bool,
        count: u8,
    ) -> Result<HostControlState, String> {
        let target_count = if enabled {
            count.clamp(1, MAX_VIRTUAL_DISPLAYS)
        } else {
            0
        };
        let outcome = set_virtual_displays_os(enabled, target_count)?;
        invalidate_virtual_display_cache();
        if let Ok(mut tracker) = self.tracker.lock() {
            let entry = tracker.bindings.entry(binding.clone()).or_default();
            entry.virtual_display_ids = outcome.owned_ids;
            entry.virtual_display_extended = outcome.extended;
        }
        let _ = probe_virtual_displays_cached(true);
        Ok(self.state())
    }

    /// 设置会话结束（全部远程连接断开或撤销）后是否自动锁定被控端屏幕。
    pub fn set_auto_lock_for_binding(
        &self,
        binding: &GrantBinding,
        enabled: bool,
    ) -> Result<HostControlState, String> {
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker
                .bindings
                .entry(binding.clone())
                .or_default()
                .auto_lock_on_disconnect = enabled;
            tracker.auto_lock_on_disconnect = enabled
                || tracker
                    .bindings
                    .values()
                    .any(|item| item.auto_lock_on_disconnect);
        }
        Ok(self.state())
    }

    /// 一键提升当前会话的隐私防护等级：依次启用隐私屏（不支持时尝试物理息屏）、静音外放、断开自动锁屏；
    /// 单项失败时保留已成功项并聚合提示原因，确保用户始终获得最大化隐私保护。
    pub fn enhance_privacy_for_binding(
        &self,
        binding: &GrantBinding,
    ) -> Result<(HostControlState, Option<String>), String> {
        let caps = platform_capabilities();
        let mut warnings = Vec::new();
        let mut succeeded = 0_u8;

        if caps.privacy_screen {
            match self.set_privacy_screen_for_binding(binding, true) {
                Ok(_) => succeeded += 1,
                Err(err) => warnings.push(format!("Privacy screen: {err}")),
            }
        } else if caps.display_power_off {
            match self.set_monitor_off_for_binding(binding, true) {
                Ok(_) => succeeded += 1,
                Err(err) => warnings.push(format!("Monitor power off: {err}")),
            }
        }

        if caps.host_audio_mute {
            match self.set_speaker_mute_for_binding(binding, true) {
                Ok(_) => succeeded += 1,
                Err(err) => warnings.push(format!("Speaker mute: {err}")),
            }
        }

        if caps.auto_lock_on_disconnect {
            match self.set_auto_lock_for_binding(binding, true) {
                Ok(_) => succeeded += 1,
                Err(err) => warnings.push(format!("Auto-lock: {err}")),
            }
        }

        if succeeded == 0 && !warnings.is_empty() {
            return Err(warnings.join("; "));
        }
        let message = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        };
        Ok((self.state(), message))
    }

    /// 被控端用户本人在隐私屏、控制栏或托盘菜单点击「退出隐私屏」时立即解除遮罩并同步状态。
    pub fn exit_local_privacy_screen(&self) -> Result<(), String> {
        let result = set_privacy_screen_window(false);
        if let Ok(mut tracker) = self.tracker.lock() {
            tracker.privacy_screen_active = false;
            for entry in tracker.bindings.values_mut() {
                entry.privacy_screen = false;
            }
        }
        result
    }

    /// 会话断开、权限撤销或 `Drop` 时自动释放该会话持有的分辨率、输入屏蔽、隐私屏、虚拟屏、扬声器静音和息屏覆写；
    /// 仅当 `trigger_auto_lock == true` 且最后一个会话结束时触发自动锁屏，避免会中撤权误锁屏。
    pub fn cancel_binding(&self, binding: &GrantBinding, trigger_auto_lock: bool) {
        // Resolution-only sessions need not have any other host control flags.
        self.displays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancel(binding);
        let (
            unblock_input,
            disable_privacy,
            restore_speaker,
            vd_cleanup_ids,
            vd_restore_extend,
            should_auto_lock,
            wake_monitor,
        ) = {
            let Ok(mut tracker) = self.tracker.lock() else {
                return;
            };
            let Some(removed) = tracker.bindings.remove(binding) else {
                return;
            };
            let any_input = tracker.bindings.values().any(|item| item.input_blocked);
            let any_privacy = tracker.bindings.values().any(|item| item.privacy_screen);
            let any_monitor_off = tracker.bindings.values().any(|item| item.monitor_off);
            let any_auto_lock = tracker
                .bindings
                .values()
                .any(|item| item.auto_lock_on_disconnect);
            let any_speaker = tracker
                .bindings
                .values()
                .any(|item| item.speaker_muted.is_some());
            let any_vd = tracker
                .bindings
                .values()
                .any(|item| !item.virtual_display_ids.is_empty() || item.virtual_display_extended);

            let unblock = tracker.host_input_blocked && !any_input;
            if unblock {
                tracker.host_input_blocked = false;
            }
            let hide_privacy = tracker.privacy_screen_active && !any_privacy;
            if hide_privacy {
                tracker.privacy_screen_active = false;
            }
            let wake_mon = tracker.monitor_off && !any_monitor_off;
            if wake_mon {
                tracker.monitor_off = false;
            }
            tracker.auto_lock_on_disconnect = any_auto_lock;
            let restore = if !any_speaker {
                tracker.saved_speaker_muted.take()
            } else {
                None
            };
            let auto_lock = trigger_auto_lock
                && removed.auto_lock_on_disconnect
                && tracker.bindings.is_empty();
            let vd_ids = if !any_vd {
                removed.virtual_display_ids
            } else {
                Vec::new()
            };
            let vd_ext = !any_vd && removed.virtual_display_extended;
            (
                unblock,
                hide_privacy,
                restore,
                vd_ids,
                vd_ext,
                auto_lock,
                wake_mon,
            )
        };

        if unblock_input {
            let _ = set_host_input_blocked_os(false);
        }
        if disable_privacy {
            let _ = set_privacy_screen_window(false);
        }
        if !vd_cleanup_ids.is_empty() || vd_restore_extend {
            cleanup_virtual_displays_os(&vd_cleanup_ids, vd_restore_extend);
            invalidate_virtual_display_cache();
        }
        if let Some(original_muted) = restore_speaker {
            let _ = set_host_speaker_muted(original_muted);
        }
        // 在独立线程执行锁屏或唤醒，防止 `ToolConnectionCleanup::drop` 阻塞 Tokio 运行时工作线程。
        if should_auto_lock {
            let _ = std::thread::Builder::new()
                .name("aixnn-auto-lock".into())
                .spawn(|| {
                    let _ = execute_system_action(HostSystemAction::LockScreen);
                });
        } else if wake_monitor {
            let _ = std::thread::Builder::new()
                .name("aixnn-wake-monitor".into())
                .spawn(|| {
                    let _ = set_monitor_off_os(false);
                });
        }
    }
}

/// 枚举指定显示器的系统真实可用分辨率模式列表。
pub(crate) fn list_display_modes(display_index: u32) -> Result<DisplayModesPayload, String> {
    if display_index > 16 {
        return Err("Display index is out of range".into());
    }
    #[cfg(target_os = "macos")]
    {
        macos::list_modes(display_index)
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::list_modes(display_index)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::list_modes(display_index)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err("Display resolution listing is not supported on this platform".into())
    }
}

/// 在宿主机上真正切换目标显示器的物理/系统分辨率。
pub(crate) fn set_display_resolution(
    display_index: u32,
    width: u32,
    height: u32,
    refresh_hz: Option<u32>,
) -> Result<DisplayModeOption, String> {
    apply_resolution(display_index, width, height, refresh_hz, None)
}

fn apply_resolution(
    display_index: u32,
    width: u32,
    height: u32,
    refresh_hz: Option<u32>,
    remote: RemoteChange<'_>,
) -> Result<DisplayModeOption, String> {
    if display_index > 16 || !(640..=16_384).contains(&width) || !(480..=16_384).contains(&height) {
        return Err("Requested display resolution is out of safe bounds".into());
    }
    #[cfg(target_os = "macos")]
    {
        macos::set_resolution(display_index, width, height, refresh_hz, remote)
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::set_resolution(display_index, width, height, refresh_hz, remote)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::set_resolution(display_index, width, height, refresh_hz, remote)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (refresh_hz, remote);
        Err("Display resolution switching is not supported on this platform".into())
    }
}

pub(crate) fn get_host_speaker_muted() -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        macos::get_speaker_muted()
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::get_speaker_muted()
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::get_speaker_muted()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Err("Host speaker control is not supported on this platform".into())
    }
}

pub(crate) fn set_host_speaker_muted(muted: bool) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        macos::set_speaker_muted(muted)
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::set_speaker_muted(muted)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::set_speaker_muted(muted)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = muted;
        Err("Host speaker control is not supported on this platform".into())
    }
}

pub(crate) fn set_host_input_blocked_os(blocked: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows_os::set_input_blocked(blocked)
    }
    #[cfg(not(target_os = "windows"))]
    {
        if blocked {
            Err(
                "Blocking physical keyboard and mouse requires an elevated Windows target host"
                    .into(),
            )
        } else {
            Ok(())
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn run_power_command(command: &mut std::process::Command, message: &str) -> Result<String, String> {
    if crate::configure_background_command(command)
        .status()
        .is_ok_and(|status| status.success())
    {
        Ok(message.into())
    } else {
        Err("Failed to initiate system power action".into())
    }
}

pub(crate) fn execute_system_action(action: HostSystemAction) -> Result<String, String> {
    match action {
        HostSystemAction::OpenDisplaySettings => {
            crate::system_devices::open_media_settings(crate::system_devices::LocalMediaPanel::Display)?;
            Ok("Opened display settings".into())
        }
        HostSystemAction::OpenSoundSettings => {
            crate::system_devices::open_media_settings(crate::system_devices::LocalMediaPanel::Sound)?;
            Ok("Opened sound settings".into())
        }
        _ => {
            #[cfg(target_os = "macos")]
            {
                macos::run_system_action(action)
            }
            #[cfg(target_os = "windows")]
            {
                windows_os::run_system_action(action)
            }
            #[cfg(target_os = "linux")]
            {
                linux_os::run_system_action(action)
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            {
                Err("System quick action is not supported on this platform".into())
            }
        }
    }
}

/// 关闭或唤醒被控端物理显示器电源（保持系统与远控会话在线）。
pub(crate) fn set_monitor_off_os(off: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        macos::set_monitor_off(off)
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::set_monitor_off(off)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::set_monitor_off(off)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = off;
        Err("Monitor power control is not supported on this platform".into())
    }
}

struct VirtualDisplayMutation {
    owned_ids: Vec<String>,
    extended: bool,
}

fn probe_virtual_displays_os() -> VirtualDisplayProbe {
    #[cfg(target_os = "macos")]
    {
        macos::probe_virtual_displays()
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::probe_virtual_displays(false)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::probe_virtual_displays()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        VirtualDisplayProbe {
            detail: "Virtual displays are not supported on this platform".into(),
            ..Default::default()
        }
    }
}

fn set_virtual_displays_os(enabled: bool, count: u8) -> Result<VirtualDisplayMutation, String> {
    #[cfg(target_os = "macos")]
    {
        macos::set_virtual_displays(enabled, count)
    }
    #[cfg(target_os = "windows")]
    {
        windows_os::set_virtual_displays(enabled, count)
    }
    #[cfg(target_os = "linux")]
    {
        linux_os::set_virtual_displays(enabled, count)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (enabled, count);
        Err("Virtual displays are not supported on this platform".into())
    }
}

fn cleanup_virtual_displays_os(owned_ids: &[String], restore_extend: bool) {
    #[cfg(target_os = "macos")]
    {
        let _ = restore_extend;
        macos::cleanup_virtual_displays(owned_ids);
    }
    #[cfg(target_os = "windows")]
    {
        let _ = owned_ids;
        if restore_extend {
            let _ = windows_os::set_virtual_displays(false, 0);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = restore_extend;
        linux_os::cleanup_virtual_displays(owned_ids);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (owned_ids, restore_extend);
    }
}

fn sanitize_peripheral_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let cleaned = raw.trim();
        if cleaned.is_empty() {
            continue;
        }
        let truncated: String = cleaned.chars().take(MAX_PERIPHERAL_NAME_CHARS).collect();
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&truncated)) {
            out.push(truncated);
            if out.len() >= MAX_PERIPHERALS_PER_CATEGORY {
                break;
            }
        }
    }
    out
}

/// 枚举被控端真实外接设备（扬声器、麦克风、摄像头、数位板、游戏手柄），不触发任何系统授权弹窗。
pub(crate) fn list_host_peripherals() -> HostPeripheralDetails {
    if let Ok(guard) = peripheral_cache().lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.fetched_at.elapsed() < PERIPHERAL_CACHE_TTL {
                return entry.value.clone();
            }
        }
    }

    let mut details = HostPeripheralDetails::default();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use cpal::traits::{DeviceTrait, HostTrait};
        let host = cpal::default_host();
        let mut speakers = Vec::new();
        if let Some(default_out) = host.default_output_device() {
            if let Ok(name) = default_out.name() {
                speakers.push(name);
            }
        }
        if let Ok(outputs) = host.output_devices() {
            for dev in outputs.take(32) {
                if let Ok(name) = dev.name() {
                    speakers.push(name);
                }
            }
        }
        details.speakers = sanitize_peripheral_list(speakers);

        let mut mics = Vec::new();
        if let Some(default_in) = host.default_input_device() {
            if let Ok(name) = default_in.name() {
                mics.push(name);
            }
        }
        if let Ok(inputs) = host.input_devices() {
            for dev in inputs.take(32) {
                if let Ok(name) = dev.name() {
                    mics.push(name);
                }
            }
        }
        details.microphones = sanitize_peripheral_list(mics);
    }

    #[cfg(target_os = "macos")]
    {
        let (cameras, tablets, gamepads) = macos::list_non_audio_peripherals();
        details.cameras = sanitize_peripheral_list(cameras);
        details.drawing_tablets = sanitize_peripheral_list(tablets);
        details.gamepads = sanitize_peripheral_list(gamepads);
    }
    #[cfg(target_os = "windows")]
    {
        let (cameras, tablets, gamepads) = windows_os::list_non_audio_peripherals();
        details.cameras = sanitize_peripheral_list(cameras);
        details.drawing_tablets = sanitize_peripheral_list(tablets);
        details.gamepads = sanitize_peripheral_list(gamepads);
    }
    #[cfg(target_os = "linux")]
    {
        let (cameras, tablets, gamepads) = linux_os::list_non_audio_peripherals();
        details.cameras = sanitize_peripheral_list(cameras);
        details.drawing_tablets = sanitize_peripheral_list(tablets);
        details.gamepads = sanitize_peripheral_list(gamepads);
    }

    if let Ok(mut guard) = peripheral_cache().lock() {
        *guard = Some(CachedValue {
            fetched_at: std::time::Instant::now(),
            value: details.clone(),
        });
    }
    details
}

/// 解析 BetterDisplay CLI `get -identifiers` JSON 输出中的虚拟显示器列表。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_betterdisplay_virtual_screens(json_str: &str) -> Vec<(String, String)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let entries: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for entry in entries {
        let dev_type = entry
            .get("deviceType")
            .or_else(|| entry.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !dev_type.eq_ignore_ascii_case("virtualscreen") {
            continue;
        }
        let id = entry
            .get("name")
            .or_else(|| entry.get("UUID"))
            .or_else(|| entry.get("displayID"))
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            });
        let Some(id) = id.filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        let friendly = entry
            .get("friendlyName")
            .or_else(|| entry.get("originalName"))
            .or_else(|| entry.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .to_owned();
        if !out.iter().any(|(existing, _): &(String, String)| existing.eq_ignore_ascii_case(&id)) {
            out.push((id, friendly));
        }
    }
    out
}

/// 解析 macOS `ioreg -r -c IOHIDDevice -d 1` 输出，分离数位板与游戏手柄并显式排除触摸板。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_ioreg_hid(output: &str) -> (Vec<String>, Vec<String>) {
    let mut tablets = Vec::new();
    let mut gamepads = Vec::new();

    let mut product: Option<String> = None;
    let mut usage_page: Option<u32> = None;
    let mut usage: Option<u32> = None;

    let flush = |prod: &mut Option<String>,
                 page: &mut Option<u32>,
                 use_id: &mut Option<u32>,
                 tablets: &mut Vec<String>,
                 gamepads: &mut Vec<String>| {
        if let Some(name) = prod.take() {
            let lower = name.to_ascii_lowercase();
            let is_trackpad = lower.contains("trackpad")
                || lower.contains("touchpad")
                || lower.contains("touch bar");
            let tablet_kw = [
                "wacom",
                "huion",
                "xp-pen",
                "xppen",
                "gaomon",
                "ugee",
                "veikk",
                "parblo",
                "artisul",
                "intuos",
                "cintiq",
                "pen tablet",
                "pen display",
            ]
            .iter()
            .any(|kw| lower.contains(kw));
            let is_tablet = !is_trackpad
                && ((*page == Some(13) && matches!(*use_id, Some(1) | Some(2))) || tablet_kw);

            let gamepad_kw = [
                "xbox",
                "dualsense",
                "dualshock",
                "joy-con",
                "pro controller",
                "gamepad",
                "joystick",
                "8bitdo",
            ]
            .iter()
            .any(|kw| lower.contains(kw));
            let is_gamepad =
                (*page == Some(1) && matches!(*use_id, Some(4) | Some(5) | Some(8))) || gamepad_kw;

            if is_tablet {
                tablets.push(name);
            } else if is_gamepad {
                gamepads.push(name);
            }
        }
        *page = None;
        *use_id = None;
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("+-o ") {
            flush(
                &mut product,
                &mut usage_page,
                &mut usage,
                &mut tablets,
                &mut gamepads,
            );
            continue;
        }
        if let Some(val) = trimmed
            .strip_prefix("\"Product\" = \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            product = Some(val.to_owned());
        } else if let Some(val) = trimmed.strip_prefix("\"PrimaryUsagePage\" = ") {
            usage_page = val.trim().parse::<u32>().ok();
        } else if let Some(val) = trimmed.strip_prefix("\"PrimaryUsage\" = ") {
            usage = val.trim().parse::<u32>().ok();
        }
    }
    flush(
        &mut product,
        &mut usage_page,
        &mut usage,
        &mut tablets,
        &mut gamepads,
    );
    (tablets, gamepads)
}

/// 解析 Windows 批量 PowerShell `Win32_PnPEntity` JSON 输出，分类摄像头、数位板与游戏手柄。
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_windows_peripherals_json(
    value: &serde_json::Value,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut cameras = Vec::new();
    let mut tablets = Vec::new();
    let mut gamepads = Vec::new();

    let items: Vec<&serde_json::Value> = match value {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![value],
        _ => Vec::new(),
    };
    for item in items {
        let Some(name) = item.get("Name").and_then(|v| v.as_str()) else {
            continue;
        };
        let status_ok = item
            .get("Status")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.eq_ignore_ascii_case("OK"));
        if !status_ok {
            continue;
        }
        let class = item
            .get("PNPClass")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let lower = name.to_ascii_lowercase();
        if matches!(class.as_str(), "camera" | "image")
            || lower.contains("webcam")
            || lower.contains("usb camera")
        {
            cameras.push(name.to_owned());
        } else if !lower.contains("touchpad")
            && !lower.contains("trackpad")
            && [
                "wacom",
                "huion",
                "xp-pen",
                "xppen",
                "gaomon",
                "ugee",
                "veikk",
                "parblo",
                "artisul",
                "intuos",
                "cintiq",
                "pen tablet",
                "pen display",
                "digitizer",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
        {
            tablets.push(name.to_owned());
        } else if class == "xboxcomposite"
            || [
                "xbox",
                "dualsense",
                "dualshock",
                "game controller",
                "gamepad",
                "joystick",
                "xinput",
                "8bitdo",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
        {
            gamepads.push(name.to_owned());
        }
    }
    (cameras, tablets, gamepads)
}

/// 判断 Linux `/sys/class/input/event*/device/capabilities/key` 十六进制位图中某键位是否置位。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_key_bit_set(cap_hex: &str, bit: usize) -> bool {
    let words: Vec<&str> = cap_hex.split_whitespace().collect();
    if words.is_empty() {
        return false;
    }
    let word_bits = std::mem::size_of::<usize>() * 8;
    // 内核按高位字在前的顺序打印位图，末尾词对应 bit 0..word_bits-1。
    let target_word_from_lsb = bit / word_bits;
    let target_bit_in_word = bit % word_bits;
    if target_word_from_lsb >= words.len() {
        return false;
    }
    let idx = words.len() - 1 - target_word_from_lsb;
    u128::from_str_radix(words[idx], 16)
        .map(|val| (val & (1_u128 << target_bit_in_word)) != 0)
        .unwrap_or(false)
}

/// 在 Windows / macOS 为每块物理显示器创建无边框、不抢焦点、鼠标穿透且被系统录屏排除的隐私遮罩窗，
/// 确保现场完全遮黑的同时主控端画面清晰可见且键鼠点击可直接穿透到底层应用。
pub(crate) fn set_privacy_screen_window(enabled: bool) -> Result<(), String> {
    #[cfg(not(all(desktop, any(target_os = "windows", target_os = "macos"))))]
    {
        if enabled {
            return Err(
                "Privacy screen capture exclusion requires Windows 10/11 or macOS".into(),
            );
        }
        Ok(())
    }
    #[cfg(all(desktop, any(target_os = "windows", target_os = "macos")))]
    {
        use tauri::{Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindowBuilder};
        let Some(app) = APP_HANDLE.get() else {
            if !enabled {
                return Ok(());
            }
            return Err("Desktop window manager is unavailable for privacy screen".into());
        };
        if !enabled {
            stop_windows_privacy_hotkey();
            let mut labels = match active_privacy_labels().lock() {
                Ok(mut guard) => std::mem::take(&mut *guard),
                Err(_) => Vec::new(),
            };
            labels.push(PRIVACY_SCREEN_LEGACY_LABEL.to_owned());
            for label in labels {
                if let Some(win) = app.get_webview_window(&label) {
                    let _ = win.hide();
                    let _ = win.close();
                }
            }
            // 恢复被控端控制栏的默认浮动层级。
            set_connection_controls_above_privacy(app, false);
            return Ok(());
        }

        let monitors = app.available_monitors().unwrap_or_default();
        let rects: Vec<(i32, i32, u32, u32)> = if monitors.is_empty() {
            vec![(0, 0, 1920, 1080)]
        } else {
            monitors
                .into_iter()
                .map(|m| {
                    let pos = m.position();
                    let size = m.size();
                    (pos.x, pos.y, size.width.max(1), size.height.max(1))
                })
                .collect()
        };

        let mut created_labels: Vec<String> = Vec::with_capacity(rects.len());
        for (idx, (x, y, w, h)) in rects.iter().copied().enumerate() {
            let label = format!("{PRIVACY_SCREEN_LABEL_PREFIX}{idx}");
            let window = if let Some(existing) = app.get_webview_window(&label) {
                existing
            } else {
                WebviewWindowBuilder::new(
                    app,
                    &label,
                    WebviewUrl::App(format!("index.html#{PRIVACY_SCREEN_LEGACY_LABEL}").into()),
                )
                .title("aixnn privacy screen")
                .decorations(false)
                .always_on_top(true)
                .skip_taskbar(true)
                .resizable(false)
                .visible(false)
                .focused(false)
                .build()
                .map_err(|e| format!("Failed to create privacy screen window: {e}"))?
            };
            // 不使用原生 fullscreen（macOS 会切 Space 导致底层桌面无法捕获），改用精确物理矩形覆盖。
            let _ = window.set_position(PhysicalPosition::new(x, y));
            let _ = window.set_size(PhysicalSize::new(w, h));
            let _ = window.set_ignore_cursor_events(true);

            if let Err(err) = apply_privacy_window_attributes(&window, x, y, w, h) {
                // 若系统拒绝设置录屏排除（例如旧版 Windows），立刻销毁已创建的全部遮罩窗以免把主控端画面也一起遮黑。
                let _ = window.hide();
                let _ = window.close();
                for prev in created_labels {
                    if let Some(prev_win) = app.get_webview_window(&prev) {
                        let _ = prev_win.hide();
                        let _ = prev_win.close();
                    }
                }
                return Err(err);
            }
            created_labels.push(label);
        }

        // 若显示器数量减少，顺带关闭多余旧编号遮罩窗。
        let old_labels = if let Ok(mut guard) = active_privacy_labels().lock() {
            let previous = std::mem::replace(&mut *guard, created_labels.clone());
            previous
        } else {
            Vec::new()
        };
        for old in old_labels {
            if !created_labels.contains(&old) {
                if let Some(win) = app.get_webview_window(&old) {
                    let _ = win.hide();
                    let _ = win.close();
                }
            }
        }
        // 将被控端连接控制栏提升至隐私遮罩层之上，确保本机用户随时可点击退出隐私屏或断开连接。
        set_connection_controls_above_privacy(app, true);
        start_windows_privacy_hotkey();
        Ok(())
    }
}

/// 调整被控端连接控制栏窗口层级，使其在隐私屏开启时仍可被本机用户看到并点击。
#[cfg(all(desktop, any(target_os = "windows", target_os = "macos")))]
fn set_connection_controls_above_privacy(app: &tauri::AppHandle, above: bool) {
    use tauri::Manager;
    let Some(ctrl_win) = app.get_webview_window(crate::connection_window::LABEL) else {
        return;
    };
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_void};
        #[link(name = "objc")]
        extern "C" {
            fn sel_registerName(name: *const c_char) -> *mut c_void;
        }
        let owner = ctrl_win.clone();
        // NSScreenSaverWindowLevel + 1 (1001) 高于隐私遮罩 (1000)；恢复时回到 NSFloatingWindowLevel (3)。
        let target_level: isize = if above { 1001 } else { 3 };
        let _ = ctrl_win.run_on_main_thread(move || {
            if let Ok(ns_win) = owner.ns_window() {
                unsafe {
                    let msg_send = libc::dlsym(libc::RTLD_DEFAULT, c"objc_msgSend".as_ptr());
                    if msg_send.is_null() {
                        return;
                    }
                    let send_isize: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) =
                        std::mem::transmute(msg_send);
                    let send_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                        std::mem::transmute(msg_send);
                    send_isize(ns_win, sel_registerName(c"setLevel:".as_ptr()), target_level);
                    if above {
                        send_void(ns_win, sel_registerName(c"orderFrontRegardless".as_ptr()));
                    }
                }
            }
        });
    }
    #[cfg(target_os = "windows")]
    {
        if above {
            const HWND_TOPMOST: isize = -1;
            const SWP_NOMOVE: u32 = 0x0002;
            const SWP_NOSIZE: u32 = 0x0001;
            const SWP_NOACTIVATE: u32 = 0x0010;
            #[link(name = "user32")]
            extern "system" {
                fn SetWindowPos(
                    hwnd: isize,
                    hwnd_insert_after: isize,
                    x: i32,
                    y: i32,
                    cx: i32,
                    cy: i32,
                    u_flags: u32,
                ) -> i32;
            }
            if let Ok(hwnd) = ctrl_win.hwnd() {
                unsafe {
                    let _ = SetWindowPos(
                        hwnd.0 as isize,
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            }
        }
    }
}

#[cfg(all(desktop, target_os = "windows"))]
static PRIVACY_HOTKEY_THREAD_ID: OnceLock<Mutex<Option<u32>>> = OnceLock::new();

#[cfg(all(desktop, target_os = "windows"))]
fn privacy_hotkey_thread_slot() -> &'static Mutex<Option<u32>> {
    PRIVACY_HOTKEY_THREAD_ID.get_or_init(|| Mutex::new(None))
}

/// Windows 全局紧急退出热键（Ctrl+Alt+Shift+P）：在遮罩鼠标穿透且无焦点时仍可一键解除隐私屏。
#[cfg(all(desktop, target_os = "windows"))]
fn start_windows_privacy_hotkey() {
    if let Ok(guard) = privacy_hotkey_thread_slot().lock() {
        if guard.is_some() {
            return;
        }
    }
    let _ = std::thread::Builder::new()
        .name("aixnn-privacy-hotkey".into())
        .spawn(|| {
            const MOD_ALT: u32 = 0x0001;
            const MOD_CONTROL: u32 = 0x0002;
            const MOD_SHIFT: u32 = 0x0004;
            const VK_P: u32 = 0x50;
            const WM_HOTKEY: u32 = 0x0312;
            const HOTKEY_ID: i32 = 1;

            #[repr(C)]
            struct Point {
                x: i32,
                y: i32,
            }
            #[repr(C)]
            struct Msg {
                hwnd: isize,
                message: u32,
                w_param: usize,
                l_param: isize,
                time: u32,
                pt: Point,
            }
            #[link(name = "user32")]
            extern "system" {
                fn RegisterHotKey(hwnd: isize, id: i32, fs_modifiers: u32, vk: u32) -> i32;
                fn UnregisterHotKey(hwnd: isize, id: i32) -> i32;
                fn GetMessageW(
                    lp_msg: *mut Msg,
                    hwnd: isize,
                    w_msg_filter_min: u32,
                    w_msg_filter_max: u32,
                ) -> i32;
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn GetCurrentThreadId() -> u32;
            }

            let tid = unsafe { GetCurrentThreadId() };
            let registered =
                unsafe { RegisterHotKey(0, HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_P) };
            if registered == 0 {
                return;
            }
            if let Ok(mut guard) = privacy_hotkey_thread_slot().lock() {
                *guard = Some(tid);
            }
            let mut msg = Msg {
                hwnd: 0,
                message: 0,
                w_param: 0,
                l_param: 0,
                time: 0,
                pt: Point { x: 0, y: 0 },
            };
            while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
                if msg.message == WM_HOTKEY && msg.w_param == HOTKEY_ID as usize {
                    if let Some(app) = APP_HANDLE.get() {
                        use tauri::Manager;
                        if let Some(direct_offer) = app.try_state::<crate::DirectOfferState>() {
                            let _ = direct_offer.0.host_control().exit_local_privacy_screen();
                        }
                    }
                    break;
                }
            }
            unsafe {
                let _ = UnregisterHotKey(0, HOTKEY_ID);
            }
            if let Ok(mut guard) = privacy_hotkey_thread_slot().lock() {
                if *guard == Some(tid) {
                    *guard = None;
                }
            }
        });
}

#[cfg(all(desktop, target_os = "windows"))]
fn stop_windows_privacy_hotkey() {
    const WM_QUIT: u32 = 0x0012;
    #[link(name = "user32")]
    extern "system" {
        fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
    }
    let tid = privacy_hotkey_thread_slot()
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    if let Some(thread_id) = tid {
        unsafe {
            let _ = PostThreadMessageW(thread_id, WM_QUIT, 0, 0);
        }
    }
}

#[cfg(not(all(desktop, target_os = "windows")))]
fn start_windows_privacy_hotkey() {}

#[cfg(not(all(desktop, target_os = "windows")))]
fn stop_windows_privacy_hotkey() {}

#[cfg(all(desktop, target_os = "windows"))]
fn apply_privacy_window_attributes(
    window: &tauri::WebviewWindow,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) -> Result<(), String> {
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_NOACTIVATE: isize = 0x0800_0000;
    const WS_EX_TOPMOST: isize = 0x0000_0008;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowDisplayAffinity(hwnd: isize, dw_affinity: u32) -> i32;
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }

    let hwnd = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    // SAFETY: hwnd belongs to our live Tauri privacy-screen WebviewWindow on Windows.
    let applied = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
    if applied == 0 {
        return Err(
            "Privacy screen capture exclusion requires Windows 10 version 2004 or newer".into(),
        );
    }
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let next_style = ex_style
            | WS_EX_LAYERED
            | WS_EX_TRANSPARENT
            | WS_EX_TOOLWINDOW
            | WS_EX_NOACTIVATE
            | WS_EX_TOPMOST;
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next_style);
        // 保持 100% 不透明遮挡现场，同时配合 WS_EX_TRANSPARENT 使远程鼠标点击直接穿透到底层应用。
        SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x,
            y,
            w as i32,
            h as i32,
            SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_FRAMECHANGED,
        );
    }
    Ok(())
}

#[cfg(all(desktop, target_os = "macos"))]
fn apply_privacy_window_attributes(
    window: &tauri::WebviewWindow,
    _x: i32,
    _y: i32,
    _w: u32,
    _h: u32,
) -> Result<(), String> {
    use std::ffi::{c_char, c_void};

    #[link(name = "objc")]
    extern "C" {
        fn sel_registerName(name: *const c_char) -> *mut c_void;
    }

    let owner = window.clone();
    let (done, rx) = std::sync::mpsc::sync_channel(1);
    window
        .run_on_main_thread(move || {
            let res = owner
                .ns_window()
                .map_err(|e| e.to_string())
                .and_then(|ns_win| unsafe {
                    // 通过 dlsym 解析 objc_msgSend 地址再按具体签名转换，避免与其它模块 extern 声明冲突告警。
                    let msg_send = libc::dlsym(libc::RTLD_DEFAULT, c"objc_msgSend".as_ptr());
                    if msg_send.is_null() {
                        return Err("objc_msgSend symbol unavailable".to_string());
                    }
                    let send_usize: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) =
                        std::mem::transmute(msg_send);
                    let send_isize: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) =
                        std::mem::transmute(msg_send);
                    let send_bool: unsafe extern "C" fn(*mut c_void, *mut c_void, u8) =
                        std::mem::transmute(msg_send);
                    let send_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                        std::mem::transmute(msg_send);
                    // NSWindowSharingNone (0) 将遮罩排除于 CGDisplayCreateImage / ScreenCaptureKit 捕获之外。
                    send_usize(ns_win, sel_registerName(c"setSharingType:".as_ptr()), 0);
                    // 开启鼠标事件穿透，确保远程操控点击直接落到底层桌面窗口。
                    send_bool(
                        ns_win,
                        sel_registerName(c"setIgnoresMouseEvents:".as_ptr()),
                        1,
                    );
                    // NSScreenSaverWindowLevel (1000) 覆盖菜单栏与 Dock。
                    send_isize(ns_win, sel_registerName(c"setLevel:".as_ptr()), 1000);
                    // CanJoinAllSpaces(1<<0) | Stationary(1<<4) | IgnoresCycle(1<<6) | FullScreenAuxiliary(1<<8)。
                    let behavior: usize = (1 << 0) | (1 << 4) | (1 << 6) | (1 << 8);
                    send_usize(
                        ns_win,
                        sel_registerName(c"setCollectionBehavior:".as_ptr()),
                        behavior,
                    );
                    // orderFrontRegardless 展示遮罩而不抢占键盘焦点。
                    send_void(ns_win, sel_registerName(c"orderFrontRegardless".as_ptr()));
                    Ok(())
                });
            let _ = done.send(res);
        })
        .map_err(|e| e.to_string())?;
    rx.recv()
        .map_err(|_| "Privacy screen capture exclusion interrupted".to_string())?
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{
        normalize_display_modes, DisplayModeOption, DisplayModesPayload, HostSystemAction,
    };
    use std::{ffi::c_void, process::Command};

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGGetActiveDisplayList(
            max_displays: u32,
            active_displays: *mut u32,
            display_count: *mut u32,
        ) -> i32;
        fn CGDisplayIsMain(display: u32) -> bool;
        fn CGDisplayCopyDisplayMode(display: u32) -> *const c_void;
        fn CGDisplayCopyAllDisplayModes(display: u32, options: *const c_void) -> *const c_void;
        fn CGDisplayModeGetWidth(mode: *const c_void) -> usize;
        fn CGDisplayModeGetHeight(mode: *const c_void) -> usize;
        fn CGDisplayModeGetRefreshRate(mode: *const c_void) -> f64;
        fn CGDisplayModeIsUsableForDesktopGUI(mode: *const c_void) -> bool;
        fn CGDisplaySetDisplayMode(
            display: u32,
            mode: *const c_void,
            options: *const c_void,
        ) -> i32;
        fn CGDisplayModeRelease(mode: *const c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFArrayGetCount(the_array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    unsafe fn active_displays_sorted() -> Result<Vec<u32>, String> {
        let mut displays = [0_u32; 32];
        let mut count = 0_u32;
        if CGGetActiveDisplayList(32, displays.as_mut_ptr(), &mut count) != 0 || count == 0 {
            return Err("No active macOS displays found".into());
        }
        let mut active = displays[..count as usize].to_vec();
        // 与 `desktop_control::macos_display_ids` 保持完全一致的主屏优先排序。
        active.sort_by_key(|d| (!CGDisplayIsMain(*d), *d));
        Ok(active)
    }

    fn mode_to_option(mode: *const c_void, current: bool) -> Option<DisplayModeOption> {
        if mode.is_null() {
            return None;
        }
        unsafe {
            let w = CGDisplayModeGetWidth(mode) as u32;
            let h = CGDisplayModeGetHeight(mode) as u32;
            let hz_raw = CGDisplayModeGetRefreshRate(mode);
            let hz = if hz_raw.is_finite() && hz_raw > 0.5 {
                Some(hz_raw.round() as u32)
            } else {
                None
            };
            Some(DisplayModeOption {
                width: w,
                height: h,
                refresh_hz: hz,
                current,
            })
        }
    }

    pub fn list_modes(display_index: u32) -> Result<DisplayModesPayload, String> {
        unsafe {
            let displays = active_displays_sorted()?;
            let display_id = *displays
                .get(display_index as usize)
                .ok_or_else(|| "Selected display index does not exist".to_string())?;
            let current_mode_ref = CGDisplayCopyDisplayMode(display_id);
            let current_opt = mode_to_option(current_mode_ref, true);
            if !current_mode_ref.is_null() {
                CGDisplayModeRelease(current_mode_ref);
            }
            let array = CGDisplayCopyAllDisplayModes(display_id, std::ptr::null());
            if array.is_null() {
                return Err("Failed to query macOS display modes".into());
            }
            let count = CFArrayGetCount(array);
            let mut raw = Vec::with_capacity(count.max(0) as usize);
            for i in 0..count {
                let mode_ref = CFArrayGetValueAtIndex(array, i);
                if mode_ref.is_null() || !CGDisplayModeIsUsableForDesktopGUI(mode_ref) {
                    continue;
                }
                if let Some(mut opt) = mode_to_option(mode_ref, false) {
                    if let Some(cur) = current_opt {
                        if opt.width == cur.width && opt.height == cur.height {
                            opt.current = true;
                        }
                    }
                    raw.push(opt);
                }
            }
            CFRelease(array);
            Ok(normalize_display_modes(display_index, raw, current_opt))
        }
    }

    // CGDisplayCopyDisplayMode owns an immutable mode, including HiDPI
    // backing pixels and timing that the wire format cannot represent.
    struct SavedMode(*const c_void);
    // SAFETY: exclusive ownership moves between threads, never shared.
    unsafe impl Send for SavedMode {}
    impl Drop for SavedMode {
        fn drop(&mut self) {
            unsafe { CGDisplayModeRelease(self.0) };
        }
    }

    fn switch_mode(id: u32, mode: *const c_void) -> Result<(), String> {
        let status = unsafe { CGDisplaySetDisplayMode(id, mode, std::ptr::null()) };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("CGDisplaySetDisplayMode returned error {status}"))
        }
    }

    impl SavedMode {
        fn restore(self, id: u32) -> Result<(), String> {
            switch_mode(id, self.0)
        }
    }

    pub fn set_resolution(
        display_index: u32,
        width: u32,
        height: u32,
        refresh_hz: Option<u32>,
        remote: super::RemoteChange<'_>,
    ) -> Result<DisplayModeOption, String> {
        unsafe {
            let displays = active_displays_sorted()?;
            let display_id = *displays
                .get(display_index as usize)
                .ok_or_else(|| "Selected display index does not exist".to_string())?;
            let array = CGDisplayCopyAllDisplayModes(display_id, std::ptr::null());
            if array.is_null() {
                return Err("Failed to query macOS display modes".into());
            }
            let count = CFArrayGetCount(array);
            let mut best: Option<(*const c_void, DisplayModeOption, i64)> = None;
            for i in 0..count {
                let mode_ref = CFArrayGetValueAtIndex(array, i);
                if mode_ref.is_null() || !CGDisplayModeIsUsableForDesktopGUI(mode_ref) {
                    continue;
                }
                let Some(mut opt) = mode_to_option(mode_ref, true) else {
                    continue;
                };
                if opt.width != width || opt.height != height {
                    continue;
                }
                let score = match refresh_hz {
                    Some(target) => {
                        let diff = (i64::from(opt.refresh_hz.unwrap_or(60)) - i64::from(target)).abs();
                        -diff
                    }
                    None => i64::from(opt.refresh_hz.unwrap_or(0)),
                };
                if best.is_none_or(|(_, _, prev_score)| score > prev_score) {
                    opt.current = true;
                    best = Some((mode_ref, opt, score));
                }
            }
            let result = match best {
                Some((mode_ref, applied, _)) => {
                    super::change_mode(
                        remote,
                        display_id.to_string(),
                        || {
                            let original = CGDisplayCopyDisplayMode(display_id);
                            if original.is_null() {
                                return Err("Cannot save current macOS display mode".into());
                            }
                            let saved = SavedMode(original);
                            Ok(Box::new(move || saved.restore(display_id)))
                        },
                        || switch_mode(display_id, mode_ref),
                    ).map(|()| applied)
                }
                None => Err(format!(
                    "Resolution {width}x{height} is not supported on display {}",
                    display_index + 1
                )),
            };
            CFRelease(array);
            result
        }
    }

    pub fn get_speaker_muted() -> Result<bool, String> {
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", "output muted of (get volume settings)"])
            .output()
            .map_err(|e| format!("Failed to read macOS audio state: {e}"))?;
        if !output.status.success() {
            return Err("Failed to read macOS speaker mute state".into());
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        match text.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(format!("Unexpected macOS mute state: {text}")),
        }
    }

    pub fn set_speaker_muted(muted: bool) -> Result<bool, String> {
        let flag = if muted { "true" } else { "false" };
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", &format!("set volume output muted {flag}")])
            .output()
            .map_err(|e| format!("Failed to set macOS speaker mute: {e}"))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(if err.is_empty() {
                "Failed to set macOS speaker mute".into()
            } else {
                err
            });
        }
        Ok(muted)
    }

    pub fn run_system_action(action: HostSystemAction) -> Result<String, String> {
        match action {
            HostSystemAction::LockScreen => {
                // 优先动态加载 login.framework 的 SACLockScreenImmediate 立即锁屏，避免依赖辅助功能权限。
                if unsafe { try_sac_lock_screen_immediate() } {
                    return Ok("Screen lock triggered".into());
                }
                // 回退至 AppleScript 发送锁屏快捷键，若仍受 Accessibility 限制则休眠显示器。
                let ok = Command::new("/usr/bin/osascript")
                    .args([
                        "-e",
                        "tell application \"System Events\" to keystroke \"q\" using {command down, control down}",
                    ])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    return Ok("Screen lock triggered".into());
                }
                let fallback = Command::new("/usr/bin/pmset")
                    .arg("displaysleepnow")
                    .status()
                    .map_err(|e| format!("Failed to lock macOS screen: {e}"))?;
                if fallback.success() {
                    Ok("Display sleep triggered".into())
                } else {
                    Err("Failed to lock macOS screen; verify Accessibility permission".into())
                }
            }
            HostSystemAction::TaskManager => {
                let status = Command::new("/usr/bin/open")
                    .args(["-a", "Activity Monitor"])
                    .status()
                    .map_err(|e| format!("Failed to launch Activity Monitor: {e}"))?;
                if status.success() {
                    Ok("Activity Monitor opened".into())
                } else {
                    Err("Failed to open Activity Monitor".into())
                }
            }
            HostSystemAction::CtrlAltDel => {
                Err("Ctrl+Alt+Del is only supported on Windows target devices".into())
            }
            HostSystemAction::SignOut => {
                let status = Command::new("/usr/bin/osascript")
                    .args(["-e", "tell application \"loginwindow\" to «event aevtrlgo»"])
                    .status()
                    .map_err(|e| format!("Failed to sign out macOS session: {e}"))?;
                if status.success() {
                    Ok("Sign-out initiated".into())
                } else {
                    Err("Failed to initiate macOS sign-out".into())
                }
            }
            HostSystemAction::Sleep => super::run_power_command(
                Command::new("/usr/bin/pmset").arg("sleepnow"),
                "Sleep initiated",
            ),
            HostSystemAction::Restart => super::run_power_command(
                Command::new("/usr/bin/osascript")
                    .args(["-e", "tell application \"System Events\" to restart"]),
                "Restart initiated",
            ),
            HostSystemAction::Shutdown => super::run_power_command(
                Command::new("/usr/bin/osascript")
                    .args(["-e", "tell application \"System Events\" to shut down"]),
                "Shutdown initiated",
            ),
            HostSystemAction::OpenDisplaySettings | HostSystemAction::OpenSoundSettings => {
                unreachable!("Handled before OS dispatch")
            }
        }
    }

    unsafe fn try_sac_lock_screen_immediate() -> bool {
        let Ok(lib) = libloading::Library::new(
            "/System/Library/PrivateFrameworks/login.framework/Versions/A/login",
        ) else {
            return false;
        };
        let Ok(sym) =
            lib.get::<unsafe extern "C" fn()>(b"SACLockScreenImmediate\0")
        else {
            return false;
        };
        sym();
        true
    }

    fn saved_brightness() -> &'static std::sync::Mutex<Vec<(u32, f32)>> {
        static SAVED: std::sync::OnceLock<std::sync::Mutex<Vec<(u32, f32)>>> =
            std::sync::OnceLock::new();
        SAVED.get_or_init(|| std::sync::Mutex::new(Vec::new()))
    }

    /// 优先通过 DisplayServices 调节物理背光至 0.0（不触发休眠锁屏且不被远程键鼠唤醒，截屏保持正常），
    /// 若外接显示器不支持软件背光调节则回退至 pmset displaysleepnow / caffeinate。
    pub fn set_monitor_off(off: bool) -> Result<(), String> {
        if let Ok(lib) = unsafe {
            libloading::Library::new(
                "/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices",
            )
        } {
            let get_fn = unsafe {
                lib.get::<unsafe extern "C" fn(u32, *mut f32) -> i32>(
                    b"DisplayServicesGetBrightness\0",
                )
            };
            let set_fn = unsafe {
                lib.get::<unsafe extern "C" fn(u32, f32) -> i32>(b"DisplayServicesSetBrightness\0")
            };
            if let (Ok(get_brightness), Ok(set_brightness)) = (get_fn, set_fn) {
                if off {
                    if let Ok(displays) = unsafe { active_displays_sorted() } {
                        let mut applied = 0_usize;
                        let mut store = saved_brightness().lock().ok();
                        for display_id in displays {
                            let mut current = 0.0_f32;
                            if unsafe { get_brightness(display_id, &mut current) } == 0 {
                                if let Some(ref mut list) = store {
                                    if !list.iter().any(|(id, _)| *id == display_id) {
                                        list.push((display_id, current));
                                    }
                                }
                                if unsafe { set_brightness(display_id, 0.0) } == 0 {
                                    applied += 1;
                                }
                            }
                        }
                        if applied > 0 {
                            return Ok(());
                        }
                    }
                } else {
                    let entries = saved_brightness()
                        .lock()
                        .ok()
                        .map(|mut list| std::mem::take(&mut *list))
                        .unwrap_or_default();
                    if !entries.is_empty() {
                        let mut restored = 0_usize;
                        for (display_id, prior) in entries {
                            let target = if prior <= 0.01 { 0.5 } else { prior.clamp(0.05, 1.0) };
                            if unsafe { set_brightness(display_id, target) } == 0 {
                                restored += 1;
                            }
                        }
                        if restored > 0 {
                            return Ok(());
                        }
                    }
                }
            }
        }

        let status = if off {
            Command::new("/usr/bin/pmset")
                .arg("displaysleepnow")
                .status()
                .map_err(|e| format!("Failed to sleep macOS display: {e}"))?
        } else {
            // `-u` 模拟用户活动唤醒显示器，`-t 2` 避免长期阻塞电源策略。
            Command::new("/usr/bin/caffeinate")
                .args(["-u", "-t", "2"])
                .status()
                .map_err(|e| format!("Failed to wake macOS display: {e}"))?
        };
        if status.success() {
            Ok(())
        } else {
            Err(if off {
                "Failed to turn off macOS display".into()
            } else {
                "Failed to wake macOS display".into()
            })
        }
    }

    fn betterdisplay_cli_path() -> Option<&'static str> {
        [
            "/opt/homebrew/bin/betterdisplaycli",
            "/usr/local/bin/betterdisplaycli",
            "/Applications/BetterDisplay.app/Contents/MacOS/BetterDisplay",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
    }

    fn betterdisplay_virtual_screens() -> Vec<(String, String)> {
        let Some(cli) = betterdisplay_cli_path() else {
            return Vec::new();
        };
        let Ok(out) = Command::new(cli).args(["get", "-identifiers"]).output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        super::parse_betterdisplay_virtual_screens(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn probe_virtual_displays() -> super::VirtualDisplayProbe {
        let Ok(inv) = crate::system_devices_manager().inventory() else {
            return super::VirtualDisplayProbe {
                backend: "BetterDisplay".into(),
                detail: "Install and start BetterDisplay with CLI access enabled to create real macOS virtual displays.".into(),
                ..Default::default()
            };
        };
        let owned: Vec<String> = inv
            .endpoints
            .into_iter()
            .filter(|e| e.kind == "virtual_display" && e.owned)
            .map(|e| e.id)
            .collect();
        // 合并本会话创建与 BetterDisplay 中预先存在的虚拟屏，避免重启应用后失去可见性与切换入口。
        let mut merged: Vec<(String, String, bool)> = owned
            .iter()
            .map(|id| (id.clone(), id.clone(), true))
            .collect();
        for (id, friendly) in betterdisplay_virtual_screens() {
            if !merged
                .iter()
                .any(|(existing, _, _)| existing.eq_ignore_ascii_case(&id))
            {
                merged.push((id, friendly, false));
            }
        }
        merged.truncate(super::MAX_VIRTUAL_DISPLAYS as usize);

        let displays = crate::desktop_control::enumerate_displays().unwrap_or_default();
        let non_primary_indices: Vec<u32> = displays
            .iter()
            .filter(|d| !d.primary)
            .map(|d| d.index)
            .collect();

        let mut slots = Vec::with_capacity(merged.len());
        for (idx, (id, name, is_owned)) in merged.into_iter().enumerate() {
            slots.push(super::VirtualDisplaySlot {
                slot: (idx + 1) as u8,
                id,
                name,
                display_index: non_primary_indices.get(idx).copied(),
                active: true,
                owned: is_owned,
            });
        }

        super::VirtualDisplayProbe {
            available: inv.virtual_display.available,
            max_count: super::MAX_VIRTUAL_DISPLAYS,
            backend: inv.virtual_display.backend,
            detail: inv.virtual_display.detail,
            slots,
        }
    }

    pub fn set_virtual_displays(
        enabled: bool,
        count: u8,
    ) -> Result<super::VirtualDisplayMutation, String> {
        let manager = crate::system_devices_manager();
        let inv = manager.inventory()?;
        if enabled && !inv.virtual_display.available {
            return Err(inv.virtual_display.detail);
        }
        let mut owned: Vec<String> = inv
            .endpoints
            .into_iter()
            .filter(|e| e.kind == "virtual_display" && e.owned)
            .map(|e| e.id)
            .collect();
        let external_count = betterdisplay_virtual_screens()
            .into_iter()
            .filter(|(id, _)| !owned.iter().any(|o| o.eq_ignore_ascii_case(id)))
            .count();
        let desired = if enabled { count as usize } else { 0 };

        while owned.len() + external_count < desired {
            let updated = manager.act(crate::system_devices::SystemDeviceAction::Create)?;
            owned = updated
                .endpoints
                .into_iter()
                .filter(|e| e.kind == "virtual_display" && e.owned)
                .map(|e| e.id)
                .collect();
        }
        while owned.len() + external_count > desired && !owned.is_empty() {
            let Some(victim) = owned.pop() else { break };
            let _ = manager.act(crate::system_devices::SystemDeviceAction::Remove { id: victim });
        }
        // 等待 CoreGraphics 完成虚拟屏拓扑挂载，确保随后枚举的 display_index 准确对应新屏幕。
        if desired > 0 {
            std::thread::sleep(std::time::Duration::from_millis(350));
        }
        Ok(super::VirtualDisplayMutation {
            owned_ids: owned,
            extended: false,
        })
    }

    pub fn cleanup_virtual_displays(owned_ids: &[String]) {
        let manager = crate::system_devices_manager();
        for id in owned_ids {
            let _ = manager.act(crate::system_devices::SystemDeviceAction::Remove {
                id: id.clone(),
            });
        }
    }

    pub fn list_non_audio_peripherals() -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut cameras = Vec::new();
        if let Ok(out) = Command::new("/usr/sbin/system_profiler")
            .args(["SPCameraDataType", "-json"])
            .output()
        {
            if out.status.success() {
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    if let Some(arr) = json.get("SPCameraDataType").and_then(|v| v.as_array()) {
                        for entry in arr {
                            if let Some(name) = entry.get("_name").and_then(|v| v.as_str()) {
                                cameras.push(name.to_owned());
                            }
                        }
                    }
                }
            }
        }
        let (tablets, gamepads) = Command::new("/usr/sbin/ioreg")
            .args(["-r", "-c", "IOHIDDevice", "-d", "1"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| super::parse_macos_ioreg_hid(&String::from_utf8_lossy(&out.stdout)))
            .unwrap_or_default();
        (cameras, tablets, gamepads)
    }
}

#[cfg(target_os = "windows")]
mod windows_os {
    use super::{
        normalize_display_modes, DisplayModeOption, DisplayModesPayload, HostSystemAction,
    };
    use std::process::Command;
    use windows::Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        Media::Audio::{
            eConsole, eRender, Endpoints::IAudioEndpointVolume, IMMDeviceEnumerator,
            MMDeviceEnumerator,
        },
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
        },
    };
    use windows_sys::Win32::{
        Graphics::Gdi::{
            ChangeDisplaySettingsExW, EnumDisplayDevicesW, EnumDisplaySettingsW, CDS_UPDATEREGISTRY,
            DEVMODEW, DISP_CHANGE_SUCCESSFUL, DISPLAY_DEVICEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP,
            DISPLAY_DEVICE_PRIMARY_DEVICE, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH,
            ENUM_CURRENT_SETTINGS,
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryA},
        UI::Input::KeyboardAndMouse::BlockInput,
    };

    #[link(name = "user32")]
    extern "system" {
        fn LockWorkStation() -> i32;
    }

    fn attached_display_devices() -> Result<Vec<Vec<u16>>, String> {
        let mut items: Vec<(bool, Vec<u16>)> = Vec::new();
        for index in 0..32_u32 {
            let mut dev: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
            dev.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
            let ok = unsafe { EnumDisplayDevicesW(std::ptr::null(), index, &mut dev, 0) };
            if ok == 0 {
                break;
            }
            if dev.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP == 0 {
                continue;
            }
            let is_primary = (dev.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0;
            items.push((is_primary, dev.DeviceName.to_vec()));
        }
        items.sort_by_key(|(primary, _)| !*primary);
        if items.is_empty() {
            return Err("No active Windows displays found".into());
        }
        Ok(items.into_iter().map(|(_, name)| name).collect())
    }

    pub fn list_modes(display_index: u32) -> Result<DisplayModesPayload, String> {
        let devices = attached_display_devices()?;
        let name = devices
            .get(display_index as usize)
            .ok_or_else(|| "Selected display index does not exist".to_string())?;
        let mut current_mode: DEVMODEW = unsafe { std::mem::zeroed() };
        current_mode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        let current_opt = if unsafe {
            EnumDisplaySettingsW(name.as_ptr(), ENUM_CURRENT_SETTINGS, &mut current_mode)
        } != 0
        {
            Some(DisplayModeOption {
                width: current_mode.dmPelsWidth,
                height: current_mode.dmPelsHeight,
                refresh_hz: (current_mode.dmDisplayFrequency > 0)
                    .then_some(current_mode.dmDisplayFrequency),
                current: true,
            })
        } else {
            None
        };

        let mut raw = Vec::new();
        for mode_idx in 0..512_u32 {
            let mut mode: DEVMODEW = unsafe { std::mem::zeroed() };
            mode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            if unsafe { EnumDisplaySettingsW(name.as_ptr(), mode_idx, &mut mode) } == 0 {
                break;
            }
            let is_current = current_opt.is_some_and(|cur| {
                cur.width == mode.dmPelsWidth && cur.height == mode.dmPelsHeight
            });
            raw.push(DisplayModeOption {
                width: mode.dmPelsWidth,
                height: mode.dmPelsHeight,
                refresh_hz: (mode.dmDisplayFrequency > 0).then_some(mode.dmDisplayFrequency),
                current: is_current,
            });
        }
        Ok(normalize_display_modes(display_index, raw, current_opt))
    }

    pub fn set_resolution(
        display_index: u32,
        width: u32,
        height: u32,
        refresh_hz: Option<u32>,
        remote: super::RemoteChange<'_>,
    ) -> Result<DisplayModeOption, String> {
        let devices = attached_display_devices()?;
        let name = devices
            .get(display_index as usize)
            .ok_or_else(|| "Selected display index does not exist".to_string())?;

        let mut best: Option<(DEVMODEW, DisplayModeOption, i64)> = None;
        for mode_idx in 0..512_u32 {
            let mut mode: DEVMODEW = unsafe { std::mem::zeroed() };
            mode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            if unsafe { EnumDisplaySettingsW(name.as_ptr(), mode_idx, &mut mode) } == 0 {
                break;
            }
            if mode.dmPelsWidth != width || mode.dmPelsHeight != height {
                continue;
            }
            let freq = (mode.dmDisplayFrequency > 0).then_some(mode.dmDisplayFrequency);
            let score = match refresh_hz {
                Some(target) => -(i64::from(freq.unwrap_or(60)) - i64::from(target)).abs(),
                None => i64::from(freq.unwrap_or(0)),
            };
            if best.is_none_or(|(_, _, prev)| score > prev) {
                best = Some((
                    mode,
                    DisplayModeOption {
                        width,
                        height,
                        refresh_hz: freq,
                        current: true,
                    },
                    score,
                ));
            }
        }

        let (mut chosen, applied, _) = best.ok_or_else(|| {
            format!(
                "Resolution {width}x{height} is not supported on display {}",
                display_index + 1
            )
        })?;
        chosen.dmFields = DM_PELSWIDTH
            | DM_PELSHEIGHT
            | if chosen.dmDisplayFrequency > 0 {
                DM_DISPLAYFREQUENCY
            } else {
                0
            };
        let flags = if remote.is_some() {
            0
        } else {
            CDS_UPDATEREGISTRY
        };
        super::change_mode(
            remote,
            String::from_utf16_lossy(name)
                .trim_end_matches('\0')
                .to_owned(),
            || {
                let mut original: DEVMODEW = unsafe { std::mem::zeroed() };
                original.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
                if unsafe {
                    EnumDisplaySettingsW(name.as_ptr(), ENUM_CURRENT_SETTINGS, &mut original)
                } == 0
                {
                    return Err("Cannot save current Windows display mode".into());
                }
                let device = name.clone();
                Ok(Box::new(move || switch_mode(&device, &original, 0)))
            },
            || switch_mode(name, &chosen, flags),
        )?;
        Ok(applied)
    }

    fn switch_mode(name: &[u16], mode: &DEVMODEW, flags: u32) -> Result<(), String> {
        let status = unsafe {
            ChangeDisplaySettingsExW(name.as_ptr(), mode, 0, flags, std::ptr::null())
        };
        if status == DISP_CHANGE_SUCCESSFUL {
            Ok(())
        } else {
            Err(format!(
                "ChangeDisplaySettingsExW failed with status code {status}"
            ))
        }
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn init_com() -> Result<ComGuard, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_ok() {
            Ok(ComGuard(true))
        } else if hr == RPC_E_CHANGED_MODE {
            // 若当前线程已以 STA 模式初始化，则复用当前套间并避免配对错误调用 CoUninitialize。
            Ok(ComGuard(false))
        } else {
            Err(format!("Failed to initialize Windows audio COM: {hr:?}"))
        }
    }

    fn default_endpoint_volume() -> Result<(ComGuard, IAudioEndpointVolume), String> {
        let guard = init_com()?;
        let volume: IAudioEndpointVolume = unsafe {
            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                    .map_err(|e| format!("WASAPI enumerator unavailable: {e}"))?;
            let device = enumerator
                .GetDefaultAudioEndpoint(eRender, eConsole)
                .map_err(|e| format!("No default playback audio device found: {e}"))?;
            device
                .Activate(CLSCTX_ALL, None)
                .map_err(|e| format!("Audio endpoint volume interface unavailable: {e}"))?
        };
        Ok((guard, volume))
    }

    pub fn get_speaker_muted() -> Result<bool, String> {
        let (_guard, volume) = default_endpoint_volume()?;
        let muted = unsafe { volume.GetMute() }
            .map_err(|e| format!("Failed to query speaker mute state: {e}"))?;
        Ok(muted.as_bool())
    }

    pub fn set_speaker_muted(muted: bool) -> Result<bool, String> {
        let (_guard, volume) = default_endpoint_volume()?;
        unsafe { volume.SetMute(muted, std::ptr::null()) }
            .map_err(|e| format!("Failed to update Windows speaker mute state: {e}"))?;
        Ok(muted)
    }

    pub fn set_input_blocked(blocked: bool) -> Result<(), String> {
        let ok = unsafe { BlockInput(i32::from(blocked)) };
        if ok == 0 {
            if blocked {
                return Err(
                    "Blocking local keyboard and mouse requires administrator privileges on Windows"
                        .into(),
                );
            }
            return Err("Failed to unblock local keyboard and mouse".into());
        }
        Ok(())
    }

    pub fn run_system_action(action: HostSystemAction) -> Result<String, String> {
        match action {
            HostSystemAction::LockScreen => {
                if unsafe { LockWorkStation() } != 0 {
                    Ok("Workstation locked".into())
                } else {
                    Err("Failed to lock Windows workstation".into())
                }
            }
            HostSystemAction::TaskManager => {
                Command::new("taskmgr.exe")
                    .spawn()
                    .map_err(|e| format!("Failed to launch Task Manager: {e}"))?;
                Ok("Task Manager opened".into())
            }
            HostSystemAction::CtrlAltDel => {
                // SendSAS 仅在具备 SYSTEM 服务权限或相应组策略且清单声明 uiAccess 时生效，动态探测避免硬链接失败。
                let module = unsafe { LoadLibraryA(b"sas.dll\0".as_ptr()) };
                if module == 0 {
                    return Err(
                        "Windows Ctrl+Alt+Del (SendSAS) requires running aixnn as a Windows system service"
                            .into(),
                    );
                }
                let proc = unsafe { GetProcAddress(module, b"SendSAS\0".as_ptr()) };
                if let Some(func) = proc {
                    let send_sas: unsafe extern "system" fn(i32) =
                        unsafe { std::mem::transmute(func) };
                    unsafe { send_sas(0) };
                    Ok("Windows Secure Attention Sequence triggered".into())
                } else {
                    Err("SendSAS entry point not found in sas.dll".into())
                }
            }
            HostSystemAction::SignOut => {
                Command::new("shutdown.exe")
                    .args(["/l"])
                    .spawn()
                    .map_err(|e| format!("Failed to sign out Windows session: {e}"))?;
                Ok("Sign-out initiated".into())
            }
            HostSystemAction::Sleep => suspend_system(),
            HostSystemAction::Restart => super::run_power_command(
                Command::new("shutdown.exe").args(["/r", "/t", "0"]),
                "Restart initiated",
            ),
            HostSystemAction::Shutdown => super::run_power_command(
                Command::new("shutdown.exe").args(["/s", "/t", "0"]),
                "Shutdown initiated",
            ),
            HostSystemAction::OpenDisplaySettings | HostSystemAction::OpenSoundSettings => {
                unreachable!("Handled before OS dispatch")
            }
        }
    }

    fn suspend_system() -> Result<String, String> {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, ERROR_SUCCESS},
            Security::{
                AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
                SE_SHUTDOWN_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
            },
            System::{
                Power::SetSuspendState,
                Threading::{GetCurrentProcess, OpenProcessToken},
            },
        };

        // Enable an already granted shutdown privilege only for this call, then restore it.
        let failure = "Failed to initiate system power action";
        unsafe {
            let mut requested: TOKEN_PRIVILEGES = std::mem::zeroed();
            requested.PrivilegeCount = 1;
            requested.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            let mut token = 0;
            if LookupPrivilegeValueW(null(), SE_SHUTDOWN_NAME, &mut requested.Privileges[0].Luid)
                == 0
                || OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                    &mut token,
                ) == 0
            {
                return Err(failure.into());
            }
            let mut previous: TOKEN_PRIVILEGES = std::mem::zeroed();
            let mut size = std::mem::size_of::<TOKEN_PRIVILEGES>() as u32;
            let enabled =
                AdjustTokenPrivileges(token, 0, &requested, size, &mut previous, &mut size) != 0
                    && GetLastError() == ERROR_SUCCESS;
            // Sleep (not hibernation), without forcing suspension or disabling wake events.
            let suspended = enabled && SetSuspendState(0, 0, 0) != 0;
            if enabled {
                AdjustTokenPrivileges(token, 0, &previous, 0, null_mut(), null_mut());
            }
            CloseHandle(token);
            if suspended {
                Ok("Sleep initiated".into())
            } else {
                Err(failure.into())
            }
        }
    }

    /// 尝试通过 DDC/CI（dxva2.dll VCP 0xD6）直接关闭/唤醒物理显示器电源（不被远程键鼠唤醒且不影响 DXGI 抓屏）；
    /// 若面板不支持 DDC/CI（例如笔记本内置 eDP），则回退至系统 SC_MONITORPOWER 指令。
    fn try_ddcci_monitor_power(vcp_power_value: u32) -> usize {
        #[repr(C)]
        struct PhysicalMonitor {
            h_physical_monitor: isize,
            sz_physical_monitor_description: [u16; 128],
        }
        #[repr(C)]
        struct Rect {
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn EnumDisplayMonitors(
                hdc: isize,
                lprc_clip: *const Rect,
                lpfn_enum: unsafe extern "system" fn(isize, isize, *mut Rect, isize) -> i32,
                dw_data: isize,
            ) -> i32;
        }
        unsafe extern "system" fn collect_hmonitor(
            hmonitor: isize,
            _hdc: isize,
            _rect: *mut Rect,
            dw_data: isize,
        ) -> i32 {
            let list = &mut *(dw_data as *mut Vec<isize>);
            list.push(hmonitor);
            1
        }

        let Ok(dxva2) = (unsafe { libloading::Library::new("dxva2.dll") }) else {
            return 0;
        };
        let (Ok(get_num), Ok(get_phys), Ok(set_vcp), Ok(destroy_phys)) = (
            unsafe {
                dxva2.get::<unsafe extern "system" fn(isize, *mut u32) -> i32>(
                    b"GetNumberOfPhysicalMonitorsFromHMONITOR\0",
                )
            },
            unsafe {
                dxva2.get::<unsafe extern "system" fn(isize, u32, *mut PhysicalMonitor) -> i32>(
                    b"GetPhysicalMonitorsFromHMONITOR\0",
                )
            },
            unsafe {
                dxva2.get::<unsafe extern "system" fn(isize, u8, u32) -> i32>(b"SetVCPFeature\0")
            },
            unsafe {
                dxva2.get::<unsafe extern "system" fn(u32, *mut PhysicalMonitor) -> i32>(
                    b"DestroyPhysicalMonitors\0",
                )
            },
        ) else {
            return 0;
        };

        let mut hmonitors: Vec<isize> = Vec::new();
        unsafe {
            let _ = EnumDisplayMonitors(
                0,
                std::ptr::null(),
                collect_hmonitor,
                (&mut hmonitors as *mut Vec<isize>) as isize,
            );
        }
        let mut applied = 0_usize;
        for hmon in hmonitors {
            let mut count = 0_u32;
            if unsafe { get_num(hmon, &mut count) } == 0 || count == 0 {
                continue;
            }
            let mut phys: Vec<PhysicalMonitor> = (0..count)
                .map(|_| PhysicalMonitor {
                    h_physical_monitor: 0,
                    sz_physical_monitor_description: [0; 128],
                })
                .collect();
            if unsafe { get_phys(hmon, count, phys.as_mut_ptr()) } == 0 {
                continue;
            }
            for item in &phys {
                // VCP 0xD6: Power Mode（1=On, 4=Standby/Off）。
                if unsafe { set_vcp(item.h_physical_monitor, 0xD6, vcp_power_value) } != 0 {
                    applied += 1;
                }
            }
            unsafe {
                let _ = destroy_phys(count, phys.as_mut_ptr());
            }
        }
        applied
    }

    pub fn set_monitor_off(off: bool) -> Result<(), String> {
        const HWND_BROADCAST: isize = 0xffff;
        const WM_SYSCOMMAND: u32 = 0x0112;
        const SC_MONITORPOWER: usize = 0xf170;
        const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
        const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
        const MOUSEEVENTF_MOVE: u32 = 0x0001;

        #[link(name = "user32")]
        extern "system" {
            fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
            fn mouse_event(dw_flags: u32, dx: u32, dy: u32, dw_data: u32, dw_extra_info: usize);
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn SetThreadExecutionState(es_flags: u32) -> u32;
        }

        if off {
            if try_ddcci_monitor_power(4) > 0 {
                return Ok(());
            }
            // 使用异步 PostMessageW 避免部分显卡驱动在 SendMessageW 下挂起工作线程。
            let ok = unsafe { PostMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, 2) };
            if ok == 0 {
                return Err("Failed to send Windows monitor power-off command".into());
            }
        } else {
            let _ = try_ddcci_monitor_power(1);
            unsafe {
                let _ = PostMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1);
                let _ = SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
                // 零偏移鼠标移动事件用于兼容部分忽略 SC_MONITORPOWER(-1) 的笔记本屏幕。
                mouse_event(MOUSEEVENTF_MOVE, 0, 0, 0, 0);
            }
        }
        Ok(())
    }

    fn is_virtual_display_string(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        [
            "virtual",
            "idd",
            "parsec",
            "todesk",
            "sudomaker",
            "amyuni",
            "spacedesk",
            "mtt",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
    }

    fn enumerate_virtual_display_devices() -> Vec<(String, String, Option<u32>, bool)> {
        let attached = attached_display_devices().unwrap_or_default();
        let mut results = Vec::new();
        for index in 0..32_u32 {
            let mut dev: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
            dev.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
            let ok = unsafe { EnumDisplayDevicesW(std::ptr::null(), index, &mut dev, 0) };
            if ok == 0 {
                break;
            }
            let dev_name_len = dev
                .DeviceName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dev.DeviceName.len());
            let dev_str_len = dev
                .DeviceString
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dev.DeviceString.len());
            let dev_name = String::from_utf16_lossy(&dev.DeviceName[..dev_name_len]);
            let dev_string = String::from_utf16_lossy(&dev.DeviceString[..dev_str_len]);
            if !is_virtual_display_string(&dev_string) && !is_virtual_display_string(&dev_name) {
                continue;
            }
            let active = (dev.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) != 0;
            let display_index = attached
                .iter()
                .position(|item| item == &dev.DeviceName)
                .map(|i| i as u32);
            results.push((dev_name, dev_string, display_index, active));
        }
        results
    }

    pub fn probe_virtual_displays(for_change: bool) -> super::VirtualDisplayProbe {
        static HINT: super::OnceLock<super::Mutex<super::AdapterHint>> = super::OnceLock::new();
        let devices = enumerate_virtual_display_devices();
        let inventory = || crate::system_devices_manager()
            .inventory()
            .is_ok_and(|inv| inv.virtual_display.available);
        // Native display enumeration is authoritative for attached outputs.
        // Explicit topology changes always recheck a missing adapter.
        let available = !devices.is_empty() || if for_change {
            inventory()
        } else {
            HINT.get_or_init(Default::default).lock()
                .is_ok_and(|mut hint| hint.poll(inventory))
        };
        let slots: Vec<super::VirtualDisplaySlot> = devices
            .into_iter()
            .take(super::MAX_VIRTUAL_DISPLAYS as usize)
            .enumerate()
            .map(|(idx, (id, name, display_index, active))| super::VirtualDisplaySlot {
                slot: (idx + 1) as u8,
                id,
                name,
                display_index,
                active,
                owned: false,
            })
            .collect();
        let max_count = if available {
            slots.len().max(1).min(super::MAX_VIRTUAL_DISPLAYS as usize) as u8
        } else {
            0
        };
        let detail = if available {
            "Windows virtual display adapter detected. Extend switches display topology via DisplaySwitch.".into()
        } else {
            "No active Windows virtual display driver (IDD) detected. Install a virtual display driver first.".into()
        };
        super::VirtualDisplayProbe {
            available,
            max_count,
            backend: "Windows IDD".into(),
            detail,
            slots,
        }
    }

    /// 通过 QueryDisplayConfig / SetDisplayConfig 精确启停指定数量（1–2 块）虚拟显示路径，
    /// 关闭时仅停用虚拟路径而保留用户的第二块物理显示器。
    fn try_set_virtual_paths_via_ccd(enabled: bool, count: u8) -> Result<bool, String> {
        const QDC_ALL_PATHS: u32 = 0x0000_0001;
        const DISPLAYCONFIG_PATH_ACTIVE: u32 = 0x0000_0001;
        const DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME: u32 = 2;
        const SDC_APPLY: u32 = 0x0000_0080;
        const SDC_USE_SUPPLIED_DISPLAY_CONFIG: u32 = 0x0000_0020;
        const SDC_ALLOW_CHANGES: u32 = 0x0000_0400;
        const SDC_SAVE_TO_DATABASE: u32 = 0x0000_0200;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Luid {
            low_part: u32,
            high_part: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Rational {
            numerator: u32,
            denominator: u32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SourceInfo {
            adapter_id: Luid,
            id: u32,
            mode_info_idx: u32,
            status_flags: u32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct TargetInfo {
            adapter_id: Luid,
            id: u32,
            mode_info_idx: u32,
            output_technology: u32,
            rotation: u32,
            scaling: u32,
            refresh_rate: Rational,
            scan_line_ordering: u32,
            target_available: i32,
            status_flags: u32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct PathInfo {
            source_info: SourceInfo,
            target_info: TargetInfo,
            flags: u32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct ModeInfoOpaque {
            raw: [u8; 64],
        }
        #[repr(C)]
        struct DeviceInfoHeader {
            info_type: u32,
            size: u32,
            adapter_id: Luid,
            id: u32,
        }
        #[repr(C)]
        struct TargetDeviceName {
            header: DeviceInfoHeader,
            flags: u32,
            output_technology: u32,
            edid_manufacture_id: u16,
            edid_product_code_id: u16,
            connector_instance: u32,
            monitor_friendly_device_name: [u16; 64],
            monitor_device_path: [u16; 128],
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetDisplayConfigBufferSizes(
                flags: u32,
                num_path_array_elements: *mut u32,
                num_mode_info_array_elements: *mut u32,
            ) -> i32;
            fn QueryDisplayConfig(
                flags: u32,
                num_path_array_elements: *mut u32,
                path_array: *mut PathInfo,
                num_mode_info_array_elements: *mut u32,
                mode_info_array: *mut ModeInfoOpaque,
                current_topology_id: *mut u32,
            ) -> i32;
            fn DisplayConfigGetDeviceInfo(request_packet: *mut DeviceInfoHeader) -> i32;
            fn SetDisplayConfig(
                num_path_array_elements: u32,
                path_array: *const PathInfo,
                num_mode_info_array_elements: u32,
                mode_info_array: *const ModeInfoOpaque,
                flags: u32,
            ) -> i32;
        }

        let mut path_count = 0_u32;
        let mut mode_count = 0_u32;
        if unsafe { GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &mut path_count, &mut mode_count) }
            != 0
            || path_count == 0
        {
            return Ok(false);
        }
        let mut paths = vec![
            PathInfo {
                source_info: SourceInfo {
                    adapter_id: Luid {
                        low_part: 0,
                        high_part: 0,
                    },
                    id: 0,
                    mode_info_idx: 0,
                    status_flags: 0,
                },
                target_info: TargetInfo {
                    adapter_id: Luid {
                        low_part: 0,
                        high_part: 0,
                    },
                    id: 0,
                    mode_info_idx: 0,
                    output_technology: 0,
                    rotation: 0,
                    scaling: 0,
                    refresh_rate: Rational {
                        numerator: 0,
                        denominator: 0,
                    },
                    scan_line_ordering: 0,
                    target_available: 0,
                    status_flags: 0,
                },
                flags: 0,
            };
            path_count as usize
        ];
        let mut modes = vec![ModeInfoOpaque { raw: [0; 64] }; mode_count as usize];
        if unsafe {
            QueryDisplayConfig(
                QDC_ALL_PATHS,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            return Ok(false);
        }
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);

        let mut matched_virtual_targets: Vec<(u32, i32, u32)> = Vec::new();
        let mut changed = false;
        let target_limit = if enabled { count as usize } else { 0 };
        for path in &mut paths {
            let mut name_req: TargetDeviceName = unsafe { std::mem::zeroed() };
            name_req.header = DeviceInfoHeader {
                info_type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
                size: std::mem::size_of::<TargetDeviceName>() as u32,
                adapter_id: path.target_info.adapter_id,
                id: path.target_info.id,
            };
            if unsafe { DisplayConfigGetDeviceInfo(&mut name_req.header) } != 0 {
                continue;
            }
            let friendly_len = name_req
                .monitor_friendly_device_name
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(64);
            let path_len = name_req
                .monitor_device_path
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(128);
            let friendly = String::from_utf16_lossy(&name_req.monitor_friendly_device_name[..friendly_len]);
            let dev_path = String::from_utf16_lossy(&name_req.monitor_device_path[..path_len]);
            if !is_virtual_display_string(&friendly) && !is_virtual_display_string(&dev_path) {
                continue;
            }
            let key = (
                path.target_info.adapter_id.low_part,
                path.target_info.adapter_id.high_part,
                path.target_info.id,
            );
            let ordinal = match matched_virtual_targets.iter().position(|k| *k == key) {
                Some(idx) => idx,
                None => {
                    matched_virtual_targets.push(key);
                    matched_virtual_targets.len() - 1
                }
            };
            if ordinal < target_limit {
                if (path.flags & DISPLAYCONFIG_PATH_ACTIVE) == 0 {
                    path.flags |= DISPLAYCONFIG_PATH_ACTIVE;
                    changed = true;
                }
            } else if (path.flags & DISPLAYCONFIG_PATH_ACTIVE) != 0 {
                path.flags &= !DISPLAYCONFIG_PATH_ACTIVE;
                changed = true;
            }
        }
        if matched_virtual_targets.is_empty() {
            return Ok(false);
        }
        if !changed {
            return Ok(true);
        }
        let status = unsafe {
            SetDisplayConfig(
                paths.len() as u32,
                paths.as_ptr(),
                modes.len() as u32,
                modes.as_ptr(),
                SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES | SDC_SAVE_TO_DATABASE,
            )
        };
        Ok(status == 0)
    }

    pub fn set_virtual_displays(
        enabled: bool,
        count: u8,
    ) -> Result<super::VirtualDisplayMutation, String> {
        let probe = probe_virtual_displays(true);
        if enabled && !probe.available {
            return Err(probe.detail);
        }
        // 优先使用 CCD API 精确控制虚拟路径数量且不误关第二块物理显示器。
        if try_set_virtual_paths_via_ccd(enabled, count).unwrap_or(false) {
            if enabled {
                std::thread::sleep(std::time::Duration::from_millis(350));
            }
            return Ok(super::VirtualDisplayMutation {
                owned_ids: Vec::new(),
                extended: enabled,
            });
        }
        let sys_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| "SystemRoot unavailable".to_string())?;
        let display_switch = sys_root.join("System32/DisplaySwitch.exe");
        if !display_switch.is_file() {
            return Err("DisplaySwitch.exe is unavailable on this Windows host".into());
        }
        if !enabled {
            // 仅在检测到物理非虚拟显示器时切回 `/internal`，避免无头机黑屏。
            let attached = attached_display_devices().unwrap_or_default();
            let has_physical = attached.iter().any(|dev_name| {
                !probe.slots.iter().any(|slot| {
                    slot.id
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .eq(dev_name.iter().take_while(|&&c| c != 0).copied().chain(std::iter::once(0)))
                })
            });
            if !has_physical {
                return Err("No physical display available to switch back to internal mode".into());
            }
        }
        let arg = if enabled { "/extend" } else { "/internal" };
        let status = Command::new(&display_switch)
            .arg(arg)
            .status()
            .map_err(|e| format!("Failed to invoke DisplaySwitch.exe: {e}"))?;
        if !status.success() {
            return Err(format!("DisplaySwitch.exe {arg} failed"));
        }
        if enabled {
            std::thread::sleep(std::time::Duration::from_millis(350));
        }
        Ok(super::VirtualDisplayMutation {
            owned_ids: Vec::new(),
            extended: enabled,
        })
    }

    pub fn list_non_audio_peripherals() -> (Vec<String>, Vec<String>, Vec<String>) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .map(|p| p.join("System32/WindowsPowerShell/v1.0/powershell.exe"));
        let Some(ps_path) = ps.filter(|p| p.is_file()) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let script = concat!(
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ",
            "$OutputEncoding = [Console]::OutputEncoding; ",
            "Get-CimInstance Win32_PnPEntity | ",
            "Where-Object { $_.PNPClass -in @('Camera','Image','HIDClass','USB','XboxComposite','Tablet') } | ",
            "Select-Object Name,PNPClass,Status | ConvertTo-Json -Compress"
        );
        let Ok(out) = Command::new(ps_path)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        if !out.status.success() {
            return (Vec::new(), Vec::new(), Vec::new());
        }
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        super::parse_windows_peripherals_json(&json)
    }
}

#[cfg(target_os = "linux")]
mod linux_os {
    use super::{
        normalize_display_modes, DisplayModeOption, DisplayModesPayload, HostSystemAction,
    };
    use std::process::Command;

    struct OutputModes {
        name: String,
        primary: bool,
        original: Option<(String, String)>,
        modes: Vec<DisplayModeOption>,
    }

    fn query_xrandr_outputs() -> Result<Vec<OutputModes>, String> {
        let out = Command::new("xrandr")
            .arg("--query")
            .output()
            .map_err(|e| format!("xrandr is unavailable: {e}"))?;
        if !out.status.success() {
            return Err("xrandr failed to enumerate outputs".into());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut outputs: Vec<OutputModes> = Vec::new();
        let mut current: Option<OutputModes> = None;

        for line in stdout.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                if let Some(done) = current.take() {
                    outputs.push(done);
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && parts[1] == "connected" {
                    current = Some(OutputModes {
                        name: parts[0].to_owned(),
                        original: None,
                        primary: parts.iter().any(|token| *token == "primary"),
                        modes: Vec::new(),
                    });
                }
                continue;
            }
            let Some(ref mut out_entry) = current else {
                continue;
            };
            let trimmed = line.trim();
            let Some(res_token) = trimmed.split_whitespace().next() else {
                continue;
            };
            if let Some(rate) = trimmed.split_whitespace().skip(1).find(|s| s.contains('*')) {
                let rate = rate.trim_end_matches(['*', '+']);
                if rate.parse::<f64>().is_ok() {
                    out_entry.original = Some((res_token.to_owned(), rate.to_owned()));
                }
            }
            let Some((w_str, h_str)) = res_token.split_once('x') else {
                continue;
            };
            let (Ok(width), Ok(height)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) else {
                continue;
            };
            let is_cur = trimmed.contains('*');
            let hz = trimmed
                .split_whitespace()
                .skip(1)
                .filter_map(|tok| tok.trim_end_matches(['*', '+']).parse::<f64>().ok())
                .map(|v| v.round() as u32)
                .max();
            out_entry.modes.push(DisplayModeOption {
                width,
                height,
                refresh_hz: hz,
                current: is_cur,
            });
        }
        if let Some(done) = current {
            outputs.push(done);
        }
        outputs.sort_by_key(|item| !item.primary);
        if outputs.is_empty() {
            return Err("No connected xrandr displays found".into());
        }
        Ok(outputs)
    }

    pub fn list_modes(display_index: u32) -> Result<DisplayModesPayload, String> {
        let outputs = query_xrandr_outputs()?;
        let output = outputs
            .into_iter()
            .nth(display_index as usize)
            .ok_or_else(|| "Selected display index does not exist".to_string())?;
        let current = output.modes.iter().find(|m| m.current).copied();
        Ok(normalize_display_modes(display_index, output.modes, current))
    }

    pub fn set_resolution(
        display_index: u32,
        width: u32,
        height: u32,
        refresh_hz: Option<u32>,
        remote: super::RemoteChange<'_>,
    ) -> Result<DisplayModeOption, String> {
        let outputs = query_xrandr_outputs()?;
        let output = outputs
            .into_iter()
            .nth(display_index as usize)
            .ok_or_else(|| "Selected display index does not exist".to_string())?;
        let mode_arg = format!("{width}x{height}");
        let rate = refresh_hz.map(|hz| hz.to_string());
        super::change_mode(
            remote,
            output.name.clone(),
            || {
                let (mode, hz) = output.original.ok_or("Cannot save current xrandr mode")?;
                let name = output.name.clone();
                Ok(Box::new(move || switch_mode(&name, &mode, Some(&hz))))
            },
            || switch_mode(&output.name, &mode_arg, rate.as_deref()),
        )?;
        Ok(DisplayModeOption {
            width,
            height,
            refresh_hz,
            current: true,
        })
    }

    fn switch_mode(name: &str, mode: &str, rate: Option<&str>) -> Result<(), String> {
        let mut command = Command::new("xrandr");
        command.args(["--output", name, "--mode", mode]);
        if let Some(hz) = rate {
            command.args(["--rate", hz]);
        }
        let status = command
            .status()
            .map_err(|e| format!("Failed to invoke xrandr: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("xrandr rejected mode {mode} on {name}"))
        }
    }

    pub fn get_speaker_muted() -> Result<bool, String> {
        if let Ok(out) = Command::new("wpctl")
            .args(["get-volume", "@DEFAULT_AUDIO_SINK@"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                return Ok(text.contains("[MUTED]"));
            }
        }
        let out = Command::new("pactl")
            .args(["get-sink-mute", "@DEFAULT_SINK@"])
            .output()
            .map_err(|e| format!("Audio control (wpctl/pactl) unavailable: {e}"))?;
        if !out.status.success() {
            return Err("Failed to query Linux speaker mute state".into());
        }
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        Ok(text.contains("yes"))
    }

    pub fn set_speaker_muted(muted: bool) -> Result<bool, String> {
        let flag = if muted { "1" } else { "0" };
        if let Ok(status) = Command::new("wpctl")
            .args(["set-mute", "@DEFAULT_AUDIO_SINK@", flag])
            .status()
        {
            if status.success() {
                return Ok(muted);
            }
        }
        let status = Command::new("pactl")
            .args(["set-sink-mute", "@DEFAULT_SINK@", flag])
            .status()
            .map_err(|e| format!("Audio control (wpctl/pactl) unavailable: {e}"))?;
        if status.success() {
            Ok(muted)
        } else {
            Err("Failed to set Linux speaker mute state".into())
        }
    }

    pub fn run_system_action(action: HostSystemAction) -> Result<String, String> {
        match action {
            HostSystemAction::LockScreen => {
                if Command::new("loginctl")
                    .arg("lock-session")
                    .status()
                    .is_ok_and(|s| s.success())
                    || Command::new("xdg-screensaver")
                        .arg("lock")
                        .status()
                        .is_ok_and(|s| s.success())
                {
                    Ok("Screen lock triggered".into())
                } else {
                    Err("Failed to lock Linux session".into())
                }
            }
            HostSystemAction::TaskManager => {
                for bin in [
                    "gnome-system-monitor",
                    "plasma-systemmonitor",
                    "ksysguard",
                    "xfce4-taskmanager",
                ] {
                    if Command::new(bin).spawn().is_ok() {
                        return Ok("System monitor opened".into());
                    }
                }
                Err("No supported Linux system monitor binary was found".into())
            }
            HostSystemAction::CtrlAltDel => {
                Err("Ctrl+Alt+Del is only supported on Windows target devices".into())
            }
            HostSystemAction::SignOut => {
                let user = std::env::var("USER").unwrap_or_default();
                if (!user.is_empty()
                    && Command::new("loginctl")
                        .args(["terminate-user", &user])
                        .status()
                        .is_ok_and(|s| s.success()))
                    || Command::new("gnome-session-quit")
                        .args(["--logout", "--no-prompt"])
                        .status()
                        .is_ok_and(|s| s.success())
                {
                    Ok("Sign-out initiated".into())
                } else {
                    Err("Failed to initiate Linux sign-out".into())
                }
            }
            HostSystemAction::Sleep => super::run_power_command(
                Command::new("systemctl").arg("suspend"),
                "Sleep initiated",
            ),
            HostSystemAction::Restart => super::run_power_command(
                Command::new("systemctl").arg("reboot"),
                "Restart initiated",
            ),
            HostSystemAction::Shutdown => super::run_power_command(
                Command::new("systemctl").arg("poweroff"),
                "Shutdown initiated",
            ),
            HostSystemAction::OpenDisplaySettings | HostSystemAction::OpenSoundSettings => {
                unreachable!("Handled before OS dispatch")
            }
        }
    }

    pub fn supports_dpms() -> bool {
        if std::env::var_os("DISPLAY").is_none() {
            return false;
        }
        std::path::Path::new("/usr/bin/xset").is_file()
            || std::path::Path::new("/bin/xset").is_file()
    }

    pub fn set_monitor_off(off: bool) -> Result<(), String> {
        if !supports_dpms() {
            return Err("Monitor power control requires an X11 session with xset installed".into());
        }
        let mode = if off { "off" } else { "on" };
        let status = Command::new("xset")
            .args(["dpms", "force", mode])
            .status()
            .map_err(|e| format!("Failed to invoke xset: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("xset dpms force {mode} failed"))
        }
    }

    fn parse_xrandr_virtual_outputs(stdout: &str) -> (Option<String>, Vec<(String, bool)>) {
        let mut primary: Option<String> = None;
        let mut virtuals = Vec::new();
        for line in stdout.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let name = parts[0];
            let state = parts[1];
            if state == "connected" && parts.iter().any(|t| *t == "primary") {
                primary = Some(name.to_owned());
            }
            if name.to_ascii_uppercase().starts_with("VIRTUAL") {
                let active = state == "connected"
                    && parts
                        .iter()
                        .skip(2)
                        .any(|t| t.contains('x') && t.contains('+'));
                virtuals.push((name.to_owned(), active));
            }
        }
        (primary, virtuals)
    }

    pub fn probe_virtual_displays() -> super::VirtualDisplayProbe {
        if std::env::var("XDG_SESSION_TYPE").unwrap_or_default() == "wayland" {
            return super::VirtualDisplayProbe {
                backend: "XRandR".into(),
                detail: "Wayland requires a compositor-native virtual output backend.".into(),
                ..Default::default()
            };
        }
        let Ok(out) = Command::new("xrandr").arg("--query").output() else {
            return super::VirtualDisplayProbe {
                backend: "XRandR".into(),
                detail: "xrandr is unavailable on this host.".into(),
                ..Default::default()
            };
        };
        if !out.status.success() {
            return super::VirtualDisplayProbe {
                backend: "XRandR".into(),
                detail: "xrandr failed to query outputs.".into(),
                ..Default::default()
            };
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (_primary, virtuals) = parse_xrandr_virtual_outputs(&stdout);
        let displays = crate::desktop_control::enumerate_displays().unwrap_or_default();
        let non_primary: Vec<u32> = displays
            .iter()
            .filter(|d| !d.primary)
            .map(|d| d.index)
            .collect();
        let mut active_cursor = 0_usize;
        let slots: Vec<super::VirtualDisplaySlot> = virtuals
            .into_iter()
            .take(super::MAX_VIRTUAL_DISPLAYS as usize)
            .enumerate()
            .map(|(idx, (name, active))| {
                let display_index = if active {
                    let found = non_primary.get(active_cursor).copied();
                    active_cursor += 1;
                    found
                } else {
                    None
                };
                super::VirtualDisplaySlot {
                    slot: (idx + 1) as u8,
                    id: name.clone(),
                    name,
                    display_index,
                    active,
                    owned: active,
                }
            })
            .collect();
        let available = !slots.is_empty();
        let max_count = slots.len() as u8;
        let detail = if available {
            "XRandR virtual outputs detected.".into()
        } else {
            "No XRandR VIRTUAL outputs found. Configure a virtual display driver first.".into()
        };
        super::VirtualDisplayProbe {
            available,
            max_count,
            backend: "XRandR".into(),
            detail,
            slots,
        }
    }

    pub fn set_virtual_displays(
        enabled: bool,
        count: u8,
    ) -> Result<super::VirtualDisplayMutation, String> {
        let out = Command::new("xrandr")
            .arg("--query")
            .output()
            .map_err(|e| format!("xrandr is unavailable: {e}"))?;
        if !out.status.success() {
            return Err("xrandr failed to query outputs".into());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (primary, virtuals) = parse_xrandr_virtual_outputs(&stdout);
        if virtuals.is_empty() {
            return Err("No XRandR VIRTUAL outputs found".into());
        }
        let anchor = primary.unwrap_or_else(|| virtuals[0].0.clone());
        let target = if enabled { count as usize } else { 0 };
        let mut owned_ids = Vec::new();
        let mut prev_output = anchor;
        for (idx, (name, _active)) in virtuals.into_iter().take(super::MAX_VIRTUAL_DISPLAYS as usize).enumerate() {
            if idx < target {
                let status = Command::new("xrandr")
                    .args(["--output", &name, "--auto", "--right-of", &prev_output])
                    .status()
                    .map_err(|e| format!("Failed to enable {name}: {e}"))?;
                if status.success() {
                    prev_output = name.clone();
                    owned_ids.push(name);
                }
            } else {
                let _ = Command::new("xrandr")
                    .args(["--output", &name, "--off"])
                    .status();
            }
        }
        Ok(super::VirtualDisplayMutation {
            owned_ids,
            extended: false,
        })
    }

    pub fn cleanup_virtual_displays(owned_ids: &[String]) {
        for id in owned_ids {
            let _ = Command::new("xrandr").args(["--output", id, "--off"]).status();
        }
    }

    pub fn list_non_audio_peripherals() -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut cameras = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/video4linux") {
            for entry in entries.flatten().take(32) {
                let path = entry.path();
                let is_primary = std::fs::read_to_string(path.join("index"))
                    .map(|idx| idx.trim() == "0")
                    .unwrap_or(true);
                if !is_primary {
                    continue;
                }
                if let Ok(name) = std::fs::read_to_string(path.join("name")) {
                    cameras.push(name);
                }
            }
        }

        let mut tablets = Vec::new();
        let mut gamepads = Vec::new();
        // Linux event codes: BTN_JOYSTICK=0x120 (288), BTN_GAMEPAD=0x130 (304), BTN_TOOL_PEN=0x140 (320), BTN_STYLUS=0x14b (331).
        if let Ok(entries) = std::fs::read_dir("/sys/class/input") {
            for entry in entries.flatten().take(128) {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                if file_name.starts_with("js") {
                    if let Ok(name) = std::fs::read_to_string(entry.path().join("device/name")) {
                        gamepads.push(name);
                    }
                    continue;
                }
                if !file_name.starts_with("event") {
                    continue;
                }
                let dev_dir = entry.path().join("device");
                let Ok(name) = std::fs::read_to_string(dev_dir.join("name")) else {
                    continue;
                };
                let Ok(cap_key) = std::fs::read_to_string(dev_dir.join("capabilities/key")) else {
                    continue;
                };
                if super::linux_key_bit_set(&cap_key, 320)
                    || super::linux_key_bit_set(&cap_key, 331)
                {
                    tablets.push(name);
                } else if super::linux_key_bit_set(&cap_key, 304)
                    || super::linux_key_bit_set(&cap_key, 288)
                {
                    gamepads.push(name);
                }
            }
        }
        (cameras, tablets, gamepads)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_poll_never_waits_for_or_duplicates_a_blocked_inventory() {
        let mut hint = AdapterHint::default();
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(!hint.poll(move || rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok()));
        let id = hint.pending.as_ref().unwrap().thread().id();
        for _ in 0..10 {
            assert!(!hint.poll(|| panic!("duplicate inventory")));
            assert_eq!(hint.pending.as_ref().unwrap().thread().id(), id);
        }
        tx.send(()).unwrap();
        while !hint.pending.as_ref().unwrap().is_finished() {
            std::thread::yield_now();
        }
        assert!(hint.poll(|| panic!("re-probed fresh inventory")));
        assert!(hint.pending.is_none());
    }

    fn test_binding(tag: &str) -> GrantBinding {
        GrantBinding {
            session_grant_id: format!("session-{tag}"),
            access_grant_id: format!("grant-{tag}"),
            nonce: format!("nonce-{tag}"),
        }
    }

    #[test]
    fn power_actions_use_the_system_action_wire_format() {
        for (action, name) in [
            (HostSystemAction::Sleep, "sleep"),
            (HostSystemAction::Restart, "restart"),
            (HostSystemAction::Shutdown, "shutdown"),
        ] {
            let request = HostControlRequest::SystemAction { action };
            let encoded = encode_request(&request).unwrap();
            assert_eq!(decode_request(&encoded).unwrap(), request);
            assert_eq!(
                serde_json::to_value(request).unwrap(),
                serde_json::json!({"op": "system_action", "action": name})
            );
        }
    }

    #[test]
    fn host_control_wire_roundtrip_and_rejects_oversized_or_bad_prefix() {
        let req = HostControlRequest::SetDisplayResolution {
            display_index: 0,
            width: 1920,
            height: 1080,
            refresh_hz: Some(60),
        };
        let encoded = encode_request(&req).expect("request encodes");
        assert!(is_host_control_payload(&encoded));
        assert_eq!(decode_request(&encoded).expect("request decodes"), req);

        assert!(decode_request(b"BAD!{}").is_err());
        let oversized = vec![b'a'; MAX_WIRE_BYTES + 1];
        assert!(decode_response(&oversized).is_err());

        let resp = HostControlResponse {
            ok: true,
            message: Some("ok".into()),
            state: Some(HostControlState {
                host_speaker_muted: Some(false),
                host_input_blocked: false,
                privacy_screen_active: false,
                monitor_off: false,
                auto_lock_on_disconnect: true,
                virtual_display_active: false,
                virtual_display_count: 0,
                virtual_displays: Vec::new(),
                privacy_level: "fair".into(),
                capabilities: platform_capabilities(),
            }),
            display_modes: None,
            applied_mode: None,
            peripherals: None,
        };
        let wire_resp = encode_response(&resp).expect("response encodes");
        assert_eq!(decode_response(&wire_resp).expect("response decodes"), resp);

        for extra_req in [
            HostControlRequest::SetMonitorOff { off: true },
            HostControlRequest::SetVirtualDisplays {
                enabled: true,
                count: 2,
            },
            HostControlRequest::SetAutoLockOnDisconnect { enabled: true },
            HostControlRequest::EnhancePrivacy,
            HostControlRequest::GetPeripherals,
        ] {
            let enc = encode_request(&extra_req).expect("extra request encodes");
            assert_eq!(decode_request(&enc).expect("extra request decodes"), extra_req);
        }

        let periph_resp = HostControlResponse {
            ok: true,
            message: None,
            state: None,
            display_modes: None,
            applied_mode: None,
            peripherals: Some(HostPeripheralDetails {
                speakers: vec!["Digital Audio (S/PDIF)".into()],
                microphones: vec![],
                cameras: vec!["USB Camera".into()],
                drawing_tablets: vec!["Wacom Intuos".into()],
                gamepads: vec!["Xbox Controller".into()],
            }),
        };
        let enc_p = encode_response(&periph_resp).expect("peripherals response encodes");
        assert_eq!(
            decode_response(&enc_p).expect("peripherals response decodes"),
            periph_resp
        );
    }

    #[test]
    fn compute_privacy_level_covers_all_tiers_and_platform_caps() {
        let mut state = HostControlState {
            host_speaker_muted: Some(false),
            capabilities: HostControlCapabilities {
                privacy_screen: true,
                host_audio_mute: true,
                auto_lock_on_disconnect: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(compute_privacy_level(&state), "poor");
        state.auto_lock_on_disconnect = true;
        assert_eq!(compute_privacy_level(&state), "fair");
        state.host_speaker_muted = Some(true);
        assert_eq!(compute_privacy_level(&state), "good");
        state.privacy_screen_active = true;
        assert_eq!(compute_privacy_level(&state), "high");

        // 仅支持静音和自动锁屏的平台，两者全部开启后也应达到 "high"。
        let linux_state = HostControlState {
            host_speaker_muted: Some(true),
            auto_lock_on_disconnect: true,
            capabilities: HostControlCapabilities {
                privacy_screen: false,
                display_power_off: false,
                host_audio_mute: true,
                auto_lock_on_disconnect: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(compute_privacy_level(&linux_state), "high");
    }

    #[test]
    fn peripheral_parsers_classify_tablets_gamepads_cameras_and_exclude_trackpads() {
        let ioreg = r#"
+-o IOHIDDevice  <class IOHIDDevice>
  {
    "PrimaryUsagePage" = 13
    "PrimaryUsage" = 2
    "Product" = "Wacom Intuos S"
  }
+-o IOHIDDevice  <class IOHIDDevice>
  {
    "PrimaryUsagePage" = 13
    "PrimaryUsage" = 5
    "Product" = "Apple Internal Trackpad"
  }
+-o IOHIDDevice  <class IOHIDDevice>
  {
    "PrimaryUsagePage" = 1
    "PrimaryUsage" = 5
    "Product" = "DualSense Wireless Controller"
  }
"#;
        let (mac_tablets, mac_gamepads) = parse_macos_ioreg_hid(ioreg);
        assert_eq!(mac_tablets, vec!["Wacom Intuos S"]);
        assert_eq!(mac_gamepads, vec!["DualSense Wireless Controller"]);

        let win_json = serde_json::json!([
            { "Name": "HD Pro Webcam C920", "PNPClass": "Camera", "Status": "OK" },
            { "Name": "HUION Inspiroy Pen Tablet", "PNPClass": "HIDClass", "Status": "OK" },
            { "Name": "Xbox Wireless Controller", "PNPClass": "XboxComposite", "Status": "OK" },
            { "Name": "Synaptics TouchPad", "PNPClass": "HIDClass", "Status": "OK" },
            { "Name": "Broken Cam", "PNPClass": "Camera", "Status": "Error" }
        ]);
        let (cams, win_tabs, win_pads) = parse_windows_peripherals_json(&win_json);
        assert_eq!(cams, vec!["HD Pro Webcam C920"]);
        assert_eq!(win_tabs, vec!["HUION Inspiroy Pen Tablet"]);
        assert_eq!(win_pads, vec!["Xbox Wireless Controller"]);

        // BIT 320 (0x140) = word 5 from LSB (on 64-bit) = bit 0 -> "1 0 0 0 0 0"
        assert!(linux_key_bit_set("1 0 0 0 0 0", 320));
        assert!(!linux_key_bit_set("1 0 0 0 0 0", 304));
        // BIT 304 (0x130) = word 4 from LSB, bit 48 = 1<<48 = 0x1000000000000
        assert!(linux_key_bit_set("1000000000000 0 0 0 0", 304));
    }

    #[test]
    fn betterdisplay_virtual_screen_parser_filters_only_virtual_screens() {
        let sample = r#"[
            {"deviceType":"Display","name":"Built-in Retina","friendlyName":"Color LCD"},
            {"deviceType":"VirtualScreen","name":"Aixnn-abc123","friendlyName":"Aixnn Virtual 1"},
            {"type":"virtualscreen","UUID":"vd-uuid-2","originalName":"Work Virtual 2"}
        ]"#;
        let parsed = parse_betterdisplay_virtual_screens(sample);
        assert_eq!(
            parsed,
            vec![
                ("Aixnn-abc123".to_owned(), "Aixnn Virtual 1".to_owned()),
                ("vd-uuid-2".to_owned(), "Work Virtual 2".to_owned()),
            ]
        );
        assert!(parse_betterdisplay_virtual_screens("not json").is_empty());
    }

    #[test]
    fn display_modes_preserve_distinct_refresh_rates_sorted_desc() {
        let raw = vec![
            DisplayModeOption {
                width: 320,
                height: 240,
                refresh_hz: Some(60),
                current: false,
            },
            DisplayModeOption {
                width: 1920,
                height: 1080,
                refresh_hz: Some(60),
                current: false,
            },
            DisplayModeOption {
                width: 1920,
                height: 1080,
                refresh_hz: Some(120),
                current: false,
            },
            DisplayModeOption {
                width: 2560,
                height: 1440,
                refresh_hz: Some(60),
                current: true,
            },
        ];
        let payload = normalize_display_modes(0, raw, None);
        assert_eq!(payload.modes.len(), 3);
        assert_eq!(payload.modes[2].refresh_hz, Some(60));
        assert_eq!(payload.modes[0].width, 2560);
        assert!(payload.modes[0].current);
        assert_eq!(payload.modes[1].width, 1920);
        assert_eq!(payload.modes[1].refresh_hz, Some(120));
        assert_eq!(payload.current.map(|m| m.width), Some(2560));
    }

    #[test]
    fn resolution_restores_first_mode_per_display_after_last_owner() {
        let manager = HostControlManager::default();
        let phone = test_binding("phone");
        let laptop = test_binding("laptop");
        let (tx, rx) = std::sync::mpsc::channel();
        let change = |owner: &GrantBinding, key: &str, original: u32| {
            let mut sessions = manager.displays.lock().unwrap();
            change_mode(
                Some((owner, &mut sessions.displays)),
                key.into(),
                || {
                    let tx = tx.clone();
                    Ok(Box::new(move || {
                        tx.send(original).unwrap();
                        Ok(())
                    }))
                },
                || Ok(()),
            )
            .unwrap();
        };
        change(&phone, "main", 2560);
        change(&phone, "main", 1920);
        change(&laptop, "main", 1280);
        change(&phone, "external", 3840);
        manager.cancel_binding(&phone, false);
        assert_eq!(rx.try_recv().unwrap(), 3840);
        assert!(rx.try_recv().is_err());
        manager.cancel_binding(&laptop, true);
        manager.cancel_binding(&laptop, true);
        assert_eq!(rx.try_recv().unwrap(), 2560);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn resolution_failure_does_not_register_an_override() {
        let binding = test_binding("phone");
        let mut displays = DisplayOverrides::new();
        assert!(change_mode(
            Some((&binding, &mut displays)),
            "main".into(),
            || Err("no current mode".into()),
            || panic!("must not switch without a snapshot"),
        )
        .is_err());
        assert!(change_mode(
            Some((&binding, &mut displays)),
            "main".into(),
            || Ok(Box::new(|| panic!("must not restore failed switch"))),
            || Err("unsupported".into()),
        )
        .is_err());
        assert!(displays.is_empty());
    }

    #[test]
    fn resolution_request_cannot_outlive_disconnect_even_after_reconnect() {
        let manager = HostControlManager::default();
        let binding = test_binding("phone");
        let old = manager.display_ticket(&binding);
        manager.cancel_binding(&binding, true);
        let new = manager.display_ticket(&binding);
        assert!(new.upgrade().is_some());
        assert!(old.upgrade().is_none());
    }

    #[test]
    fn host_control_tracker_restores_flags_only_when_last_binding_cancels() {
        let manager = HostControlManager::default();
        let b1 = test_binding("1");
        let b2 = test_binding("2");
        {
            let mut guard = manager.tracker.lock().expect("tracker lock");
            guard.host_input_blocked = true;
            guard.privacy_screen_active = true;
            guard.monitor_off = true;
            guard.auto_lock_on_disconnect = true;
            guard.bindings.insert(
                b1.clone(),
                BindingFlags {
                    speaker_muted: Some(true),
                    input_blocked: true,
                    privacy_screen: true,
                    monitor_off: true,
                    auto_lock_on_disconnect: true,
                    virtual_display_ids: Vec::new(),
                    virtual_display_extended: false,
                },
            );
            guard.bindings.insert(
                b2.clone(),
                BindingFlags {
                    speaker_muted: Some(true),
                    input_blocked: true,
                    privacy_screen: true,
                    monitor_off: false,
                    auto_lock_on_disconnect: false,
                    virtual_display_ids: Vec::new(),
                    virtual_display_extended: false,
                },
            );
        }
        manager.cancel_binding(&b1, false);
        {
            let guard = manager.tracker.lock().expect("tracker lock");
            assert!(guard.host_input_blocked);
            assert!(guard.privacy_screen_active);
            assert!(!guard.monitor_off);
            assert!(!guard.auto_lock_on_disconnect);
        }
        // 重复撤销应保持幂等，不会触发异常或副作用。
        manager.cancel_binding(&b1, false);
        manager.cancel_binding(&b2, false);
        {
            let guard = manager.tracker.lock().expect("tracker lock");
            assert!(!guard.host_input_blocked);
            assert!(!guard.privacy_screen_active);
            assert!(guard.bindings.is_empty());
        }
    }
}
