import { useState } from "react";
import {
  Bluetooth,
  Check,
  EyeOff,
  Info,
  LoaderCircle,
  Lock,
  Monitor,
  MonitorOff,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import type { RemoteDisplayDescriptor } from "../types";
import { tr, useI18n } from "../i18n";

export type HostControlCapabilities = {
  display_mode_switch: boolean;
  host_audio_mute: boolean;
  host_input_block: boolean;
  privacy_screen: boolean;
  system_actions: boolean;
  display_power_off?: boolean;
  virtual_display?: boolean;
  virtual_display_max_count?: number;
  virtual_display_backend?: string;
  virtual_display_detail?: string;
  auto_lock_on_disconnect?: boolean;
};

export type VirtualDisplaySlot = {
  slot: number;
  id: string;
  name: string;
  display_index?: number | null;
  active: boolean;
  owned: boolean;
};

export type HostPeripheralDetails = {
  speakers: string[];
  microphones: string[];
  cameras: string[];
  drawing_tablets: string[];
  gamepads: string[];
};

export type HostControlState = {
  host_speaker_muted?: boolean | null;
  host_input_blocked: boolean;
  privacy_screen_active: boolean;
  monitor_off?: boolean;
  auto_lock_on_disconnect?: boolean;
  virtual_display_active?: boolean;
  virtual_display_count?: number;
  virtual_displays?: VirtualDisplaySlot[];
  privacy_level?: string;
  capabilities: HostControlCapabilities;
};

export type PrivacyLevel = "poor" | "fair" | "good" | "high";

export type RemotePrivacyController = {
  hostControl: HostControlState | null;
  peripherals: HostPeripheralDetails | null;
  displays: RemoteDisplayDescriptor[];
  activeDisplay: number;
  busy: boolean;
  loadingState: boolean;
  loadingPeripherals: boolean;
  canControlDesktop: boolean;
  canToggleSpeaker: boolean;
  notice: string;
  error: string;
  refreshState: () => void;
  refreshPeripherals: () => void;
  togglePrivacyScreen: () => void;
  toggleSpeakerMute: () => void;
  toggleMonitorOff: (off: boolean) => void;
  setVirtualDisplays: (enabled: boolean, count: number) => void;
  toggleAutoLockOnDisconnect: (enabled: boolean) => void;
  enhancePrivacy: () => void;
  selectDisplay: (displayIndex: number) => void;
  openTargetDisplaySettings: () => void;
};

/**
 * 计算远程会话隐私安全等级，与后端 `remote_host_control::compute_privacy_level` 保持完全一致：
 * 仅将当前目标系统实际支持的核心防护项（视觉防窥、扬声器静音、断开自动锁屏）纳入评分分母。
 */
export function computePrivacySecurityLevel(state: HostControlState | null): {
  level: PrivacyLevel;
  score: number;
  maxScore: number;
  canBoost: boolean;
} {
  if (!state) {
    return { level: "poor", score: 0, maxScore: 3, canBoost: true };
  }
  const caps = state.capabilities;
  const visualApplicable = Boolean(caps.privacy_screen || caps.display_power_off);
  const audioApplicable = Boolean(caps.host_audio_mute);
  const lockApplicable = Boolean(caps.auto_lock_on_disconnect ?? true);

  let maxScore = 0;
  let score = 0;
  if (visualApplicable) {
    maxScore += 1;
    if (state.privacy_screen_active || state.monitor_off) score += 1;
  }
  if (audioApplicable) {
    maxScore += 1;
    if (state.host_speaker_muted === true) score += 1;
  }
  if (lockApplicable) {
    maxScore += 1;
    if (state.auto_lock_on_disconnect) score += 1;
  }

  let level: PrivacyLevel;
  if (maxScore === 0 || score === 0) level = "poor";
  else if (score >= maxScore) level = "high";
  else if (score === 1) level = "fair";
  else level = "good";

  return { level, score, maxScore, canBoost: maxScore > 0 && score < maxScore };
}

function privacyLevelLabel(level: PrivacyLevel): string {
  switch (level) {
    case "high":
      return tr("安全", "Protected");
    case "good":
      return tr("良好", "Good");
    case "fair":
      return tr("一般", "Fair");
    default:
      return tr("较差", "Poor");
  }
}

function formatPeripheralValue(items: string[] | undefined, loading: boolean): { text: string; title: string; extra: number; empty: boolean } {
  if (loading && (!items || items.length === 0)) {
    return { text: tr("检测中…", "Detecting…"), title: tr("正在枚举被控端外接设备", "Enumerating remote peripherals"), extra: 0, empty: true };
  }
  if (!items || items.length === 0) {
    return { text: tr("未找到设备", "No device found"), title: tr("未检测到已连接设备", "No connected device detected"), extra: 0, empty: true };
  }
  return {
    text: items[0],
    title: items.join("\n"),
    extra: Math.max(0, items.length - 1),
    empty: false,
  };
}

/**
 * 远程控制隐私安全状态与外接设备详情面板：
 * 同时服务于多标签栏盾牌气泡弹窗与独立全屏浮动工具栏二级菜单，避免维护两套重复 UI。
 */
export function RemotePrivacyPanel({
  controller,
  onClose,
  embedded = false,
}: {
  controller: RemotePrivacyController;
  onClose?: () => void;
  embedded?: boolean;
}) {
  useI18n();
  const [infoTip, setInfoTip] = useState<"monitor" | "virtual" | null>(null);
  const {
    hostControl,
    peripherals,
    displays,
    activeDisplay,
    busy,
    loadingState,
    loadingPeripherals,
    canControlDesktop,
    canToggleSpeaker,
    notice,
    error,
  } = controller;

  const caps = hostControl?.capabilities;
  const rating = computePrivacySecurityLevel(hostControl);
  const privacySupported = caps?.privacy_screen !== false;
  const monitorOffSupported = caps?.display_power_off !== false;
  const speakerSupported = caps?.host_audio_mute !== false;
  const virtualSupported = Boolean(caps?.virtual_display);
  const autoLockSupported = caps?.auto_lock_on_disconnect !== false;

  const virtualCount = Math.min(2, Math.max(1, hostControl?.virtual_display_count || 1));
  const virtualActive = Boolean(hostControl?.virtual_display_active);
  const virtualSlots = hostControl?.virtual_displays ?? [];
  const activeSlots = virtualSlots.filter(slot => slot.active);
  const speakerMuted = hostControl?.host_speaker_muted === true;
  const speakerUnknown = hostControl?.host_speaker_muted === undefined || hostControl?.host_speaker_muted === null;

  const peripheralRows: Array<{ key: string; label: string; items?: string[] }> = [
    { key: "speakers", label: tr("扬声器", "Speakers"), items: peripherals?.speakers },
    { key: "microphones", label: tr("麦克风", "Microphone"), items: peripherals?.microphones },
    { key: "cameras", label: tr("摄像头", "Camera"), items: peripherals?.cameras },
    { key: "tablets", label: tr("数位板", "Drawing tablet"), items: peripherals?.drawing_tablets },
    { key: "gamepads", label: tr("游戏手柄", "Gamepad"), items: peripherals?.gamepads },
  ];

  const StatusIcon = rating.level === "high" ? ShieldCheck : rating.level === "poor" ? ShieldAlert : Shield;
  const monitorTipText = monitorOffSupported
    ? tr(
        "通过系统电源指令关闭被控端物理显示器背光，系统与远程画面仍保持运行；结束远控或关闭此开关后将自动唤醒。",
        "Powers down the target's physical monitor via OS DPMS while keeping the remote session active. Automatically wakes when turned off or disconnected.",
      )
    : tr(
        "当前目标系统环境不支持物理显示器息屏（Linux 需在 X11 会话安装 xset）。",
        "Monitor power off is unavailable on this host (Linux requires X11 with xset).",
      );
  const virtualTipText = virtualSupported
    ? tr(
        `已检测到虚拟屏驱动（${caps?.virtual_display_backend || "Virtual Display"}），可按需启用 1–2 块真实扩展虚拟屏并一键切换观看。`,
        `Virtual display backend ready (${caps?.virtual_display_backend || "Virtual Display"}). Enable 1–2 real virtual displays and switch between them.`,
      )
    : caps?.virtual_display_detail
      ? tr(
          `暂未检测到可用虚拟屏驱动：${caps.virtual_display_detail}`,
          `No virtual display backend available: ${caps.virtual_display_detail}`,
        )
      : tr(
          "需要被控端安装真实虚拟屏驱动（macOS BetterDisplay / Windows IDD / Linux XRandR VIRTUAL）。",
          "Requires a real virtual display driver on the target host (BetterDisplay, Windows IDD, or XRandR VIRTUAL).",
        );

  return (
    <section
      className={`remote-privacy-panel${embedded ? " is-embedded" : ""}`}
      role={embedded ? "region" : "dialog"}
      aria-label={tr("隐私安全状态", "Privacy security status")}
      data-privacy-level={rating.level}
    >
      <header className="remote-privacy-header">
        <div className="remote-privacy-title">
          <StatusIcon size={15} className={`remote-privacy-shield-icon is-${rating.level}`} aria-hidden="true" />
          <strong>{tr("隐私安全状态", "Privacy security status")}</strong>
        </div>
        <div className="remote-privacy-header-actions">
          <span className={`remote-privacy-status is-${rating.level}`} aria-live="polite">
            <i className="remote-privacy-status-dot" aria-hidden="true" />
            {privacyLevelLabel(rating.level)}
          </span>
          <button
            type="button"
            className="remote-privacy-boost-btn"
            disabled={busy || !canControlDesktop || !rating.canBoost}
            onClick={controller.enhancePrivacy}
          >
            {busy ? <LoaderCircle size={12} className="spin" aria-hidden="true" /> : null}
            {rating.canBoost ? tr("立即提升", "Boost now") : tr("已防护", "Protected")}
          </button>
          {!embedded && onClose && (
            <button
              type="button"
              className="remote-privacy-close-btn"
              aria-label={tr("关闭隐私面板", "Close privacy panel")}
              onClick={onClose}
            >
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      <div className="remote-privacy-grid">
        <div className="remote-privacy-row">
          <span className="remote-privacy-label">
            <EyeOff size={13} aria-hidden="true" />
            <span>{tr("隐私屏", "Privacy screen")}</span>
          </span>
          <div className="remote-privacy-control">
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(hostControl?.privacy_screen_active)}
              aria-label={tr("隐私屏", "Privacy screen")}
              className={`remote-privacy-switch${hostControl?.privacy_screen_active ? " is-on" : ""}`}
              disabled={busy || !canControlDesktop || !privacySupported}
              onClick={controller.togglePrivacyScreen}
            >
              <span className="remote-privacy-switch-thumb" />
            </button>
            {!privacySupported && (
              <small className="remote-privacy-hint">{tr("当前系统不支持", "Unsupported")}</small>
            )}
          </div>
        </div>

        <div className="remote-privacy-row">
          <span className="remote-privacy-label">
            {speakerMuted ? <VolumeX size={13} aria-hidden="true" /> : <Volume2 size={13} aria-hidden="true" />}
            <span>{tr("被控声音", "Remote audio")}</span>
          </span>
          <div className="remote-privacy-control">
            <button
              type="button"
              className={`remote-privacy-audio-btn${speakerMuted ? " is-muted" : ""}`}
              disabled={busy || !canToggleSpeaker || !speakerSupported}
              aria-pressed={speakerMuted}
              onClick={controller.toggleSpeakerMute}
            >
              {speakerMuted ? <VolumeX size={14} aria-hidden="true" /> : <Volume2 size={14} aria-hidden="true" />}
              <span>
                {!speakerSupported
                  ? tr("不支持", "Unsupported")
                  : speakerMuted
                    ? tr("已静音", "Muted")
                    : speakerUnknown
                      ? tr("切换静音", "Toggle mute")
                      : tr("已外放", "Unmuted")}
              </span>
            </button>
          </div>
        </div>

        <div className="remote-privacy-row">
          <span className="remote-privacy-label">
            <MonitorOff size={13} aria-hidden="true" />
            <span>{tr("关闭被控显示器", "Turn off remote monitor")}</span>
          </span>
          <div className="remote-privacy-control">
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(hostControl?.monitor_off)}
              aria-label={tr("关闭被控显示器", "Turn off remote monitor")}
              className={`remote-privacy-switch${hostControl?.monitor_off ? " is-on" : ""}`}
              disabled={busy || !canControlDesktop || !monitorOffSupported}
              onClick={() => controller.toggleMonitorOff(!hostControl?.monitor_off)}
            >
              <span className="remote-privacy-switch-thumb" />
            </button>
            <button
              type="button"
              className="remote-privacy-info-btn"
              title={monitorTipText}
              aria-label={tr("查看关闭被控显示器说明", "About turning off remote monitor")}
              aria-expanded={infoTip === "monitor"}
              onClick={() => setInfoTip(prev => (prev === "monitor" ? null : "monitor"))}
            >
              <Info size={13} aria-hidden="true" />
            </button>
          </div>
        </div>
        {infoTip === "monitor" && <p className="remote-privacy-tip-box">{monitorTipText}</p>}

        <div className="remote-privacy-row">
          <span className="remote-privacy-label">
            <Monitor size={13} aria-hidden="true" />
            <span>{tr("虚拟屏", "Virtual display")}</span>
          </span>
          <div className="remote-privacy-control">
            <button
              type="button"
              role="switch"
              aria-checked={virtualActive}
              aria-label={tr("虚拟屏", "Virtual display")}
              className={`remote-privacy-switch${virtualActive ? " is-on" : ""}`}
              disabled={busy || !canControlDesktop || !virtualSupported}
              onClick={() => controller.setVirtualDisplays(!virtualActive, virtualCount)}
            >
              <span className="remote-privacy-switch-thumb" />
            </button>
            <button
              type="button"
              className="remote-privacy-info-btn"
              title={virtualTipText}
              aria-label={tr("查看虚拟屏说明", "About virtual displays")}
              aria-expanded={infoTip === "virtual"}
              onClick={() => setInfoTip(prev => (prev === "virtual" ? null : "virtual"))}
            >
              <Info size={13} aria-hidden="true" />
            </button>
          </div>
        </div>
        {infoTip === "virtual" && <p className="remote-privacy-tip-box">{virtualTipText}</p>}

        <div className="remote-privacy-row">
          <span className="remote-privacy-label is-indented">{tr("虚拟个数", "Virtual count")}</span>
          <div className="remote-privacy-control remote-privacy-count-group" role="group" aria-label={tr("虚拟屏个数", "Virtual display count")}>
            {[1, 2].map(num => {
              const selected = virtualActive ? virtualCount === num : num === 1;
              const exceedsMax = Boolean(caps?.virtual_display_max_count && num > caps.virtual_display_max_count);
              return (
                <button
                  key={num}
                  type="button"
                  className={`remote-privacy-count-btn${selected ? " is-active" : ""}`}
                  aria-pressed={selected}
                  disabled={busy || !canControlDesktop || !virtualSupported || exceedsMax}
                  onClick={() => controller.setVirtualDisplays(true, num)}
                >
                  {num}
                </button>
              );
            })}
          </div>
        </div>

        <div className="remote-privacy-row">
          <span className="remote-privacy-label is-indented">{tr("虚拟屏幕", "Virtual screens")}</span>
          <div className="remote-privacy-control remote-privacy-screen-tiles">
            {virtualActive && activeSlots.length > 0 ? (
              <>
                {(() => {
                  const primaryDisplay = displays.find(disp => disp.primary) ?? displays[0];
                  if (!primaryDisplay) return null;
                  const onPrimary = activeDisplay === primaryDisplay.index;
                  return (
                    <button
                      type="button"
                      className={`remote-privacy-primary-chip${onPrimary ? " is-active" : ""}`}
                      aria-pressed={onPrimary}
                      title={tr("切回被控端主物理屏幕", "Switch back to primary physical display")}
                      onClick={() => controller.selectDisplay(primaryDisplay.index)}
                    >
                      {tr("主屏", "Primary")}
                    </button>
                  );
                })()}
                {activeSlots.map(slot => {
                  const targetIndex = slot.display_index;
                  const isSelected = targetIndex !== null && targetIndex !== undefined && targetIndex === activeDisplay;
                  const clickable = targetIndex !== null && targetIndex !== undefined;
                  return (
                    <button
                      key={slot.id || String(slot.slot)}
                      type="button"
                      className={`remote-privacy-screen-tile${isSelected ? " is-active" : ""}`}
                      disabled={!clickable}
                      title={clickable ? tr(`切换到虚拟屏 ${slot.slot}（${slot.name}）`, `Switch to virtual display ${slot.slot} (${slot.name})`) : slot.name}
                      aria-pressed={isSelected}
                      onClick={() => {
                        if (clickable) controller.selectDisplay(targetIndex);
                      }}
                    >
                      <span>{slot.slot}</span>
                      {isSelected && (
                        <i className="remote-privacy-screen-check" aria-hidden="true">
                          <Check size={9} strokeWidth={3} />
                        </i>
                      )}
                    </button>
                  );
                })}
              </>
            ) : virtualSupported ? (
              <small className="remote-privacy-hint">{tr("开启虚拟屏后选择屏幕", "Turn on virtual display to select")}</small>
            ) : (
              <small className="remote-privacy-hint">{tr("需安装虚拟屏驱动", "Driver required")}</small>
            )}
          </div>
        </div>

        {!virtualSupported && (
          <div className="remote-privacy-guidance" role="note">
            <span>
              {caps?.virtual_display_detail
                ? tr(
                    `未检测到可用虚拟屏驱动（${caps.virtual_display_backend || tr("系统驱动", "Driver")}）：${caps.virtual_display_detail}`,
                    `No virtual display driver ready (${caps.virtual_display_backend || "Driver"}): ${caps.virtual_display_detail}`,
                  )
                : tr(
                    "被控端暂未安装真实虚拟屏驱动（macOS BetterDisplay / Windows IDD / Linux XRandR VIRTUAL）。",
                    "No virtual display driver is ready on the target host (BetterDisplay, Windows IDD, or XRandR VIRTUAL).",
                  )}
            </span>
            {canControlDesktop && (
              <button
                type="button"
                className="remote-privacy-guide-btn"
                disabled={busy}
                onClick={controller.openTargetDisplaySettings}
              >
                {tr("打开被控显示设置", "Open target display settings")}
              </button>
            )}
          </div>
        )}

        <div className="remote-privacy-row">
          <span className="remote-privacy-label">
            <Lock size={13} aria-hidden="true" />
            <span>{tr("远控结束后自动锁定被控屏幕", "Auto-lock screen after session ends")}</span>
          </span>
          <div className="remote-privacy-control">
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(hostControl?.auto_lock_on_disconnect)}
              aria-label={tr("远控结束后自动锁定被控屏幕", "Auto-lock screen after session ends")}
              className={`remote-privacy-switch${hostControl?.auto_lock_on_disconnect ? " is-on" : ""}`}
              disabled={busy || !canControlDesktop || !autoLockSupported}
              onClick={() => controller.toggleAutoLockOnDisconnect(!hostControl?.auto_lock_on_disconnect)}
            >
              <span className="remote-privacy-switch-thumb" />
            </button>
          </div>
        </div>
      </div>

      <hr className="remote-privacy-divider" />

      <div className="remote-privacy-peripherals">
        <div className="remote-privacy-peripherals-head">
          <div>
            <Bluetooth size={14} aria-hidden="true" />
            <strong>{tr("被控外接设备详情", "Remote peripheral devices")}</strong>
          </div>
          <button
            type="button"
            className="remote-privacy-refresh-btn"
            disabled={loadingPeripherals || loadingState}
            title={tr("重新检测外接设备与隐私状态", "Refresh peripherals and privacy state")}
            aria-label={tr("刷新被控外接设备", "Refresh remote peripherals")}
            onClick={() => {
              controller.refreshState();
              controller.refreshPeripherals();
            }}
          >
            <RefreshCw size={12} className={loadingPeripherals || loadingState ? "spin" : undefined} aria-hidden="true" />
          </button>
        </div>

        <dl className="remote-privacy-peripheral-list">
          {peripheralRows.map(row => {
            const view = formatPeripheralValue(row.items, loadingPeripherals);
            return (
              <div key={row.key} className="remote-privacy-peripheral-item">
                <dt>{row.label}</dt>
                <dd className={view.empty ? "is-empty" : undefined} title={view.title}>
                  <span>{view.text}</span>
                  {view.extra > 0 && <em className="remote-privacy-extra-badge">+{view.extra}</em>}
                </dd>
              </div>
            );
          })}
        </dl>
      </div>

      {notice && <p className="remote-privacy-feedback" role="status">{notice}</p>}
      {error && (
        <div className="remote-privacy-error" role="alert">
          <span>{error}</span>
          {!hostControl && (
            <button
              type="button"
              className="remote-privacy-retry-btn"
              disabled={loadingState}
              onClick={controller.refreshState}
            >
              {tr("重试", "Retry")}
            </button>
          )}
        </div>
      )}
    </section>
  );
}
