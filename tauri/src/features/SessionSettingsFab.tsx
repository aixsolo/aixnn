import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Settings2, ChevronDown, ChevronUp, EyeOff, Lock, Monitor, RefreshCw, Usb, Volume2, VolumeX, Zap } from "lucide-react";
import { LocalSessionSettings } from "./LocalSessionSettings";
import { SystemDevices } from "./SystemDevices";
import { useFloatingSurfaceDrag, type DockEdge } from "./useFloatingSurfaceDrag";
import type { RemoteDisplayDescriptor } from "../types";
import { localizeError, tr, useI18n } from "../i18n";

type FabDockEdge = DockEdge | "top";
type Presentation = { visible?: boolean; expanded: boolean; auto_hide: boolean; dock_edge?: FabDockEdge };
type DisplayModeOption = { width: number; height: number; refresh_hz?: number | null; current: boolean };
type DisplayModesPayload = { display_index: number; current?: DisplayModeOption | null; modes: DisplayModeOption[] };
type HostControlState = { host_speaker_muted?: boolean | null; host_input_blocked: boolean; privacy_screen_active: boolean };

/**
 * 被控端顶部悬浮快捷工具栏（原左下角 FAB）：
 * 默认贴顶居中收起为窄胶囊，鼠标悬停或点击后向下展开三分类面板：
 * 「显示与分辨率」（系统显示入口、本地分辨率检测与扩展屏）、「快捷操作」与「外接设备」。
 */
export function SessionSettingsFab() {
  useI18n();
  const [state, setState] = useState<Presentation>({ expanded: false, auto_hide: true, dock_edge: "top" });
  const [section, setSection] = useState<"display" | "actions" | "devices">("display");
  const [localDisplays, setLocalDisplays] = useState<RemoteDisplayDescriptor[] | null>(null);
  const [selectedDisplay, setSelectedDisplay] = useState(0);
  const [localModes, setLocalModes] = useState<DisplayModesPayload | null>(null);
  const [speakerMuted, setSpeakerMuted] = useState<boolean | null>(null);
  const [privacyActive, setPrivacyActive] = useState(false);
  const [scanningDisplays, setScanningDisplays] = useState(false);
  const [busy, setBusy] = useState(false), [notice, setNotice] = useState(""), [error, setError] = useState("");
  const live = useRef(false), working = useRef(false), revision = useRef(0);
  const closeTimer = useRef<number | null>(null);
  const panel = useRef<HTMLElement>(null), button = useRef<HTMLButtonElement>(null);

  const clearCloseTimer = () => {
    if (closeTimer.current !== null && typeof window !== "undefined") {
      window.clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  };

  useEffect(() => {
    live.current = true; let disposed = false, polling = false;
    const poll = async () => {
      if (working.current || polling) return;
      polling = true; const generation = revision.current;
      try { const next = await invoke<Presentation>("session_fab_state"); if (!disposed && generation === revision.current) setState(next); }
      catch (reason) { if (!disposed) setError(localizeError(reason)); }
      finally { polling = false; }
    };
    void poll(); const timer = window.setInterval(() => void poll(), 750);
    return () => { disposed = true; live.current = false; clearCloseTimer(); window.clearInterval(timer); };
  }, []);
  const previouslyExpanded = useRef(false);
  useEffect(() => {
    if (state.expanded) {
      panel.current?.focus();
      // 仅在展开工具栏时查询本地隐私屏/静音状态，避免收起态频繁轮询。
      void invoke<HostControlState>("get_local_host_control_state")
        .then(hostState => {
          if (!live.current || !hostState) return;
          if (typeof hostState.host_speaker_muted === "boolean") setSpeakerMuted(hostState.host_speaker_muted);
          setPrivacyActive(Boolean(hostState.privacy_screen_active));
        })
        .catch(() => {});
    } else if (previouslyExpanded.current) {
      button.current?.focus();
    }
    previouslyExpanded.current = state.expanded;
  }, [state.expanded]);

  const change = async (next: Partial<Presentation>) => {
    if (working.current) return;
    working.current = true; revision.current += 1; setBusy(true); setError("");
    try {
      await invoke("configure_session_fab", { expanded: next.expanded ?? null, autoHide: next.auto_hide ?? null });
      const presentation = await invoke<Presentation>("session_fab_state");
      if (live.current) setState(presentation);
    } catch (reason) { if (live.current) setError(localizeError(reason)); }
    finally { working.current = false; if (live.current) setBusy(false); }
  };

  const detectLocalDisplays = async (targetDisplay = selectedDisplay) => {
    if (scanningDisplays) return;
    setScanningDisplays(true);
    setError("");
    setNotice("");
    try {
      const [list, modes] = await Promise.all([
        invoke<RemoteDisplayDescriptor[]>("local_display_inventory"),
        invoke<DisplayModesPayload>("list_local_display_modes", { displayIndex: targetDisplay }).catch(() => null),
      ]);
      if (live.current) {
        setLocalDisplays(list);
        if (modes) setLocalModes(modes);
      }
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setScanningDisplays(false);
    }
  };

  const applyLocalResolution = async (modeValue: string) => {
    const [wStr, hStr] = modeValue.split("x");
    const width = Number(wStr), height = Number(hStr);
    if (!Number.isFinite(width) || !Number.isFinite(height) || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const matched = localModes?.modes.find(item => item.width === width && item.height === height);
      await invoke("set_local_display_resolution", {
        displayIndex: selectedDisplay,
        width,
        height,
        refreshHz: matched?.refresh_hz ?? null,
      });
      await detectLocalDisplays(selectedDisplay);
      if (live.current) setNotice(tr(`已切换分辨率为 ${width} × ${height}`, `Resolution set to ${width} × ${height}`));
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const toggleLocalMute = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      let currentMuted = speakerMuted;
      if (currentMuted === null) {
        const hostState = await invoke<HostControlState>("get_local_host_control_state").catch(() => null);
        currentMuted = hostState?.host_speaker_muted ?? false;
      }
      const next = await invoke<HostControlState>("set_local_host_speaker_mute", { muted: !currentMuted });
      if (live.current) {
        const muted = next.host_speaker_muted ?? !currentMuted;
        setSpeakerMuted(muted);
        setNotice(muted ? tr("本机扬声器已静音", "Local speakers muted") : tr("已开启本机扬声器外放", "Local speakers unmuted"));
      }
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const exitLocalPrivacy = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("exit_local_privacy_screen");
      if (live.current) {
        setPrivacyActive(false);
        setNotice(tr("已退出本机隐私屏", "Local privacy screen exited"));
      }
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const runLocalAction = async (action: "lock_screen" | "task_manager", label: string) => {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("run_local_system_action", { action });
      if (live.current) setNotice(label);
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const openMediaPanel = async (target: "display" | "sound") => {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("open_local_media_settings", { panel: target });
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const drag = useFloatingSurfaceDrag(
    () => { if (!state.expanded) void change({ expanded: true }); },
    edge => setState(value => ({ ...value, dock_edge: edge })),
    setError,
  );

  const handleMouseEnter = () => {
    clearCloseTimer();
    if (!state.expanded && !busy) {
      void change({ expanded: true });
    }
  };

  const handleMouseLeave = () => {
    clearCloseTimer();
    if (!state.expanded || !state.auto_hide || drag.dragging) return;
    const activeTag = typeof document !== "undefined" ? (document.activeElement as HTMLElement | null)?.tagName : undefined;
    if (activeTag === "SELECT" || activeTag === "INPUT") return;
    if (typeof window !== "undefined") {
      closeTimer.current = window.setTimeout(() => {
        closeTimer.current = null;
        if (live.current && !drag.dragging) {
          void change({ expanded: false });
        }
      }, 320);
    }
  };

  if (state.visible === false) return null;
  const dockEdge = state.dock_edge ?? "top";
  return (
    <div
      className={`control-overlay settings-fab-overlay ${state.expanded ? "" : "control-overlay-fab"}`}
      data-dock-edge={dockEdge}
      data-dragging={drag.dragging}
      data-auto-hide={state.auto_hide}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      {state.expanded ? (
        <aside
          ref={panel}
          tabIndex={-1}
          className="session-settings-panel"
          data-dragging={drag.dragging}
          aria-label={tr("功能设置", "Session settings")}
          {...drag.handlers}
          onKeyDown={event => {
            if (event.key === "Escape") void change({ expanded: false });
            drag.handlers.onKeyDown(event);
          }}
        >
          <header className="connection-panel-header">
            <Settings2 size={15} aria-hidden="true" />
            <strong>{tr("功能设置", "Session settings")}</strong>
            <button
              type="button"
              className="icon-button"
              disabled={busy}
              aria-label={tr("收起 FAB", "Collapse FAB")}
              onClick={() => void change({ expanded: false })}
            >
              <ChevronUp size={16} />
            </button>
          </header>
          <div className="connection-panel-tabs session-fab-tabs" role="group" aria-label={tr("设置分类", "Settings categories")}>
            <button type="button" aria-pressed={section === "display"} onClick={() => setSection("display")}>
              <Monitor size={13} aria-hidden="true" />
              {tr("显示与分辨率", "Display")}
            </button>
            <button type="button" aria-pressed={section === "actions"} onClick={() => setSection("actions")}>
              <Zap size={13} aria-hidden="true" />
              {tr("快捷操作", "Quick actions")}
            </button>
            <button type="button" aria-pressed={section === "devices"} onClick={() => setSection("devices")}>
              <Usb size={13} aria-hidden="true" />
              {tr("外接设备", "Devices")}
            </button>
          </div>
          <div className="connection-panel-body">
            <div hidden={section !== "display"}>
              <LocalSessionSettings />
              <div className="session-fab-displays">
                <div className="session-fab-displays-head">
                  <span>{tr("本机显示器分辨率", "Local display resolutions")}</span>
                  <button
                    type="button"
                    className="text-button"
                    disabled={busy || scanningDisplays}
                    onClick={() => void detectLocalDisplays()}
                  >
                    <RefreshCw size={12} aria-hidden="true" />
                    {scanningDisplays ? tr("检测中…", "Checking…") : tr("检测分辨率", "Detect displays")}
                  </button>
                </div>
                {localDisplays && localDisplays.length > 0 && (
                  <div className="session-fab-display-list">
                    {localDisplays.map(item => (
                      <div key={item.index} className="session-fab-display-chip">
                        <strong>{tr(`显示器 ${item.index + 1}`, `Display ${item.index + 1}`)}{item.primary ? tr("（主屏）", " (Primary)") : ""}</strong>
                        <span>{item.width} × {item.height}</span>
                      </div>
                    ))}
                  </div>
                )}
                {localModes && localModes.modes.length > 0 && (
                  <div className="session-fab-mode-picker">
                    <label htmlFor="local-fab-resolution-select">{tr("切换系统分辨率", "Switch system resolution")}</label>
                    <select
                      id="local-fab-resolution-select"
                      aria-label={tr("切换系统分辨率", "Switch system resolution")}
                      disabled={busy || scanningDisplays}
                      value={localModes.current ? `${localModes.current.width}x${localModes.current.height}` : ""}
                      onChange={event => void applyLocalResolution(event.target.value)}
                    >
                      {localModes.modes.map(mode => (
                        <option key={`${mode.width}x${mode.height}`} value={`${mode.width}x${mode.height}`}>
                          {mode.width} × {mode.height}{mode.refresh_hz ? ` · ${mode.refresh_hz}Hz` : ""}{mode.current ? tr("（当前）", " (Current)") : ""}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>
            </div>
            <div hidden={section !== "actions"}>
              <div className="session-fab-actions-grid">
                <button type="button" className="outline" disabled={busy} onClick={() => void openMediaPanel("display")}>
                  <Monitor size={15} aria-hidden="true" />
                  <span>{tr("系统显示设置", "Display settings")}</span>
                </button>
                <button type="button" className="outline" disabled={busy} onClick={() => void openMediaPanel("sound")}>
                  <Volume2 size={15} aria-hidden="true" />
                  <span>{tr("系统声音设置", "Sound settings")}</span>
                </button>
                <button type="button" className="outline" aria-pressed={speakerMuted === true} disabled={busy} onClick={() => void toggleLocalMute()}>
                  {speakerMuted ? <VolumeX size={15} aria-hidden="true" /> : <Volume2 size={15} aria-hidden="true" />}
                  <span>{speakerMuted ? tr("已静音外放", "Speakers muted") : tr("静音本机外放", "Mute local speakers")}</span>
                </button>
                <button type="button" className="outline" disabled={busy} onClick={() => void runLocalAction("lock_screen", tr("已锁定本机屏幕", "Screen locked"))}>
                  <Lock size={15} aria-hidden="true" />
                  <span>{tr("锁定本机", "Lock screen")}</span>
                </button>
                <button type="button" className="outline" disabled={busy} onClick={() => void runLocalAction("task_manager", tr("已打开系统监视器", "System monitor opened"))}>
                  <Zap size={15} aria-hidden="true" />
                  <span>{tr("任务管理器", "Task Manager")}</span>
                </button>
                {privacyActive && (
                  <button type="button" className="outline" aria-pressed="true" disabled={busy} onClick={() => void exitLocalPrivacy()}>
                    <EyeOff size={15} aria-hidden="true" />
                    <span>{tr("退出隐私屏", "Exit privacy screen")}</span>
                  </button>
                )}
                <button type="button" className="outline" disabled={busy} onClick={() => setSection("devices")}>
                  <Usb size={15} aria-hidden="true" />
                  <span>{tr("外接设备", "External devices")}</span>
                </button>
              </div>
            </div>
            <div hidden={section !== "devices"}>{section === "devices" && <SystemDevices compact />}</div>
            {notice && <p role="status" className="session-fab-notice">{notice}</p>}
            {error && <p role="alert" className="connection-error">{error}</p>}
          </div>
          <label className="surface-auto-hide">
            <input
              type="checkbox"
              disabled={busy}
              checked={state.auto_hide}
              onChange={event => void change({ auto_hide: event.target.checked })}
            />
            {tr("移开时自动收起", "Auto-hide on mouse leave")}
          </label>
        </aside>
      ) : (
        <button
          ref={button}
          type="button"
          className="connection-fab is-top-pill"
          aria-expanded={false}
          aria-label={tr("展开功能设置", "Open session settings")}
          disabled={busy}
          {...drag.handlers}
          title={error || drag.handlers.title}
        >
          <Settings2 size={14} aria-hidden="true" />
          <span>{tr("快捷工具栏", "Quick toolbar")}</span>
          <ChevronDown size={13} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
