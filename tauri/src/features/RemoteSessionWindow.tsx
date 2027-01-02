import { DesktopRetryBudget, isConnectionRateLimit, recoveryDelay, shouldAutoReconnectOnFocus, transientDesktopFailure } from "./desktopRecovery";
import { hasExternalFileDrag } from "./droppedFiles";
import { ReconnectArt } from "./ReconnectArt";
import { remoteIdleMinutes } from "./remoteIdle";
import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { currentMonitor, getCurrentWindow, LogicalSize } from "@tauri-apps/api/window";
import {
  Eye,
  LoaderCircle,
  Maximize2,
  Minimize2,
  Moon,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sun,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import { DeviceConnection, type DeviceTool } from "./DeviceConnection";
import {
  computePrivacySecurityLevel,
  RemotePrivacyPanel,
  type RemotePrivacyController,
} from "./RemotePrivacyPanel";
import { DeviceRemarkModal, hasTauriInternals, useDeviceRemarks } from "./deviceRemarks";
import { useDevicePlatforms } from "./devicePlatforms";
import { DeviceOsIcon, deviceOsLabel } from "../components/DeviceIcons";
import { connectionCredential, ToolAuthorization, type ConnectAuthMode } from "./ToolAuthorization";
import {
  createAttemptId,
  describeConnectionStage,
  requiresToolAuthorization,
  waitingForApproval,
  cancelApprovalWait,
  subscribeConnectProgress,
  type ConnectionStage,
} from "./connectionProgress";
import {
  emptyRemoteCtunWorkspace,
  type RemoteCtunSession,
  type RemoteCtunWorkspace,
  type RemoteDevice,
  type Snapshot,
} from "../types";
import { localizeError, tr, useI18n } from "../i18n";
import "./DevicePanel.css";
import "./RemoteSessionWindow.css";

export type RemoteTabContext = {
  pending?: boolean;
  tab_id: string;
  device_id: string;
  device_name: string;
  tool: DeviceTool;
  session: RemoteCtunSession;
};

export type RemoteWindowContext = {
  device_id: string;
  device_name: string;
  tool: DeviceTool;
  session: RemoteCtunSession;
  tabbed?: boolean;
  active_tab_id?: string;
  tabs?: RemoteTabContext[];
};

export type RemoteSessionMetrics = {
  ctun_id: string;
  rtt_ms: number;
  transport: string;
  connected: boolean;
};

type AudioTabState = {
  permitted: boolean;
  phase: "off" | "starting" | "running";
  toggle: () => void;
};

type NormalizedContext = {
  tabbed: boolean;
  activeTabId: string;
  tabs: RemoteTabContext[];
};

function normalizeContext(raw: RemoteWindowContext): NormalizedContext {
  const tabs = raw.tabs && raw.tabs.length > 0
    ? raw.tabs
    : [{
        tab_id: raw.session.id,
        device_id: raw.device_id,
        device_name: raw.device_name,
        tool: raw.tool,
        session: raw.session,
      }];
  const activeTabId = raw.active_tab_id && tabs.some(tab => tab.tab_id === raw.active_tab_id)
    ? raw.active_tab_id
    : tabs[0].tab_id;
  return {
    tabbed: Boolean(raw.tabbed),
    activeTabId,
    tabs,
  };
}

function isMacOsPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /mac/i.test(`${navigator.platform || ""} ${navigator.userAgent || ""}`);
}

function transportDescription(state: string): string {
  switch (state) {
    case "direct_pinned":
      return tr("QUIC 直连加密", "Encrypted QUIC direct");
    case "turn_quic":
      return tr("TURN QUIC 加密", "Encrypted TURN QUIC");
    case "opaque_quic_relay":
    case "opaque_quic_relay_udp":
    case "opaque_quic_relay_wss":
      return tr("中继加密通道", "Encrypted relay");
    default:
      return tr("端到端加密通道", "Encrypted channel");
  }
}

function latencyTier(connected: boolean, rttMs: number | null): "good" | "fair" | "poor" | "offline" | "pending" {
  if (!connected) return "offline";
  if (rttMs === null) return "pending";
  if (rttMs < 80) return "good";
  if (rttMs < 250) return "fair";
  return "poor";
}

/** 3 格信号强度条，配合毫秒级延迟文本直观反馈直连/中继链路质量。 */
function SignalBars({ tier }: { tier: ReturnType<typeof latencyTier> }) {
  const bars = tier === "good" ? 3 : tier === "fair" ? 2 : tier === "poor" ? 1 : 0;
  return (
    <svg className={`remote-signal-bars is-${tier}`} width="14" height="12" viewBox="0 0 14 12" aria-hidden="true">
      <rect x="1" y="7" width="3" height="4" rx="0.8" className={bars >= 1 ? "is-lit" : "is-dim"} />
      <rect x="5.5" y="4" width="3" height="7" rx="0.8" className={bars >= 2 ? "is-lit" : "is-dim"} />
      <rect x="10" y="1" width="3" height="10" rx="0.8" className={bars >= 3 ? "is-lit" : "is-dim"} />
    </svg>
  );
}

const sizeKey = "aixnn.remoteControl.windowSize";

const modeKey = "aixnn.remoteControl.windowMode";

async function restoreControlSize() {
  const win = getCurrentWindow();
  const saved = JSON.parse(localStorage.getItem(sizeKey) || "null");
  if (Number.isFinite(saved?.width) && Number.isFinite(saved?.height)) {
    // A hidden WebView can have no current monitor yet.
    const monitor = await currentMonitor().catch(() => null);
    const area = monitor?.workArea.size.toLogical(monitor.scaleFactor);
    const width = area?.width || window.screen?.availWidth || saved.width;
    const height = area?.height || window.screen?.availHeight || saved.height;
    await win.setSize(new LogicalSize(
      Math.max(520, Math.min(saved.width, width)),
      Math.max(360, Math.min(saved.height, height)),
    ));
    await win.center();
  }
  const mode = localStorage.getItem(modeKey);
  if (mode === "maximized" && !await win.isMaximized()) await win.toggleMaximize();
  if (mode === "fullscreen" && !await win.isFullscreen()) await win.setFullscreen(true);
}

export function RemoteSessionWindow() {
  const i18n = useI18n();
  const effectiveLanguage = i18n?.effectiveLanguage ?? "en";
  const dark = i18n?.effectiveTheme === "dark";
  const themeLabel = dark ? tr("切换到浅色", "Switch to light theme") : tr("切换到深色", "Switch to dark theme");
  const { remarks, saveRemark, getRemark, formatLabel } = useDeviceRemarks();
  // 在多标签窗口中读取设备平台缓存，使顶部标签头像直接展示目标系统图标。
  const { resolveOs } = useDevicePlatforms();
  const [context, setContext] = useState<NormalizedContext | null>(null);
  const [localId, setLocalId] = useState("");
  const [error, setError] = useState("");
  const [workspaces, setWorkspaces] = useState<Record<string, RemoteCtunWorkspace>>({});
  const [metricsByTab, setMetricsByTab] = useState<Record<string, RemoteSessionMetrics>>({});
  const [audioByTab, setAudioByTab] = useState<Record<string, AudioTabState>>({});
  const [privacyByTab, setPrivacyByTab] = useState<Record<string, RemotePrivacyController>>({});
  const [privacyPopover, setPrivacyPopover] = useState<{ tabId: string; left: number } | null>(null);
  const privacyPopoverRef = useRef<HTMLDivElement>(null);
  // 记录每个标签页的断开原因（idle=空闲超时、lost=连接中断），保留断开时的超时设置。
  const [disconnectedTabs, setDisconnectedTabs] = useState<Record<string, { reason: "idle" | "lost"; minutes?: number }>>({});
  const [waitingForPicture, setWaitingForPicture] = useState<ReadonlySet<string>>(() => new Set());
  const [reconnectingTabs, setReconnectingTabs] = useState<Record<string, boolean>>({});
  const [reconnectErrors, setReconnectErrors] = useState<Record<string, string>>({});
  // 记录原地重连时的真实连接阶段、是否需要补填验证码，以及对应标签页输入的临时密码/安全码。
  const [reconnectStages, setReconnectStages] = useState<
    Record<string, { stage: ConnectionStage | null; authKind?: string | null; transport?: string | null }>
  >({});
  const [reconnectAuthorization, setReconnectAuthorization] = useState<Record<string, { sameAccount: boolean }>>({});
  const [reconnectCredentials, setReconnectCredentials] = useState<Record<string, string>>({});
  const [fullscreen, setFullscreen] = useState(false);
  const [maximized, setMaximized] = useState(false);
  const [remarkTarget, setRemarkTarget] = useState<{ id: string; name: string } | null>(null);
  const isMac = useMemo(() => isMacOsPlatform(), []);
  const mountedRef = useRef(true);
  const contextRef = useRef<NormalizedContext | null>(null);
  const approvalAttempts = useRef<Record<string, string>>({});
  const reconnectAttemptsRef = useRef<Record<string, number>>({});
  const recoveryTimers = useRef(new Map<string, number>());
  // Session IDs change on native attachment. Preserve a failed attempt's
  // backoff across replacements until a frame actually reaches the canvas.
  const recoveryAttempts = useRef(new Map<string, number>());
  const retryBudget = useRef(new DesktopRetryBudget());
  const [retryPending, setRetryPending] = useState<Record<string, { due: number; limited: boolean; waitingForHost: boolean }>>({});
  const [now, setNow] = useState(Date.now);
  const hasPendingRetry = Object.keys(retryPending).length > 0;
  useEffect(() => {
    if (!hasPendingRetry) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [hasPendingRetry]);
  const clearRecovery = (id: string) => {
    if (!recoveryTimers.current.has(id)) return;
    setRetryPending(current => {
      const next = { ...current };
      delete next[id];
      return next;
    });
    window.clearTimeout(recoveryTimers.current.get(id));
    recoveryTimers.current.delete(id);
  };
  const reconnectingRef = useRef<Record<string, boolean>>({});
  const disconnectedTabsRef = useRef(disconnectedTabs);
  const reconnectAuthorizationRef = useRef(reconnectAuthorization);
  const retryPendingRef = useRef(retryPending);
  const manualCancelTabsRef = useRef(new Set<string>());
  const nonRetryableTabsRef = useRef(new Set<string>());
  const lastFocusResumeAtRef = useRef<Record<string, number>>({});
  const reconnectTabRef = useRef<(tab: RemoteTabContext, mode?: ConnectAuthMode, enteredCredential?: string, autoAttempt?: number) => Promise<void>>(
    async () => {},
  );
  disconnectedTabsRef.current = disconnectedTabs;
  reconnectAuthorizationRef.current = reconnectAuthorization;
  retryPendingRef.current = retryPending;
  contextRef.current = context;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      recoveryTimers.current.forEach(timer => window.clearTimeout(timer));
      recoveryTimers.current.clear();
      Object.values(approvalAttempts.current).forEach(cancelApprovalWait);
    };
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.all([
      invoke<RemoteWindowContext>("remote_session_window_context"),
      invoke<Snapshot>("local_snapshot"),
    ]).then(([next, snapshot]) => {
      if (!active) return;
      const normalized = normalizeContext(next);
      const initialWorkspaces: Record<string, RemoteCtunWorkspace> = {};
      for (const tab of normalized.tabs) {
        initialWorkspaces[tab.tab_id] = {
          ...emptyRemoteCtunWorkspace(),
          source_device_id: tab.device_id,
          capability: "device.connect",
          direct_ctun: tab.session,
        };
      }
      setWorkspaces(initialWorkspaces);
      setLocalId(snapshot.device_id);
      setContext(normalized);
    }).catch(reason => {
      if (active) setError(localizeError(reason));
    });
    return () => { active = false; };
  }, []);

  const applyContextUpdate = (raw: RemoteWindowContext) => {
    const normalized = normalizeContext(raw);
    const prevTabs = contextRef.current?.tabs ?? [];
    const prevSessionByTabId = new Map(prevTabs.map(tab => [tab.tab_id, tab.session.id]));
    const activeTabIds = new Set(normalized.tabs.map(tab => tab.tab_id));
    // 仅当同一标签页绑定的会话 ID 未变化时才保留其旧工作区与断线提示；一旦会话被替换为新连接，立即重置状态避免黑屏残留。
    const keepStateTabIds = new Set(
      normalized.tabs
        .filter(tab => prevSessionByTabId.get(tab.tab_id) === tab.session.id)
        .map(tab => tab.tab_id),
    );
    const sessions = new Set(normalized.tabs.map(tab => tab.session.id));
    for (const id of [...manualCancelTabsRef.current]) {
      if (!keepStateTabIds.has(id)) manualCancelTabsRef.current.delete(id);
    }
    for (const id of [...nonRetryableTabsRef.current]) {
      if (!keepStateTabIds.has(id)) nonRetryableTabsRef.current.delete(id);
    }
    for (const id of Object.keys(lastFocusResumeAtRef.current)) {
      if (!keepStateTabIds.has(id)) delete lastFocusResumeAtRef.current[id];
    }
    for (const old of prevTabs) {
      if (keepStateTabIds.has(old.tab_id)) continue;
      clearRecovery(old.tab_id);
      const attempt = recoveryAttempts.current.get(old.session.id);
      recoveryAttempts.current.delete(old.session.id);
      const next = normalized.tabs.find(tab => !keepStateTabIds.has(tab.tab_id) &&
        tab.device_id === old.device_id && tab.tool === old.tool);
      if (next && attempt) recoveryAttempts.current.set(next.session.id, attempt);
    }
    for (const id of acknowledged.current) if (!sessions.has(id)) acknowledged.current.delete(id);
    // Native handoff keeps new windows and tabs hidden. In-place reconnects
    // arrive already selected, so retain the reconnect view until actual paint.
    const previousSessions = new Set(prevSessionByTabId.values());
    const replacements = normalized.tabs.filter(tab =>
      !tab.pending && (tab.tool === "desktop" || tab.tool === "view") &&
      !previousSessions.has(tab.session.id) &&
      prevTabs.some(old => old.device_id === tab.device_id && old.tool === tab.tool)
    );
    setWaitingForPicture(current => {
      const next = new Set([...current].filter(id => sessions.has(id)));
      for (const tab of replacements) next.add(tab.session.id);
      return next;
    });
    contextRef.current = normalized;

    setWorkspaces(current => {
      const next: Record<string, RemoteCtunWorkspace> = {};
      for (const tab of normalized.tabs) {
        const existing = current[tab.tab_id];
        next[tab.tab_id] = existing && existing.direct_ctun?.id === tab.session.id
          ? existing
          : {
              ...emptyRemoteCtunWorkspace(),
              source_device_id: tab.device_id,
              capability: "device.connect",
              direct_ctun: tab.session,
            };
      }
      return next;
    });
    setDisconnectedTabs(current => {
      const next: Record<string, { reason: "idle" | "lost"; minutes?: number }> = {};
      for (const tab of normalized.tabs) {
        if (keepStateTabIds.has(tab.tab_id) && current[tab.tab_id]) {
          next[tab.tab_id] = current[tab.tab_id];
        }
      }
      return next;
    });
    setReconnectErrors(current => {
      const next: Record<string, string> = {};
      for (const tab of normalized.tabs) {
        if (keepStateTabIds.has(tab.tab_id) && current[tab.tab_id]) {
          next[tab.tab_id] = current[tab.tab_id];
        }
      }
      return next;
    });
    setReconnectAuthorization(current => {
      const next: typeof current = {};
      for (const tab of normalized.tabs) {
        if (keepStateTabIds.has(tab.tab_id) && current[tab.tab_id]) {
          next[tab.tab_id] = current[tab.tab_id];
        }
      }
      return next;
    });
    setReconnectCredentials(current => {
      const next: Record<string, string> = {};
      for (const tab of normalized.tabs) {
        if (keepStateTabIds.has(tab.tab_id) && current[tab.tab_id]) {
          next[tab.tab_id] = current[tab.tab_id];
        }
      }
      return next;
    });
    setReconnectingTabs(current => {
      const next: Record<string, boolean> = {};
      for (const id of Object.keys(current)) {
        if (keepStateTabIds.has(id) && current[id]) {
          next[id] = true;
        } else {
          delete reconnectingRef.current[id];
        }
      }
      return next;
    });
    setReconnectStages(current => {
      const next: Record<string, { stage: ConnectionStage | null; authKind?: string | null; transport?: string | null }> = {};
      for (const id of Object.keys(current)) {
        if (keepStateTabIds.has(id)) next[id] = current[id];
      }
      return next;
    });
    setAudioByTab(current => {
      const next: Record<string, AudioTabState> = {};
      for (const id of Object.keys(current)) {
        if (activeTabIds.has(id)) next[id] = current[id];
      }
      return next;
    });
    setPrivacyByTab(current => {
      const next: Record<string, RemotePrivacyController> = {};
      for (const id of Object.keys(current)) {
        if (activeTabIds.has(id)) next[id] = current[id];
      }
      return next;
    });
    setPrivacyPopover(current => (current && activeTabIds.has(current.tabId) ? current : null));
    setContext(normalized);
  };

  useEffect(() => {
    if (!hasTauriInternals()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<RemoteWindowContext>("aixnn-remote-tabs-updated", ({ payload }) => {
          if (!disposed && payload) applyContextUpdate(payload);
        }),
      )
      .then(stop => {
        if (disposed) stop();
        else unlisten = stop;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const activeTab = context?.tabs.find(tab => tab.tab_id === context.activeTabId) ?? context?.tabs[0] ?? null;

  useEffect(() => {
    if (!context || !activeTab) return;
    // 随当前语言、备注名与工具类型同步原生窗口标题，便于在多窗口与系统任务栏间快速识别。
    const win = getCurrentWindow() as { setTitle?: (title: string) => Promise<void> };
    if (typeof win.setTitle !== "function") return;
    const labels: Partial<Record<DeviceTool, [string, string]>> = {
      desktop: ["远程控制", "Remote control"],
      files: ["文件管理", "Files"],
      view: ["观看模式", "View only"],
      mirror: ["无线投屏", "Wireless cast"],
      camera: ["摄像头", "Camera"],
    };
    const pair = labels[activeTab.tool] ?? ["远程会话", "Remote session"];
    const target = formatLabel(activeTab.device_id, activeTab.device_name);
    const title = context.tabbed && context.tabs.length > 1
      ? `aixnn · ${tr(pair[0], pair[1])} · ${target} (${context.tabs.length})`
      : `aixnn · ${tr(pair[0], pair[1])} · ${target}`;
    void win.setTitle(title).catch(() => {});
  }, [context, activeTab, remarks, effectiveLanguage]);

  const acknowledged = useRef(new Set<string>());
  const restored = useRef<Promise<void> | null>(null);
  const canSaveSize = useRef(false);
  const ready = (ctunId: string) => {
    const current = contextRef.current;
    const tab = current?.tabs.find(item => item.session.id === ctunId);
    if (!current || !tab || acknowledged.current.has(ctunId)) return;
    if (workspaces[tab.tab_id]?.direct_ctun?.id !== ctunId) return;
    recoveryAttempts.current.delete(ctunId);
    acknowledged.current.add(ctunId);
    setWaitingForPicture(current => {
      if (!current.has(ctunId)) return current;
      const next = new Set(current);
      next.delete(ctunId);
      return next;
    });
    // Restore once after the first frame, before exposing the native window.
    restored.current ??= current.tabbed ? restoreControlSize().catch(() => {}) : Promise.resolve();
    void restored.current.then(async () => {
      if (!mountedRef.current || !contextRef.current?.tabs.some(item => item.session.id === ctunId)) return;
      await invoke("ack_remote_session_window_ready", { ctunId });
      canSaveSize.current = true;
    }).catch(reason => {
      acknowledged.current.delete(ctunId);
      if (mountedRef.current) setError(localizeError(reason));
    });
  };
  useEffect(() => {
    if (!activeTab || activeTab.tool === "desktop" || activeTab.tool === "view") return;
    ready(activeTab.session.id);
  }, [activeTab, workspaces]);

  useEffect(() => {
    if (!context?.tabbed || context.tabs.length === 0) return;
    let disposed = false;
    const ctunIds = context.tabs.map(tab => tab.session.id);
    const pollMetrics = async () => {
      if (disposed || (typeof document !== "undefined" && document.visibilityState === "hidden")) return;
      try {
        const items = await invoke<RemoteSessionMetrics[]>("get_remote_session_metrics", { ctunIds });
        if (disposed || !Array.isArray(items)) return;
        const map: Record<string, RemoteSessionMetrics> = {};
        for (const item of items) map[item.ctun_id] = item;
        setMetricsByTab(map);
      } catch {
        // 延迟指标采集失败不影响桌面控制主流程。
      }
    };
    void pollMetrics();
    const timer = window.setInterval(() => void pollMetrics(), 2000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [context?.tabbed, context?.tabs.map(tab => tab.session.id).join(",")]);

  useEffect(() => {
    // Keep the document fullscreen marker synced when fullscreen is toggled or exited via OS controls.
    const win = getCurrentWindow();
    if (typeof win.isFullscreen !== "function") return;
    let disposed = false;
    let revision = 0;
    let unlisten: (() => void) | undefined;
    let unlistenClose: (() => void) | undefined;
    let closing = false;
    const sync = async (resized: boolean) => {
      const current = ++revision;
      const [isFs, max] = await Promise.all([win.isFullscreen(), win.isMaximized()]);
      if (disposed || current !== revision) return;
      setFullscreen(isFs);
      setMaximized(max);
      if (typeof document !== "undefined") {
        document.documentElement?.classList?.toggle("remote-session-fullscreen", isFs);
      }
      if (!resized || !context?.tabbed || !canSaveSize.current) return;
      if (await win.isMinimized() || disposed || current !== revision) return;
      // Keep the normal bounds for when the user exits zoom/fullscreen.
      if (isFs || max) {
        localStorage.setItem(modeKey, isFs ? "fullscreen" : "maximized");
        return;
      }
      const [size, scale] = await Promise.all([win.innerSize(), win.scaleFactor()]);
      if (disposed || current !== revision) return;
      const { width, height } = size.toLogical(scale);
      if (width >= 520 && height >= 360) {
        localStorage.setItem(sizeKey, JSON.stringify({ width, height }));
        localStorage.removeItem(modeKey);
      }
    };
    void sync(false).catch(() => {});
    // Tauri waits for the close handler before destroying the WebView.
    // Read the final native size even if the resize notification is in flight.
    if (context?.tabbed && typeof win.onCloseRequested === "function") {
      void win.onCloseRequested(async () => {
        closing = true;
        await sync(true).catch(() => {});
      }).then(stop => {
        if (disposed) stop();
        else unlistenClose = stop;
      }).catch(() => {});
    }
    void win.onResized(() => { if (!closing) void sync(true).catch(() => {}); }).then(stop => {
      if (disposed) stop();
      else unlisten = stop;
    }).catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
      unlistenClose?.();
      if (typeof document !== "undefined") {
        document.documentElement?.classList?.remove("remote-session-fullscreen");
      }
    };
  }, [context?.tabbed]);

  const main = () => {
    void invoke("show_main_from_remote_window").catch(reason => setError(localizeError(reason)));
  };

  const openDeviceList = () => {
    void import("@tauri-apps/api/event")
      .then(({ emitTo }) => emitTo("main", "aixnn-open-device-list"))
      .then(main)
      .catch(reason => setError(localizeError(reason)));
  };

  const openCompanionWindow = (tool: DeviceTool) =>
    invoke<string>("request_remote_tool_window", {
      tool,
      deviceId: activeTab?.device_id,
      deviceName: activeTab ? formatLabel(activeTab.device_id, activeTab.device_name) : undefined,
    });

  const selectTab = async (tabId: string) => {
    setPrivacyPopover(current => (current && current.tabId === tabId ? current : null));
    setContext(current => current ? { ...current, activeTabId: tabId } : current);
    try {
      const next = await invoke<RemoteWindowContext>("activate_remote_session_tab", { tabId });
      if (next) applyContextUpdate(next);
    } catch {
      // 保留当前本地激活态切换。
    }
  };

  useEffect(() => {
    if (!privacyPopover) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setPrivacyPopover(null);
    };
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (privacyPopoverRef.current?.contains(target)) return;
      if (target instanceof Element && target.closest(".remote-tab-shield")) return;
      setPrivacyPopover(null);
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("keydown", onKeyDown);
    }
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("mousedown", onPointerDown);
    }
    return () => {
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("keydown", onKeyDown);
      }
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("mousedown", onPointerDown);
      }
    };
  }, [privacyPopover]);

  const togglePrivacyPopover = (tabId: string, anchor: HTMLElement | null) => {
    if (privacyPopover?.tabId === tabId) {
      setPrivacyPopover(null);
      return;
    }
    if (context?.activeTabId !== tabId) {
      void selectTab(tabId);
    }
    const maxLeft = typeof window !== "undefined" ? Math.max(8, window.innerWidth - 368) : 120;
    const rectLeft = anchor && typeof anchor.getBoundingClientRect === "function"
      ? anchor.getBoundingClientRect().left - 120
      : 120;
    const left = Math.max(8, Math.min(rectLeft, maxLeft));
    setPrivacyPopover({ tabId, left });
    const controller = privacyByTab[tabId];
    controller?.refreshState();
    controller?.refreshPeripherals();
  };

  // 取消指定标签页正在进行的原地重连尝试，递增 attempt 使在途返回自动丢弃并回收临时会话。
  // manual=true 表示用户主动点击“取消”，切换回窗口时不再自动抢跑重连。
  const cancelReconnect = (tabId: string, manual = false) => {
    if (manual) manualCancelTabsRef.current.add(tabId);
    clearRecovery(tabId);
    cancelApprovalWait(approvalAttempts.current[tabId]);
    delete approvalAttempts.current[tabId];
    reconnectAttemptsRef.current[tabId] = (reconnectAttemptsRef.current[tabId] ?? 0) + 1;
    delete reconnectingRef.current[tabId];
    setReconnectingTabs(current => {
      if (!current[tabId]) return current;
      const next = { ...current };
      delete next[tabId];
      return next;
    });
    setReconnectStages(current => {
      if (!(tabId in current)) return current;
      const next = { ...current };
      delete next[tabId];
      return next;
    });
  };

  const stopWaitingForPicture = (tab: RemoteTabContext, timedOut: boolean) => {
    const id = tab.session.id;
    if (acknowledged.current.has(id) || !contextRef.current?.tabs.some(t => t.session.id === id)) return;
    cancelReconnect(tab.tab_id, !timedOut);
    setWaitingForPicture(current => {
      const next = new Set(current);
      next.delete(id);
      return next;
    });
    setDisconnectedTabs(current => ({ ...current, [tab.tab_id]: { reason: "lost" } }));
    if (timedOut) {
      scheduleRecovery(tab, "Desktop first picture timed out", recoveryAttempts.current.get(id) ?? 0);
      setReconnectErrors(current => ({ ...current, [tab.tab_id]: tr("等待远程画面超时，正在重新连接…", "The first picture timed out. Reconnecting…") }));
    }
    void invoke("close_remote_ctun_session", { ctunId: id }).catch(() => {});
  };
  const waitingSession = activeTab && waitingForPicture.has(activeTab.session.id) &&
    !disconnectedTabs[activeTab.tab_id] ? activeTab.session.id : null;
  useEffect(() => {
    if (!waitingSession || !activeTab) return;
    const timer = window.setTimeout(() => stopWaitingForPicture(activeTab, true), 40000);
    return () => window.clearTimeout(timer);
  }, [waitingSession]);

  const scheduleRecovery = (tab: RemoteTabContext, failure: string, index: number) => {
    const delay = recoveryDelay(index, failure);
    if (delay == null || !failure || (tab.tool !== "desktop" && tab.tool !== "view") ||
        requiresToolAuthorization(failure)) return;
    const currentTime = Date.now();
    const limited = isConnectionRateLimit(failure);
    if (limited) retryBudget.current.defer(tab.device_id, currentTime + delay);
    // The info poll and the decoder watchdog can both observe the same loss.
    if (recoveryTimers.current.has(tab.tab_id) && !limited) return;
    queueRecovery(tab, currentTime, currentTime + delay, index);
  };

  const queueRecovery = (tab: RemoteTabContext, currentTime: number, earliest: number, index: number, waitingForHost = false) => {
    const id = tab.tab_id;
    const cooldown = retryBudget.current.availableAt(tab.device_id, currentTime, true);
    const due = Math.max(earliest, cooldown);
    clearRecovery(id);
    setNow(currentTime);
    setRetryPending(current => ({ ...current, [id]: { due, limited: cooldown > currentTime, waitingForHost } }));
    recoveryTimers.current.set(id, window.setTimeout(() => {
      clearRecovery(id);
      const current = contextRef.current?.tabs.find(item => item.tab_id === id);
      if (!mountedRef.current || !current || current.session.id !== tab.session.id || current.device_id !== tab.device_id) return;
      void reconnectTab(current, "reconnect", undefined, index + 1);
    }, due - currentTime));
  };

  const reconnectTab = async (tab: RemoteTabContext, mode: ConnectAuthMode = "reconnect", enteredCredential?: string, autoAttempt = 0) => {
    if (reconnectingRef.current[tab.tab_id]) return;
    const currentTime = Date.now();
    const allowedAt = retryBudget.current.availableAt(tab.device_id, currentTime, autoAttempt > 0);
    if (allowedAt > currentTime) {
      // Recheck when the timer fires. Another tab may have received a 429.
      if (!recoveryTimers.current.has(tab.tab_id)) queueRecovery(tab, currentTime, allowedAt, Math.max(0, autoAttempt - 1));
      return;
    }
    clearRecovery(tab.tab_id);
    manualCancelTabsRef.current.delete(tab.tab_id);
    if (autoAttempt === 0) nonRetryableTabsRef.current.delete(tab.tab_id);
    lastFocusResumeAtRef.current[tab.tab_id] = currentTime;
    reconnectingRef.current[tab.tab_id] = true;
    const attempt = (reconnectAttemptsRef.current[tab.tab_id] ?? 0) + 1;
    reconnectAttemptsRef.current[tab.tab_id] = attempt;
    const isStale = () => !mountedRef.current || reconnectAttemptsRef.current[tab.tab_id] !== attempt ||
      !contextRef.current?.tabs.some(item => item.tab_id === tab.tab_id && item.session.id === tab.session.id);

    setReconnectingTabs(current => ({ ...current, [tab.tab_id]: true }));
    setReconnectErrors(current => {
      if (!current[tab.tab_id]) return current;
      const next = { ...current };
      delete next[tab.tab_id];
      return next;
    });
    setReconnectCredentials(current => {
      if (!(tab.tab_id in current)) return current;
      const next = { ...current };
      delete next[tab.tab_id];
      return next;
    });

    let unsubscribe = () => {};
    let unattached: string | undefined;
    try {
      // A reconnect can consume both an account invitation and a receiver
      // connection. Only poll presence while an owned desktop is offline.
      if (mode === "reconnect" && (tab.tool === "desktop" || tab.tool === "view")) {
        const devices = await invoke<RemoteDevice[]>("control_plane_owned_devices");
        if (isStale()) return;
        const host = devices.find(device => device.id === tab.device_id);
        const unavailable = host?.status === "active" && (host.online === false || host.connection_ready === false);
        const checkedAt = Date.now();
        const next = retryBudget.current.availableAt(tab.device_id, checkedAt, autoAttempt > 0);
        if (unavailable || next > checkedAt) {
          queueRecovery(tab, checkedAt, unavailable ? checkedAt + 5000 : next, Math.max(0, autoAttempt - 1), unavailable);
          return;
        }
      }
      retryBudget.current.record(tab.device_id, Date.now());
      recoveryAttempts.current.set(tab.session.id, Math.max(1, autoAttempt));
      const attemptId = createAttemptId();
      approvalAttempts.current[tab.tab_id] = attemptId;
      setReconnectStages(current => ({
        ...current,
        [tab.tab_id]: { stage: "authenticating", authKind: mode, transport: null },
      }));
      unsubscribe = subscribeConnectProgress(event => {
        if (isStale()) return;
        if (event.device_id !== tab.device_id) return;
        if (event.attempt_id && event.attempt_id !== attemptId) return;
        setReconnectStages(current => ({
          ...current,
          [tab.tab_id]: {
            stage: event.stage,
            authKind: event.auth_kind ?? mode,
            transport: event.transport ?? null,
          },
        }));
      });

      const result = await invoke<{ session: RemoteCtunSession; security_code_saved: boolean }>("connect_device", {
        deviceId: tab.device_id,
        displayName: tab.device_name || tab.device_id,
        mode,
        credential: connectionCredential(mode, enteredCredential),
        requestedTool: tab.tool,
        attemptId,
      });
      unattached = result.session.id;
      if (isStale()) return;

      if (contextRef.current?.tabbed ?? context?.tabbed) {
        const nextContext = await invoke<RemoteWindowContext>("attach_remote_control_tab", {
          ctunId: result.session.id,
          deviceId: tab.device_id,
          deviceName: tab.device_name || tab.device_id,
          tool: tab.tool,
          replaceTabId: tab.tab_id,
        });
        // The native tabs-updated event can arrive before the IPC response.
        if (contextRef.current?.tabs.some(item => item.session.id === result.session.id)) {
          unattached = undefined;
          return;
        }
        if (isStale()) return;
        applyContextUpdate(nextContext);
      } else {
        const current = contextRef.current!;
        const updated = { ...tab, session: result.session, pending: false };
        applyContextUpdate({
          ...updated, tabbed: false, active_tab_id: tab.tab_id,
          tabs: current.tabs.map(t => t.tab_id === tab.tab_id ? updated : t),
        });
      }
      unattached = undefined;
    } catch (reason) {
      if (!isStale()) {
        const message = reason instanceof Error ? reason.message : String(reason);
        const required = message === "reconnect_authorization_required";
        if (mode === "reconnect" && requiresToolAuthorization(reason)) {
          // The native attempt already tried the saved code. Ownership only affects the hint.
          setReconnectAuthorization(current => ({ ...current, [tab.tab_id]: { sameAccount: false } }));
          void invoke<boolean>("device_is_owned", { deviceId: tab.device_id }).then(owned => {
            if (owned && !isStale()) setReconnectAuthorization(current => current[tab.tab_id]
              ? { ...current, [tab.tab_id]: { sameAccount: true } } : current);
          }).catch(() => {});
          if (required) return;
        }
        if (mode === "reconnect" || isConnectionRateLimit(message)) {
          scheduleRecovery(tab, message, autoAttempt);
        }
        if (!transientDesktopFailure(message)) {
          nonRetryableTabsRef.current.add(tab.tab_id);
        }
        setReconnectErrors(current => ({ ...current, [tab.tab_id]: localizeError(reason) }));
      }
    } finally {
      unsubscribe();
      if (unattached && !contextRef.current?.tabs.some(item => item.session.id === unattached)) {
        void invoke("close_remote_ctun_session", { ctunId: unattached }).catch(() => {});
      }
      if (reconnectAttemptsRef.current[tab.tab_id] === attempt) {
        delete approvalAttempts.current[tab.tab_id];
        delete reconnectingRef.current[tab.tab_id];
        setReconnectingTabs(current => {
          if (!current[tab.tab_id]) return current;
          const next = { ...current };
          delete next[tab.tab_id];
          return next;
        });
        setReconnectStages(current => {
          if (!(tab.tab_id in current)) return current;
          const next = { ...current };
          delete next[tab.tab_id];
          return next;
        });
      }
    }
  };
  reconnectTabRef.current = reconnectTab;

  // 切回 Tauri 窗口时立即恢复当前断开/中断的远程桌面或观看标签页，跳过非限流退避倒计时；
  // 仍尊重用户主动取消、验证码输入、不可重试错误与 429/重试预算限制。
  const resumeActiveTabOnReturn = () => {
    if (!mountedRef.current) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
    const currentContext = contextRef.current;
    if (!currentContext?.tabbed) return;
    const tab = currentContext.tabs.find(item => item.tab_id === currentContext.activeTabId) ?? currentContext.tabs[0];
    if (!tab || (tab.tool !== "desktop" && tab.tool !== "view")) return;
    const currentTime = Date.now();
    const eligible = shouldAutoReconnectOnFocus({
      disconnected: Boolean(disconnectedTabsRef.current[tab.tab_id]),
      reconnecting: Boolean(reconnectingRef.current[tab.tab_id]),
      requiresAuthorization: Boolean(reconnectAuthorizationRef.current[tab.tab_id]),
      manuallyCancelled: manualCancelTabsRef.current.has(tab.tab_id),
      nonRetryable: nonRetryableTabsRef.current.has(tab.tab_id),
      rateLimited: Boolean(retryPendingRef.current[tab.tab_id]?.limited),
      budgetAvailableAt: retryBudget.current.availableAt(tab.device_id, currentTime, true),
      lastFocusAttemptAt: lastFocusResumeAtRef.current[tab.tab_id] ?? 0,
      now: currentTime,
    });
    if (!eligible) return;
    lastFocusResumeAtRef.current[tab.tab_id] = currentTime;
    const priorAttempts = recoveryAttempts.current.get(tab.session.id) ?? 0;
    void reconnectTabRef.current(tab, "reconnect", undefined, priorAttempts + 1);
  };

  useEffect(() => {
    if (!context?.tabbed) return;
    let disposed = false;
    let unlistenFocus: (() => void) | undefined;
    const onWindowFocus = () => resumeActiveTabOnReturn();
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") resumeActiveTabOnReturn();
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("focus", onWindowFocus);
    }
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    if (hasTauriInternals()) {
      const win = getCurrentWindow() as {
        onFocusChanged?: (cb: (event: { payload: boolean }) => void) => Promise<() => void>;
      };
      if (typeof win.onFocusChanged === "function") {
        void win.onFocusChanged(({ payload: focused }) => {
          if (!disposed && focused) resumeActiveTabOnReturn();
        }).then(stop => {
          if (disposed) stop();
          else unlistenFocus = stop;
        }).catch(() => {});
      }
    }
    return () => {
      disposed = true;
      unlistenFocus?.();
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("focus", onWindowFocus);
      }
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [context?.tabbed]);

  const closeTab = async (tabId: string) => {
    // 关闭标签页前必须中止该标签页在途重连与主设备审批等待，防止关闭后迟到会话回写已销毁标签页。
    cancelReconnect(tabId);
    try {
      const next = await invoke<RemoteWindowContext | null>("close_remote_session_tab", { tabId });
      if (!next || !next.tabs?.length) {
        await getCurrentWindow().close();
        return;
      }
      applyContextUpdate(next);
    } catch (reason) {
      setError(localizeError(reason));
    }
  };

  const updateWorkspace = (tabId: string, next: RemoteCtunWorkspace) => {
    setWorkspaces(current => ({ ...current, [tabId]: next }));
    if (!next.direct_ctun) {
      if (context?.tabbed) {
        void closeTab(tabId);
      } else {
        // Reconnection starts in the main-window modal; an empty workspace must not show a chooser here.
        void getCurrentWindow().close().catch(reason => setError(localizeError(reason)));
      }
    }
  };

  const windowControl = async (action: "minimize" | "maximize" | "close") => {
    const win = getCurrentWindow();
    if (action === "minimize") await win.minimize().catch(() => {});
    else if (action === "close") await win.close().catch(() => {});
    else {
      await win.toggleMaximize().catch(() => {});
      setMaximized(await win.isMaximized().catch(() => false));
    }
  };

  if (!context) {
    return (
      <main className="remote-session-window">
        {error ? <p className="connection-error" role="alert">{error}</p> : <p role="status">{tr("正在打开远程会话…", "Opening remote session…")}</p>}
      </main>
    );
  }

  if (!context.tabbed) {
    const onlyTab = context.tabs[0];
    const onlyWorkspace = workspaces[onlyTab.tab_id] ?? emptyRemoteCtunWorkspace();
    const remark = getRemark(onlyTab.device_id);
    return (
      <main className="remote-session-window">
        {error && <p className="connection-error" role="alert">{error}</p>}
        <DeviceConnection
          standalone
          initialTool={onlyTab.tool}
          targetDeviceId={onlyTab.device_id}
          targetDeviceName={formatLabel(onlyTab.device_id, onlyTab.device_name)}
          deviceId={localId}
          refreshKey={0}
          activeWorkspace
          onFirstPicture={ready}
          deviceRemark={remark}
          onEditRemark={() => setRemarkTarget({ id: onlyTab.device_id, name: onlyTab.device_name })}
          onMinimizeWindow={() => void windowControl("minimize")}
          remoteCtunWorkspace={onlyWorkspace}
          onRemoteCtunWorkspaceChange={next => updateWorkspace(onlyTab.tab_id, next)}
          onOpenCompanionWindow={openCompanionWindow}
          onSignIn={main}
          onManageDevices={() => {
            main();
            void getCurrentWindow().close();
          }}
        />
        {remarkTarget && (
          <DeviceRemarkModal
            deviceId={remarkTarget.id}
            deviceName={remarkTarget.name}
            currentRemark={remarks[remarkTarget.id] ?? ""}
            onSave={async next => { await saveRemark(remarkTarget.id, next); }}
            onClose={() => setRemarkTarget(null)}
          />
        )}
      </main>
    );
  }

  return (
    <main
      className="remote-session-window is-tabbed"
      data-tabbed="true"
      data-tab-count={String(context.tabs.length)}
      data-macos={isMac ? "true" : "false"}
    >
      <header className="remote-tabbar" data-tauri-drag-region>
        {isMac && !fullscreen && <div className="remote-tabbar-traffic-inset" data-tauri-drag-region aria-hidden="true" />}
        <div className="remote-tabbar-tabs" role="tablist" aria-label={tr("远程控制标签页", "Remote control tabs")}>
          {context.tabs.map(tab => {
            if (tab.pending && tab.tab_id !== context.activeTabId) return null;
            const isActive = tab.tab_id === context.activeTabId;
            const label = formatLabel(tab.device_id, tab.device_name);
            const remark = getRemark(tab.device_id);
            const metric = metricsByTab[tab.session.id];
            const isConnected = !disconnectedTabs[tab.tab_id] && (metric ? metric.connected : true);
            const rttMs = metric && metric.connected ? metric.rtt_ms : null;
            const tier = latencyTier(isConnected, rttMs);
            const audioState = audioByTab[tab.tab_id];
            const audioRunning = audioState?.phase === "running" || audioState?.phase === "starting";
            const privacyState = privacyByTab[tab.tab_id];
            const privacyRating = computePrivacySecurityLevel(privacyState?.hostControl ?? null);
            const shieldTier = isConnected ? privacyRating.level : "offline";
            const privacyPopoverOpen = privacyPopover?.tabId === tab.tab_id;
            const tabOs = resolveOs(tab.device_id, { displayName: tab.device_name });
            const tooltipParts = [
              remark ? `${remark} (${tab.device_name || tab.device_id})` : (tab.device_name || tab.device_id),
              `ID: ${tab.device_id}`,
              transportDescription(metric?.transport || tab.session.state),
              isConnected ? (rttMs !== null ? `${rttMs}ms` : tr("测量延迟中", "Measuring latency")) : tr("已断开", "Disconnected"),
            ];
            return (
              <div
                key={tab.tab_id}
                role="tab"
                tabIndex={isActive ? 0 : -1}
                aria-selected={isActive}
                className={`remote-tab${isActive ? " is-active" : ""}${!isConnected ? " is-disconnected" : ""}`}
                title={tooltipParts.join(" · ")}
                onClick={() => void selectTab(tab.tab_id)}
                onMouseDown={event => {
                  if (event.button === 1) {
                    event.preventDefault();
                    void closeTab(tab.tab_id);
                  }
                }}
                onContextMenu={event => {
                  event.preventDefault();
                  setRemarkTarget({ id: tab.device_id, name: tab.device_name });
                }}
                onKeyDown={event => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    void selectTab(tab.tab_id);
                  }
                }}
              >
                <span
                  className="remote-tab-avatar"
                  data-os={tabOs}
                  title={deviceOsLabel(tabOs)}
                  aria-hidden="true"
                >
                  {tabOs === "unknown" && tab.tool === "view" ? <Eye size={13} aria-hidden="true" /> : <DeviceOsIcon os={tabOs} size={13} />}
                </span>
                <span className="remote-tab-title">{label}</span>
                <span className={`remote-tab-latency is-${tier}`}>
                  <SignalBars tier={tier} />
                  <span>{!isConnected ? tr("断开", "Off") : rttMs !== null ? `${rttMs}ms` : "--ms"}</span>
                </span>
                <button
                  type="button"
                  className={`remote-tab-icon-btn remote-tab-shield is-${shieldTier}${privacyPopoverOpen ? " is-open" : ""}`}
                  disabled={!isConnected || !privacyState}
                  aria-expanded={privacyPopoverOpen}
                  aria-haspopup="dialog"
                  title={
                    !isConnected
                      ? transportDescription(metric?.transport || tab.session.state)
                      : tr("隐私安全状态与外接设备详情", "Privacy security status & peripherals")
                  }
                  aria-label={tr("隐私安全状态", "Privacy security status")}
                  onClick={event => {
                    event.stopPropagation();
                    togglePrivacyPopover(tab.tab_id, event.currentTarget);
                  }}
                >
                  <ShieldCheck size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className={`remote-tab-icon-btn remote-tab-audio${audioRunning ? " is-on" : ""}`}
                  disabled={!audioState?.permitted || !isConnected}
                  title={
                    !audioState?.permitted
                      ? tr("对方尚未开启声音共享权限", "Remote audio permission not enabled")
                      : audioRunning
                        ? tr("点击关闭远端声音", "Mute remote audio")
                        : tr("点击播放远端声音", "Play remote audio")
                  }
                  aria-label={audioRunning ? tr("关闭远端声音", "Mute remote audio") : tr("播放远端声音", "Play remote audio")}
                  onClick={event => {
                    event.stopPropagation();
                    audioState?.toggle();
                  }}
                >
                  {audioRunning ? <Volume2 size={14} aria-hidden="true" /> : <VolumeX size={14} aria-hidden="true" />}
                </button>
                <button
                  type="button"
                  className="remote-tab-icon-btn remote-tab-close"
                  aria-label={tr(`关闭 ${label}`, `Close ${label}`)}
                  title={tr("关闭标签页", "Close tab")}
                  onClick={event => {
                    event.stopPropagation();
                    void closeTab(tab.tab_id);
                  }}
                >
                  <X size={13} aria-hidden="true" />
                </button>
              </div>
            );
          })}
          <button
            type="button"
            className="remote-tabbar-add"
            aria-label={tr("打开主窗口设备列表", "Open device list in main window")}
            title={tr("打开主窗口设备列表", "Open device list in main window")}
            onClick={openDeviceList}
          >
            <Plus size={16} aria-hidden="true" />
          </button>
        </div>
        <div className="remote-tabbar-drag" data-tauri-drag-region />
        <div className="remote-tabbar-controls">
          {activeTab && (
            <button
              type="button"
              className="remote-tabbar-action"
              aria-label={tr("备注当前设备", "Edit device remark")}
              title={tr("备注当前设备", "Edit device remark")}
              onClick={() => setRemarkTarget({ id: activeTab.device_id, name: activeTab.device_name })}
            >
              <Pencil size={13} aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            className="remote-tabbar-action"
            aria-label={fullscreen ? tr("退出全屏", "Exit full screen") : tr("进入全屏", "Enter full screen")}
            title={fullscreen ? tr("退出全屏", "Exit full screen") : tr("进入全屏", "Enter full screen")}
            onClick={() => {
              void invoke<boolean>("toggle_remote_session_fullscreen")
                .then(value => setFullscreen(Boolean(value)))
                .catch(reason => setError(localizeError(reason)));
            }}
          >
            {fullscreen ? <Minimize2 size={13} aria-hidden="true" /> : <Maximize2 size={13} aria-hidden="true" />}
          </button>
          {!isMac && (
            <>
              <button
                type="button"
                className="remote-tabbar-action"
                aria-label={tr("最小化", "Minimize")}
                title={tr("最小化", "Minimize")}
                onClick={() => void windowControl("minimize")}
              >
                −
              </button>
              <button
                type="button"
                className="remote-tabbar-action"
                aria-label={maximized ? tr("还原窗口", "Restore window") : tr("最大化", "Maximize")}
                title={maximized ? tr("还原窗口", "Restore window") : tr("最大化", "Maximize")}
                onClick={() => void windowControl("maximize")}
              >
                {maximized ? <Minimize2 size={12} aria-hidden="true" /> : <Maximize2 size={12} aria-hidden="true" />}
              </button>
              <button
                type="button"
                className="remote-tabbar-action remote-tabbar-window-close"
                aria-label={tr("关闭窗口", "Close window")}
                title={tr("关闭窗口并结束所有标签连接", "Close window and end all tabs")}
                onClick={() => void windowControl("close")}
              >
                ×
              </button>
            </>
          )}
        </div>
      </header>

      {error && <p className="connection-error remote-tab-error-banner" role="alert">{error}</p>}

      {privacyPopover && privacyByTab[privacyPopover.tabId] && (
        <div
          ref={privacyPopoverRef}
          className="remote-privacy-popover"
          style={{ left: `${privacyPopover.left}px` }}
        >
          <RemotePrivacyPanel
            controller={privacyByTab[privacyPopover.tabId]}
            onClose={() => setPrivacyPopover(null)}
          />
        </div>
      )}

      <div className="remote-tab-stage">
        {context.tabs.map(tab => {
          const isActive = tab.tab_id === context.activeTabId;
          const ws = workspaces[tab.tab_id] ?? emptyRemoteCtunWorkspace();
          const label = formatLabel(tab.device_id, tab.device_name);
          const remark = getRemark(tab.device_id);
          const metric = metricsByTab[tab.session.id];
          const disconnect = disconnectedTabs[tab.tab_id];
          const idleMinutes = disconnect?.reason === "idle" ? disconnect.minutes ?? remoteIdleMinutes() : null;
          const awaitingFrame = !disconnect && waitingForPicture.has(tab.session.id);
          const reconnecting = awaitingFrame || Boolean(reconnectingTabs[tab.tab_id]);
          const pending = retryPending[tab.tab_id];
          const retrySeconds = pending ? Math.max(1, Math.ceil((pending.due - now) / 1000)) : 0;
          const reconnectError = reconnectErrors[tab.tab_id];
          const reconnectStage = reconnectStages[tab.tab_id];
          const authorization = pending ? undefined : reconnectAuthorization[tab.tab_id];
          const reconnectCredential = reconnectCredentials[tab.tab_id] ?? "";
          const reconnectStageLabel = reconnectStage
            ? describeConnectionStage(reconnectStage.stage, {
                deviceLabel: label,
                toolZh: tab.tool === "view" ? "仅观看" : "远程控制",
                toolEn: tab.tool === "view" ? "view only" : "remote control",
                authKind: reconnectStage.authKind,
                transport: reconnectStage.transport,
              }).detail
            : "";
          return (
            <div key={tab.tab_id} className="remote-tab-pane" hidden={!isActive}>
              {(disconnect || awaitingFrame) && (
                <div
                  className="remote-tab-disconnected"
                  onDragOver={event => {
                    if (!hasExternalFileDrag(event.dataTransfer)) return;
                    event.preventDefault();
                    event.dataTransfer.dropEffect = "none";
                  }}
                  onDrop={event => {
                    if (!hasExternalFileDrag(event.dataTransfer)) return;
                    event.preventDefault();
                    event.stopPropagation();
                    setReconnectErrors(current => ({
                      ...current,
                      [tab.tab_id]: tr("请先连接设备后再拖入文件传送", "Connect to the device before dropping files to transfer"),
                    }));
                  }}
                >
                  <button type="button" className="reconnect-theme" aria-label={themeLabel} title={themeLabel}
                    onClick={() => i18n.setThemePreference(dark ? "light" : "dark")}>
                    {dark ? <Moon size={18} /> : <Sun size={18} />}
                  </button>
                  <section className="reconnect-panel">
                    <ReconnectArt />
                    <h2>{remark || label}</h2>
                    <p className="remote-tab-disconnected-hint" role="status">
                      {reconnecting && waitingForApproval(reconnectStage?.stage) ? <strong className="approval-headline">{tr("正在等待同意", "Waiting for approval")}</strong> : reconnecting && <LoaderCircle size={15} className="spin" aria-hidden="true" />}
                      {reconnecting
                        ? (reconnectStageLabel || tr("正在重新连接…", "Reconnecting…"))
                        : authorization
                          ? tr("需要验证才能重新连接", "Authorization required to reconnect")
                          : idleMinutes !== null
                            ? tr(`已空闲 ${idleMinutes} 分钟，连接已自动断开`, `Disconnected after ${idleMinutes} minutes of inactivity`)
                            : pending
                              ? pending.limited
                                ? tr(`请求过于频繁，${retrySeconds} 秒后自动重连`, `Too many requests. Retrying in ${retrySeconds}s`)
                                : pending.waitingForHost
                                  ? tr("正在等待对方设备就绪，就绪后将自动重连", "Waiting for the device to be ready. Reconnection is automatic.")
                                  : tr(`连接中断，${retrySeconds} 秒后自动重连`, `Connection interrupted. Retrying in ${retrySeconds}s`)
                              : tr("连接已中断", "Connection interrupted")}
                    </p>
                    {!authorization && !reconnecting && !pending?.limited && <button
                      type="button"
                      className="remote-tab-reconnect-btn"
                      aria-label={tr("重新连接", "Reconnect")}
                      onClick={() => void reconnectTab(tab)}
                    >
                      <RefreshCw size={16} aria-hidden="true" />
                      {tr("重新连接", "Reconnect")}
                    </button>}
                    {(reconnecting || pending) && (
                      <button
                        type="button"
                        className="remote-tab-reconnect-cancel"
                        onClick={() => awaitingFrame ? stopWaitingForPicture(tab, false) : cancelReconnect(tab.tab_id, true)}
                      >
                        {tr("取消", "Cancel")}
                      </button>
                    )}
                    {!pending && reconnectError && (
                      <p className="remote-tab-reconnect-error" role="alert">{reconnectError}</p>
                    )}
                    {!reconnecting && authorization && (
                      <div className="remote-tab-reconnect-auth">
                        <ToolAuthorization credential={reconnectCredential} sameAccount={authorization.sameAccount} saved={false}
                          busy={reconnecting} onCredential={value => setReconnectCredentials(current => ({ ...current, [tab.tab_id]: value }))}
                          connect={(mode, code) => void reconnectTab(tab, mode, code)} />
                      </div>
                    )}
                  </section>
                </div>
              )}
              {!disconnect && <div className="remote-tab-surface" hidden={awaitingFrame}>
                <DeviceConnection
                  standalone
                  initialTool={tab.tool}
                  targetDeviceId={tab.device_id}
                  targetDeviceName={label}
                  deviceId={localId}
                  refreshKey={0}
                  activeWorkspace={isActive || Boolean(tab.pending)}
                  onFirstPicture={ready}
                  deviceRemark={remark}
                  onEditRemark={() => setRemarkTarget({ id: tab.device_id, name: tab.device_name })}
                  onMinimizeWindow={() => void windowControl("minimize")}
                  rttMs={metric?.connected ? metric.rtt_ms : null}
                  transportLabel={transportDescription(metric?.transport || tab.session.state)}
                  remoteCtunWorkspace={ws}
                  onRemoteCtunWorkspaceChange={next => updateWorkspace(tab.tab_id, next)}
                  onAudioStateChange={state => {
                    setAudioByTab(current => {
                      const prev = current[tab.tab_id];
                      if (prev && prev.permitted === state.permitted && prev.phase === state.phase) return current;
                      return { ...current, [tab.tab_id]: state };
                    });
                  }}
                  onPrivacyControllerChange={controller => {
                    setPrivacyByTab(current => {
                      if (!controller) {
                        if (!(tab.tab_id in current)) return current;
                        const next = { ...current };
                        delete next[tab.tab_id];
                        return next;
                      }
                      return { ...current, [tab.tab_id]: controller };
                    });
                    if (!controller) {
                      setPrivacyPopover(current => (current?.tabId === tab.tab_id ? null : current));
                    }
                  }}
                  onConnectionLost={(reason, minutes, failure) => {
                    const nextReason = reason ?? "lost";
                    manualCancelTabsRef.current.delete(tab.tab_id);
                    if (nextReason !== "idle" && failure && !transientDesktopFailure(failure)) {
                      nonRetryableTabsRef.current.add(tab.tab_id);
                    } else {
                      nonRetryableTabsRef.current.delete(tab.tab_id);
                    }
                    setPrivacyPopover(current => (current?.tabId === tab.tab_id ? null : current));
                    setDisconnectedTabs(current => ({ ...current, [tab.tab_id]: { reason: nextReason, minutes } }));
                    // 连接意外中断时立即回收旧 CTUN 句柄，防止后台 watchdog 持续抢占 control_plane 锁或将已断开的旧会话悄悄复活。
                    // 空闲超时（idle）已在 DeviceConnection 内主动调用过 close_remote_ctun_session，无需重复发送。
                    if (nextReason !== "idle") {
                      scheduleRecovery(tab, failure || "Connection lost", recoveryAttempts.current.get(tab.session.id) ?? 0);
                      void invoke("close_remote_ctun_session", { ctunId: tab.session.id }).catch(() => {});
                    }
                  }}
                  onOpenCompanionWindow={openCompanionWindow}
                  onSignIn={main}
                  onManageDevices={() => {
                    main();
                  }}
                />
              </div>}
            </div>
          );
        })}

      </div>

      {remarkTarget && (
        <DeviceRemarkModal
          deviceId={remarkTarget.id}
          deviceName={remarkTarget.name}
          currentRemark={remarks[remarkTarget.id] ?? ""}
          onSave={async next => { await saveRemark(remarkTarget.id, next); }}
          onClose={() => setRemarkTarget(null)}
        />
      )}
    </main>
  );
}
