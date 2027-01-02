import { LocalLinuxVideoHealth } from "./LinuxVideoHealth";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { ScreenShare, Video, Volume2, Mic, MousePointer2, Bot, Check, ChevronDown, ChevronLeft, ChevronRight, ChevronUp, Clipboard, Folder, Info, Link2, LockKeyhole, Monitor, RefreshCw, ShieldCheck, SlidersHorizontal, Sparkles, Terminal, Usb, UserRound, X } from "lucide-react";
import type { AiShareStateSnapshot, ConnectionPermissions, DirectOfferStatus, LocalEndpointStatus } from "../types";
import { SpiderLogo } from "../components/SpiderLogo";

export type AiShareGrantConfig = {
  aiTools: string[];
  defaultTokenLimit: number | null;
};

export type UsbShareGrantConfig = {
  usbBusids: string[];
};

import { ConnectionActivity, ConnectionSidebarTab, SensitiveAlertPopup, formatRequesterDisplay, type SensitiveAlert, type TransferNotice } from "./ConnectionActivity";
import type { DockEdge } from "./useFloatingSurfaceDrag";
import { tr, useI18n, localizeError } from "../i18n";
import { AndroidRemotePermissions } from "./AndroidRemotePermissions";
import { MacRemotePermissions } from "./MacRemotePermissions";
import { isMobilePlatform } from "./platform";

export type PermissionGroup = {
  readonly key: keyof ConnectionPermissions;
  readonly icon: typeof Monitor;
  readonly zh: string;
  readonly en: string;
  readonly hintZh: string;
  readonly hintEn: string;
  readonly keys: readonly (keyof ConnectionPermissions)[];
};

export type PermissionCategory = {
  readonly id: "remote" | "files" | "ssh" | "mirror" | "network" | "forward" | "usb" | "aix_control";
  readonly icon: typeof Monitor;
  readonly zh: string;
  readonly en: string;
  readonly hintZh: string;
  readonly hintEn: string;
  readonly keys: readonly (keyof ConnectionPermissions)[];
  readonly subItems?: readonly PermissionGroup[];
};

export const remoteSubItems: readonly PermissionGroup[] = [
  { key: "desktop", icon: Monitor, zh: "画面", en: "Screen", hintZh: "屏幕与截图", hintEn: "Screen & screenshots", keys: ["desktop", "screenshot"] },
  { key: "mouse", icon: MousePointer2, zh: "键鼠", en: "Mouse & keyboard", hintZh: "键鼠与标注", hintEn: "Input & annotations", keys: ["mouse", "keyboard", "collaboration"] },
  { key: "clipboard", icon: Clipboard, zh: "剪贴板", en: "Clipboard", hintZh: "文本复制粘贴", hintEn: "Copy & paste text", keys: ["clipboard"] },
  { key: "audio", icon: Volume2, zh: "系统声音", en: "System audio", hintZh: "共享本机播放的声音", hintEn: "Share computer sound", keys: ["audio"] },
  { key: "voice", icon: Mic, zh: "语音与麦克风", en: "Voice & microphone", hintZh: "语音通话与麦克风输入", hintEn: "Calls and microphone input", keys: ["voice", "microphone"] },
  { key: "camera", icon: Video, zh: "摄像头", en: "Camera", hintZh: "本机视频画面", hintEn: "Local camera", keys: ["camera"] },
];

const remoteControlKeys: readonly (keyof ConnectionPermissions)[] = remoteSubItems.flatMap(item => item.keys);

export const permissionCategories: readonly PermissionCategory[] = [
  { id: "forward", icon: Monitor, zh: "端口转发", en: "Port forwarding", hintZh: "持续访问已配置的目标服务，可随时断开", hintEn: "Access configured services until disconnected", keys: ["forward"] },
  { id: "usb", icon: Monitor, zh: "USB 映射", en: "USB mapping", hintZh: "持续使用已共享的 USB 设备，可随时断开", hintEn: "Use shared USB devices until disconnected", keys: ["usb"] },
  { id: "network", icon: Monitor, zh: "网络连接", en: "Network access", hintZh: "允许通过本机访问网络，持续连接，可随时断开", hintEn: "Access the network through this device until disconnected", keys: ["network"] },
  {
    id: "remote",
    icon: Monitor,
    zh: "远程操作",
    en: "Remote control",
    hintZh: "画面、键鼠、剪贴板、系统声音、麦克风和摄像头",
    hintEn: "Screen, input, clipboard, audio, microphone and camera",
    keys: remoteControlKeys,
    subItems: remoteSubItems,
  },
  {
    id: "files",
    icon: Folder,
    zh: "文件传输",
    en: "File transfer",
    hintZh: "双向收发与管理文件",
    hintEn: "Send and receive files",
    keys: ["files"],
  },
  {
    id: "ssh",
    icon: Terminal,
    zh: "终端 SSH",
    en: "SSH terminal",
    hintZh: "远程命令行终端访问",
    hintEn: "Command line shell access",
    keys: ["ssh"],
  },
  {
    id: "mirror",
    icon: ScreenShare,
    zh: "无线投屏",
    en: "Wireless cast",
    hintZh: "开启本机局域网发现并同步投影 Android / iOS 手机画面",
    hintEn: "Start LAN discovery to project Android / iOS screens on both ends",
    keys: ["mirror"],
  },
  {
    id: "aix_control",
    icon: Bot,
    zh: "智能体控制 (MCP)",
    en: "Agent Control (MCP)",
    hintZh: "透传调用本机已启用的 aix-control MCP 控制能力",
    hintEn: "Pass through MCP calls to the local aix-control component",
    keys: ["aix_control"],
  },
];

export const permissionGroups: readonly PermissionGroup[] = [
  { key: "forward", icon: Monitor, zh: "端口转发", en: "Port forwarding", hintZh: "持续访问已配置的目标服务，可随时断开", hintEn: "Access configured services until disconnected", keys: ["forward"] },
  { key: "usb", icon: Monitor, zh: "USB 映射", en: "USB mapping", hintZh: "持续使用已共享的 USB 设备，可随时断开", hintEn: "Use shared USB devices until disconnected", keys: ["usb"] },
  { key: "network", icon: Monitor, zh: "网络连接", en: "Network access", hintZh: "允许通过本机访问网络，持续连接，可随时断开", hintEn: "Access the network through this device until disconnected", keys: ["network"] },
  ...remoteSubItems,
  { key: "files", icon: Folder, zh: "文件传输", en: "File transfer", hintZh: "双向收发与管理文件", hintEn: "Send and receive files", keys: ["files"] },
  { key: "ssh", icon: Terminal, zh: "终端 SSH", en: "SSH terminal", hintZh: "远程命令行终端访问", hintEn: "Command line shell access", keys: ["ssh"] },
  { key: "mirror", icon: ScreenShare, zh: "无线投屏", en: "Wireless cast", hintZh: "开启本机局域网发现并同步投影 Android / iOS 手机画面", hintEn: "Start LAN discovery to project Android / iOS screens on both ends", keys: ["mirror"] },
  { key: "aix_control", icon: Bot, zh: "智能体控制 (MCP)", en: "Agent Control (MCP)", hintZh: "透传调用本机已启用的 aix-control MCP 控制能力", hintEn: "Pass through MCP calls to the local aix-control component", keys: ["aix_control"] },
];
export const permissionItems = permissionGroups.map(item => [item.key, item.icon, item.zh, item.en, item.keys] as const);

export const noPermissions: ConnectionPermissions = { collaboration: false, voice: false, camera: false, microphone: false, mirror: false, audio: false, desktop: false, screenshot: false, mouse: false, keyboard: false, clipboard: false, files: false, ssh: false, network: false, forward: false, usb: false, ai_share: false, aix_control: false };
export const defaultPermissions: ConnectionPermissions = { ...noPermissions, desktop: true, screenshot: true, mouse: true, keyboard: true, collaboration: true, clipboard: true };

export function isPermissionGroupSelected(
  value: Partial<ConnectionPermissions>,
  keys: readonly (keyof ConnectionPermissions)[],
): boolean {
  return keys.some(key => Boolean(value[key]));
}

/** Auto-pairs matching permissions when a specific feature/tool is selected. */
export function permissionsForTool(tool: string | null | undefined): ConnectionPermissions {
  switch (tool) {
    case "forward": return { ...noPermissions, forward: true };
    case "usb": return { ...noPermissions, usb: true };
    case "proxy": return { ...noPermissions, network: true };
    case "terminal": return { ...noPermissions, ssh: true };
    case "files": return { ...noPermissions, files: true };
    case "mirror": return { ...noPermissions, mirror: true };
    case "desktop": return { ...defaultPermissions, audio: true };
    case "view": return { ...noPermissions, desktop: true, screenshot: true };
    case "camera": return { ...noPermissions, camera: true };
    case "microphone":
    case "voice": return { ...noPermissions, audio: true, voice: true, microphone: true };
    case "ai":
    case "ai_share": return { ...noPermissions, ai_share: true };
    case "control_mcp":
    case "aix_control": return { ...noPermissions, aix_control: true };
    default: return { ...defaultPermissions };
  }
}

export function PermissionChoices({
  value,
  onChange,
  disabled = false,
  visibleKeys,
  renderAfterCategory,
}: {
  value: ConnectionPermissions;
  onChange: (value: ConnectionPermissions) => void;
  disabled?: boolean;
  visibleKeys?: readonly (keyof ConnectionPermissions)[];
  renderAfterCategory?: (categoryId: PermissionCategory["id"]) => ReactNode;
}) {
  const [error, setError] = useState("");
  const remoteMasterRef = useRef<HTMLInputElement>(null);
  const selectedRemoteSubs = remoteSubItems.filter(item => isPermissionGroupSelected(value, item.keys)).length;
  const remoteActive = selectedRemoteSubs > 0;
  const remotePartial = selectedRemoteSubs > 0 && selectedRemoteSubs < remoteSubItems.length;
  useEffect(() => {
    if (remoteMasterRef.current) remoteMasterRef.current.indeterminate = remotePartial;
  }, [remotePartial]);

  const applySubToggle = (item: PermissionGroup, nextChecked: boolean) => {
    setError("");
    const next: ConnectionPermissions = { ...noPermissions, ...value };
    for (const field of item.keys) next[field] = nextChecked;
    // Auto-pair screen viewing when enabling mouse & keyboard; clear input when disabling screen.
    if (item.key === "mouse" && nextChecked) {
      next.desktop = true;
      next.screenshot = true;
    } else if (item.key === "desktop" && !nextChecked) {
      next.mouse = false;
      next.keyboard = false;
      next.collaboration = false;
    }
    onChange(next);
    if (nextChecked && isTauri()) {
      if (item.keys.includes("camera")) {
        void invoke("request_local_camera_permission").catch(reason => setError(localizeError(reason)));
      }
      if (item.keys.includes("microphone")) {
        void invoke("request_local_microphone_permission").catch(reason => setError(localizeError(reason)));
      }
    }
  };

  return <><div className="permission-categories">{permissionCategories.map(category => {
    if (visibleKeys && !category.keys.some(k => visibleKeys.includes(k))) return null;
    const CategoryIcon = category.icon;
    if (category.subItems) {
      const visibleSubs = visibleKeys ? category.subItems.filter(sub => sub.keys.some(k => visibleKeys.includes(k))) : category.subItems;
      return <div key={category.id} className={`permission-category-card ${remoteActive ? "selected" : ""}`} role="group" aria-label={tr(category.zh, category.en)}>
        <label className="permission-category-row">
          <CategoryIcon size={18} aria-hidden="true" />
          <span className="permission-choice-text">
            <strong>{tr(category.zh, category.en)}</strong>
            <small>{tr(category.hintZh, category.hintEn)}</small>
          </span>
          <input ref={remoteMasterRef} type="checkbox" data-permission-category="remote" checked={remoteActive} disabled={disabled} onChange={event => {
            const nextChecked = event.target.checked;
            setError("");
            const next: ConnectionPermissions = { ...noPermissions, ...value };
            if (nextChecked) {
              // Auto-pair standard remote control bundle (screen + mouse/keyboard + clipboard).
              next.desktop = true;
              next.screenshot = true;
              next.mouse = true;
              next.keyboard = true;
              next.collaboration = true;
              next.clipboard = true;
            } else {
              for (const field of category.keys) next[field] = false;
            }
            onChange(next);
          }} />
        </label>
        <div className="permission-subchoices" role="group" aria-label={tr("远程操作子权限", "Remote control permissions")}>
          {visibleSubs.map(sub => {
            const SubIcon = sub.icon;
            const checked = isPermissionGroupSelected(value, sub.keys);
            return <label key={sub.key} className={`permission-chip ${checked ? "selected" : ""}`} title={tr(sub.hintZh, sub.hintEn)}>
              <SubIcon size={13} aria-hidden="true" />
              <span>{tr(sub.zh, sub.en)}</span>
              <input type="checkbox" data-permission-key={sub.key} checked={checked} disabled={disabled} onChange={event => applySubToggle(sub, event.target.checked)} />
            </label>;
          })}
        </div>
      </div>;
    }
    const checked = isPermissionGroupSelected(value, category.keys);
    const leafKey = category.keys[0];
    return <div key={category.id} className={`permission-category-card ${checked ? "selected" : ""}`}>
      <label className="permission-category-row">
        <CategoryIcon size={18} aria-hidden="true" />
        <span className="permission-choice-text">
          <strong>{tr(category.zh, category.en)}</strong>
          <small>{tr(category.hintZh, category.hintEn)}</small>
        </span>
        <input type="checkbox" data-permission-category={category.id} data-permission-key={leafKey} checked={checked} disabled={disabled} onChange={event => {
          const nextChecked = event.target.checked;
          setError("");
          const next: ConnectionPermissions = { ...noPermissions, ...value };
          for (const field of category.keys) next[field] = nextChecked;
          onChange(next);
        }} />
      </label>
      {renderAfterCategory?.(category.id)}
    </div>;
  })}</div>{error && <p role="alert">{error}</p>}</>;
}
export function ConnectionConsent({ deviceId, receiving, accountId }: { deviceId: string; receiving: boolean; accountId?: string }) {
  useI18n();
  const [status, setStatus] = useState<DirectOfferStatus | null>(null);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const [panelExpanded, setPanelExpanded] = useState(false);
  const [transfers, setTransfers] = useState<TransferNotice[]>([]);
  const [alerts, setAlerts] = useState<SensitiveAlert[]>([]);
  const [activeAlerts, setActiveAlerts] = useState<SensitiveAlert[]>([]);
  const pollBusy = useRef(false);
  const actionBusy = useRef(false);
  const mobile = isMobilePlatform();

  useEffect(() => {
    let disposed = false;
    if (!deviceId || !receiving) { setStatus(null); setError(""); return; }
    const poll = async () => {
      if (pollBusy.current) return;
      pollBusy.current = true;
      try {
        let next = await invoke<DirectOfferStatus>("direct_offer_agent_status");
        if (!next.running) {
          await invoke("control_plane_device_presence", { deviceId, online: true });
          if (disposed) return;
          await invoke("start_direct_offer_agent", { request: { device_id: deviceId } });
          next = await invoke<DirectOfferStatus>("direct_offer_agent_status");
        }
        if (disposed) return;
        setStatus(next);
        setError("");
        // 移动端无独立原生悬浮窗，收到/建立连接时同步活动传输日志以便主界面查看
        if (mobile && (next.pending_direct_session || next.active_direct_session || next.active_connections?.length)) {
          const activity = await invoke<{ transfers: TransferNotice[]; alerts?: SensitiveAlert[]; active_alerts?: SensitiveAlert[] }>("connection_activity_snapshot").catch(() => null);
          if (!disposed && activity) {
            setTransfers(activity.transfers);
            setAlerts(activity.alerts ?? []);
            setActiveAlerts(activity.active_alerts ?? []);
          }
        } else if (mobile && (transfers.length || alerts.length || activeAlerts.length)) {
          setTransfers([]);
          setAlerts([]);
          setActiveAlerts([]);
        }
        // 活跃连接由后端 retire_gracefully 维持，仅在等待本地审批期间跳过轮换，避免继电器令牌过期
        if (next.ready && !next.pending_direct_session) {
          const endpoint = await invoke<LocalEndpointStatus>("local_direct_endpoint_status");
          if (disposed) return;
          if (!endpoint.running || endpoint.expires_at && Date.parse(endpoint.expires_at) < Date.now() + 90000)
            await invoke("start_local_direct_endpoint", { request: { device_id: deviceId } });
        }
      } catch (reason) { if (!disposed) setError(localizeError(reason)); }
      finally { pollBusy.current = false; }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 1500);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [deviceId, receiving, accountId, mobile]);

  const incoming = status?.pending_direct_session ?? null;
  const activeConnections = status?.active_connections?.filter(item => item.capability === "device.connect") ?? [];
  const connected = Boolean(activeConnections.length || status?.active_direct_session && status.capability === "device.connect");

  // 新会话全部结束时自动收起移动端连接控制浮层
  useEffect(() => {
    if (!connected) setPanelExpanded(false);
  }, [connected]);

  const runMobileAction = async (work: () => Promise<void>) => {
    if (actionBusy.current) return;
    actionBusy.current = true;
    setBusy(true);
    setActionError("");
    try {
      await work();
      const [next, activity] = await Promise.all([
        invoke<DirectOfferStatus>("direct_offer_agent_status"),
        invoke<{ transfers: TransferNotice[]; alerts?: SensitiveAlert[]; active_alerts?: SensitiveAlert[] }>("connection_activity_snapshot").catch(() => ({ transfers: [], alerts: [], active_alerts: [] })),
      ]);
      setStatus(next);
      setTransfers(activity.transfers);
      setAlerts(activity.alerts ?? []);
      setActiveAlerts(activity.active_alerts ?? []);
    } catch (reason) {
      setActionError(localizeError(reason));
    } finally {
      actionBusy.current = false;
      setBusy(false);
    }
  };

  const acceptIncoming = (permissions: ConnectionPermissions, aiGrant?: AiShareGrantConfig, usbGrant?: UsbShareGrantConfig, remember = false) => {
    if (!status || !incoming) return;
    const capability = status.pending_capability;
    void runMobileAction(async () => {
      if (capability === "device.connect") {
        // 仅在启用 ai_share / usb 且明确给出白名单时附加对应字段，保持常规连接载荷形态不变。
        const payload = {
          sessionId: incoming,
          ...(remember ? { remember: true } : {}),
          permissions,
          ...(permissions.ai_share && aiGrant
            ? { aiTools: aiGrant.aiTools, defaultTokenLimit: aiGrant.defaultTokenLimit }
            : {}),
          ...(permissions.usb && usbGrant && usbGrant.usbBusids.length > 0
            ? { usbBusids: usbGrant.usbBusids }
            : {}),
        };
        await invoke("accept_device_connection", payload);
      } else {
        if (capability === "desktop.control" || capability === "screen.share") {
          await invoke("configure_desktop_consent", { locallyConfirmed: true });
        }
        if (capability?.startsWith("clipboard.")) {
          await invoke("configure_clipboard_consent", { locallyConfirmed: true });
        }
        await invoke("decide_pending_direct_offer", { sessionId: incoming, locallyConfirmed: true });
      }
    });
  };

  // 桌面端由独立原生窗口 `connection_window` 承载授权与控制栏；
  // 移动端单窗体运行，因此直接在主 WebView 中以模态弹窗/顶部状态胶囊承载。
  if (mobile && status && incoming) {
    const modal = <div className="mobile-consent-backdrop" role="presentation">
      <div className="control-overlay mobile-consent-sheet">
        <ConnectionInvitation
          key={incoming}
          status={status}
          busy={busy}
          error={actionError}
          onAccept={acceptIncoming}
          onDecline={() => void runMobileAction(() => invoke("decide_pending_direct_offer", { sessionId: incoming, locallyConfirmed: false }))}
        />
      </div>
    </div>;
    return typeof document === "undefined" ? modal : createPortal(modal, document.body);
  }

  const desktops = activeConnections.filter(c => c.connection_permissions?.desktop &&
    (!c.requested_tool || c.requested_tool === "desktop" || c.requested_tool === "view"));
  if (mobile && status && connected) {
    const activeRequester = activeConnections.map(item => item.requester?.trim()).filter(Boolean).join(" / ") || status.active_requester;
    const contentSummary = summarizeConnectedContent(
      activeConnections,
      null,
      status.capability ?? null,
      status.connection_permissions ?? null,
    );
    const count = activeConnections.length || 1;
    const overlay = panelExpanded
      ? <div className="mobile-consent-backdrop" role="presentation" onClick={event => { if (event.target === event.currentTarget && !busy) setPanelExpanded(false); }}>
        <div className="control-overlay mobile-consent-sheet">
          {activeAlerts.length > 0 && (
            <SensitiveAlertPopup
              key={activeAlerts[0].id}
              alert={activeAlerts[0]}
              extraCount={activeAlerts.length - 1}
              compact
              busy={busy}
              onDismiss={() => void runMobileAction(() => invoke("dismiss_sensitive_alert", { alertId: activeAlerts[0].id }))}
              onDisconnect={() => void runMobileAction(() => invoke("end_device_connection", { sessionId: activeAlerts[0].session_id }))}
            />
          )}
          <ConnectionControlBar
            status={status}
            collapsed={false}
            busy={busy}
            error={actionError}
            transfers={transfers}
            alerts={alerts}
            onClearActivity={() => void runMobileAction(() => invoke("clear_connection_activity"))}
            onPermissions={(permissions, sessionId, aiGrant, usbGrant) => {
              const payload = {
                sessionId,
                permissions,
                ...(permissions.ai_share && aiGrant
                  ? { aiTools: aiGrant.aiTools, defaultTokenLimit: aiGrant.defaultTokenLimit }
                  : {}),
                ...(permissions.usb && usbGrant && usbGrant.usbBusids.length > 0
                  ? { usbBusids: usbGrant.usbBusids }
                  : {}),
              };
              void runMobileAction(() => invoke("set_device_connection_permissions", payload));
            }}
            onCollapse={() => setPanelExpanded(false)}
            onEnd={sessionId => void runMobileAction(() => invoke("end_device_connection", { sessionId }))}
          />
        </div>
      </div>
      : <div className="mobile-active-connection-dock">
        {activeAlerts.length > 0 && (
          <SensitiveAlertPopup
            key={activeAlerts[0].id}
            alert={activeAlerts[0]}
            extraCount={activeAlerts.length - 1}
            busy={busy}
            onDismiss={() => void runMobileAction(() => invoke("dismiss_sensitive_alert", { alertId: activeAlerts[0].id }))}
            onOpenControls={() => { setActionError(""); setPanelExpanded(true); }}
            onDisconnect={() => void runMobileAction(() => invoke("end_device_connection", { sessionId: activeAlerts[0].session_id }))}
          />
        )}
        <button
          type="button"
          className="mobile-active-connection-pill"
          onClick={() => { setActionError(""); setPanelExpanded(true); }}
          aria-label={tr("打开当前连接控制面板", "Open active connection controls")}
        >
          <span className="connection-status-dot" aria-hidden="true" />
          <ShieldCheck size={14} aria-hidden="true" />
          <span>{requesterText(activeRequester)} · {contentSummary} ({count})</span>
          <ChevronUp size={14} aria-hidden="true" />
        </button>
      </div>;
    const android = typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent);
    const content = <>
      {overlay}
      {android && receiving && desktops.length > 0 && <AndroidRemotePermissions
        key={desktops.map(c => c.session_id).sort().join(",")} sessions={desktops}
        paused={panelExpanded || activeAlerts.length > 0} />}
    </>;
    return typeof document === "undefined" ? content : createPortal(content, document.body);
  }

  if (!mobile && receiving && desktops.length) {
    if (typeof navigator !== "undefined" && /Linux/i.test(navigator.userAgent)) {
      return <LocalLinuxVideoHealth mode="host" key={desktops.map(c => c.session_id).sort().join(",")} />;
    }
    const input = desktops.some(c => c.connection_permissions?.keyboard || c.connection_permissions?.mouse);
    return <MacRemotePermissions key={desktops.map(c => c.session_id).sort().join(",")} input={input} prompt />;
  }

  return receiving && error && !status?.pending_direct_session && !status?.active_direct_session
    ? <div className="receiver-error" role="alert"><Monitor size={16} /><span>{tr("接收连接尚未就绪：", "Receiving is not ready: ")}{error}</span></div>
    : null;
}

function requesterText(requester: string | null | undefined) {
  return formatRequesterDisplay(requester);
}
function formatDeviceCode(id?: string | null): string {
  const trimmed = id?.trim() ?? "";
  if (!trimmed) return "";
  if (/^\d{9}$/.test(trimmed)) {
    return `${trimmed.slice(0, 3)} ${trimmed.slice(3, 6)} ${trimmed.slice(6, 9)}`;
  }
  return trimmed;
}
function shortSessionId(value: string): string {
  return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-5)}` : value;
}
function permissionSummary(permissions: ConnectionPermissions) {
  const parts: string[] = [];
  const remoteSubs = remoteSubItems.filter(item => isPermissionGroupSelected(permissions, item.keys));
  if (remoteSubs.length) {
    const subLabels = remoteSubs.map(item => tr(item.zh, item.en)).join(tr("、", ", "));
    parts.push(`${tr("远程操作", "Remote control")}${tr("（", " (")}${subLabels}${tr("）", ")")}`);
  }
  for (const category of permissionCategories) {
    if (!category.subItems && isPermissionGroupSelected(permissions, category.keys)) {
      parts.push(tr(category.zh, category.en));
    }
  }
  if (permissions.ai_share) {
    parts.push(tr("AI 工具分享", "AI Tool Sharing"));
  }
  return parts.length ? parts.join(tr("、", ", ")) : tr("尚未选择访问权限", "No access permissions selected");
}
export function requestedToolLabel(tool: string | null | undefined): readonly [string, string] | null {
  switch (tool) {
    case "desktop": return ["远程控制", "Remote control"];
    case "view": return ["观看模式", "View only"];
    case "files": return ["文件传输", "File transfer"];
    case "forward": return ["端口转发", "Port forwarding"];
    case "usb": return ["远程 USB", "Remote USB"];
    case "proxy": return ["网络代理", "Network proxy"];
    case "terminal": return ["SSH", "SSH"];
    case "mirror": return ["无线投屏", "Wireless cast"];
    case "voice":
    case "microphone": return ["语音通话", "Voice & audio"];
    case "camera": return ["摄像头", "Camera"];
    case "ai":
    case "ai_share": return ["AI 工具分享", "AI Tool Sharing"];
    case "control_mcp":
    case "aix_control": return ["智能体控制 (MCP)", "Agent Control (MCP)"];
    default: return null;
  }
}

/**
 * 汇总当前连接正在访问或待审批的功能内容，供右下角 FAB 卡片与被控端控制栏直观展示，
 * 让用户一眼看清“谁正在连接”以及“正在使用什么功能”。
 */
export function summarizeConnectedContent(
  connections: readonly {
    capability?: string | null;
    requested_tool?: string | null;
    connection_permissions?: ConnectionPermissions | null;
  }[],
  pendingTool?: string | null,
  pendingCapability?: string | null,
  fallbackPermissions?: ConnectionPermissions | null,
): string {
  if (pendingTool) {
    const label = requestedToolLabel(pendingTool);
    if (label) return tr(label[0], label[1]);
  }
  if (pendingCapability && pendingCapability !== "device.connect") {
    return requestedTool(pendingCapability);
  }
  const items: string[] = [];
  const pushUnique = (zh: string, en: string) => {
    const text = tr(zh, en);
    if (!items.includes(text)) items.push(text);
  };
  const collectFromPermissions = (perms: ConnectionPermissions) => {
    if (perms.mouse || perms.keyboard || perms.collaboration) {
      pushUnique("远程控制", "Remote control");
    } else if (perms.desktop || perms.screenshot) {
      pushUnique("观看模式", "View only");
    }
    if (perms.files) pushUnique("文件传输", "File transfer");
    if (perms.ssh) pushUnique("SSH", "SSH");
    if (perms.mirror) pushUnique("无线投屏", "Wireless cast");
    if (perms.forward) pushUnique("端口转发", "Port forwarding");
    if (perms.network) pushUnique("网络代理", "Network proxy");
    if (perms.usb) pushUnique("远程 USB", "Remote USB");
    if (perms.ai_share) pushUnique("AI 工具分享", "AI Tool Sharing");
    if (perms.aix_control) pushUnique("智能体控制 (MCP)", "Agent Control (MCP)");
    if (perms.camera) pushUnique("摄像头", "Camera");
    if (perms.audio) pushUnique("系统声音", "System audio");
    if (perms.voice || perms.microphone) pushUnique("语音与麦克风", "Voice & microphone");
  };
  if (connections.length > 0) {
    for (const conn of connections) {
      const before = items.length;
      if (conn.connection_permissions) collectFromPermissions(conn.connection_permissions);
      if (items.length === before && conn.requested_tool) {
        const label = requestedToolLabel(conn.requested_tool);
        if (label) pushUnique(label[0], label[1]);
      }
    }
  } else if (fallbackPermissions) {
    collectFromPermissions(fallbackPermissions);
  }
  return items.length ? items.join(tr("、", ", ")) : tr("远程连接中", "Remote access");
}
function requestedTool(capability: string | null) {
  const labels: Record<string, [string, string]> = {
    "screen.share": ["查看屏幕", "View screen"], "desktop.control": ["控制屏幕", "Control screen"],
    "clipboard.read": ["读取剪贴板", "Read clipboard"], "clipboard.write": ["写入剪贴板", "Write clipboard"],
    "ssh.terminal": ["使用终端", "Use terminal"], "sftp.files": ["传输文件", "Transfer files"],
    "tcp.forward": ["端口转发", "Port forwarding"], "usb.control": ["访问 USB 设备", "Access USB devices"],
    "ai.share": ["AI 工具分享", "AI Tool Sharing"],
  };
  const label = capability ? labels[capability] : undefined;
  return label ? tr(label[0], label[1]) : tr("此次请求的单项功能", "The requested tool only");
}

/**
 * 新设备连接或会话控制时的「AI 工具分享」开关与细粒度工具白名单选择器。
 * 关键约束：仅当 `enabled`（permissions.ai_share 为 true）或请求工具明确为 ai/ai_share 时才懒加载
 * `ai_share_get_state`，避免在普通桌面邀请渲染时触发额外 Tauri IPC 调用。
 */
function AiSharePermissionSection({
  enabled,
  requestedAi,
  disabled,
  selectedTools,
  tokenLimitInput,
  onToggleEnabled,
  onToolsChange,
  onTokenLimitChange,
  onApplyNow,
}: {
  enabled: boolean;
  requestedAi: boolean;
  disabled: boolean;
  selectedTools: string[];
  tokenLimitInput: string;
  onToggleEnabled: (nextEnabled: boolean, defaultTools: string[]) => void;
  onToolsChange: (tools: string[]) => void;
  onTokenLimitChange: (limit: string) => void;
  onApplyNow?: (tools: string[], limit: number | null) => void;
}) {
  const [snapshot, setSnapshot] = useState<AiShareStateSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const initializedToolsRef = useRef(false);

  useEffect(() => {
    if (!enabled && !requestedAi) return;
    let cancelled = false;
    setLoading(true);
    void invoke<AiShareStateSnapshot>("ai_share_get_state")
      .then(snap => {
        if (cancelled) return;
        setSnapshot(snap);
        if (!initializedToolsRef.current && snap.tools.length > 0 && selectedTools.length === 0) {
          initializedToolsRef.current = true;
          const active = snap.tools.filter(item => item.enabled).map(item => item.id);
          onToolsChange(active.length > 0 ? active : snap.tools.map(item => item.id));
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [enabled, requestedAi]);

  const parsedLimit = (() => {
    const n = Number(tokenLimitInput.trim());
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 10_000_000;
  })();

  const availableTools = snapshot?.tools ?? [];

  return (
    <div className={`permission-category-card ${enabled ? "selected" : ""}`}>
      <label className="permission-category-row">
        <Sparkles size={18} aria-hidden="true" />
        <span className="permission-choice-text">
          <strong>{tr("AI 工具分享", "AI Tool Sharing")}</strong>
          <small>{tr("仅允许访问已勾选的本机 AI 工具，并按设备计数限额", "Share only checked local AI tools with per-device token quota")}</small>
        </span>
        <input
          type="checkbox"
          data-permission-category="ai_share"
          data-permission-key="ai_share"
          checked={enabled}
          disabled={disabled}
          onChange={event => {
            const nextChecked = event.target.checked;
            const defaults = selectedTools.length > 0
              ? selectedTools
              : availableTools.filter(item => item.enabled).map(item => item.id);
            onToggleEnabled(
              nextChecked,
              defaults.length > 0 ? defaults : availableTools.map(item => item.id),
            );
          }}
        />
      </label>

      {enabled && (
        <div className="ai-consent-card">
          <div className="ai-consent-card-head">
            <span>{tr("允许此设备使用的本机 AI 工具", "Allowed local AI tools for this device")}</span>
            {availableTools.length > 0 && (
              <div className="ai-inline-action-pair">
                <button
                  type="button"
                  className="outline ai-small-btn"
                  disabled={disabled}
                  onClick={() => {
                    const allIds = availableTools.map(item => item.id);
                    onToolsChange(allIds);
                    onApplyNow?.(allIds, parsedLimit);
                  }}
                >
                  {tr("全选", "All")}
                </button>
                <button
                  type="button"
                  className="outline ai-small-btn"
                  disabled={disabled}
                  onClick={() => {
                    onToolsChange([]);
                    onApplyNow?.([], parsedLimit);
                  }}
                >
                  {tr("清空", "None")}
                </button>
              </div>
            )}
          </div>

          {loading && availableTools.length === 0 ? (
            <small className="hint">{tr("正在读取已安装的 AI 工具列表…", "Loading installed AI tools…")}</small>
          ) : availableTools.length === 0 ? (
            <small className="hint">{tr("本机暂未检测到已安装的 AI 工具。", "No installed local AI tools detected yet.")}</small>
          ) : (
            <div className="ai-consent-tools-grid">
              {availableTools.map(tool => {
                const checked = selectedTools.includes(tool.id);
                return (
                  <label key={tool.id} className="ai-consent-tool-chip">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabled}
                      onChange={event => {
                        const nextTools = event.target.checked
                          ? Array.from(new Set([...selectedTools, tool.id]))
                          : selectedTools.filter(id => id !== tool.id);
                        onToolsChange(nextTools);
                        onApplyNow?.(nextTools, parsedLimit);
                      }}
                    />
                    <span>{tr(tool.name_zh, tool.name_en)}</span>
                  </label>
                );
              })}
            </div>
          )}

          <label className="ai-consent-quota-row">
            <span>{tr("初始 Token 上限（每工具，默认 1000 万）", "Initial token limit (per tool, default 10M)")}</span>
            <input
              type="number"
              min={1}
              step={100000}
              value={tokenLimitInput}
              disabled={disabled}
              placeholder={tr("默认 10000000", "Default 10000000")}
              onChange={event => onTokenLimitChange(event.target.value)}
            />
            {onApplyNow && (
              <button
                type="button"
                className="outline ai-small-btn"
                disabled={disabled}
                onClick={() => onApplyNow(selectedTools, parsedLimit)}
              >
                {tr("应用 AI 授权", "Apply AI access")}
              </button>
            )}
          </label>
        </div>
      )}
    </div>
  );
}

type UsbConsentDevice = {
  busid: string;
  vendor_id: number;
  product_id: number;
  description?: string | null;
  exporter_bound?: boolean;
};

type UsbConsentPolicySnapshot = {
  enabled: boolean;
  allowed_busids: string[];
  available_devices?: UsbConsentDevice[];
  export_detail?: string | null;
};

const formatUsbDeviceCode = (device: UsbConsentDevice) =>
  `${device.vendor_id.toString(16).padStart(4, "0")}:${device.product_id.toString(16).padStart(4, "0")}`;

/**
 * 新设备连接或会话控制时的「USB 映射」本机设备批准选择器。
 * 关键约束：仅在启用 `permissions.usb` 或对方明确请求 `usb` 时懒加载 `remote_usb_policy`，
 * 避免普通远程控制弹窗触发多余的底层 USB 枚举。
 */
function UsbSharePermissionSection({
  enabled,
  requestedUsb,
  disabled,
  selectedBusids,
  onBusidsChange,
  onAvailabilityChange,
  onApplyNow,
}: {
  enabled: boolean;
  requestedUsb: boolean;
  disabled: boolean;
  selectedBusids: string[];
  onBusidsChange: (busids: string[]) => void;
  onAvailabilityChange?: (loaded: boolean, availableCount: number) => void;
  onApplyNow?: (busids: string[]) => void;
}) {
  const [snapshot, setSnapshot] = useState<UsbConsentPolicySnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const initializedRef = useRef(false);
  const liveRef = useRef(true);
  const availabilityRef = useRef(onAvailabilityChange);
  availabilityRef.current = onAvailabilityChange;
  const selectedRef = useRef(selectedBusids);
  selectedRef.current = selectedBusids;

  const loadPolicy = async () => {
    setLoading(true);
    setLoadError("");
    try {
      const snap = await invoke<UsbConsentPolicySnapshot>("remote_usb_policy");
      if (!liveRef.current) return;
      setSnapshot(snap);
      const devices = snap.available_devices ?? [];
      availabilityRef.current?.(true, devices.length);
      if (!initializedRef.current && selectedRef.current.length === 0) {
        initializedRef.current = true;
        if (snap.allowed_busids.length > 0) {
          onBusidsChange(snap.allowed_busids.slice(0, 16));
        } else {
          // 首次在确认弹窗默认预选时，仅预选已完成导出的设备，避免误自动共享未绑定的鼠标/键盘或 USB 网卡。
          const boundDevices = devices.filter(item => item.exporter_bound !== false);
          if (boundDevices.length > 0) {
            onBusidsChange(boundDevices.slice(0, 16).map(item => item.busid));
          }
        }
      }
    } catch (reason) {
      if (!liveRef.current) return;
      setLoadError(localizeError(reason));
      availabilityRef.current?.(true, 0);
    } finally {
      if (liveRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    liveRef.current = true;
    if (!enabled && !requestedUsb) return () => { liveRef.current = false; };
    void loadPolicy();
    return () => {
      liveRef.current = false;
    };
  }, [enabled, requestedUsb]);

  if (!enabled) return null;

  const available = snapshot?.available_devices ?? [];
  const savedBusids = snapshot?.allowed_busids ?? [];
  const offlineBusids = Array.from(new Set([...savedBusids, ...selectedBusids])).filter(
    id => !available.some(device => device.busid === id),
  );
  const exportDetail = snapshot?.export_detail ?? "";

  const toggleBusid = (busid: string, checked: boolean) => {
    const nextSet = new Set(selectedBusids);
    if (checked) {
      if (nextSet.size >= 16 && !nextSet.has(busid)) return;
      nextSet.add(busid);
    } else {
      nextSet.delete(busid);
    }
    const next = [...nextSet];
    onBusidsChange(next);
    // 仅在仍保留至少 1 台设备时同步即时应用，避免误把唯一共享设备清空导致需要额外步骤。
    if (onApplyNow && next.length > 0) {
      onApplyNow(next);
    }
  };

  return (
    <div className="usb-consent-card">
      <div className="usb-consent-head">
        <span>{tr("允许此设备使用的本机 USB 设备", "Allowed local USB devices for this device")}</span>
        <div className="usb-consent-actions">
          <button
            type="button"
            className="outline usb-consent-btn"
            disabled={disabled || loading}
            onClick={() => void loadPolicy()}
          >
            <RefreshCw size={12} aria-hidden="true" />
            {tr("刷新", "Refresh")}
          </button>
          {available.length > 0 && (
            <>
              <button
                type="button"
                className="outline usb-consent-btn"
                disabled={disabled || loading}
                onClick={() => {
                  const allBusids = available.slice(0, 16).map(item => item.busid);
                  onBusidsChange(allBusids);
                  if (onApplyNow && allBusids.length > 0) onApplyNow(allBusids);
                }}
              >
                {tr("全选", "All")}
              </button>
              <button
                type="button"
                className="outline usb-consent-btn"
                disabled={disabled || loading}
                onClick={() => onBusidsChange([])}
              >
                {tr("清空", "None")}
              </button>
            </>
          )}
        </div>
      </div>

      {loading && available.length === 0 ? (
        <small className="usb-consent-hint">{tr("正在读取可共享的本机 USB 设备…", "Loading shareable local USB devices…")}</small>
      ) : available.length === 0 && offlineBusids.length === 0 ? (
        <small className="usb-consent-hint">
          {loadError
            ? loadError
            : exportDetail
              ? localizeError(exportDetail)
              : tr("未检测到可共享的本机 USB 设备，请接入或绑定设备后点击刷新。", "No shareable local USB devices detected. Connect or bind a USB device, then refresh.")}
        </small>
      ) : (
        <div className="usb-consent-grid">
          {available.map(device => {
            const checked = selectedBusids.includes(device.busid);
            const atLimit = !checked && selectedBusids.length >= 16;
            return (
              <label key={device.busid} className="usb-consent-chip">
                <input
                  type="checkbox"
                  data-usb-busid={device.busid}
                  checked={checked}
                  disabled={disabled || atLimit}
                  onChange={event => toggleBusid(device.busid, event.target.checked)}
                />
                <span>
                  <Usb size={12} aria-hidden="true" />
                  <code>{device.busid}</code>
                  <small>
                    {device.description?.trim() ? `${device.description.trim()} · ` : ""}
                    {formatUsbDeviceCode(device)}
                    {device.exporter_bound === false ? ` · ${tr("未绑定", "Unbound")}` : ""}
                  </small>
                </span>
              </label>
            );
          })}
          {offlineBusids.map(busid => {
            const checked = selectedBusids.includes(busid);
            return (
              <label key={busid} className="usb-consent-chip is-offline">
                <input
                  type="checkbox"
                  data-usb-busid={busid}
                  checked={checked}
                  disabled={disabled}
                  onChange={event => toggleBusid(busid, event.target.checked)}
                />
                <span>
                  <Usb size={12} aria-hidden="true" />
                  <code>{busid}</code>
                  <small>{tr("离线已批准", "Offline approved")}</small>
                </span>
              </label>
            );
          })}
        </div>
      )}

      {available.length > 0 && selectedBusids.length === 0 && (
        <small className="usb-consent-warning" role="status">
          {tr("请至少勾选一个要共享的 USB 设备，或取消勾选「USB 映射」。", "Select at least one USB device to share, or uncheck \"USB mapping\".")}
        </small>
      )}
      {!onApplyNow && selectedBusids.length > 0 && (
        <small className="usb-consent-hint">
          {tr("点击「接受连接」将同步开启已勾选 USB 设备的本机共享。", "Clicking Accept also enables local sharing for checked USB devices.")}
        </small>
      )}
      {onApplyNow && (available.length > 0 || offlineBusids.length > 0) && (
        <div className="usb-consent-actions">
          <button
            type="button"
            className="outline usb-consent-btn"
            disabled={disabled || selectedBusids.length === 0}
            onClick={() => onApplyNow(selectedBusids)}
          >
            {tr("应用 USB 授权", "Apply USB access")}
          </button>
        </div>
      )}
    </div>
  );
}

export function ConnectionInvitation({ status, busy, error, onAccept, onDecline, onCollapse }: {
  onCollapse?: () => void;
  status: DirectOfferStatus; busy: boolean; error: string;
  onAccept: (permissions: ConnectionPermissions, aiGrant?: AiShareGrantConfig, usbGrant?: UsbShareGrantConfig, remember?: boolean) => void; onDecline: () => void;
}) {
  useI18n();
  const [permissions, setPermissions] = useState(() => permissionsForTool(status.pending_requested_tool));
  const [expanded, setExpanded] = useState(() => Boolean(status.pending_requested_tool));
  const [aiTools, setAiTools] = useState<string[]>([]);
  const [aiTokenLimit, setAiTokenLimit] = useState("10000000");
  const [usbBusids, setUsbBusids] = useState<string[]>([]);
  const [usbLoaded, setUsbLoaded] = useState(false);
  const [usbAvailableCount, setUsbAvailableCount] = useState(0);
  const [now, setNow] = useState(Date.now);
  const bodyRef = useRef<HTMLDivElement>(null);
  const accessRef = useRef<HTMLDivElement>(null);
  const didMountRef = useRef(false);
  useEffect(() => {
    if (!didMountRef.current) { didMountRef.current = true; return; }
    const body = bodyRef.current, access = accessRef.current;
    if (!body || !access) return;
    const top = expanded ? access.getBoundingClientRect().top - body.getBoundingClientRect().top + body.scrollTop - 10 : 0;
    const reducedMotion = globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    body.scrollTo({ top: Math.max(0, top), behavior: reducedMotion ? "auto" : "smooth" });
  }, [expanded]);
  useEffect(() => {
    setPermissions(permissionsForTool(status.pending_requested_tool));
    setExpanded(Boolean(status.pending_requested_tool));
    setAiTools([]);
    setAiTokenLimit("10000000");
    setUsbBusids([]);
    setUsbLoaded(false);
    setUsbAvailableCount(0);
    setNow(Date.now());
  }, [status.pending_direct_session, status.pending_requested_tool]);
  useEffect(() => {
    if (!isTauri()) return;
    const matched = permissionsForTool(status.pending_requested_tool);
    if (matched.camera) void invoke("request_local_camera_permission").catch(() => {});
    if (matched.microphone) void invoke("request_local_microphone_permission").catch(() => {});
  }, [status.pending_direct_session, status.pending_requested_tool]);
  const expiry = status.pending_expires_at ? Date.parse(status.pending_expires_at) : NaN;
  // 9999 年耐久会话哨兵代表连接由用户手动断开控制，不应判定为过期或渲染 9999 年时钟时间。
  const durable = Number.isFinite(expiry) && expiry >= Date.UTC(9999, 0, 1);
  useEffect(() => {
    if (!Number.isFinite(expiry) || durable) return;
    const timer = globalThis.setInterval(() => setNow(Date.now()), 1000);
    return () => globalThis.clearInterval(timer);
  }, [expiry, durable]);
  const expired = Number.isFinite(expiry) && !durable && expiry <= now;
  const expiryTime = Number.isFinite(expiry) && !durable ? new Date(expiry).toLocaleTimeString(tr("zh-CN", "en-US"), { hour: "2-digit", minute: "2-digit", hour12: false }) : "";
  const grouped = status.pending_capability === "device.connect";
  const requester = requesterText(status.pending_requester);
  const requestedPair = requestedToolLabel(status.pending_requested_tool);
  const requestedAi = status.pending_requested_tool === "ai" || status.pending_requested_tool === "ai_share";
  const requestedUsb = status.pending_requested_tool === "usb";
  const usbSelectionMissing = Boolean(permissions.usb && usbLoaded && usbAvailableCount > 0 && usbBusids.length === 0);
  const selectedCount = permissionCategories.filter(category => isPermissionGroupSelected(permissions, category.keys)).length + (permissions.ai_share ? 1 : 0);
  const parsedAiLimit = (() => {
    const n = Number(aiTokenLimit.trim());
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 10_000_000;
  })();
  const rememberDevice = grouped && status.pending_one_time_invitation && requestedPair
    ? status.pending_remember_device_id : null;
  const preset = permissionsForTool(status.pending_requested_tool);
  const presetMatches = (Object.keys(noPermissions) as (keyof ConnectionPermissions)[])
    .every(key => Boolean(permissions[key]) === Boolean(preset[key]));
  const cannotAccept = busy || expired || usbSelectionMissing;
  const accept = (remember = false) => {
    if (cannotAccept || (remember && (!rememberDevice || !presetMatches))) return;
    const aiGrant = permissions.ai_share ? { aiTools, defaultTokenLimit: parsedAiLimit } : undefined;
    const usbGrant = permissions.usb && usbBusids.length > 0 ? { usbBusids } : undefined;
    if (remember) onAccept(permissions, undefined, undefined, true);
    else if (aiGrant || usbGrant) onAccept(permissions, aiGrant, usbGrant);
    else onAccept(permissions);
  };
  return <section className="connection-invitation" role="dialog" aria-labelledby="incoming-title" aria-describedby="incoming-detail" aria-busy={busy}>
    <header className="connection-panel-header"><span className="connection-brand"><SpiderLogo size={16} className="connection-brand-logo" />{tr("aixnn", "aixnn")}</span><span className="connection-header-caption">{tr("安全远程连接", "Secure remote access")}</span>{onCollapse && <button type="button" className="icon-button" disabled={busy} onClick={onCollapse} aria-label={tr("收起连接面板", "Collapse connection panel")}><ChevronDown size={16} /></button>}<button type="button" className="icon-button" disabled={busy} onClick={onDecline} aria-label={tr("拒绝并关闭", "Decline and close")}><X size={16} /></button></header>
    <div className="connection-panel-body" ref={bodyRef}>
      <div className="connection-invitation-heading"><span className={`connection-request-state ${expired ? "expired" : ""}`}><span className="connection-status-dot" />{expired ? tr("请求已过期", "Request expired") : tr("等待你的确认", "Awaiting your approval")}</span><h1 id="incoming-title">{tr("允许远程连接？", "Allow remote access?")}</h1></div>
      <div className="connection-requester-card"><span className="connection-party-icon"><UserRound size={21} aria-hidden="true" /></span><div><span className="connection-eyebrow">{rememberDevice ? tr("同账号设备", "Device on your account") : tr("连接方账户", "Requesting account")}</span><strong className="connection-party-name" title={rememberDevice || status.pending_requester || undefined}>{rememberDevice ? <><bdi>{status.pending_remember_device_name}</bdi> · {rememberDevice}</> : requester}</strong></div></div>
      <p id="incoming-detail" className="connection-invitation-description">{expired
        ? tr("此次请求已失效。请对方重新发起连接。", "This request is no longer valid. Ask the other person to send a new invitation.")
        : rememberDevice && requestedPair
          ? tr(`始终允许后，该设备可直接使用「${requestedPair[0]}」。你可以在主设备设置中撤销授权。`, `Always allow lets this device use ${requestedPair[1]} without asking again. Revoke access in primary device settings.`)
        : status.pending_one_time_invitation
          ? tr("仅允许本次连接。请确认你认识此连接方。", "This approval applies to one connection. Accept only if you recognize this account.")
          : tr("对方请求访问这台设备。请确认你认识此连接方。", "Someone is requesting access to this device. Accept only if you recognize this account.")}</p>
      {!expired && permissions.desktop && <MacRemotePermissions input={permissions.keyboard || permissions.mouse} />}
      {grouped ? <div className="connection-access-card" ref={accessRef}><div className="connection-access-heading"><span>{tr("此次允许", "Access to allow")}</span><button type="button" className="connection-disclosure" disabled={busy || expired} aria-expanded={expanded} aria-controls="incoming-permissions" onClick={() => setExpanded(!expanded)}><SlidersHorizontal size={14} aria-hidden="true" />{tr("新增或取消权限", "Adjust permissions")}{expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}</button></div><p className="connection-permission-preview" aria-live="polite">{requestedPair ? tr(`已按「${requestedPair[0]}」自动搭配权限，可自由增减：`, `Auto-paired for "${requestedPair[1]}". Add or uncheck any option: `) : ""}{permissionSummary(permissions)}</p><div id="incoming-permissions" className="connection-expanded-permissions" hidden={!expanded}><PermissionChoices value={permissions} onChange={setPermissions} disabled={busy || expired} renderAfterCategory={categoryId => categoryId === "usb" ? <UsbSharePermissionSection key={`invite-${status.pending_direct_session ?? ""}`} enabled={Boolean(permissions.usb)} requestedUsb={requestedUsb} disabled={busy || expired} selectedBusids={usbBusids} onBusidsChange={setUsbBusids} onAvailabilityChange={(loaded, count) => { setUsbLoaded(loaded); setUsbAvailableCount(count); }} /> : null} /><AiSharePermissionSection enabled={Boolean(permissions.ai_share)} requestedAi={requestedAi} disabled={busy || expired} selectedTools={aiTools} tokenLimitInput={aiTokenLimit} onToggleEnabled={(nextEnabled, defaults) => { setPermissions(prev => ({ ...prev, ai_share: nextEnabled })); if (nextEnabled && defaults.length > 0 && aiTools.length === 0) setAiTools(defaults); }} onToolsChange={setAiTools} onTokenLimitChange={setAiTokenLimit} /><small className="connection-permission-footnote">{tr(`已启用 ${selectedCount} 类权限，接受后仍可随时增减。`, `${selectedCount} categories active. You can still adjust them after accepting.`)}</small></div></div> : <div className="connection-access-card"><span className="connection-eyebrow">{tr("此次仅允许", "Requested access only")}</span><p className="connection-permission-preview">{requestedTool(status.pending_capability)}</p></div>}
      {error && <div className="connection-inline-error" role="alert"><Info size={15} aria-hidden="true" /><div><strong>{tr("暂时未能完成操作", "Could not complete the action")}</strong><p>{error}</p><small>{tr("请检查连接后重试。", "Check the connection and try again.")}</small></div></div>}
    </div>
    <footer className="connection-panel-footer connection-invitation-footer">
      <p className="connection-footer-note" id="invitation-note" aria-live="polite">
        <LockKeyhole size={13} aria-hidden="true" />
        <span>{rememberDevice && !presetMatches && !busy && !expired
          ? tr("自选权限仅限本次，恢复默认权限可始终允许。", "Custom access is for one session. Restore the preset to allow always.")
          : busy ? tr("正在安全处理，请稍候…", "Processing securely. Please wait…") : expired ? tr("已过期的邀请无法接受", "Expired invitations cannot be accepted") : Number.isFinite(expiry) && !durable ? tr(`请求有效至 ${expiryTime}`, `Request expires at ${expiryTime}`) : tr("连接期间可随时断开", "You can disconnect at any time")}</span>
      </p>
      <div className={`connection-footer-actions${rememberDevice ? " with-remember" : ""}`}>
        <button type="button" className="outline" disabled={busy} onClick={onDecline}>
          {!rememberDevice && <X size={15} aria-hidden="true" />}{tr("拒绝", "Decline")}
        </button>
        <button type="button" className="primary" disabled={cannotAccept} onClick={() => accept()}>
          {!rememberDevice && <Check size={15} aria-hidden="true" />}{busy ? tr("处理中…", "Working…") : status.pending_one_time_invitation ? tr("允许一次", "Allow once") : tr("接受连接", "Accept connection")}
        </button>
        {rememberDevice && <button type="button" className="outline" aria-describedby="invitation-note incoming-detail"
          disabled={cannotAccept || !presetMatches} onClick={() => accept(true)}>
          {tr("始终允许", "Always allow")}
        </button>}
      </div>
    </footer>
  </section>;
}

export function ConnectionControlBar({
  status,
  collapsed,
  onCollapse,
  busy,
  error,
  onPermissions,
  onEnd,
  transfers = [],
  alerts = [],
  onClearActivity,
  deviceId,
  appVersion,
  dockEdge = "right",
  detailExpanded,
  onToggleDetail,
  autoHide,
  onAutoHideChange,
}: {
  transfers?: TransferNotice[];
  alerts?: SensitiveAlert[];
  onClearActivity?: () => void;
  status: DirectOfferStatus;
  collapsed: boolean;
  onCollapse: () => void;
  busy: boolean;
  error: string;
  onPermissions: (permissions: ConnectionPermissions, sessionId: string, aiGrant?: AiShareGrantConfig, usbGrant?: UsbShareGrantConfig) => void;
  onEnd: (sessionId: string) => void;
  deviceId?: string | null;
  appVersion?: string | null;
  dockEdge?: DockEdge;
  detailExpanded?: boolean;
  onToggleDetail?: (expanded: boolean) => void;
  autoHide?: boolean;
  onAutoHideChange?: (autoHide: boolean) => void;
}) {
  useI18n();
  const [selectedSession, setSelectedSession] = useState("");
  const [localDetailExpanded, setLocalDetailExpanded] = useState(false);
  const [section, setSection] = useState<"permissions" | "info" | "activity">("permissions");
  const [aiTools, setAiTools] = useState<string[]>([]);
  const [aiTokenLimit, setAiTokenLimit] = useState("10000000");
  const [usbBusids, setUsbBusids] = useState<string[]>([]);
  const isDetailOpen = detailExpanded ?? localDetailExpanded;
  const setDetailOpen = (next: boolean) => {
    setLocalDetailExpanded(next);
    onToggleDetail?.(next);
  };
  const sessions = status.active_connections?.filter(item => item.capability === "device.connect") ?? (status.active_direct_session ? [{ session_id: status.active_direct_session, requester: status.active_requester, connection_permissions: status.connection_permissions, requested_tool: undefined }] : []);
  const selected = sessions.find(item => item.session_id === selectedSession) ?? sessions[0];
  useEffect(() => {
    setUsbBusids([]);
  }, [selected?.session_id]);
  const permissions = selected?.connection_permissions ?? defaultPermissions;
  const contentSummary = summarizeConnectedContent(selected ? [selected] : sessions, null, status.capability, permissions);
  if (collapsed) {
    return (
      <ConnectionSidebarTab
        pending={false}
        requester={selected?.requester ?? status.active_requester}
        contentSummary={contentSummary}
        deviceId={deviceId}
        dockEdge={dockEdge}
        count={sessions.length + transfers.length}
        busy={busy}
        onOpen={onCollapse}
      />
    );
  }
  const formattedCode = formatDeviceCode(deviceId);
  const transportLabel = status.transport === "direct" ? tr("直连", "Direct") : status.transport ? tr("中继", "Relay") : "";
  const activityCount = transfers.length + alerts.length;
  const CollapseIcon = dockEdge === "left" ? ChevronLeft : ChevronRight;
  return (
    <div
      className="connection-panel-shell"
      data-dock-edge={dockEdge}
      onKeyDown={event => { if (event.key === "Escape" && !busy) onCollapse(); }}
    >
      <button
        type="button"
        className="connection-edge-handle"
        disabled={busy}
        aria-label={tr("收起连接面板", "Collapse connection panel")}
        aria-expanded
        onClick={onCollapse}
      >
        <CollapseIcon size={14} aria-hidden="true" />
      </button>
      <aside className="connection-control-bar" aria-label={tr("被控设备连接控制栏", "Incoming connection controls")} aria-busy={busy}>
        <header className="connection-brand-strip">
          <span className="connection-brand">
            <SpiderLogo size={15} className="connection-brand-logo" />
            <span>{tr("aixnn", "aixnn")}</span>
          </span>
          <span className="connection-live-label">
            <span className="connection-status-dot" aria-hidden="true" />
            {tr("连接中", "Connected")}
          </span>
          {sessions.length > 1 && (
            <button
              type="button"
              className="connection-session-count-pill"
              disabled={busy}
              onClick={() => { setSection("info"); setDetailOpen(true); }}
            >
              {tr(`${sessions.length} 个会话`, `${sessions.length} sessions`)}
            </button>
          )}
        </header>

        <div className="connection-hero-row">
          <div className="connection-avatar" aria-hidden="true">
            <UserRound size={23} />
            <span className="connection-avatar-link"><Link2 size={10} /></span>
          </div>
          <div className="connection-hero-info">
            <h1 className="connection-party-name" title={selected?.requester || undefined}>{requesterText(selected?.requester)}</h1>
            <span className="connection-mode-badge" title={contentSummary}>{contentSummary}</span>
            <div className="connection-meta-list">
              <span>
                {formattedCode
                  ? tr(`设备代码：${formattedCode}`, `Device code: ${formattedCode}`)
                  : tr(`会话标识：${shortSessionId(selected?.session_id || "")}`, `Session: ${shortSessionId(selected?.session_id || "")}`)}
              </span>
              <span>
                {appVersion
                  ? tr(`版本：V${appVersion}`, `Version: V${appVersion}`)
                  : tr("受控状态：在线", "Status: Online")}
                {transportLabel ? ` · ${transportLabel}` : ""}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="connection-disconnect-btn"
            disabled={busy || !selected}
            onClick={() => selected && onEnd(selected.session_id)}
          >
            {tr("断开", "End connection")}
          </button>
        </div>

        {permissions.desktop && <MacRemotePermissions input={permissions.keyboard || permissions.mouse} />}

        <div className="connection-quick-settings" role="group" aria-label={tr("快捷设置", "Quick settings")}>
          {([
            ["desktop", Monitor, tr("画面", "Screen viewing")],
            ["mouse", MousePointer2, tr("键鼠", "Input control")],
            ["audio", Volume2, tr("声音", "System audio")],
          ] as const).map(([key, Icon, label]) => (
            <button
              type="button"
              key={key}
              aria-pressed={Boolean(permissions[key])}
              disabled={busy || !selected}
              onClick={() => {
                if (!selected || busy) return;
                const enabled = !permissions[key];
                const next = { ...permissions, [key]: enabled };
                if (key === "desktop") { next.screenshot = enabled; if (!enabled) { next.mouse = false; next.keyboard = false; next.collaboration = false; } }
                if (key === "mouse") { next.keyboard = enabled; next.collaboration = enabled; if (enabled) { next.desktop = true; next.screenshot = true; } }
                onPermissions(next, selected.session_id);
              }}
            >
              <Icon size={14} aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
          <button
            type="button"
            aria-expanded={isDetailOpen}
            aria-pressed={isDetailOpen}
            disabled={busy}
            onClick={() => setDetailOpen(!isDetailOpen)}
          >
            <SlidersHorizontal size={14} aria-hidden="true" />
            <span>{tr("权限详情", "Details")}</span>
            {activityCount > 0 && <em className="connection-quick-badge">{activityCount}</em>}
          </button>
        </div>

        {error && (
          <div className="connection-inline-error" role="alert">
            <Info size={15} aria-hidden="true" />
            <div><strong>{tr("更改未完成", "Change not completed")}</strong><p>{error}</p></div>
          </div>
        )}

        <div className="connection-detail-drawer" hidden={!isDetailOpen}>
          <div className="connection-detail-body">
            <label className="connection-session-label">
              {tr("管理连接", "Manage connection")}
              <select aria-label={tr("管理连接会话", "Manage connection")} value={selected?.session_id ?? ""} disabled={busy || !selected} onChange={event => setSelectedSession(event.target.value)}>
                {sessions.map((item, index) => (
                  <option key={item.session_id} value={item.session_id}>
                    {requesterText(item.requester)}{sessions.length > 1 ? tr(` · 连接 ${index + 1}`, ` · Connection ${index + 1}`) : ""}
                  </option>
                ))}
              </select>
            </label>
            <div className="connection-panel-tabs" role="group" aria-label={tr("连接设置", "Connection settings")}>
              <button type="button" aria-pressed={section === "permissions"} onClick={() => setSection("permissions")}><SlidersHorizontal size={13} />{tr("访问权限", "Permissions")}</button>
              <button type="button" aria-pressed={section === "info"} onClick={() => setSection("info")}><Info size={13} />{tr("连接详情", "Connection details")}</button>
              <button type="button" aria-pressed={section === "activity"} onClick={() => setSection("activity")}><Folder size={13} />{tr("通知与传输", "Activity & files")}</button>
            </div>
            {section === "permissions" ? (
              <div className="connection-permission-editor">
                <p className="connection-editor-note">{tr("仅调整当前连接，修改立即生效。", "Changes apply immediately to this connection only.")}</p>
                <PermissionChoices
                  value={permissions}
                  disabled={busy || !selected}
                  onChange={next => selected && onPermissions(next, selected.session_id)}
                  renderAfterCategory={categoryId => categoryId === "usb" ? (
                    <UsbSharePermissionSection
                      key={`bar-${selected?.session_id ?? ""}`}
                      enabled={Boolean(permissions.usb)}
                      requestedUsb={false}
                      disabled={busy || !selected}
                      selectedBusids={usbBusids}
                      onBusidsChange={setUsbBusids}
                      onApplyNow={busids => {
                        if (!selected || busids.length === 0) return;
                        onPermissions({ ...permissions, usb: true }, selected.session_id, undefined, { usbBusids: busids });
                      }}
                    />
                  ) : null}
                />
                <AiSharePermissionSection
                  enabled={Boolean(permissions.ai_share)}
                  requestedAi={false}
                  disabled={busy || !selected}
                  selectedTools={aiTools}
                  tokenLimitInput={aiTokenLimit}
                  onToggleEnabled={(nextEnabled, defaults) => {
                    if (!selected) return;
                    const next = { ...permissions, ai_share: nextEnabled };
                    const chosen = nextEnabled ? (aiTools.length > 0 ? aiTools : defaults) : [];
                    if (nextEnabled && chosen.length > 0 && aiTools.length === 0) setAiTools(chosen);
                    const parsedLimit = Number(aiTokenLimit.trim()) > 0 ? Math.floor(Number(aiTokenLimit.trim())) : 10_000_000;
                    onPermissions(next, selected.session_id, nextEnabled ? { aiTools: chosen, defaultTokenLimit: parsedLimit } : undefined);
                  }}
                  onToolsChange={setAiTools}
                  onTokenLimitChange={setAiTokenLimit}
                  onApplyNow={(tools, limit) => {
                    if (!selected) return;
                    onPermissions({ ...permissions, ai_share: true }, selected.session_id, { aiTools: tools, defaultTokenLimit: limit });
                  }}
                />
              </div>
            ) : section === "activity" ? (
              <ConnectionActivity transfers={transfers} alerts={alerts} onClear={onClearActivity} />
            ) : (
              <div className="connection-info-section">
                <dl className="connection-session-info">
                  <dt>{tr("连接方账户", "Connected account")}</dt><dd>{selected?.requester || requesterText(selected?.requester)}</dd>
                  {formattedCode && <><dt>{tr("本机代码", "Device code")}</dt><dd>{formattedCode}</dd></>}
                  {appVersion && <><dt>{tr("客户端版本", "Version")}</dt><dd>{`V${appVersion}`}</dd></>}
                  <dt>{tr("访问权限", "Permissions")}</dt><dd>{selected ? permissionSummary(permissions) : "—"}</dd>
                  <dt>{tr("当前连接数", "Active connections")}</dt><dd>{sessions.length}</dd>
                  <dt>{tr("会话标识", "Session identifier")}</dt><dd className="connection-technical-value">{selected?.session_id || "—"}</dd>
                </dl>
                {onAutoHideChange && (
                  <label className="surface-auto-hide">
                    <input
                      type="checkbox"
                      checked={Boolean(autoHide)}
                      disabled={busy || !selected}
                      onChange={event => onAutoHideChange(event.target.checked)}
                    />
                    {tr("收起时贴边半隐藏", "Half-hide the connection tab")}
                  </label>
                )}
              </div>
            )}
          </div>
        </div>
      </aside>
    </div>
  );
}
