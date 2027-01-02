import { LocalDeviceNotice } from "./LocalDeviceNotice";
import { PresenceBadge } from "./PresenceBadge";
import { desktopInstallCommand } from "./desktopInstallCommand";
import "./DevicePanel.css";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Plus,
  RefreshCw,
  Search,
  Check,
  ChevronRight,
  Clock,
  Copy,
  HardDrive,
  KeyRound,
  Laptop,
  Link2,
  LoaderCircle,
  LockKeyhole,
  LogIn,
  Monitor,
  MoreHorizontal,
  Network,
  Pencil,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  UserPlus,
  Users,
} from "lucide-react";
import type {
  Account,
  ControlPlaneConfig,
  Grant,
  RemoteAuditEvent,
  RemoteContact,
  RemoteDevice,
  RemoteGrant,
  RemoteInvitation,
  RemoteSessionCapability,
  Snapshot,
} from "../types";
import {
  formatDate,
  isHeadlessFormFactor,
  isRemoteSessionCapability,
  remoteSessionCapabilities,
  remoteSessionCapabilityLabel,
  shortId,
} from "../types";
import { Empty, HelpTip, ModalShell } from "../components/ui";
import { DeviceOsIcon, deviceOsLabel, ToolGlyph, toolShortLabel } from "../components/DeviceIcons";
import { VirtualLanPanel } from "./VirtualLan";
import { MagicDnsPanel } from "./MagicDnsPanel";
import { rememberDevicePlatforms, useDevicePlatforms } from "./devicePlatforms";
import { DeviceRemarkModal, useDeviceRemarks } from "./deviceRemarks";
import { tr, useI18n, localizeMessage, localizeError } from "../i18n";

type DevicesProps = {
  detail?: ReactNode;
  detailVisible?: boolean;
  visible?: boolean;
  selectedDeviceId?: string;
  connectingDeviceIds?: string[];
  connectingDeviceTools?: Record<string, string>;
  connectedDeviceIds?: string[];
  connectedDeviceTools?: Record<string, string[]>;
  snapshot: Snapshot | null;
  accounts: Account[];
  grants: Grant[];
  ownerAccountId: string | null;
  onGrant: () => void;
  onDeviceDeleted: (id: string, local: boolean) => void;
  onLifecycleCleanup: (remoteCleanupPending: boolean) => void;
  onRevoke: (grant: Grant) => void;
  onRemoteRevoked: (grantId?: string) => void;
  busy: boolean;
  onSignIn: () => void;
  onOpenTools: (deviceId: string, name: string, formFactor?: string | null) => void;
  onKnownFormFactors?: (map: Record<string, string>) => void;
  onKnownOwnedDevices?: (ids: string[]) => void;
  refreshKey: number;
  onLocalChanged: () => Promise<void>;
};
type ContactEdit = { note: string; group: string };
type DeviceAction = "share" | "grants" | "audit";
// 删除旧的“同步本机”与“本机设置”弹窗类型（本机治理已统一迁入设置页），保留“+ 添加设备”与联系人/管理弹窗。
type InventoryDialog = { mode: "install" } | { mode: "contacts"; scope: string } | { mode: "manage"; scope: string; deviceId: string };
const accountScope = (config: ControlPlaneConfig | null) =>
  config?.authenticated && config.account_id ? JSON.stringify([config.base_url, config.account_id]) : null;
const ownedDeviceName = (device: RemoteDevice) => device.display_name || shortId(device.id);

function displayStatus(status: string): string {
  const labels: Record<string, readonly [string, string]> = {
    active: ["活动", "Active"], offline: ["离线", "Offline"],
    issued: ["已签发", "Issued"], consumed: ["已使用", "Consumed"],
    failed: ["失败", "Failed"], ready: ["就绪", "Ready"],
    confirmation_required: ["需要确认", "Confirmation required"],
    stale: ["已过期", "Stale"], unavailable: ["不可用", "Unavailable"],
    direct_pinned: ["固定身份直连", "Pinned direct"],
    turn_quic: ["TURN QUIC", "TURN QUIC"],
    opaque_quic_relay: ["不透明 QUIC 中继", "Opaque QUIC relay"],
    opaque_quic_relay_udp: ["不透明 QUIC 中继（UDP）", "Opaque QUIC relay (UDP)"],
    opaque_quic_relay_wss: ["不透明 QUIC 中继（WSS）", "Opaque QUIC relay (WSS)"],
    listening_loopback_once: ["等待一次 loopback 连接", "Listening for one loopback connection"],
    completed: ["已完成", "Completed"], cancelled: ["已取消", "Cancelled"],
    timed_out: ["已超时", "Timed out"], running: ["运行中", "Running"],
    backpressured: ["受到流量限制", "Backpressured"],
  };
  const pair = labels[status];
  return pair ? tr(pair[0], pair[1]) : localizeMessage(status);
}




/** 渲染设备当前连接状态徽标：连接中优先，已连接时按功能工具（SSH / FTP / 远程控制等）分别显示专属图标徽标。 */
function ConnectionStatusBadge({
  connecting,
  connectingTool,
  connected,
  connectedTools,
}: {
  connecting: boolean;
  connectingTool?: string;
  connected: boolean;
  connectedTools?: string[];
}) {
  if (connecting) {
    return (
      <span
        className="inline-badge device-connecting-badge"
        data-tool={connectingTool && connectingTool !== "connect" ? connectingTool : undefined}
        role="status"
        title={tr("正在建立远程连接…", "Connecting to device…")}
      >
        <LoaderCircle size={11} className="spin" aria-hidden="true" />
        {connectingTool && connectingTool !== "connect" && <ToolGlyph tool={connectingTool} size={11} />}
        {tr("连接中", "Connecting")}
      </span>
    );
  }
  if (connected) {
    if (connectedTools && connectedTools.length > 0) {
      return (
        <>
          {connectedTools.map(tool => (
            <span
              className="inline-badge device-connected-badge"
              data-tool={tool}
              key={tool}
              title={tr(`已连接：${toolShortLabel(tool)}`, `Connected: ${toolShortLabel(tool)}`)}
            >
              <ToolGlyph tool={tool} size={11} />
              {toolShortLabel(tool)}
            </span>
          ))}
        </>
      );
    }
    return (
      <span className="inline-badge device-connected-badge" title={tr("已建立远程连接", "Remote session active")}>
        <Link2 size={11} aria-hidden="true" />
        {tr("已连接", "Connected")}
      </span>
    );
  }
  return null;
}

export function Devices(props: DevicesProps) {
  useI18n();
  const { snapshot, onOpenTools, onSignIn, refreshKey, busy, visible = true } = props;
  const [config, setConfig] = useState<ControlPlaneConfig | null>(null);
  const [verifiedRefreshKey, setVerifiedRefreshKey] = useState<number | null>(null);
  const [localName, setLocalName] = useState("");
  const [cachedDevices, setDevices] = useState<RemoteDevice[]>([]);
  const [recent, setRecent] = useState<Array<{ id: string; display_name: string }>>([]);
  const [received, setReceived] = useState<RemoteGrant[]>([]);
  // 将首次加载标记、首次遮罩展示与静默刷新状态拆开：仅首次加载展示全局居中浮层，后续切换与刷新静默更新。
  const hasLoadedOnce = useRef(false);
  const [initialLoading, setInitialLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const inventoryAccount = useRef<string | null>(null);
  const [message, setMessage] = useState("");
  const [dialog, setDialog] = useState<InventoryDialog | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const scope = verifiedRefreshKey === refreshKey ? accountScope(config) : null;
  const [query, setQuery] = useState("");
  const [connectId, setConnectId] = useState("");
  const [tab, setTab] = useState<"devices" | "groups" | "magicdns">("devices");
  const { remarks, saveRemark, getRemark, formatLabel } = useDeviceRemarks();
  const { resolveOs } = useDevicePlatforms();
  const [remarkTarget, setRemarkTarget] = useState<{ id: string; name: string } | null>(null);
  const connectingSet = new Set([
    ...(props.connectingDeviceIds ?? []),
    ...Object.keys(props.connectingDeviceTools ?? {}),
  ]);
  const connectedSet = new Set([
    ...(props.connectedDeviceIds ?? []),
    ...Object.keys(props.connectedDeviceTools ?? {}).filter(id => (props.connectedDeviceTools?.[id]?.length ?? 0) > 0),
  ]);
  const devices = visible && scope && scope === inventoryAccount.current ? cachedDevices : [];
  const onlineCount = devices.some(device => typeof device.online === "boolean") ? devices.filter(device => device.online === true).length : null;
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!visible) {
      setInitialLoading(false); setRefreshing(false);
      setConfig(null); setVerifiedRefreshKey(null); setReceived([]); setRecent([]);
      return;
    }
    let active = true;
    let pending = false;
    let timer: ReturnType<typeof setTimeout>;
    const schedule = () => { timer = setTimeout(() => { if (document.visibilityState !== "hidden") void refresh(); else schedule(); }, 30000); };
    const refresh = async (foreground = false) => {
      if (!active || pending) return;
      pending = true;
      // 只有尚未完成过首次可见加载的前台请求才显示全局加载提示；之后手动刷新或切换回来不再触发加载效果。
      const showInitialLoader = foreground && !hasLoadedOnce.current;
      if (showInitialLoader) setInitialLoading(true);
      if (foreground) setRefreshing(true);
      clearTimeout(timer);
      try {
        const cp = await invoke<ControlPlaneConfig>("control_plane_config");
        if (!active) return;
        setConfig(cp);
        setVerifiedRefreshKey(refreshKey);
        const nextScope = accountScope(cp);
        if (inventoryAccount.current !== nextScope || !nextScope) {
          inventoryAccount.current = nextScope;
          setDevices([]); setReceived([]); setRecent([]);
          setDialog(null);
        }
        if (!nextScope) return;
        const results = await Promise.allSettled([
          invoke<RemoteDevice[]>("control_plane_owned_devices"),
          invoke<RemoteGrant[]>("control_plane_grants_shared_with_me"),
          invoke<Array<{ id: string; display_name: string }>>("recently_connected_devices"),
          invoke<{ name: string; alias?: string; os?: string }>("get_local_device_info"),
        ]);
        if (!active) return;
        if (results[0].status === "fulfilled") {
          const metadata = results[3].status === "fulfilled" ? results[3].value : null;
          setLocalName(metadata?.alias || metadata?.name || "");
          const platformUpdates: Array<[string, string | null | undefined]> = [];
          if (snapshot?.device_id && metadata?.os) platformUpdates.push([snapshot.device_id, metadata.os]);
          const nextDevices = results[0].value.map(device => {
            if (device.platform) platformUpdates.push([device.id, device.platform]);
            if (device.id === snapshot?.device_id && metadata) {
              return { ...device, display_name: metadata.alias || metadata.name, platform: device.platform ?? metadata.os ?? null };
            }
            return device;
          });
          nextDevices.sort((a, b) => Number(b.id === snapshot?.device_id) - Number(a.id === snapshot?.device_id));
          rememberDevicePlatforms(platformUpdates);
          setDevices(previous => {
            const presence = new Map(previous.map(device => [device.id, device.online]));
            return nextDevices.map(device => device.online == null && presence.get(device.id) != null
              ? { ...device, online: presence.get(device.id) }
              : device);
          });
          const formFactors: Record<string, string> = {};
          for (const device of nextDevices) {
            if (device.form_factor) formFactors[device.id] = device.form_factor;
          }
          if (Object.keys(formFactors).length > 0) props.onKnownFormFactors?.(formFactors);
          // 同步当前账号名下设备集合，供设备详情页立即判定同账号身份并免授权框直连。
          props.onKnownOwnedDevices?.(nextDevices.map(device => device.id));
        }
        if (results[1].status === "fulfilled") setReceived(results[1].value);
        if (results[2].status === "fulfilled") setRecent(results[2].value);
        const errors = results.filter((result): result is PromiseRejectedResult => result.status === "rejected");
        setMessage(errors.map(result => localizeError(result.reason)).join(" · "));
      } catch (error) {
        if (active) { setMessage(localizeError(error)); }
      } finally {
        pending = false;
        if (active) {
          // 仅当本次首次请求仍在当前可见生命周期内正常结束时才锁定 hasLoadedOnce，避免中途切走导致跳过首次加载。
          if (showInitialLoader) {
            hasLoadedOnce.current = true;
            setInitialLoading(false);
          }
          if (foreground) setRefreshing(false);
          schedule();
        }
      }
    };
    const onVisible = () => { if (document.visibilityState !== "hidden") void refresh(); };
    void refresh(true);
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    return () => { active = false; clearTimeout(timer); window.removeEventListener("focus", onVisible); document.removeEventListener("visibilitychange", onVisible); };
  }, [visible, refreshKey, revision, snapshot?.device_id]);
  const closeDialog = () => { setDialog(null); setRevision(value => value + 1); };
  const openContactsDialog = () => {
    if (scope) setDialog({ mode: "contacts", scope });
    else if (!config?.authenticated) onSignIn();
  };
  const titles = {
    install: tr("添加设备", "Add device"),
    contacts: tr("联系人", "Contacts"),
  };
  const dialogTarget = dialog?.mode === "manage" && scope === dialog.scope ? devices.find(device => device.id === dialog.deviceId) : undefined;
  const sharedDevices = [...new Set(received.filter(grant => !grant.revoked_at && Date.parse(grant.starts_at) <= Date.now() && Date.parse(grant.expires_at) > Date.now() && (grant.max_uses === null || grant.uses < grant.max_uses)).map(grant => grant.device_id))].filter(id => !devices.some(device => device.id === id));
  useEffect(() => { if (props.selectedDeviceId) setTab("devices"); }, [props.selectedDeviceId]);
  useEffect(() => { setDialog(null); }, [visible, tab, props.detailVisible, props.selectedDeviceId, refreshKey]);
  useEffect(() => {
    if (dialog?.mode !== "manage" || dialogTarget) return;
    setDialog(null);
    // The original trigger may have been removed along with the device row.
    if (visible && tab === "devices" && document.activeElement === document.body)
      searchRef.current?.focus({ preventScroll: true });
  }, [dialog, dialogTarget, visible, tab]);
  const openDeviceManagement = (trigger: HTMLElement, deviceId: string) => {
    if (!scope) return;
    // Right-click and some platforms' pointer clicks don't focus the opener.
    trigger.focus({ preventScroll: true });
    setDialog({ mode: "manage", scope, deviceId });
  };
  return <div className={`devices-workspace ${props.detailVisible ? "has-device-detail" : ""}`}>
    {/* 仅在设备页首次加载时显示全局居中加载浮层，后续切换与刷新均静默更新不再打断视图。 */}
    {visible && initialLoading && (
      <div className="devices-initial-loading" role="status" aria-live="polite">
        <div className="devices-initial-loading-card">
          <LoaderCircle size={24} className="spin" aria-hidden="true" />
          <span>{tr("正在加载设备…", "Loading devices…")}</span>
        </div>
      </div>
    )}
    <div className="device-inventory-pane">
    {/* 省去页面顶部标题/副标题横幅，将标签栏与辅助操作收拢为单行以节省首屏垂直空间。 */}
    <div className="workspace-tabs-bar">
      <div className="device-tabs" role="tablist" aria-label={tr("设备、虚拟局域网与 MagicDNS", "Devices, Virtual LAN, and MagicDNS")}>
        <button role="tab" id="devices-tab" aria-controls="devices-panel" aria-selected={tab === "devices"} onClick={() => setTab("devices")}><Monitor size={15} aria-hidden="true" />{tr("设备", "Devices")}</button>
        <button role="tab" id="groups-tab" aria-controls="groups-panel" aria-selected={tab === "groups"} onClick={() => setTab("groups")}><Network size={15} aria-hidden="true" />{tr("虚拟局域网", "Virtual LAN")}</button>
        {/* 新增独立 MagicDNS 管理页签：集中签发、复制和吊销带权限校验的 SSH 直连 / WebSSH 凭证。 */}
        <button role="tab" id="magicdns-tab" aria-controls="magicdns-panel" aria-selected={tab === "magicdns"} onClick={() => setTab("magicdns")}><KeyRound size={15} aria-hidden="true" />{tr("MagicDNS", "MagicDNS")}</button>
      </div>
      <div className="list-actions">
        {tab === "devices" && <button type="button" className="outline device-contacts-button" aria-label={tr("联系人", "Contacts")} title={tr("联系人", "Contacts")} disabled={!!config?.authenticated && !scope} onClick={openContactsDialog}><Users size={16} aria-hidden="true" /><span>{tr("联系人", "Contacts")}</span></button>}
        <HelpTip text={tr("选择设备后可打开远程桌面、SSH、文件和设备信息。右键点击自己的设备，或点击该行的「…」打开设备管理；可在 MagicDNS 标签页统一签发或吊销直连 SSH 凭证。", "Select a device for remote desktop, SSH, files, and device information. Right-click an owned device or click its row’s … button to open Manage device, or use the MagicDNS tab to issue/revoke direct SSH tokens.")} />
      </div>
    </div>
    <div id="groups-panel" role="tabpanel" aria-labelledby="groups-tab" hidden={tab !== "groups"}>
    {visible && tab === "groups" && <VirtualLanPanel localName={localName} deviceId={snapshot?.device_id ?? ""} receiveEnabled={snapshot?.receive_enabled ?? false} refreshKey={refreshKey + revision} onSignIn={onSignIn} onOpenTools={onOpenTools} />}
    </div>
    <div id="magicdns-panel" role="tabpanel" aria-labelledby="magicdns-tab" hidden={tab !== "magicdns"}>
    {visible && tab === "magicdns" && <MagicDnsPanel devices={devices} localDeviceId={snapshot?.device_id ?? ""} serverBaseUrl={config?.base_url ?? null} authenticated={Boolean(config?.authenticated)} refreshKey={refreshKey + revision} onSignIn={onSignIn} />}
    </div>
    <div id="devices-panel" role="tabpanel" aria-labelledby="devices-tab" hidden={tab !== "devices"}>
    <label className="device-search"><Search size={17} /><input ref={searchRef} value={query} onChange={event => setQuery(event.target.value)} placeholder={tr("按备注、设备名或 ID 搜索…", "Search by remark, name, or ID…")} aria-label={tr("搜索设备", "Search devices")} /></label>
    {/* 快速直连提交按钮及空状态主引导按钮均采用主色调，保证焦点动作一目了然。 */}
    <form className="connect-device-id" onSubmit={event => { event.preventDefault(); if (connectId.trim()) { onOpenTools(connectId.trim(), formatLabel(connectId.trim(), connectId.trim())); setConnectId(""); } }}><input value={connectId} onChange={event => setConnectId(event.target.value)} placeholder={tr("设备 ID 或魔术链接", "Device ID or device link")} aria-label={tr("连接设备 ID", "Connect to device ID")} /><button className="primary" disabled={!connectId.trim()}><Link2 size={14} aria-hidden="true" />{tr("连接", "Connect")}</button></form>
    {snapshot?.device_id && !initialLoading && !refreshing && !devices.some(d => d.id === snapshot.device_id) &&
      <LocalDeviceNotice key={scope || "logged-out"} id={snapshot.device_id} name={localName} config={config} signIn={onSignIn} refresh={() => setRevision(value => value + 1)} />}
    <section className="device-section" aria-label={tr("我的设备", "My devices")}>
      <div className="section-heading"><h2><span className="section-title-icon is-blue" aria-hidden="true"><Laptop size={14} /></span>{tr("我的设备", "My devices")} <span className="count-badge">{onlineCount !== null && devices.length > 0 ? `${onlineCount}/${devices.length}` : devices.length}</span></h2><div className="list-actions">
        <button type="button" className="icon-button" aria-label={tr("刷新设备", "Refresh devices")} title={tr("刷新设备", "Refresh devices")} disabled={initialLoading} onClick={() => setRevision(value => value + 1)}><RefreshCw size={16} aria-hidden="true" /></button>
        {/* “+”按钮仅保留加号图标与刷新同排对齐，点击展示区分服务器（无窗口）与桌面端（有窗口）的 CLI 安装命令。 */}
        <button type="button" className="icon-button device-add-button" aria-label={tr("添加设备", "Add device")} title={tr("添加设备", "Add device")} disabled={busy || initialLoading} onClick={() => setDialog({ mode: "install" })}><Plus size={16} aria-hidden="true" /></button>
      </div></div>
      <div className="inventory-list" aria-busy={initialLoading}>
        {devices.filter(device => `${getRemark(device.id)} ${device.display_name} ${device.id} ${device.id === snapshot?.device_id ? "本机 this device" : ""}`.toLowerCase().includes(query.toLowerCase())).map(device => {
          const originalName = ownedDeviceName(device);
          const remark = getRemark(device.id);
          const name = remark || originalName;
          const os = resolveOs(device.id, { platform: device.platform, formFactor: device.form_factor, displayName: originalName });
          const isConnecting = connectingSet.has(device.id);
          const isConnected = connectedSet.has(device.id);
          const connectingTool = props.connectingDeviceTools?.[device.id];
          const connectedTools = props.connectedDeviceTools?.[device.id];
          const presenceState = device.online === true ? "online" : device.online === false ? "offline" : "unknown";
          return <div className={`inventory-row ${props.selectedDeviceId === device.id ? "selected" : ""}`} data-presence={presenceState} key={device.id}
            onContextMenu={event => {
              const trigger = event.currentTarget.querySelector<HTMLButtonElement>(".device-more-actions");
              if (!trigger) return;
              event.preventDefault();
              openDeviceManagement(trigger, device.id);
            }}
            onKeyDown={event => {
              if (event.key !== "ContextMenu" && !(event.shiftKey && event.key === "F10")) return;
              if (!scope) return;
              event.preventDefault();
              openDeviceManagement(event.target as HTMLElement, device.id);
            }}>
            <button className="inventory-open" aria-current={props.selectedDeviceId === device.id ? "true" : undefined} onClick={() => onOpenTools(device.id, name, device.form_factor)}><span className={`inventory-icon${isConnecting ? " is-connecting" : isConnected ? " is-connected" : ""}`} data-os={os} data-presence={presenceState} title={deviceOsLabel(os)}><DeviceOsIcon os={os} size={20} />{(isConnecting || isConnected) && <span className="inventory-status-dot" aria-hidden="true" />}</span><span className="inventory-copy"><strong>{name}{device.id === snapshot?.device_id && <span className="inline-badge device-self-badge">{tr("本机", "This device")}</span>}{device.id !== snapshot?.device_id && isHeadlessFormFactor(device.form_factor) && <span className="inline-badge device-cli-badge"><Terminal size={10} aria-hidden="true" />{tr("CLI", "CLI")}</span>}<ConnectionStatusBadge connecting={isConnecting} connectingTool={connectingTool} connected={isConnected} connectedTools={connectedTools} /><PresenceBadge online={device.online} /></strong><small>{remark ? `${originalName} · ` : ""}{shortId(device.id)} · {displayStatus(device.status)}</small></span><ChevronRight size={16} /></button>
            <button type="button" className="icon-button device-remark-button" aria-label={tr(`备注 ${name}`, `Edit remark for ${name}`)} title={tr("编辑备注", "Edit remark")} onClick={() => setRemarkTarget({ id: device.id, name: originalName })}><Pencil size={15} aria-hidden="true" /></button>
            <HelpTip text={device.last_seen_at ? tr(`最近在线：${formatDate(device.last_seen_at)}`, `Last seen: ${formatDate(device.last_seen_at)}`) : tr("此设备尚无在线记录", "No presence recorded for this device")} />
            {scope && <button type="button" className="icon-button device-more-actions" aria-label={tr(`${name} 的更多操作`, `More actions for ${name}`)} title={tr("更多操作", "More actions")} aria-haspopup="dialog"
              onClick={event => openDeviceManagement(event.currentTarget, device.id)}><MoreHorizontal size={20} aria-hidden="true" /></button>}
          </div>;
        })}
        {!initialLoading && !refreshing && !snapshot?.device_id && devices.length === 0 && <div className="list-empty"><HardDrive size={24} /><strong>{config?.authenticated ? tr("暂无设备，登录后本机会自动加入", "No devices yet. This device is added after sign-in") : tr("登录后查看我的设备", "Sign in to view your devices")}</strong><button className="primary" onClick={() => config?.authenticated ? setDialog({ mode: "install" }) : onSignIn()}>{config?.authenticated ? <Plus size={15} aria-hidden="true" /> : <LogIn size={15} aria-hidden="true" />}{config?.authenticated ? tr("添加设备", "Add device") : tr("登录账户", "Sign in")}</button></div>}
      </div>
    </section>
    {recent.filter(item => !devices.some(device => device.id === item.id)).length > 0 && <section className="device-section"><div className="section-heading"><h2><span className="section-title-icon is-teal" aria-hidden="true"><Clock size={14} /></span>{tr("最近连接", "Recent connections")}</h2></div><div className="inventory-list">{recent.filter(item => !devices.some(device => device.id === item.id) && `${getRemark(item.id)} ${item.display_name} ${item.id}`.toLowerCase().includes(query.toLowerCase())).map(item => {
      const remark = getRemark(item.id);
      const displayName = remark || item.display_name;
      const os = resolveOs(item.id, { displayName: item.display_name });
      const isConnecting = connectingSet.has(item.id);
      const isConnected = connectedSet.has(item.id);
      return <div className="inventory-row" key={item.id}><button className={`inventory-open ${props.selectedDeviceId === item.id ? "selected" : ""}`} onClick={() => onOpenTools(item.id, displayName)}><span className={`inventory-icon${isConnecting ? " is-connecting" : isConnected ? " is-connected" : ""}`} data-os={os} title={deviceOsLabel(os)}><DeviceOsIcon os={os} size={20} />{(isConnecting || isConnected) && <span className="inventory-status-dot" aria-hidden="true" />}</span><span className="inventory-copy"><strong>{displayName}<ConnectionStatusBadge connecting={isConnecting} connectingTool={props.connectingDeviceTools?.[item.id]} connected={isConnected} connectedTools={props.connectedDeviceTools?.[item.id]} /><PresenceBadge /></strong><small>{remark && item.display_name && item.display_name !== item.id ? `${item.display_name} · ` : ""}{item.id}</small></span><ChevronRight size={16} /></button><button type="button" className="icon-button device-remark-button" aria-label={tr(`备注 ${displayName}`, `Edit remark for ${displayName}`)} title={tr("编辑备注", "Edit remark")} onClick={() => setRemarkTarget({ id: item.id, name: item.display_name || item.id })}><Pencil size={15} aria-hidden="true" /></button></div>;
    })}</div></section>}
    {sharedDevices.length > 0 && <section className="device-section" aria-label={tr("共享给我的设备", "Devices shared with me")}><div className="section-heading"><h2><span className="section-title-icon is-violet" aria-hidden="true"><Users size={14} /></span>{tr("共享给我", "Shared with me")}</h2></div><div className="inventory-list">{sharedDevices.filter(id => `${getRemark(id)} ${id}`.toLowerCase().includes(query.toLowerCase())).map(id => {
      const remark = getRemark(id);
      const displayName = remark || shortId(id);
      const os = resolveOs(id);
      const isConnecting = connectingSet.has(id);
      const isConnected = connectedSet.has(id);
      return <div className="inventory-row" key={id}><button className="inventory-open" onClick={() => onOpenTools(id, displayName)}><span className={`inventory-icon${isConnecting ? " is-connecting" : isConnected ? " is-connected" : ""}`} data-os={os}>{os !== "unknown" ? <DeviceOsIcon os={os} size={20} /> : <Users size={20} />}{(isConnecting || isConnected) && <span className="inventory-status-dot" aria-hidden="true" />}</span><span className="inventory-copy"><strong>{displayName}<ConnectionStatusBadge connecting={isConnecting} connectingTool={props.connectingDeviceTools?.[id]} connected={isConnected} connectedTools={props.connectedDeviceTools?.[id]} /><PresenceBadge /></strong><small>{remark ? `${shortId(id)} · ` : ""}{tr("按共享权限使用工具", "Tools follow shared permissions")}</small></span><ChevronRight size={16} /></button><button type="button" className="icon-button device-remark-button" aria-label={tr(`备注 ${displayName}`, `Edit remark for ${displayName}`)} title={tr("编辑备注", "Edit remark")} onClick={() => setRemarkTarget({ id, name: shortId(id) })}><Pencil size={15} aria-hidden="true" /></button></div>;
    })}</div></section>}
    </div>
    {message && <div className="workspace-feedback" role="status"><HelpTip text={localizeMessage(message)} /><span>{tr("部分设备信息未能加载", "Some device information could not be loaded")}</span></div>}
    </div>
    {props.detail && <div className="device-detail-pane" hidden={!props.detailVisible}>{props.detail}</div>}
    {visible && tab === "devices" && dialog && (dialog.mode === "install" ?
        <ModalShell wide title={titles.install} icon={<Terminal />} close={() => setDialog(null)}><DeviceInstallGuide serverOrigin={config?.base_url} /></ModalShell> :
        config && scope === dialog.scope && (dialog.mode === "manage" ?
          dialogTarget && <DeviceManagement key={JSON.stringify(dialog)} target={dialogTarget}
            local={dialogTarget.id === snapshot?.device_id}
            onDeleted={local => {
              const id = dialogTarget.id;
              setDevices(previous => previous.filter(device => device.id !== id));
              void saveRemark(id, "").catch(() => {});
              closeDialog();
              props.onDeviceDeleted(id, local);
            }} remark={getRemark(dialogTarget.id)} onEditRemark={() => setRemarkTarget({ id: dialogTarget.id, name: ownedDeviceName(dialogTarget) })} config={config} scope={dialog.scope} onRemoteRevoked={props.onRemoteRevoked} close={closeDialog} /> :
          <ModalShell key={JSON.stringify(dialog)} wide title={titles[dialog.mode]} icon={<Users />} close={closeDialog}>
            <RemoteInventory config={config} scope={dialog.scope} onRemoteRevoked={props.onRemoteRevoked} onScopeLost={closeDialog} mode={dialog.mode} />
          </ModalShell>))}
    {remarkTarget && <DeviceRemarkModal deviceId={remarkTarget.id} deviceName={remarkTarget.name} currentRemark={remarks[remarkTarget.id] ?? ""} onSave={async next => { await saveRemark(remarkTarget.id, next); }} onClose={() => setRemarkTarget(null)} />}
  </div>;
}

/**
 * Claude Code / Codex 风格的“+ 添加设备”命令行指引：明确区分服务器（无窗口无头 CLI）与桌面端（有窗口 GUI）安装方式。
 */
function DeviceInstallGuide({ serverOrigin }: { serverOrigin?: string | null }) {
  useI18n();
  const [environment, setEnvironment] = useState<"headless" | "desktop">("headless");
  const [platform, setPlatform] = useState<"macos" | "windows" | "linux">("macos");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [copyFeedback, setCopyFeedback] = useState("");
  const baseUrl = (serverOrigin && /^https?:\/\//i.test(serverOrigin) ? serverOrigin : "https://aixnn.com").replace(/\/+$/, "");
  const isCustomServer = baseUrl !== "https://aixnn.com";
  const serverArg = isCustomServer ? ` --server '${baseUrl.replace(/'/g, "'\\''")}'` : "";

  const copyCommand = async (id: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedId(id);
      setCopyFeedback(tr("安装命令已复制到剪贴板", "Install command copied to clipboard"));
      window.setTimeout(() => {
        setCopiedId(current => (current === id ? null : current));
      }, 1800);
    } catch {
      setCopyFeedback(tr("复制失败，请手动选中命令复制", "Copy failed. Please select the command manually."));
    }
  };

  const headlessCommand = {
    id: "headless-default",
    title: tr("一键安装", "One-line install"),
    prompt: "$",
    command: isCustomServer
      ? `curl -fsSL ${baseUrl}/install.sh | bash -s --${serverArg}`
      : "curl -fsSL https://aixnn.com/install.sh | bash",
  };

  const desktopCommandsByPlatform: Record<"macos" | "windows" | "linux", ReadonlyArray<{ id: string; title: string; prompt: string; command: string }>> = {
    macos: [
      {
        id: "desktop-macos-dmg",
        title: tr("自动拉取最新 macOS DMG 并挂载安装（自动识别 Apple Silicon / Intel）", "Download & mount latest macOS DMG (auto-detects Apple Silicon / Intel)"),
        prompt: "$",
        command: desktopInstallCommand(baseUrl, "macos"),
      },
      {
        id: "desktop-macos-cli",
        title: tr("同时安装 CLI 并使用系统浏览器完成 PKCE 登录", "Install CLI with browser PKCE login"),
        prompt: "$",
        command: `curl -fsSL ${baseUrl}/install.sh | bash -s -- --auth-mode pkce${serverArg}`,
      },
    ],
    windows: [
      {
        id: "desktop-windows-ps",
        title: tr("PowerShell 一键下载并启动最新版安装向导", "PowerShell one-line download & launch installer"),
        prompt: "PS>",
        command: desktopInstallCommand(baseUrl, "windows"),
      },
    ],
    linux: [
      {
        id: "desktop-linux-deb",
        title: tr("自动拉取并安装最新版 Linux DEB 桌面应用", "Download & install latest Linux DEB desktop app"),
        prompt: "$",
        command: desktopInstallCommand(baseUrl, "linux"),
      },
      {
        id: "desktop-linux-cli",
        title: tr("Linux 终端 CLI（浏览器 PKCE 登录）", "Linux terminal CLI (Browser PKCE login)"),
        prompt: "$",
        command: `curl -fsSL ${baseUrl}/install.sh | bash -s -- --auth-mode pkce${serverArg}`,
      },
    ],
  };

  const activeCommands = environment === "headless" ? [headlessCommand] : desktopCommandsByPlatform[platform];

  return <div className="device-install-guide">
    <div className="device-install-tabs" role="tablist" aria-label={tr("选择运行环境", "Choose target environment")}>
      <button
        type="button"
        role="tab"
        aria-selected={environment === "headless"}
        className={environment === "headless" ? "device-install-tab active" : "device-install-tab"}
        onClick={() => setEnvironment("headless")}
      >
        <Server size={15} aria-hidden="true" />
        <span>{tr("服务器 / 无窗口", "Server / Headless")}</span>
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={environment === "desktop"}
        className={environment === "desktop" ? "device-install-tab active" : "device-install-tab"}
        onClick={() => setEnvironment("desktop")}
      >
        <Monitor size={15} aria-hidden="true" />
        <span>{tr("桌面端 / 有窗口", "Desktop / Windowed")}</span>
      </button>
    </div>

    <p className="device-install-desc">
      {environment === "headless"
        ? tr("在 Linux 或 macOS 服务器、容器中运行下方命令。安装程序会自动检测环境，选择登录方式并启动后台服务。", "Run this command on a Linux or macOS server or in a container. The installer detects your environment, selects a sign-in method, and starts the background service.")
        : tr("适用于有桌面窗口的个人电脑：安装完整桌面客户端，可使用远程桌面、拖放传文件、USB 映射与 AI 专区；登录后会自动加入当前设备列表。", "For personal computers with a desktop GUI: installs the full desktop app for remote desktop, drag-and-drop files, USB mapping, and AI Zone.")}
    </p>

    {environment === "desktop" && (
      <div className="device-install-platforms" role="group" aria-label={tr("选择桌面系统", "Select desktop OS")}>
        {([
          ["macos", tr("macOS", "macOS")],
          ["windows", tr("Windows (PowerShell)", "Windows (PowerShell)")],
          ["linux", tr("Linux (DEB)", "Linux (DEB)")],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            className={platform === key ? "device-install-platform active" : "device-install-platform"}
            aria-pressed={platform === key}
            onClick={() => setPlatform(key)}
          >
            <DeviceOsIcon os={key} size={14} />
            {label}
          </button>
        ))}
      </div>
    )}

    <div className="device-install-commands" data-environment={environment} role="tabpanel">
      {activeCommands.map(item => {
        const isCopied = copiedId === item.id;
        return (
          <div className="device-install-card" key={item.id}>
            <div className="device-install-card-head">
              <strong>{item.title}</strong>
            </div>
            <div className="device-install-terminal">
              <span className="device-install-prompt" aria-hidden="true">{item.prompt}</span>
              <code className="device-install-code">{item.command}</code>
              <button
                type="button"
                className={isCopied ? "device-install-copy copied" : "device-install-copy"}
                onClick={() => void copyCommand(item.id, item.command)}
              >
                {isCopied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                <span>{isCopied ? tr("已复制", "Copied") : tr("复制", "Copy")}</span>
              </button>
            </div>
          </div>
        );
      })}
    </div>

    <div className="device-install-footer">
      <span>{tr("下载页面：", "Download page:")} <code>{`${baseUrl}/download/`}</code></span>
      {copyFeedback && <span role="status">{copyFeedback}</span>}
    </div>
  </div>;
}

function DeviceManagement({ target, local, onDeleted, remark, onEditRemark, close, ...inventory }: {
  target: RemoteDevice;
  local: boolean;
  onDeleted: (local: boolean) => void;
  remark?: string;
  onEditRemark?: () => void;
  config: ControlPlaneConfig;
  scope: string;
  onRemoteRevoked: (grantId?: string) => void;
  close: () => void;
}) {
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteError, setDeleteError] = useState("");
  const deleteDevice = async () => {
    setMutating(true);
    setDeleteError("");
    try {
      await invoke("control_plane_delete_device", {
        deviceId: target.id, accountId: inventory.config.account_id, baseUrl: inventory.config.base_url,
      });
      onDeleted(local);
    } catch (error) {
      setDeleteError(localizeError(error));
      setMutating(false);
    }
  };
  const canShare = target.status === "active";
  const [mode, setMode] = useState<DeviceAction>(canShare ? "share" : "grants");
  const [mutating, setMutating] = useState(false);
  const actions: ReadonlyArray<{ mode: DeviceAction; label: string }> = [
    { mode: "share", label: tr("共享权限", "Share access") },
    { mode: "grants", label: tr("管理共享人和授权", "Manage access") },
    { mode: "audit", label: tr("操作记录", "Activity") },
  ];
  return <ModalShell wide title={tr("设备管理", "Manage device")} icon={<HardDrive />} closeDisabled={mutating} close={() => { if (!mutating) close(); }}>
    <div className="device-dialog-context"><div className="device-dialog-identity"><strong>{remark || ownedDeviceName(target)}</strong>{remark && <span>({ownedDeviceName(target)})</span>}<code>{target.id}</code></div>{onEditRemark && <button type="button" className="text-button" onClick={onEditRemark}><Pencil size={14} aria-hidden="true" />{tr("编辑备注", "Edit remark")}</button>}</div>
    {confirmDelete ? <>
      <p>{tr("将断开连接、退出所有虚拟局域网，并永久删除此设备和相关授权。此操作无法撤销。", "This disconnects the device, removes it from all virtual LANs and permanently deletes its record and grants. This cannot be undone.")}</p>
      {local && <p>{tr("本机将退出账号。再次登录会重新添加本机。", "This device will sign out. Signing in again will add it back.")}</p>}
      {deleteError && <p role="alert">{deleteError}</p>}
      <div className="modal-actions">
        <button className="outline" disabled={mutating} onClick={() => setConfirmDelete(false)}>{tr("取消", "Cancel")}</button>
        <button className="danger-button" disabled={mutating} onClick={deleteDevice}>{tr("确认永久删除", "Delete permanently")}</button>
      </div>
    </> : <>
    <div className="device-management-actions" role="group" aria-label={tr("设备管理操作", "Device management actions")}>
      {actions.map(action => <button key={action.mode} type="button" className="outline" aria-pressed={mode === action.mode}
        disabled={action.mode === "share" && !canShare} aria-disabled={mutating || undefined}
        onClick={event => {
          // Leave the current section mounted until a write and its refresh finish.
          if (mutating || (action.mode === "share" && !canShare)) return;
          event.currentTarget.focus({ preventScroll: true });
          setMode(action.mode);
        }}>{action.label}</button>)}
      <button type="button" className="danger-button" disabled={mutating} onClick={() => { setDeleteError(""); setConfirmDelete(true); }}>{tr("删除设备", "Delete device")}</button>
    </div>
    {!canShare && mode !== "share" && <p className="hint">{tr("只有活动设备可以创建共享授权。", "Only active devices can create shared grants.")}</p>}
    <RemoteInventory key={mode} {...inventory} mode={mode} target={target} onScopeLost={close} onMutatingChange={setMutating} />
    </>}
  </ModalShell>;
}

/** Remote inventory has no optimistic/sample rows: every visible record came
 * from the authenticated control-plane session.  The browser never receives
 * its bearer token or a verification artifact. */
function RemoteInventory({
  onRemoteRevoked,
  onScopeLost,
  config,
  scope,
  mode,
  target,
  onMutatingChange,
}: {
  onRemoteRevoked: (grantId?: string) => void;
  onScopeLost: () => void;
  config: ControlPlaneConfig;
  scope: string;
  mode: "contacts" | DeviceAction;
  target?: RemoteDevice;
  onMutatingChange?: (mutating: boolean) => void;
}) {
  useI18n();
  const mounted = useRef(false);
  const [ready, setReady] = useState(false);
  const [contacts, setContacts] = useState<RemoteContact[]>([]);
  const [invitations, setInvitations] = useState<RemoteInvitation[]>([]);
  const [issued, setIssued] = useState<RemoteGrant[]>([]);
  const [remoteAudit, setRemoteAudit] = useState<RemoteAuditEvent[]>([]);
  const [invitee, setInvitee] = useState("");
  const [contactConfirmed, setContactConfirmed] = useState(false);
  const [contactEdits, setContactEdits] = useState<Record<string, ContactEdit>>(
    {},
  );
  const [unblockAccount, setUnblockAccount] = useState("");
  const [shareConfirmed, setShareConfirmed] = useState(false);
  const [shareAccountId, setShareAccountId] = useState("");
  const [shareCapability, setShareCapability] = useState<RemoteSessionCapability>("ssh.terminal");
  const [shareHours, setShareHours] = useState(1);
  const [shareMaxUses, setShareMaxUses] = useState(1);
  const [busy, setBusy] = useState(false);

  const [message, setMessage] = useState("");
  const deviceId = target?.id;
  const shareRecipients = [
    ...(config.account_id ? [{ id: config.account_id, label: tr("我的账户（同账号设备）", "My account (same-account devices)") }] : []),
    ...contacts.filter(contact => contact.contact_account_id !== config.account_id)
      .map(contact => ({ id: contact.contact_account_id, label: contact.note || shortId(contact.contact_account_id) })),
  ];
  const verifyScope = async () => {
    const next = await invoke<ControlPlaneConfig>("control_plane_config");
    if (!mounted.current) return false;
    if (accountScope(next) === scope) return true;
    onScopeLost();
    return false;
  };
  const load = async () => {
    const [nextContacts, nextInvitations, nextGrants, nextAudit] = await Promise.all([
      mode === "contacts" || mode === "share" ? invoke<RemoteContact[]>("control_plane_contacts") :
        mode === "grants" ? invoke<RemoteContact[]>("control_plane_contacts").catch(() => []) : [],
      mode === "contacts" ? invoke<RemoteInvitation[]>("control_plane_contact_invitations") : [],
      mode === "grants" && deviceId ? invoke<RemoteGrant[]>("control_plane_list_grants", { deviceId }) : [],
      mode === "audit" && deviceId ? invoke<RemoteAuditEvent[]>("control_plane_audit", { deviceId }) : [],
    ]);
    if (!mounted.current || !await verifyScope()) return;
    setContacts(nextContacts);
    setInvitations(nextInvitations);
    setIssued(nextGrants.filter(grant => grant.device_id === deviceId));
    setRemoteAudit(nextAudit.filter(event => event.device_id === deviceId));
    setReady(true);
  };
  useEffect(() => {
    mounted.current = true;
    setBusy(true);
    void (async () => {
      try { if (await verifyScope()) await load(); }
      catch (error) { if (mounted.current) setMessage(localizeError(error)); }
      finally { if (mounted.current) setBusy(false); }
    })();
    return () => { mounted.current = false; };
  }, []);
  const action = async (work: () => Promise<void>) => {
    onMutatingChange?.(true);
    setBusy(true);
    setMessage("");
    try {
      if (!await verifyScope()) return;
      await work();
      if (mounted.current) await load();
    } catch (error) {
      if (mounted.current) setMessage(localizeError(error));
    } finally {
      if (mounted.current) {
        setBusy(false);
        onMutatingChange?.(false);
      }
    }
  };
  const contactAction = (work: () => Promise<void>) => {
    if (!contactConfirmed) {
      setMessage(
        tr("联系人治理操作需要本机确认", "Contact governance requires local confirmation"),
      );
      return;
    }
    void action(async () => {
      await work();
      setContactConfirmed(false);
    });
  };
  const createSharedGrant = () => void action(async () => {
    const recipient = shareRecipients.find((account) => account.id === shareAccountId);
    if (!shareConfirmed || !target || target.status !== "active" || !recipient || !isRemoteSessionCapability(shareCapability) ||
        !Number.isInteger(shareHours) || shareHours < 1 || shareHours > 24 ||
        !Number.isInteger(shareMaxUses) || shareMaxUses < 1 || shareMaxUses > 10)
      throw new Error(tr("请选择账户和有效的最小授权，并为此活动设备在本机确认", "Choose an account and bounded access, then confirm locally for this active device"));
    await invoke("control_plane_create_grant", {
      deviceId: target.id,
      grant: {
        subject_account_id: recipient.id,
        capabilities: [shareCapability],
        starts_at: null,
        expires_at: new Date(Date.now() + shareHours * 3_600_000).toISOString(),
        max_uses: shareMaxUses,
        requires_local_confirmation: true,
      },
    });
    setShareConfirmed(false);
    setMessage(tr("已共享所选单项权限；目标设备仍需逐次本机允许连接。", "The selected single capability is shared. The target user must still approve each connection locally."));
  });
  const contactEdit = (contact: RemoteContact) =>
    contactEdits[contact.contact_account_id] ?? {
      note: contact.note,
      group: contact.group_name,
    };
  const setContactEdit = (
    accountId: string,
    field: keyof ContactEdit,
    value: string,
  ) =>
    setContactEdits((current) => ({
      ...current,
      [accountId]: {
        ...(current[accountId] ?? { note: "", group: "" }),
        [field]: value,
      },
    }));
  const incoming = invitations.filter(
    (item) =>
      item.invitee_account_id === config?.account_id &&
      item.status === "pending",
  );
  const remoteActive = (grant: RemoteGrant) =>
    !grant.revoked_at &&
    new Date(grant.starts_at) <= new Date() &&
    new Date(grant.expires_at) > new Date() &&
    (grant.max_uses === null || grant.uses < grant.max_uses);
  return <div className="device-management" aria-busy={busy}>
    {!ready && busy && <p role="status">{tr("正在加载…", "Loading…")}</p>}
    {ready && <>
    {mode === "contacts" && <>
          <section className="card compact">
            <h2>{tr("联系人与邀请", "Contacts & invitations")}</h2>
            <p className="hint">
              <ShieldAlert size={14} />
              {tr("发送邀请、接受邀请、修改备注/分组、拉黑或解除拉黑前，必须在本机勾选确认。", "Local confirmation is required before contact changes.")}
            </p>
            <label className="check-row">
              <input
                type="checkbox"
                checked={contactConfirmed}
                onChange={(event) => setContactConfirmed(event.target.checked)}
                disabled={busy}
              />
              <span>
                {tr("我确认正在本机管理联系人。", "I confirm I am managing contacts\n                locally.")}
              </span>
            </label>
            <label className="form-label">
              {tr("对方账户 ID", "Invitee account ID")}
              <input
                value={invitee}
                maxLength={80}
                placeholder="UUID"
                onChange={(event) => setInvitee(event.target.value)}
              />
            </label>
            <button
              className="primary full"
              disabled={busy || !contactConfirmed || !invitee.trim()}
              onClick={() =>
                contactAction(async () => {
                  await invoke("control_plane_invite_contact", {
                    request: {
                      invitee_account_id: invitee.trim(),
                      expires_at: new Date(
                        Date.now() + 7 * 86400000,
                      ).toISOString(),
                      locally_confirmed: true,
                    },
                  });
                  setInvitee("");
                  setMessage(tr("邀请已发送", "Invitation sent"));
                })
              }
            >
              <UserPlus size={16} />
              {tr("邀请联系人", "Invite contact")}
            </button>
            {incoming.map((item) => (
              <div className="grant-row" key={item.id}>
                <Users size={17} />
                <div>
                  <strong>{tr("收到邀请", "Incoming invitation")}</strong>
                  <small>
                    {shortId(item.inviter_account_id)} · {tr("到期", "Expires")}{" "}
                    {formatDate(item.expires_at)}
                  </small>
                </div>
                <button
                  className="primary"
                  disabled={busy || !contactConfirmed}
                  onClick={() =>
                    contactAction(async () => {
                      await invoke("control_plane_accept_contact_invitation", {
                        request: {
                          invitation_id: item.id,
                          locally_confirmed: true,
                        },
                      });
                      setMessage(
                        tr("邀请已接受；这不会创建访问授权。", "Accepted; no grant was created."),
                      );
                    })
                  }
                >
                  {tr("接受", "Accept")}
                </button>
              </div>
            ))}
            {contacts.length ? (
              contacts.map((contact) => {
                const edit = contactEdit(contact);
                return (
                  <div className="grant-row" key={contact.contact_account_id}>
                    <Users size={17} />
                    <div>
                      <strong>{shortId(contact.contact_account_id)}</strong>
                      <div className="profile-grid">
                        <label className="form-label">
                          {tr("备注", "Note")}
                          <input
                            value={edit.note}
                            maxLength={500}
                            onChange={(event) =>
                              setContactEdit(
                                contact.contact_account_id,
                                "note",
                                event.target.value,
                              )
                            }
                          />
                        </label>
                        <label className="form-label">
                          {tr("分组", "Group")}
                          <input
                            value={edit.group}
                            maxLength={80}
                            onChange={(event) =>
                              setContactEdit(
                                contact.contact_account_id,
                                "group",
                                event.target.value,
                              )
                            }
                          />
                        </label>
                      </div>
                      <small>
                        {contact.group_name || tr("未分组", "Ungrouped")}
                        {contact.note ? ` · ${contact.note}` : ""}
                      </small>
                      <div className="modal-actions">
                        <button
                          className="outline"
                          disabled={busy || !contactConfirmed}
                          onClick={() =>
                            contactAction(async () => {
                              await invoke("control_plane_update_contact", {
                                request: {
                                  account_id: contact.contact_account_id,
                                  note: edit.note.trim(),
                                  group_name: edit.group.trim(),
                                  locally_confirmed: true,
                                },
                              });
                              setMessage(
                                tr("联系人备注与分组已更新", "Contact note and group updated"),
                              );
                            })
                          }
                        >
                          {tr("保存备注/分组", "Save")}
                        </button>
                        <button
                          className="danger-button"
                          disabled={busy || !contactConfirmed}
                          onClick={() =>
                            contactAction(async () => {
                              await invoke("control_plane_block_contact", {
                                request: {
                                  account_id: contact.contact_account_id,
                                  locally_confirmed: true,
                                },
                              });
                              setMessage(
                                tr("联系人已拉黑，关联邀请已阻止；既有授权不会被扩大。", "Contact blocked."),
                              );
                            })
                          }
                        >
                          {tr("拉黑", "Block")}
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            ) : (
              <Empty icon={<Users />} text={tr("暂无联系人", "No contacts")} />
            )}
            <div className="divider" />
            <label className="form-label">
              {tr("解除拉黑的账户 ID", "Unblock account ID")}
              <input
                value={unblockAccount}
                maxLength={80}
                placeholder="UUID"
                onChange={(event) => setUnblockAccount(event.target.value)}
              />
            </label>
            <button
              className="outline full"
              disabled={busy || !contactConfirmed || !unblockAccount.trim()}
              onClick={() =>
                contactAction(async () => {
                  await invoke("control_plane_unblock_contact", {
                    request: {
                      account_id: unblockAccount.trim(),
                      locally_confirmed: true,
                    },
                  });
                  setUnblockAccount("");
                  setMessage(tr("联系人已解除拉黑", "Contact unblocked"));
                })
              }
            >
              {tr("解除拉黑", "Unblock")}
            </button>
          </section>
    </>}
    {mode === "share" && <>
          <section className="card compact session-setup" aria-label={tr("创建远程共享授权", "Create remote sharing grant")}>
            <h2>{tr("共享设备权限", "Share device access")}</h2>
            <p>{tr("只共享一项功能，默认 1 小时、1 次使用。每次连接仍要目标设备用户本机允许。", "Share one capability for one hour and one use by default. The target user must still approve each connection locally.")}</p>
            <p>{tr("此授权需要目标设备确认。请在会话工具中使用“连接目标设备”自动选择可用路径；专用 TURN 连接不适用。", "This grant requires target consent. Use Connect to target in Session Tools to choose an available path automatically; dedicated TURN does not apply.")}</p>
            <p>{tr("若还未添加收件人，请先在设备页的「联系人」中添加。目标设备可在「设置 → 设备端点」允许连接。", "Add new recipients in Contacts on the Devices page first. The target can approve connections in Settings → Device Endpoint.")}</p>
            {target?.status !== "active" ? <p className="hint">{tr("只有活动设备可以创建共享授权。", "Only active devices can create shared grants.")}</p> : <>
              <label className="form-label">{tr("共享给账户", "Share with account")}
                <select value={shareAccountId} onChange={(event) => { setShareAccountId(event.target.value); setShareConfirmed(false); }}>
                  <option value="">{tr("选择我的账户或已接受联系人", "Choose my account or an accepted contact")}</option>
                  {shareRecipients.map((recipient) => <option key={recipient.id} value={recipient.id}>{recipient.label} · {shortId(recipient.id)}</option>)}
                </select>
              </label>
              <label className="form-label">{tr("单项权限", "One capability")}
                <select value={shareCapability} onChange={(event) => { setShareCapability(event.target.value as RemoteSessionCapability); setShareConfirmed(false); }}>
                  {remoteSessionCapabilities.map((capability) => <option key={capability} value={capability}>{remoteSessionCapabilityLabel(capability)}</option>)}
                </select>
              </label>
              <div className="profile-grid">
                <label className="form-label">{tr("有效小时数（1–24）", "Valid hours (1–24)")}<input type="number" min={1} max={24} value={shareHours} onChange={(event) => { setShareHours(Number(event.target.value)); setShareConfirmed(false); }} /></label>
                <label className="form-label">{tr("最多使用次数（1–10）", "Maximum uses (1–10)")}<input type="number" min={1} max={10} value={shareMaxUses} onChange={(event) => { setShareMaxUses(Number(event.target.value)); setShareConfirmed(false); }} /></label>
              </div>
              <label className="check-row"><input type="checkbox" checked={shareConfirmed} disabled={busy} onChange={(event) => setShareConfirmed(event.target.checked)} /><span>{tr("我确认将所选设备的这项权限共享给所选账户；不会自动建立连接。", "I confirm sharing this one capability of the selected device with the selected account. No connection will start automatically.")}</span></label>
              <button className="primary full" disabled={busy || !shareConfirmed || !shareAccountId || !Number.isInteger(shareHours) || shareHours < 1 || shareHours > 24 || !Number.isInteger(shareMaxUses) || shareMaxUses < 1 || shareMaxUses > 10} onClick={createSharedGrant}>{tr("创建共享授权", "Create shared grant")}</button>
            </>}
          </section>
    </>}
    {mode === "grants" && <>
          <section className="card compact">
            <h2>{tr("此设备已签发的授权", "Grants issued for this device")}</h2>
            {issued.length ? (
              issued.map((grant) => (
                <div className="grant-row" key={grant.id}>
                  <KeyRound size={17} />
                  <div>
                    <strong>
                      {tr("接收方", "Recipient")}: {grant.subject_account_id === config.account_id ? tr("我的账户", "My account") : contacts.find(contact => contact.contact_account_id === grant.subject_account_id)?.note || tr("账户", "Account")}
                    </strong>
                    <small>{grant.subject_account_id}</small>
                    <small>{grant.capabilities.map(capability => isRemoteSessionCapability(capability) ? remoteSessionCapabilityLabel(capability) : capability).join(" · ")}</small>
                    <small>{grant.revoked_at ? tr("已撤销", "Revoked") : remoteActive(grant) ? tr("有效", "Active") : tr("非活动", "Inactive")} · {tr("到期", "Expires")} {formatDate(grant.expires_at)}</small>
                    {grant.requires_local_confirmation && (
                      <small>
                        {tr("连接请求会在目标设备上等待允许。", "Connection requests wait for approval on the target device.")}
                      </small>
                    )}
                  </div>
                  <button
                    className="danger-button"
                    disabled={busy || Boolean(grant.revoked_at)}
                    onClick={() =>
                      void action(async () => {
                        await invoke("control_plane_revoke_grant", {
                          grantId: grant.id,
                        });
                        onRemoteRevoked(grant.id);
                        setMessage(tr("远程授权已撤销", "Remote grant revoked"));
                      })
                    }
                  >
                    {tr("撤销", "Revoke")}
                  </button>
                </div>
              ))
            ) : (
              <Empty
                icon={<KeyRound />}
                text={tr("此设备尚未签发共享授权", "No shared grants for this device")}
              />
            )}
          </section>
    </>}
    {mode === "audit" && <>
          <section className="card compact">
            <h2>{tr("设备活动", "Device activity")}</h2>
            <p className="hint">{tr("查看此设备最近的操作记录。", "View recent activity for this device.")}</p>
            {remoteAudit.length ? (
              remoteAudit.map((event) => (
                <div className="list-row" key={event.id}>
                  <ShieldCheck size={16} />
                  <div>
                    <strong>{event.kind}</strong>
                    <small>
                      {event.occurred_at ? formatDate(event.occurred_at) : ""}
                    </small>
                  </div>
                </div>
              ))
            ) : (
              <Empty
                icon={<ShieldCheck />}
                text={tr("此设备暂无可读取的远端审计记录", "No remote audit records for this device")}
              />
            )}
          </section>
    </>}
    </>}
    {message && <p className="profile-audit" role="status">{localizeMessage(message)}</p>}
  </div>;
}
