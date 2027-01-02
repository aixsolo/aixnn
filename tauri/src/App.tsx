import { ensureDeviceUntilReady } from "./features/ensureDevice";
import { getCurrent as getCurrentDeviceLinks, onOpenUrl } from "@tauri-apps/plugin-deep-link";
import { parseConnectionTarget, parseDeviceTarget, type ConnectionTarget } from "./features/deviceLinks";
import { CONNECTION_SETTINGS_CHANGED } from "./features/connectionMethods";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { ArrowDownToLine, Maximize2, Minimize2, Moon, Sun, UserRound, X } from "lucide-react";
import { SpiderLogo } from "./components/SpiderLogo";
import { useI18n } from "./i18n";
import { LanguageMenu } from "./components/LanguageMenu";
import type { Account, AccountProfile, ControlPlaneConfig, Audit, Grant, LanPeer, Modal, Page, RemoteCtunWorkspace, Snapshot } from "./types";
import { emptyRemoteCtunWorkspace } from "./types";
import { navItems } from "./types";
import { useAppUpdater } from "./features/appUpdater";
import { hasExternalFileDrag } from "./features/droppedFiles";
import { isMobilePlatform } from "./features/platform";
import { useDeviceStartup } from "./features/deviceStartup";
import { Home } from "./features/Home";
import type { DeviceTool } from "./features/DeviceConnection";
import { Devices } from "./features/Devices";
import { AiZonePage } from "./features/AiZonePage";
import { aiNetworkStore } from "./features/aiNetwork";
import { rememberDevicePlatforms } from "./features/devicePlatforms";
import { hasTauriInternals, useDeviceRemarks } from "./features/deviceRemarks";
import { controlPlaneHost } from "./features/sshEndpoint";
import { UserAccountModal, PasswordSetupModal } from "./features/AccountModals";
import { ReceivingSettings } from "./features/ReceivingSettings";
import { IncomingVoice } from "./features/RemoteVoice";
import { IncomingMirror } from "./features/RemoteMirror";
import { PrimaryDeviceSettings } from "./features/PrimaryDeviceSettings";
import { ConnectionConsent } from "./features/ConnectionConsent";
import { AccountModal, AuditModal, ControlPlaneModal, GrantModal, NodeDirectoryModal, ProfileModal, QuickNetworkConfigModal, SettingsPage, UpdateModal } from "./features/Settings";

const SessionTools = lazy(() => import("./features/DeviceConnection").then(module => ({ default: module.DeviceConnection })));
const DebugModal = lazy(() => import("./features/Tools").then(module => ({ default: module.DebugModal })));

// 按控制平面基址与账号 ID 隔离本地 AI 网络节点与隧道缓存（保留既有作用域键格式）。
function aiNetworkAccountScope(config: ControlPlaneConfig | null) {
  if (!config?.authenticated || !config.account_id) return undefined;
  try {
    const url = new URL(config.base_url);
    return JSON.stringify([url.href.replace(/\/+$/, ""), config.account_id]);
  } catch {
    return undefined;
  }
}

export function App() {
  const { tr, localizeMessage, localizeError, effectiveTheme, setThemePreference } = useI18n();
  const mobile = isMobilePlatform();
  const startup = useDeviceStartup();
  const updater = useAppUpdater(true);
  const [page, setPage] = useState<Page | "tools">("home");
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [accountScope, setAccountScope] = useState<string>();
  const [accountProfile, setAccountProfile] = useState<AccountProfile | null>(null);
  const [accountLoading, setAccountLoading] = useState(false);
  const [passwordPromptDismissed, setPasswordPromptDismissed] = useState(false);
  const [grants, setGrants] = useState<Grant[]>([]);
  const [ownerAccountId, setOwnerAccountId] = useState<string | null>(null);
  const [serverHost, setServerHost] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | { zh: string; en: string }>("");
  const [maximized, setMaximized] = useState(false);
  const showNotice = (zh: string, en: string) => setNotice({ zh, en });
  const noticeText = typeof notice === "string" ? localizeMessage(notice) : tr(notice.zh, notice.en);
  // 全局 Toast 提示在 5 秒后自动消失，避免瞬时网络错误常驻屏幕遮挡界面；同时保留手动关闭按钮。
  // 使用裸 setTimeout/clearTimeout 以兼容 Node/react-test-renderer 无 window 定时器的测试环境。
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(""), 5000);
    return () => clearTimeout(timer);
  }, [notice]);
  const [modal, setModal] = useState<Modal>(null);
  const [connectingDevices, setConnectingDevices] = useState<Record<string, DeviceTool | "connect">>({});
  const [toolRequest, setToolRequest] = useState(0);
  const [toolDevice, setToolDevice] = useState<{ id: string; name: string; tool?: DeviceTool; credential?: string; autoConnect?: boolean; formFactor?: string | null } | null>(null);
  const endMobileSession = (reason: "exit" | "disconnected" | "timeout" | "idle") => {
    const name = toolDevice?.name || toolDevice?.id;
    setToolDevice(null);
    setPage("devices");
    if (reason === "disconnected") showNotice(`与「${name}」的远控连接已被断开。`, `The remote session with ${name} was disconnected.`);
    if (reason === "timeout") showNotice("远控连接超时，已断开。", "Remote session disconnected after a timeout.");
    if (reason === "idle") showNotice("长时间未操作，远控连接已断开。", "Remote session disconnected due to inactivity.");
  };
  const knownFormFactorsRef = useRef<Record<string, string>>({});
  const knownOwnedDevicesRef = useRef<Set<string>>(new Set());
  const { formatLabel: formatRemarkLabel } = useDeviceRemarks();
  const [activeRemoteWindowDevices, setActiveRemoteWindowDevices] = useState<string[]>([]);
  const [activeRemoteWindowTools, setActiveRemoteWindowTools] = useState<Record<string, string[]>>({});
  const [mainWorkspaceTools, setMainWorkspaceTools] = useState<Record<string, DeviceTool>>({});
  useEffect(() => {
    if (updater.version && (updater.policy.mode === "force" || updater.policy.mode === "auto" && !updater.dismissed && updater.status === "available")) setModal("updates");
  }, [updater.version, updater.policy.mode, updater.dismissed, updater.status]);
  const [controlPlaneRefreshKey, setControlPlaneRefreshKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [copyBusy, setCopyBusy] = useState(false);
  // 按目标设备 ID 维护多设备并行远程工作区，允许同时连接和控制多台设备而不相互覆盖。
  const [remoteCtunWorkspaces, setRemoteCtunWorkspaces] = useState<Record<string, RemoteCtunWorkspace>>({});
  const [lanPeers, setLanPeers] = useState<LanPeer[]>([]);
  const [discovering, setDiscovering] = useState(false);
  const accountRead = useRef(0);
  const snapshotRead = useRef(0);
  const ensuredLocalDeviceRef = useRef<string | null>(null);
  // 区分瞬时网关/网络抖动，避免在代理重启或短时断流期间误清 UI 登录态或弹出持久错误提示。
  const isTransientControlPlaneError = (error: unknown): boolean => {
    const text = String(error ?? "");
    return text.includes("Unable to reach")
      || /\b(?:502|503|504)\b/.test(text) && (text.includes("Control plane request failed") || text.includes("HTTP"));
  };
  const sameAccountProfile = (a: AccountProfile | null, b: AccountProfile | null): boolean =>
    a === b || Boolean(
      a && b
      && a.account_id === b.account_id
      && a.email === b.email
      && a.password_configured === b.password_configured
      && a.has_primary_device === b.has_primary_device
      && a.expires_at === b.expires_at
      && Boolean(a.offline) === Boolean(b.offline),
    );
  const loadAccount = async (notify = false, background = false) => {
    if (!startup.accountReady) return;
    const read = ++accountRead.current;
    if (!background) setAccountLoading(true);
    const config = await invoke<ControlPlaneConfig>("control_plane_config").catch(() => null);
    try {
      if (read !== accountRead.current) return;
      setServerHost(controlPlaneHost(config?.base_url));
      const scope = aiNetworkAccountScope(config);
      setAccountScope(current => current === scope ? current : undefined);
      if (!config?.authenticated) { setAccountProfile(null); return; }
      const profile = await invoke<AccountProfile>("control_plane_account_profile");
      if (read === accountRead.current) {
        setAccountScope(!profile.offline && profile.account_id === config.account_id ? scope : undefined);
        // 仅在账号字段实际变化时替换引用，避免窗口每次聚焦都触发冗余副作用与状态抖动。
        setAccountProfile(current => sameAccountProfile(current, profile) ? current : profile);
      }
    } catch (error) {
      if (read !== accountRead.current) return;
      setAccountScope(undefined);
      if (String(error) === "Control plane request failed (401)") {
        // The native profile reader has already cleared the revoked token.
        const cleanup = await invoke<{remote_cleanup_pending: boolean}>("control_plane_logout").catch(() => null);
        if (read === accountRead.current) signedOut(cleanup?.remote_cleanup_pending ?? true);
        return;
      }
      if ((isTransientControlPlaneError(error) || /\b(?:408|429|500)\b/.test(String(error))) && config?.email && config.account_id && config.expires_at) {
        const offlineProfile: AccountProfile = { email:config.email,account_id:config.account_id,expires_at:config.expires_at,password_configured:true,offline:true };
        setAccountProfile(current => sameAccountProfile(current, offlineProfile) ? current : offlineProfile);
      } else { setAccountProfile(null); }
      if (notify) showNotice("登录已完成，但账号信息暂时无法加载，请稍后重试。", "Signed in, but account information could not be loaded. Try again shortly.");
    } finally { if (read === accountRead.current) setAccountLoading(false); }
  };
  useEffect(() => {
    void loadAccount();
  }, [startup.accountReady]);
  // 防止文件拖放到非上传区域时触发 WebView 默认导航（打开 file:// 覆盖当前界面）。
  useEffect(() => {
    if (typeof window === "undefined") return;
    const preventExternalDropNav = (event: DragEvent) => {
      if (event.defaultPrevented || !hasExternalFileDrag(event.dataTransfer)) return;
      event.preventDefault();
    };
    window.addEventListener("dragover", preventExternalDropNav);
    window.addEventListener("drop", preventExternalDropNav);
    return () => {
      window.removeEventListener("dragover", preventExternalDropNav);
      window.removeEventListener("drop", preventExternalDropNav);
    };
  }, []);
  useEffect(() => {
    const refreshAccount = () => { void loadAccount(); };
    window.addEventListener("online", refreshAccount);
    window.addEventListener("focus", refreshAccount);
    return () => { window.removeEventListener("online", refreshAccount); window.removeEventListener("focus", refreshAccount); };
  }, [startup.accountReady]);
  useEffect(() => {
    if (!startup.accountReady || !accountProfile?.account_id) return;
    // Retry a saved session after a transport failure. Always wait for the
    // previous profile request to finish and never re-open Keychain here.
    let cancelled = false;
    let delay = accountProfile.offline ? 3000 : 30000;
    const poll = async () => {
      await loadAccount(false, true);
      if (cancelled) return;
      delay = Math.min(30000, delay * 2);
      timer = window.setTimeout(poll, delay);
    };
    let timer = window.setTimeout(poll, delay);
    return () => { cancelled = true; window.clearTimeout(timer); };
  }, [startup.accountReady, accountProfile?.account_id, accountProfile?.offline]);
  const signInLabel = startup.phase === "checking" || startup.phase === "unlocking"
    ? tr("正在恢复登录", "Restoring sign-in")
    : startup.phase === "locked" ? tr("解锁钥匙串", "Unlock Keychain") : tr("登录", "Sign in");
  const openUserAccount = () => {
    if (startup.ready) {
      setModal(accountProfile ? "user-account" : "control-plane");
      return;
    }
    void startup.unlock().then(async started => {
      if (!started) {
        showNotice("未启用此设备。可随时重试，原有设置已保留。", "Device access is off. Your settings are saved and you can retry at any time.");
        return;
      }
      const config = await invoke<ControlPlaneConfig>("control_plane_config").catch(() => null);
      if (config && !config.authenticated) setModal("control-plane");
      else if (config?.authenticated && accountProfile) setModal("user-account");
    });
  };
  const onControlPlaneConfigured = (config: ControlPlaneConfig) => {
    setServerHost(controlPlaneHost(config.base_url));
    const scope = aiNetworkAccountScope(config);
    setAccountScope(current => current === scope ? current : undefined);
    void loadAccount();
  };
  const onAuthenticated = () => {
    ensuredLocalDeviceRef.current = null;
    setAccountScope(undefined);
    setAccountProfile(null);
    setModal(null); setControlPlaneRefreshKey(key=>key+1);
    setPasswordPromptDismissed(false);
    void loadAccount(true);
  };
  useEffect(() => {
    if (!accountScope || !accountProfile?.account_id || accountProfile.offline || !snapshot?.device_id) return;
    const key = JSON.stringify([accountScope, snapshot.device_id]);
    if (ensuredLocalDeviceRef.current === key) return;
    const deviceId = snapshot.device_id;
    const accountId = accountProfile.account_id;
    return ensureDeviceUntilReady(
      () => invoke("control_plane_ensure_local_device", { deviceId, accountId }),
      () => {
        ensuredLocalDeviceRef.current = key;
        setControlPlaneRefreshKey(value => value + 1);
        void refresh();
        // Claiming the first desktop can enable primary-device policy.
        void loadAccount();
      },
      isTransientControlPlaneError,
      error => setNotice(localizeError(error)),
    );
  }, [accountScope, accountProfile?.account_id, accountProfile?.offline, snapshot?.device_id]);
  useEffect(() => {
    aiNetworkStore.setScope(accountScope ?? "local");
  }, [accountScope]);
  const signedOut = (remoteCleanupPending: boolean) => {
    ++accountRead.current;
    ++snapshotRead.current;
    ensuredLocalDeviceRef.current = null;
    aiNetworkStore.stopAllTunnels();
    setServerHost(null);
    setAccountScope(undefined);
    setAccountLoading(false); setToolDevice(null); setConnectingDevices({});
    knownFormFactorsRef.current = {};
    knownOwnedDevicesRef.current.clear();
    setSnapshot(current => current && { ...current, receive_enabled: false });
    setAccountProfile(null);setControlPlaneRefreshKey(key=>key+1);setRemoteCtunWorkspaces({});setMainWorkspaceTools({});setModal(null);
    remoteCleanupPending ? showNotice("已退出账号，远程会话撤回待重试。", "Signed out; remote session cleanup will be retried.") : showNotice("已退出账号。", "Signed out.");
  };
  const openDeviceTools = (id: string, name: string, tool?: DeviceTool, credential?: string, autoConnect = false, formFactor?: string | null) => {
    const resolved = parseDeviceTarget(id);
    if (!resolved) { showNotice("请输入有效设备 ID 或设备连接链接", "Enter a valid device ID or device link"); return; }
    if (resolved !== id) name = resolved;
    id = resolved;
    if (connectingDevices[id]) { showNotice("该设备正在建立连接，请稍候", "A connection to this device is already in progress"); return; }
    // Fall back to known inventory form_factor when opened from Home/Recent/DeepLink without explicit metadata.
    const resolvedFormFactor = formFactor ?? knownFormFactorsRef.current[id] ?? null;
    const resolvedName = formatRemarkLabel(id, name);
    setToolDevice({ id, name: resolvedName, tool, credential: autoConnect ? credential : undefined, autoConnect: Boolean(autoConnect && tool), formFactor: resolvedFormFactor });
    setToolRequest(value => value + 1);
  };

  const openFromHome: typeof openDeviceTools = (...args) => {
    if (startup.ready) return openDeviceTools(...args);
    void startup.unlock().then(started => {
      if (started) openDeviceTools(...args);
      else showNotice("连接已取消。可随时重新启用此设备。", "Connection cancelled. You can enable this device later.");
    });
  };
  const openConnectionTarget = useRef<(target: ConnectionTarget) => void>(() => {});
  openConnectionTarget.current = target => {
    openDeviceTools(target.device_id, target.device_id);
  };
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    const open = (urls: string[] | null) => {
      if (disposed || !urls) return;
      const target = urls.map(parseConnectionTarget).find(Boolean);
      if (target) openConnectionTarget.current(target);
    };
    const listener = onOpenUrl(open).catch(() => () => {});
    void getCurrentDeviceLinks().then(open).catch(() => {});
    return () => { disposed = true; void listener.then(unlisten => unlisten()).catch(() => {}); };
  }, []);
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    const deviceList = listen("aixnn-open-device-list", () => {
      if (disposed) return;
      setModal(null);
      setPage("devices");
    }).catch(() => () => {});
    // 监听来自独立远程会话窗口的伴生工具请求（如从远程控制打开独立文件管理窗口）。
    const unlisten = listen<{ device_id: string; device_name?: string; tool: DeviceTool }>("aixnn-open-remote-tool", ({ payload }) => {
      if (disposed || !payload?.device_id || !payload?.tool) return;
      openDeviceTools(payload.device_id, payload.device_name || payload.device_id, payload.tool);
    }).catch(() => () => {});
    return () => {
      disposed = true;
      void deviceList.then(stop => stop());
      void unlisten.then(stop => stop());
    };
  }, []);
  useEffect(() => {
    if (!hasTauriInternals() || mobile) return;
    let disposed = false;
    // 同步多标签远程控制窗口及独立工具窗口中的活跃设备与工具明细，供设备列表按功能渲染独立徽标。
    const applySessions = (sessions: Array<{ device_id: string; tool: string }>) => {
      const grouped: Record<string, string[]> = {};
      for (const item of sessions) {
        if (!item?.device_id || !item?.tool) continue;
        grouped[item.device_id] ??= [];
        if (!grouped[item.device_id].includes(item.tool)) grouped[item.device_id].push(item.tool);
      }
      setActiveRemoteWindowTools(grouped);
    };
    void invoke<string[]>("list_active_remote_device_ids").then(ids => {
      if (!disposed && Array.isArray(ids)) setActiveRemoteWindowDevices(ids);
    }).catch(() => {});
    void invoke<Array<{ device_id: string; tool: string }>>("list_active_remote_sessions").then(items => {
      if (!disposed && Array.isArray(items)) applySessions(items);
    }).catch(() => {});
    const unlistenIds = listen<string[]>("aixnn-active-remote-windows-changed", ({ payload }) => {
      if (!disposed && Array.isArray(payload)) setActiveRemoteWindowDevices(payload);
    }).catch(() => () => {});
    const unlistenSessions = listen<Array<{ device_id: string; tool: string }>>("aixnn-active-remote-sessions-changed", ({ payload }) => {
      if (!disposed && Array.isArray(payload)) applySessions(payload);
    }).catch(() => () => {});
    return () => {
      disposed = true;
      void unlistenIds.then(stop => stop()).catch(() => {});
      void unlistenSessions.then(stop => stop()).catch(() => {});
    };
  }, [mobile]);

  const refresh = async () => {
    if (!startup.ready) return;
    const read = ++snapshotRead.current;
    try {
      const [nextSnapshot, nextAudit, nextAccounts, nextGrants, nextOwnerAccountId] = await Promise.all([
        invoke<Snapshot>("local_snapshot"), invoke<Audit[]>("recent_audit"),
        invoke<Account[]>("local_accounts"), invoke<Grant[]>("local_access_grants"),
        invoke<string | null>("local_device_owner"),
      ]);
      if (read !== snapshotRead.current) return;
      setSnapshot(nextSnapshot); setAudit(nextAudit); setAccounts(nextAccounts); setGrants(nextGrants); setOwnerAccountId(nextOwnerAccountId);
    } catch (error) { if (read === snapshotRead.current) setNotice(localizeError(error)); }
  };
  useEffect(() => { void refresh(); }, [startup.ready]);
  useEffect(() => {
    if (!isTauri() || mobile) return;
    const current = getCurrentWindow();
    void current.isMaximized().then(setMaximized).catch(() => {});
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void current.onResized(() => { void current.isMaximized().then(value => { if (!disposed) setMaximized(value); }).catch(() => {}); }).then(stop => { if (disposed) stop(); else unlisten = stop; }).catch(() => {});
    return () => { disposed = true; unlisten?.(); };
  }, [mobile]);
  useEffect(() => {
    const changed = () => { void refresh(); };
    window.addEventListener(CONNECTION_SETTINGS_CHANGED, changed);
    return () => window.removeEventListener(CONNECTION_SETTINGS_CHANGED, changed);
  }, [startup.ready]);
  const run = async (work: () => Promise<void>, propagateError = false) => { setBusy(true); try { await work(); await refresh(); } catch (error) { if (propagateError) throw error; setNotice(localizeError(error)); } finally { setBusy(false); } };
  const toggleReceive = () => run(async () => { await invoke("set_receive_enabled", { enabled: !snapshot?.receive_enabled }); snapshot?.receive_enabled ? showNotice("已暂停接收", "Receiving paused") : showNotice("已允许接收连接", "Incoming connections allowed"); });
  const discoverLan = async () => {
    setDiscovering(true);
    try {
      const peers = await invoke<LanPeer[]>("discover_lan_devices", { durationMs: 3000 });
      rememberDevicePlatforms(peers.map(peer => [peer.device_id, peer.platform]));
      setLanPeers(peers);
    } finally { setDiscovering(false); }
  };
  const copyId = async () => {
    if (!snapshot || busy || copyBusy) return;
    setCopyBusy(true);
    try {
      await navigator.clipboard.writeText(snapshot.device_id);
      showNotice("ID 已复制", "Device ID copied");
    } catch {
      showNotice("无法访问剪贴板", "Clipboard access is unavailable");
    } finally {
      setCopyBusy(false);
    }
  };
  // 旋转本机设备 ID 并清理依赖旧 ID 的瞬态工作区与控制面缓存。
  const resetDeviceId = async () => {
    if (!snapshot || busy) return;
    await run(async () => {
      ensuredLocalDeviceRef.current = null;
      const next = await invoke<Snapshot>("reset_local_device_id");
      setSnapshot(next);
      setRemoteCtunWorkspaces({});
      setConnectingDevices({});
      setMainWorkspaceTools({});
      setControlPlaneRefreshKey(key => key + 1);
      window.dispatchEvent(new Event(CONNECTION_SETTINGS_CHANGED));
      showNotice("设备代码已重置为新 12 位 ID", "Device code reset to a new 12-digit ID");
    }, true);
  };
  const activeGrants = grants.filter(g => !g.revoked);
  // 统一合并独立远程窗口会话与主窗口并行工作区的已连接设备及按工具粒度的状态映射，确保头像状态环与工具徽标完全一致。
  const connectedDeviceTools: Record<string, string[]> = {};
  for (const [id, tools] of Object.entries(activeRemoteWindowTools)) connectedDeviceTools[id] = [...tools];
  for (const [id, ws] of Object.entries(remoteCtunWorkspaces)) {
    if (!ws.direct_ctun) continue;
    connectedDeviceTools[id] ??= [];
    const tool = mainWorkspaceTools[id] ?? "desktop";
    if (!connectedDeviceTools[id].includes(tool)) connectedDeviceTools[id].push(tool);
  }
  const connectedDeviceIds = [...new Set([
    ...activeRemoteWindowDevices,
    ...Object.keys(connectedDeviceTools),
  ])];
  const windowAction = async (action: "minimize" | "maximize" | "close") => {
    try {
      if (!isTauri()) throw new Error("desktop only");
      const current = getCurrentWindow();
      if (action === "minimize") await current.minimize();
      else if (action === "close") await current.close();
      else { await current.toggleMaximize(); setMaximized(await current.isMaximized()); }
    } catch { showNotice("窗口控制仅在桌面应用中可用", "Window controls are available in the desktop app"); }
  };

  return <div className={mobile ? "window-shell mobile-shell" : "window-shell"}>
    <header className="titlebar" data-tauri-drag-region>
      {/* 标题栏展示放大后的毛绒卡通蜘蛛品牌图标 */}
      <div className="brand" data-tauri-drag-region><SpiderLogo size={22} /><strong data-tauri-drag-region>{tr("aixnn", "aixnn")}</strong></div>
      <div className="window-controls">
        <button className={`titlebar-preference-trigger titlebar-account${accountProfile ? " is-signed-in" : ""}`} type="button" disabled={accountLoading || startup.phase === "checking" || startup.phase === "unlocking"} onClick={openUserAccount} aria-label={accountProfile ? tr("账号信息", "Account information") : signInLabel} title={accountProfile?.email ?? signInLabel}><UserRound size={15}/><small>{accountLoading ? tr("加载中", "Loading") : accountProfile ? accountProfile.email.split("@")[0] : signInLabel}</small></button>
        <LanguageMenu />
        <button className="titlebar-preference-trigger titlebar-theme-toggle" type="button" aria-label={effectiveTheme === "dark" ? tr("切换到浅色", "Switch to light theme") : tr("切换到深色", "Switch to dark theme")} title={effectiveTheme === "dark" ? tr("切换到浅色", "Switch to light theme") : tr("切换到深色", "Switch to dark theme")} aria-pressed={effectiveTheme === "dark"} onClick={() => setThemePreference(effectiveTheme === "dark" ? "light" : "dark")}>{effectiveTheme === "dark" ? <Moon size={16} /> : <Sun size={16} />}</button>
        {!mobile && <>
          <button type="button" aria-label={tr("最小化", "Minimize")} title={tr("最小化", "Minimize")} onClick={() => void windowAction("minimize")}>−</button>
          <button type="button" aria-label={maximized ? tr("还原窗口", "Restore window") : tr("最大化", "Maximize")} title={maximized ? tr("还原窗口", "Restore window") : tr("最大化", "Maximize")} onClick={() => void windowAction("maximize")}>{maximized ? <Minimize2 size={14} /> : <Maximize2 size={14} />}</button>
          <button type="button" aria-label={tr("关闭", "Close")} title={tr("隐藏到通知栏，应用继续运行", "Hide to tray; app keeps running")} onClick={() => void windowAction("close")}>×</button>
        </>}
      </div>
    </header>
    {/* 桌面端采用左侧边栏 + 纯白内容区的双栏工作区，同时保留 bottom-nav 类名供窄屏回退与测试选择器复用。 */}
    <div className="workspace-body">
      <nav className="bottom-nav" aria-label={tr("主导航", "Primary navigation")}>{navItems.map(({ id, label, icon: Icon }) => <button key={id} className={page === id || page === "tools" && id === "devices" ? "active" : ""} onClick={() => {
        if (startup.ready || id === "home") setPage(id);
        else void startup.unlock().then(started => {
          if (started) setPage(id);
          else showNotice("未启用此设备。原有设置已保留。", "Device access is off. Your settings are saved.");
        });
      }}><Icon size={18} /><span>{label}</span></button>)}</nav>
      <main className="content">
        {startup.ready && accountProfile && !accountProfile.password_configured && !passwordPromptDismissed && <section className="scope-banner" role="status"><div><strong>{tr("你已登录，设置密码方便下次登录", "You are signed in. Set a password for next time.")}</strong><div className="modal-actions"><button className="auth-link" onClick={() => setModal("password-setup")}>{tr("设置密码", "Set password")}</button><button className="auth-link" onClick={() => setPasswordPromptDismissed(true)}>{tr("稍后设置", "Set it later")}</button></div></div></section>}
        {(updater.status === "available" && !updater.dismissed || updater.status === "ready") && modal !== "updates" && <section className="update-notice" role="status">
          <div><strong>{updater.status === "ready" ? (updater.installMode === "android_apk" ? tr("安装包已就绪，请在系统提示中安装", "Installer is ready. Confirm in the system prompt") : tr("更新已安装，请重启", "Update installed. Restart to finish")) : tr(`新版本 ${updater.version} 可用`, `Version ${updater.version} is available`)}</strong></div>
          <button className="primary" onClick={() => setModal("updates")}><ArrowDownToLine size={15} aria-hidden="true" />{updater.status === "ready" ? tr("查看更新", "View update") : tr("查看并安装", "View & install")}</button>
          {updater.status === "available" && <button className="outline" onClick={updater.dismiss}>{tr("稍后", "Later")}</button>}
        </section>}
        {/* 透传账号离线缓存与加载中状态，避免已登录但控制面暂不可达或启动加载时首页误显示登录按钮。 */}
        {page === "home" && <Home startup={startup.phase} snapshot={snapshot} onCopy={copyId} onResetDeviceId={resetDeviceId} onToggle={toggleReceive} busy={busy} copyBusy={copyBusy} lanPeers={lanPeers} onDiscover={discoverLan} discovering={discovering} accountId={accountProfile?.offline ? undefined : accountProfile?.account_id} accountOffline={Boolean(accountProfile?.offline)} accountLoading={accountLoading} onRefreshAccount={() => void loadAccount()} onSignIn={openUserAccount} onOpenDevice={openFromHome} />}
        {startup.ready && <>
        <div hidden={page !== "devices" && page !== "tools"}><Devices onDeviceDeleted={(id, local) => {
          if (local) {
            void invoke<{remote_cleanup_pending: boolean}>("control_plane_logout")
              .then(result => signedOut(result.remote_cleanup_pending), () => signedOut(true));
            return;
          }
          if (toolDevice?.id === id) setToolDevice(null);
          knownOwnedDevicesRef.current.delete(id);
          setRemoteCtunWorkspaces(({ [id]: _, ...rest }) => rest);
          setMainWorkspaceTools(({ [id]: _, ...rest }) => rest);
          setConnectingDevices(({ [id]: _, ...rest }) => rest);
          setControlPlaneRefreshKey(key => key + 1);
          showNotice("设备已删除", "Device deleted");
        }} visible={page === "devices"} detailVisible={page === "tools"} selectedDeviceId={page === "tools" ? toolDevice?.id : undefined} connectingDeviceIds={Object.keys(connectingDevices)} connectingDeviceTools={connectingDevices} connectedDeviceIds={connectedDeviceIds} connectedDeviceTools={connectedDeviceTools} detail={toolDevice ? <Suspense fallback={<p role="status">{tr("正在加载设备功能…", "Loading device tools…")}</p>}><SessionTools onMobileSessionEnd={endMobileSession} onOpenRemote={isTauri() && !mobile ? (session, tool) => invoke("open_remote_session_window", { ctunId: session.id, deviceId: toolDevice.id, deviceName: toolDevice.name, tool }) : undefined} onFocusRemote={isTauri() && !mobile ? (deviceId, tool) => invoke<boolean>("focus_remote_session_window", { deviceId, tool }) : undefined} requestKey={toolRequest} initialTool={toolDevice.tool} initialCredential={toolDevice.credential} autoConnect={toolDevice.autoConnect} activeWorkspace={page === "tools"} suspended={modal !== null} onWorkspace={() => setPage("tools")} onOpenAiNetwork={() => { setPage("ai"); }} onConnectionEstablished={() => setControlPlaneRefreshKey(key => key + 1)} onActiveToolChange={tool => { if (tool) setMainWorkspaceTools(current => current[toolDevice.id] === tool ? current : { ...current, [toolDevice.id]: tool }); }} onConnectingChange={(connecting, tool) => setConnectingDevices(current => connecting ? { ...current, [toolDevice.id]: tool ?? toolDevice.tool ?? "connect" } : (({ [toolDevice.id]: _, ...rest }) => rest)(current))} key={toolDevice.id} targetDeviceId={toolDevice.id} targetDeviceName={toolDevice.name} targetFormFactor={toolDevice.formFactor} targetOwned={knownOwnedDevicesRef.current.has(toolDevice.id) ? true : undefined} refreshKey={controlPlaneRefreshKey} onSignIn={() => setModal("control-plane")} onManageDevices={() => setPage("devices")} activeGrantCount={activeGrants.length} debugGrants={activeGrants.filter(grant => grant.capabilities.includes("usb_debug_execute"))} deviceId={snapshot?.device_id ?? ""} onDebug={() => setModal("debug")} remoteCtunWorkspace={remoteCtunWorkspaces[toolDevice.id] ?? emptyRemoteCtunWorkspace()} onRemoteCtunWorkspaceChange={next => { setRemoteCtunWorkspaces(current => { const nextMap = { ...current }; if (!next.direct_ctun && !next.session && !next.source_device_id) delete nextMap[toolDevice.id]; else nextMap[toolDevice.id] = next; return nextMap; }); if (!next.direct_ctun) setMainWorkspaceTools(current => { if (!(toolDevice.id in current)) return current; const { [toolDevice.id]: _, ...rest } = current; return rest; }); }} /></Suspense> : undefined} onLocalChanged={refresh} onSignIn={() => setModal("control-plane")} onOpenTools={(id, name, formFactor) => openDeviceTools(id, name, undefined, undefined, false, formFactor)} onKnownFormFactors={map => { knownFormFactorsRef.current = { ...knownFormFactorsRef.current, ...map }; }} onKnownOwnedDevices={ids => { knownOwnedDevicesRef.current = new Set(ids); }} refreshKey={controlPlaneRefreshKey} snapshot={snapshot} accounts={accounts} grants={grants} ownerAccountId={ownerAccountId} onGrant={() => setModal("grant")} onLifecycleCleanup={(remoteCleanupPending) => { setRemoteCtunWorkspaces({}); setConnectingDevices({}); setMainWorkspaceTools({}); remoteCleanupPending ? showNotice("本机访问已关闭；远程撤回待重试", "Local access closed; remote withdrawal pending retry") : showNotice("本机与远程会话已关闭", "Local and remote sessions closed"); }} onRemoteRevoked={(grantId) => { setRemoteCtunWorkspaces(current => { if (!grantId) return {}; const next = { ...current }; for (const [id, ws] of Object.entries(next)) { if (ws.source_grant_id === grantId) delete next[id]; } return next; }); }} onRevoke={(grant) => run(async () => { await invoke("revoke_access_grant", { issuerAccountId: grant.issuer, grantId: grant.id }); setGrants(all => all.map(item => item.id === grant.id ? { ...item, revoked: true } : item)); showNotice("授权已撤销", "Grant revoked"); })} busy={busy} /></div>
        <div hidden={page !== "ai"}><AiZonePage visible={page === "ai"} accountScope={accountScope} serverHost={serverHost} localDeviceId={snapshot?.device_id ?? ""} onOpenDevice={openDeviceTools} onNotice={showNotice} /></div>

        {page === "settings" && (
          <SettingsPage
            accountProfile={accountProfile}
            snapshot={snapshot}
            onAudit={() => setModal("audit")}
            onControlPlane={openUserAccount}
            onUpdates={() => setModal("updates")}
            onResetDeviceId={resetDeviceId}
            accounts={accounts}
            grants={grants}
            ownerAccountId={ownerAccountId}
            onGrant={() => setModal("grant")}
            onLifecycleCleanup={(remoteCleanupPending) => {
              setRemoteCtunWorkspaces({});
              setConnectingDevices({});
              setMainWorkspaceTools({});
              remoteCleanupPending
                ? showNotice("本机访问已关闭；远程撤回待重试", "Local access closed; remote withdrawal pending retry")
                : showNotice("本机与远程会话已关闭", "Local and remote sessions closed");
            }}
            onRevoke={(grant) => run(async () => {
              await invoke("revoke_access_grant", { issuerAccountId: grant.issuer, grantId: grant.id });
              setGrants(all => all.map(item => item.id === grant.id ? { ...item, revoked: true } : item));
              showNotice("授权已撤销", "Grant revoked");
            })}
            onLocalChanged={refresh}
            busy={busy}
          />
        )}
        </>}
      </main>
    </div>
    {startup.ready && <>
    <IncomingMirror />
    <IncomingVoice />
    {isTauri() && accountProfile?.account_id && !accountProfile.offline && snapshot?.device_id && (
      <PrimaryDeviceSettings prompt key={JSON.stringify([accountProfile.account_id, snapshot.device_id])}
        deviceId={snapshot.device_id} accountHasPassword={accountProfile.password_configured} />
    )}
    <ConnectionConsent deviceId={snapshot?.device_id ?? ""} receiving={snapshot?.device_status === "Active" && snapshot.receive_enabled} accountId={accountProfile?.account_id} />
    </>}
    {noticeText && <div className="toast" role="status"><span>{noticeText}</span><button onClick={() => setNotice("")} aria-label={tr("关闭提示", "Dismiss notice")}><X size={15} /></button></div>}
    {modal === "account" && <AccountModal close={() => { setModal(null); }} create={(name, role) => run(async () => { const account = await invoke<Account>("create_local_account", { displayName: name, role }); setAccounts(all => [...all, account]); setModal(null); showNotice("本地账户已创建", "Local account created"); })} busy={busy} />}
    {modal === "grant" && <GrantModal accounts={accounts} ownerAccountId={ownerAccountId} claimed={snapshot?.device_status === "Active"} close={() => setModal(null)} create={(request) => run(async () => { const grant = await invoke<Grant>("issue_access_grant", { request }); setGrants(all => [...all, grant]); setModal(null); showNotice("已创建范围明确的访问授权", "Scoped access grant created"); })} busy={busy} />}
    {modal === "profiles" && <ProfileModal snapshot={snapshot} accounts={accounts} grants={activeGrants} close={() => setModal(null)} />}
    {modal === "audit" && <AuditModal audit={audit} close={() => setModal(null)} />}
    {modal === "control-plane" && <ControlPlaneModal close={() => setModal(null)} deviceId={snapshot?.device_id ?? ""} onAuthenticated={onAuthenticated} onConfigured={onControlPlaneConfigured} onLogout={signedOut} />}
    {modal === "user-account" && accountProfile && <UserAccountModal profile={accountProfile} close={() => setModal(null)} onSecurity={() => setModal("account-security")} onPasswordSetup={() => setModal("password-setup")} onMfa={() => setModal("account-mfa")} onLogout={() => void run(async()=>{const result=await invoke<{remote_cleanup_pending:boolean}>("control_plane_logout");signedOut(result.remote_cleanup_pending);})} />}
    {modal === "account-security" && <ControlPlaneModal mode="security" close={() => { void loadAccount(); setModal("user-account"); }} deviceId={snapshot?.device_id ?? ""} onConfigured={onControlPlaneConfigured} onLogout={signedOut} />}
    {modal === "account-mfa" && <ControlPlaneModal mode="mfa" close={() => setModal("user-account")} deviceId={snapshot?.device_id ?? ""} onConfigured={onControlPlaneConfigured} onLogout={signedOut} />}
    {modal === "password-setup" && <PasswordSetupModal close={() => setModal("user-account")} onSaved={() => { setModal("user-account"); void loadAccount(); showNotice("密码已设置，下次可以使用密码登录。", "Password saved. You can sign in with your password next time."); }} />}
    {modal === "endpoint" && <ReceivingSettings deviceId={snapshot?.device_id ?? ""} close={() => setModal(null)} receiving={snapshot?.receive_enabled ?? false} onToggle={toggleReceive} />}
    {modal === "quick-network-config" && <QuickNetworkConfigModal close={() => setModal(null)} />}
    {modal === "node-directory" && <NodeDirectoryModal close={() => setModal(null)} />}
    {(modal === "updates" || updater.policy.mode === "force" && updater.version) && <UpdateModal close={() => setModal(null)} />}
    {modal === "debug" && <Suspense fallback={<p role="status">{tr("正在加载调试工具…", "Loading debug tools…")}</p>}><DebugModal deviceId={snapshot?.device_id ?? ""} grants={activeGrants.filter(grant => grant.capabilities.includes("usb_debug_execute"))} close={() => setModal(null)} /></Suspense>}
  </div>;
}
