import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ChevronRight, Clock, Copy, Eye, EyeOff, Hash, KeyRound, Laptop, Link2, LoaderCircle, LockKeyhole, LogIn, Pencil, PlugZap, Radar, RefreshCw, ScanSearch, ScreenShare } from "lucide-react";
import type { RemoteTemporaryAccess, Snapshot, TemporaryAccessCreated } from "../types";
import { DeviceOsIcon, deviceOsLabel, FtpIcon, RemoteControlIcon, SshIcon } from "../components/DeviceIcons";
import { ModalShell } from "../components/ui";
import { DeviceAccessSettings } from "./DeviceAccessSettings";
import { rememberDevicePlatforms, useDevicePlatforms } from "./devicePlatforms";
import { DeviceRemarkModal, useDeviceRemarks } from "./deviceRemarks";
import type { DeviceTool } from "./DeviceConnection";
import { tr, useI18n, localizeError } from "../i18n";
import { CONNECTION_SETTINGS_CHANGED, defaultConnectionMethods, watchConnectionSettings } from "./connectionMethods";
import { parseConnectionTarget } from "./deviceLinks";
import type { DeviceStartup } from "./deviceStartup";
import "./Home.css";

type HomeProps = {
  snapshot: Snapshot | null;
  startup?: DeviceStartup;
  target?: string;
  setTarget?: (value: string) => void;
  onCopy: () => void;
  onResetDeviceId?: () => Promise<void>;
  onToggle: () => void;
  busy: boolean;
  copyBusy: boolean;
  lanPeers: { device_id: string; display_name: string; platform: string }[];
  onDiscover: () => Promise<void>;
  discovering: boolean;
  accountId?: string;
  accountOffline?: boolean;
  accountLoading?: boolean;
  onRefreshAccount?: () => void;
  onSignIn?: () => void;
  onOpenDevice: (id: string, name: string, tool?: DeviceTool, credential?: string, autoConnect?: boolean) => void;
};
type RecentDevice = { id: string; display_name: string };

export function Home({ snapshot, startup = "ready", target, setTarget, onCopy, onResetDeviceId, onToggle, busy, copyBusy, lanPeers, onDiscover, discovering, accountId, accountOffline = false, accountLoading = false, onRefreshAccount, onSignIn, onOpenDevice }: HomeProps) {
  useI18n();
  const [dialog, setDialog] = useState<"access" | "reset-id" | null>(null);
  const [resetError, setResetError] = useState("");
  const [discoveryError, setDiscoveryError] = useState("");
  const [recent, setRecent] = useState<RecentDevice[]>([]);
  const { remarks, saveRemark, getRemark } = useDeviceRemarks();
  const { resolveOs } = useDevicePlatforms();
  const [remarkTarget, setRemarkTarget] = useState<{ id: string; name: string } | null>(null);
  const scanPending = useRef(false);
  // 批量同步局域网发现设备的系统平台到全局缓存，减少重复写入。
  useEffect(() => {
    rememberDevicePlatforms(lanPeers.map(peer => [peer.device_id, peer.platform]));
  }, [lanPeers]);
  const locked = startup !== "ready";
  const starting = startup === "checking" || startup === "unlocking";
  const active = snapshot?.device_status === "Active";
  const enabled = active && snapshot.receive_enabled;
  const needsLogin = snapshot?.device_status === "Unclaimed" && !accountId && !accountLoading && !accountOffline;
  const pendingLabel = needsLogin ? tr("请登录", "Sign in")
    : snapshot?.device_status === "Unclaimed" ? tr("待激活", "Pending") : tr("不可用", "Unavailable");
  const peers = lanPeers.filter(peer => peer.device_id !== snapshot?.device_id);
  const passwordEnabled = (snapshot?.connection_methods ?? defaultConnectionMethods).password;
  const deviceId = snapshot?.device_id ?? "";
  const scan = async () => {
    if (scanPending.current || discovering) return;
    scanPending.current = true;
    setDiscoveryError("");
    try { await onDiscover(); }
    catch (error) { setDiscoveryError(localizeError(error)); }
    finally { scanPending.current = false; }
  };
  useEffect(() => { void scan(); }, []);
  useEffect(() => {
    let disposed = false;
    if (locked) return;
    void invoke<RecentDevice[]>("recently_connected_devices").then(devices => { if (!disposed) setRecent(devices.filter(device => device.id !== snapshot?.device_id)); }).catch(() => { if (!disposed) setRecent([]); });
    return () => { disposed = true; };
  }, [snapshot?.device_id, locked]);
  const credentialScope = JSON.stringify([accountId, deviceId, passwordEnabled]);
  return <div className="home-layout home-main">
    <div className="home-primary">
      <section className="card device-card">
        <div className="card-head">
          {/* 卡片标题点缀本机图标徽章，强化左右功能卡片的一眼区分度。 */}
          <h2 className="home-card-title"><span className="home-section-icon is-blue" aria-hidden="true"><Laptop size={15} /></span>{tr("这台电脑", "This computer")}</h2>
          {/* 将接收状态与总开关合并到卡片右上角，避免卡片下方重复出现“允许连接这台电脑”整行说明。 */}
          <div className="home-receive-control">
            <span className={`home-receive-status ${snapshot ? enabled ? "success-text" : "warning-text" : ""}`}>
              <i className={snapshot ? enabled ? "dot success" : "dot warning" : "dot"} aria-hidden="true" />
              {locked && !starting ? tr("接收未开启", "Receiving off") : !snapshot ? tr("读取中…", "Loading…") : !active ? pendingLabel : enabled ? tr("接收已开启", "Receiving enabled") : tr("已暂停", "Paused")}
            </span>
            <button
              type="button"
              className="switch"
              disabled={busy || starting || (!locked && !active && !needsLogin)}
              onClick={locked || needsLogin ? onSignIn : onToggle}
              aria-label={tr("允许连接这台电脑", "Allow connections to this computer")}
              aria-pressed={enabled}
              title={locked ? tr("启用此设备", "Enable this device") : !snapshot ? tr("正在读取设备状态", "Loading device status") : !active ? pendingLabel : enabled ? tr("连接请求按此设备的连接设置处理", "Connection requests follow this device’s access settings") : tr("已暂停，别人暂时连不上", "Paused. Others cannot connect right now")}
            >
              <i />
            </button>
          </div>
        </div>
        {locked ? <div className="home-keychain" role="status">
          <p className="hint">{starting
            ? startup === "checking" ? tr("正在恢复本机状态…", "Restoring device…") : tr("请在 macOS 中确认钥匙串访问。", "Confirm Keychain access in macOS.")
            : startup === "unavailable"
              ? tr("暂时无法读取本机设置。请重试，原有设备代码和设置已保留。", "Device settings are unavailable. Retry to use your existing device code and settings.")
              : accountOffline ? tr("已保留登录状态，正在自动重连。", "Your sign-in is saved. Reconnecting automatically.")
              : accountId ? tr("已恢复登录。启用此设备后即可使用远程连接。", "Signed in. Enable this device to use remote connections.")
              : tr("通过钥匙串恢复登录和远程连接，原有设置会保留。", "Unlock Keychain to restore sign-in and remote access. Your settings are saved.")}</p>
          <button type="button" className="primary" disabled={starting} onClick={onSignIn}>
            {starting ? <LoaderCircle size={15} className="spin" aria-hidden="true" /> : <LockKeyhole size={15} aria-hidden="true" />}
            {tr("启用此设备", "Enable this device")}
          </button>
        </div> : <>
        <p className="overline home-overline-with-icon"><Hash size={12} aria-hidden="true" />{tr("设备代码", "Device code")}</p>
        <div className="device-id"><span>{deviceId || "··· ··· ··· ···"}</span>
          <button type="button" disabled={!snapshot || busy || copyBusy} onClick={onCopy} aria-label={copyBusy ? tr("复制中", "Copying device code") : tr("复制设备代码", "Copy device code")}>
            {copyBusy ? <LoaderCircle size={17} className="spin" aria-hidden="true" /> : <Copy size={17} aria-hidden="true" />}
          </button>
          {onResetDeviceId && (
            <button
              type="button"
              disabled={!snapshot || busy}
              onClick={() => { setResetError(""); setDialog("reset-id"); }}
              aria-label={tr("重置设备代码", "Reset device code")}
              title={tr("重置设备代码", "Reset device code")}
            >
              {busy ? <LoaderCircle size={17} className="spin" aria-hidden="true" /> : <RefreshCw size={17} aria-hidden="true" />}
            </button>
          )}
        </div>
        <p className="hint home-device-hint">
          {needsLogin ? tr("登录后即可激活此设备并接收连接。", "Sign in to activate this device and receive connections.")
            : snapshot && !active ? tr("设备激活后才能接收连接。", "This device must be active to receive connections.")
            : snapshot && !enabled
            ? tr("已暂停，别人暂时连不上。", "Paused. Others cannot connect right now.")
            : tr("将设备代码发给需要连接这台电脑的人。", "Share this device code with the person requesting access.")}
        </p>
        <HomePassword
          key={credentialScope}
          {...{ accountId, accountOffline, accountLoading, onRefreshAccount, deviceId, passwordEnabled, onSignIn }}
          canOpenAccess={Boolean(snapshot)}
          onOpenAccess={() => setDialog("access")}
        />
        </>}
      </section>

      <section className="card connect-card">
        <div className="card-head"><h2 className="home-card-title"><span className="home-section-icon is-cyan" aria-hidden="true"><PlugZap size={15} /></span>{tr("连接设备", "Connect to a device")}</h2></div>
        <ConnectForm key={credentialScope} {...{ target, setTarget, busy, onOpenDevice }} />
        <p className="hint">{tr("可用的连接方式由对方设备的设置决定。", "Available connection methods depend on the other device’s settings.")}</p>
      </section>
    </div>

    <section className="card home-secondary">
      <div className="home-device-group">
        <div className="nearby-toolbar"><h3 className="home-group-title"><span className="home-group-icon is-blue" aria-hidden="true"><Clock size={14} /></span>{tr("最近连接", "Recent connections")}{recent.length > 0 && <span className="count-badge">{recent.length}</span>}</h3></div>
        {recent.length ? <div className="nearby-device-list">{recent.map(device => {
          const original = device.display_name || device.id;
          const remark = getRemark(device.id);
          const label = remark || original;
          const os = resolveOs(device.id, { displayName: original });
          return <div className="nearby-device-row" key={device.id}>
            <button type="button" className="nearby-device" onClick={() => onOpenDevice(device.id, label)}><span className="nearby-device-icon" data-os={os} title={deviceOsLabel(os)}><DeviceOsIcon os={os} size={20} /></span><span className="nearby-device-copy"><strong>{label}</strong><small>{remark && original !== device.id ? `${original} · ` : ""}{device.id}</small></span><ChevronRight size={16} aria-hidden="true" /></button>
            <button type="button" className="icon-button nearby-remark-button" aria-label={tr(`备注 ${label}`, `Edit remark for ${label}`)} title={tr("编辑备注", "Edit remark")} onClick={() => setRemarkTarget({ id: device.id, name: original })}><Pencil size={14} aria-hidden="true" /></button>
          </div>;
        })}</div> : <p className="nearby-status">{tr("连接过的电脑会出现在这里。", "Computers you connect to show up here.")}</p>}
      </div>
      <div className="home-device-group">
        <div className="nearby-toolbar"><h3 className="home-group-title"><span className="home-group-icon is-teal" aria-hidden="true"><Radar size={14} /></span>{tr("附近的电脑", "Nearby computers")}{peers.length > 0 && <span className="count-badge">{peers.length}</span>}</h3><button type="button" className="text-button" disabled={discovering || scanPending.current} onClick={() => void scan()}><ScanSearch size={15} aria-hidden="true" />{discovering ? tr("查找中…", "Looking…") : tr("重新查找", "Look again")}</button></div>
        <div role="status" className="nearby-status">{discovering ? tr("正在查找附近的电脑…", "Looking for nearby computers…") : discoveryError ? "" : peers.length ? tr(`找到 ${peers.length} 台`, `${peers.length} found`) : tr("没找到。请确认对方已打开软件，并且连着同一个网络。", "None found. Check that the other app is open and on the same network.")}</div>
        {discoveryError && <p role="alert" className="connection-error">{discoveryError}</p>}
        <div className="nearby-device-list" aria-busy={discovering}>{peers.map(peer => {
          const original = peer.display_name.trim() || peer.device_id;
          const remark = getRemark(peer.device_id);
          const name = remark || original;
          const os = resolveOs(peer.device_id, { platform: peer.platform, displayName: original });
          const platform = ({ macos: "macOS", windows: "Windows", linux: "Linux", android: "Android", ios: "iOS" } as Record<string, string>)[peer.platform] || peer.platform;
          return <div className="nearby-device-row" key={peer.device_id}>
            <button type="button" className="nearby-device" onClick={() => onOpenDevice(peer.device_id, name)}>
              <span className="nearby-device-icon" data-os={os} title={deviceOsLabel(os)}><DeviceOsIcon os={os} size={20} /></span><span className="nearby-device-copy"><strong title={name}>{name}</strong><small>{remark && original !== peer.device_id ? `${original} · ` : ""}{name !== peer.device_id && <>{peer.device_id} · </>}{platform}</small></span><ChevronRight size={16} aria-hidden="true" />
            </button>
            <button type="button" className="icon-button nearby-remark-button" aria-label={tr(`备注 ${name}`, `Edit remark for ${name}`)} title={tr("编辑备注", "Edit remark")} onClick={() => setRemarkTarget({ id: peer.device_id, name: original })}><Pencil size={14} aria-hidden="true" /></button>
          </div>;
        })}</div>
      </div>
    </section>

    {dialog === "access" && <ModalShell title={tr("更多连接方式", "More connection methods")} icon={<KeyRound />} close={() => setDialog(null)} className="home-options-dialog" wide>
      <DeviceAccessSettings key={credentialScope} deviceId={deviceId} onResetDeviceId={onResetDeviceId} />
    </ModalShell>}
    {dialog === "reset-id" && onResetDeviceId && (
      <ModalShell
        title={tr("重置设备代码", "Reset device code")}
        icon={<RefreshCw />}
        close={() => { if (!busy) setDialog(null); }}
        closeDisabled={busy}
      >
        {/* 重置设备代码属于高影响身份变更，通过应用内确认弹窗替代原生 confirm 并清晰提示副作用。 */}
        <div className="stack">
          <p className="hint">
            {tr(
              "将生成全新的 12 位设备代码与安装凭据，并关闭当前所有远程连接；旧设备代码、旧的 MagicDNS 域名及此前保存的安全密钥都将失效。",
              "This generates a new 12-digit device code and installation credential, and closes all active remote connections. The previous code, MagicDNS hostname, and saved security keys will stop working."
            )}
          </p>
          {resetError && <p role="alert" className="connection-error">{resetError}</p>}
          <div className="modal-actions">
            <button type="button" className="outline" disabled={busy} onClick={() => setDialog(null)}>
              {tr("取消", "Cancel")}
            </button>
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => {
                setResetError("");
                void onResetDeviceId()
                  .then(() => setDialog(null))
                  .catch(error => setResetError(localizeError(error)));
              }}
            >
              <RefreshCw size={15} className={busy ? "spin" : undefined} aria-hidden="true" />
              {busy ? tr("重置中…", "Resetting…") : tr("确认重置", "Reset code")}
            </button>
          </div>
        </div>
      </ModalShell>
    )}
    {remarkTarget && <DeviceRemarkModal deviceId={remarkTarget.id} deviceName={remarkTarget.name} currentRemark={remarks[remarkTarget.id] ?? ""} onSave={async next => { await saveRemark(remarkTarget.id, next); }} onClose={() => setRemarkTarget(null)} />}
  </div>;
}

function ConnectForm({ target: suppliedTarget, setTarget: updateTarget, busy, onOpenDevice }: Pick<HomeProps, "target" | "setTarget" | "busy" | "onOpenDevice">) {
  const [draft, setDraft] = useState("");
  const [connectPassword, setConnectPassword] = useState("");
  const [invalid, setInvalid] = useState(false);
  const target = suppliedTarget ?? draft;
  const setTarget = updateTarget ?? setDraft;
  const resolved = parseConnectionTarget(target);
  const canConnect = Boolean(target.trim()) && !busy;
  const openRemote = (tool: DeviceTool) => {
    if (!canConnect) return;
    if (!resolved) { setInvalid(true); return; }
    setTarget("");
    setConnectPassword("");
    setInvalid(false);
    onOpenDevice(resolved.device_id, resolved.device_id, tool, connectPassword, true);
  };
  return <form className="home-connect-form" onSubmit={event => { event.preventDefault(); openRemote("desktop"); }}>
    <label><span className="home-label-title"><Link2 size={12} aria-hidden="true" />{tr("设备代码或连接链接", "Device code or connection link")}</span>
      <input value={target} onChange={event => { setTarget(event.target.value); setInvalid(false); }} placeholder={tr("输入代码或粘贴链接", "Enter a code or paste a link")} autoComplete="off" spellCheck={false} />
    </label>
    {invalid && <p role="alert">{tr("请输入有效的设备代码或连接链接。", "Enter a valid device code or connection link.")}</p>}
    <label><span className="home-label-title"><LockKeyhole size={12} aria-hidden="true" />{tr("验证码（短期临时密码 / 长效安全码，选填）", "Verification code (optional)")}</span><input type="password" value={connectPassword} onChange={event => setConnectPassword(event.target.value)} placeholder={tr("留空可在下一步选择授权方式", "Leave blank to choose an authorization method in the next step")} autoComplete="off" spellCheck={false} /></label>
    <div className="home-connect-buttons">
      <button type="submit" className="primary" data-tool="desktop" disabled={!canConnect}><RemoteControlIcon size={18} />{tr("远程控制", "Remote control")}</button>
      <button type="button" className="outline" data-tool="files" disabled={!canConnect} onClick={() => openRemote("files")}><FtpIcon size={18} />{tr("传文件", "Send files")}</button>
      <button type="button" className="outline" data-tool="terminal" disabled={!canConnect} onClick={() => openRemote("terminal")}><SshIcon size={18} />{tr("终端 SSH", "SSH")}</button>
      <button type="button" className="outline" data-tool="mirror" disabled={!canConnect} onClick={() => openRemote("mirror")}><ScreenShare size={18} aria-hidden="true" />{tr("无线投屏", "Wireless cast")}</button>
    </div>
  </form>;
}

function isLivePassword(item: RemoteTemporaryAccess, deviceId: string) {
  return item.device_id === deviceId && item.kind === "password" && !item.revoked_at && item.uses < item.max_uses && Date.parse(item.expires_at) > Date.now();
}

function HomePassword({
  accountId,
  accountOffline = false,
  accountLoading = false,
  onRefreshAccount,
  deviceId,
  passwordEnabled,
  onSignIn,
  canOpenAccess,
  onOpenAccess,
}: Pick<HomeProps, "accountId" | "accountOffline" | "accountLoading" | "onRefreshAccount" | "onSignIn"> & {
  deviceId: string;
  passwordEnabled: boolean;
  canOpenAccess: boolean;
  onOpenAccess: () => void;
}) {
  const [issued, setIssued] = useState<TemporaryAccessCreated | null>(null);
  const password = issued?.credential ?? "";
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [passwordError, setPasswordError] = useState("");
  const [hasIssuedPassword, setHasIssuedPassword] = useState(false);
  const active = useRef(false);
  const listVersion = useRef(0);
  const creating = useRef(false);
  useEffect(() => {
    if (!accountId || !deviceId || !passwordEnabled) return;
    active.current = true;
    const stop = watchConnectionSettings(async current => {
      const version = ++listVersion.current;
      try {
        const entries = await invoke<RemoteTemporaryAccess[]>("control_plane_list_temporary_access", { deviceId });
        if (!current() || version !== listVersion.current) return;
        const valid = entries.filter(item => isLivePassword(item, deviceId));
        setHasIssuedPassword(valid.length > 0);
        setIssued(current => valid.some(item => item.id === current?.access.id) ? current : null);
      } catch { /* A failed refresh is not evidence of revocation. */ }
    });
    return () => { active.current = false; ++listVersion.current; stop(); };
  }, [accountId, deviceId, passwordEnabled]);
  useEffect(() => {
    if (!issued) return;
    const timer = window.setTimeout(() => {
      setIssued(current => current === issued ? null : current);
      window.dispatchEvent(new Event(CONNECTION_SETTINGS_CHANGED));
    }, Math.max(0, Date.parse(issued.access.expires_at) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [issued]);
  const generatePassword = async () => {
    if (!active.current || creating.current) return;
    creating.current = true;
    setPasswordBusy(true); setPasswordError("");
    try {
      const result = await invoke<TemporaryAccessCreated>("control_plane_create_temporary_access", { deviceId, request: {
        kind: "password", credential: null, purpose: "Temporary device connection",
        capabilities: ["device.connect"], expires_at: new Date(Date.now() + 24 * 3600000).toISOString(), max_uses: 1,
      } });
      if (!active.current) return;
      ++listVersion.current;
      if (isLivePassword(result.access, deviceId)) {
        setIssued(result); setPasswordVisible(true); setHasIssuedPassword(true);
      }
      window.dispatchEvent(new Event(CONNECTION_SETTINGS_CHANGED));
    } catch (error) { if (active.current) setPasswordError(localizeError(error)); }
    finally { creating.current = false; if (active.current) setPasswordBusy(false); }
  };
  const copyPassword = async () => {
    if (!issued || Date.parse(issued.access.expires_at) <= Date.now()) return;
    try { await navigator.clipboard.writeText(password); if (active.current) setPasswordError(""); }
    catch (error) { if (active.current) setPasswordError(localizeError(error)); }
  };
  // 将“更多连接方式”与临时密码操作按钮放入同一水平动作栏，减少首页卡片底部层级和重复文案。
  const moreAccessButton = (
    <button type="button" className="outline home-access-button" disabled={!canOpenAccess} onClick={onOpenAccess}>
      <KeyRound size={15} aria-hidden="true" />
      {tr("更多连接方式", "More connection methods")}
    </button>
  );
  // 保持“Generate password / New password”为 button 的直接文本子节点，确保测试夹具按文本节点查找按钮时不失效。
  const regenerateButton = (
    <button type="button" className="outline" disabled={passwordBusy || !deviceId} onClick={() => void generatePassword()}>
      {passwordBusy ? <LoaderCircle size={15} className="spin" aria-hidden="true" /> : <RefreshCw size={15} aria-hidden="true" />}
      {password || hasIssuedPassword ? tr("换一个", "New password") : tr("生成临时密码", "Generate password")}
    </button>
  );
  return <div className="home-password">
    {accountId ? (
      !passwordEnabled ? <>
        <p className="home-password-note">{tr("临时密码已关闭。可以在更多连接方式里重新打开。", "Temporary passwords are off. Turn them back on in more connection methods.")}</p>
        <div className="home-device-actions">{moreAccessButton}</div>
      </>
        : password ? <>
          <p className="overline home-overline-with-icon"><KeyRound size={12} aria-hidden="true" />{tr("临时密码", "Temporary password")}</p>
          <div className="home-password-display">
            <code className="home-password-value">{passwordVisible ? password : "••••••••"}</code>
            <button type="button" className="icon-button" aria-pressed={passwordVisible} aria-label={passwordVisible ? tr("隐藏临时密码", "Hide temporary password") : tr("显示临时密码", "Show temporary password")} onClick={() => setPasswordVisible(value => !value)}>{passwordVisible ? <EyeOff size={16} /> : <Eye size={16} />}</button>
            <button type="button" className="icon-button" aria-label={tr("复制临时密码", "Copy temporary password")} onClick={() => void copyPassword()}><Copy size={16} /></button>
          </div>
          <p className="home-password-note">{tr("密码限用一次，最长有效 24 小时；这不是连接时长。", "The password is valid for one use and up to 24 hours. This is not the connection duration.")}</p>
          <div className="home-device-actions">
            {regenerateButton}
            {moreAccessButton}
          </div>
        </>
          : <>
            {hasIssuedPassword && <p className="home-password-note">{tr("已经生成过。密码只在生成时显示一次，需要就换一个新的。", "A password was already created. It is shown only once — generate a new one to share it again.")}</p>}
            <div className="home-device-actions">
              {regenerateButton}
              {moreAccessButton}
            </div>
          </>
    ) : accountOffline ? (
      /* 已登录但控制面暂不可达：提示状态并提供重试连接按钮，不显示登录按钮以免与已登录状态矛盾。 */
      <>
        <p className="home-password-note">{tr("已登录，暂时无法连接账号服务；恢复连接后即可生成临时密码。", "Signed in, but the account service is temporarily unreachable. Try again once connected.")}</p>
        <div className="home-device-actions">
          <button type="button" className="outline" disabled={accountLoading} onClick={() => onRefreshAccount?.()}>
            <RefreshCw size={15} className={accountLoading ? "spin" : undefined} aria-hidden="true" />
            {tr("重试连接", "Retry connection")}
          </button>
          {moreAccessButton}
        </div>
      </>
    ) : accountLoading ? (
      /* 启动阶段正在加载账号状态，仅展示等待文案与更多连接方式，避免短暂闪烁登录按钮。 */
      <>
        <p className="home-password-note">{tr("正在读取账号状态…", "Checking account status…")}</p>
        <div className="home-device-actions">{moreAccessButton}</div>
      </>
    ) : (
      <>
        <p className="home-password-note">{tr("登录后即可生成临时密码，发给对方。", "Sign in to generate a temporary password for the other person.")}</p>
        <div className="home-device-actions">
          {/* 未登录状态下的主引导“登录”按钮采用主色调并配登录图标，与次要“更多连接方式”形成主次对比。 */}
          <button type="button" className="primary" onClick={() => onSignIn?.()}>
            <LogIn size={15} aria-hidden="true" />
            {tr("登录", "Sign in")}
          </button>
          {moreAccessButton}
        </div>
      </>
    )}
    {passwordError && <p className="connection-error" role="alert">{passwordError}</p>}
  </div>;
}
