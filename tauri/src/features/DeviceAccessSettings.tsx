import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Copy, KeyRound, Monitor, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import type { ConnectionMethods, RemoteTemporaryAccess, Snapshot, TemporaryAccessCreated } from "../types";
import { HelpTip, ModalShell } from "../components/ui";
import { tr, useI18n, localizeError } from "../i18n";
import { CONNECTION_SETTINGS_CHANGED, connectionMethodOptions, defaultConnectionMethods, watchConnectionSettings } from "./connectionMethods";
import { MacRemotePermissions } from "./MacRemotePermissions";
import { isMobilePlatform } from "./platform";
import { AixControlComponent } from "./AixControlComponent";
import { SshTokenDrawer } from "./SshTokenDrawer";

type AndroidPrivacyStatus = {
  platform: string;
  screen_capture: "granted" | "denied" | "unsupported";
  accessibility_input: "granted" | "denied" | "unsupported";
};

function isAndroidDevice(): boolean {
  return isMobilePlatform() && typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent || "");
}

/** Shared by settings, the current device and the receiving dialog.
 *  默认不内嵌 aix-control（showAixControl=false），避免与「常规」标签页重复出现；
 *  通过 showHeader / showResetCode / extraRows 支持设置页将 SSH 开关与入站访问合并进同一卡片。 */
export function DeviceAccessSettings({
  deviceId,
  onResetDeviceId,
  showAixControl = false,
  showHeader = true,
  showResetCode = true,
  extraRows,
}: {
  deviceId: string;
  onResetDeviceId?: () => Promise<void>;
  showAixControl?: boolean;
  showHeader?: boolean;
  showResetCode?: boolean;
  extraRows?: ReactNode;
}) {
  useI18n();
  const generation = useRef(0);
  const mutating = useRef(false);
  const [localReady, setLocalReady] = useState(false);
  const [methods, setMethods] = useState<ConnectionMethods>(defaultConnectionMethods);
  const [receiving, setReceiving] = useState(false);
  const [entries, setEntries] = useState<RemoteTemporaryAccess[]>([]);
  const [credentialsReady, setCredentialsReady] = useState(false);
  const [code, setCode] = useState("");
  const [passwordId, setPasswordId] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [androidPrivacy, setAndroidPrivacy] = useState<AndroidPrivacyStatus | null>(null);
  const androidHost = isAndroidDevice();
  const iosHost = isMobilePlatform() && !androidHost;
  const current = entries.find(item => item.kind === "security_code" && !item.revoked_at && (item.until_revoked || (item.uses < item.max_uses && Date.parse(item.expires_at) > Date.now())));
  const securityCodeHint = !current ? tr("设置固定密钥，方便再次连接", "Set a reusable key for future connections")
    : current.until_revoked ? tr("更换或移除前一直有效", "Valid until changed or removed")
    : tr("旧密钥仍有期限；更换后将长期有效", "This key has finite limits. Change it to remove those limits.");
  const load = async (active = () => true) => {
    const request = ++generation.current;
    const [local, credentials] = await Promise.allSettled([
      invoke<Snapshot>("local_snapshot"),
      invoke<RemoteTemporaryAccess[]>("control_plane_list_temporary_access", { deviceId }),
    ]);
    if (!active() || request !== generation.current) return;
    if (local.status === "fulfilled" && local.value?.device_id === deviceId) {
      setLocalReady(true);
      setMethods(local.value.connection_methods ?? defaultConnectionMethods);
      setReceiving(local.value.receive_enabled);
    } else { setError(tr("只能设置当前设备的连接选项", "Connection options apply only to the current device")); return; }
    setCredentialsReady(credentials.status === "fulfilled");
    if (credentials.status === "fulfilled") { setEntries(credentials.value); setError(""); }
    else setError(tr("登录当前设备的所属账号后，可管理安全密钥和临时密码。", "Sign in to this device's owner account to manage its security key and temporary password."));
  };
  useEffect(() => {
    if (!deviceId) return;
    setLocalReady(false); setCredentialsReady(false); setEntries([]); setCode(""); setPassword(""); setPasswordId("");
    return watchConnectionSettings(async current => {
      if (!mutating.current) await load(current);
    });
  }, [deviceId]);
  useEffect(() => {
    if (!androidHost && !iosHost) return;
    let disposed = false;
    // 轮询 Android 屏幕共享与无障碍服务权限，系统授权返回后及时刷新状态
    const refreshPrivacy = async () => {
      try {
        const next = await invoke<AndroidPrivacyStatus>("desktop_privacy_status");
        if (!disposed) setAndroidPrivacy(next);
      } catch {
        // Ignore transient WebView pause errors
      }
    };
    void refreshPrivacy();
    const timer = window.setInterval(() => void refreshPrivacy(), 2000);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [androidHost, iosHost]);
  useEffect(() => {
    if (!passwordId) return;
    const entry = entries.find(item => item.id === passwordId);
    if (!methods.password || entry && (entry.uses >= entry.max_uses || entry.revoked_at || Date.parse(entry.expires_at) <= Date.now())) { setPassword(""); setPasswordId(""); }
  }, [entries, passwordId, methods.password]);
  const action = async (work: () => Promise<void>) => {
    if (mutating.current) return;
    mutating.current = true; generation.current += 1;
    setBusy(true); setMessage("");
    try { await work(); window.dispatchEvent(new Event(CONNECTION_SETTINGS_CHANGED)); await load(); }
    catch (reason) { setError(localizeError(reason)); }
    finally { mutating.current = false; setBusy(false); }
  };
  const toggleMethod = (kind: keyof ConnectionMethods, enabled: boolean) => action(async () => {
    const next = { ...methods, [kind]: enabled };
    await invoke("set_device_connection_methods", { methods: next });
    setMethods(next);
  });
  const create = (kind: "security_code" | "password") => action(async () => {
    const result = await invoke<TemporaryAccessCreated>("control_plane_create_temporary_access", { deviceId, request: {
      kind, credential: kind === "security_code" ? code : null, purpose: kind === "security_code" ? "Device security code" : "Temporary device connection",
      capabilities: ["device.connect"], until_revoked: kind === "security_code",
      expires_at: kind === "password" ? new Date(Date.now() + 24 * 3600000).toISOString() : null, max_uses: kind === "password" ? 1 : null,
    } });
    if (kind === "security_code") { setCode(""); setMessage(tr("安全密钥已保存", "Security key saved")); }
    else { setPassword(result.credential); setPasswordId(result.access.id); }
  });
  return <section className="card device-access-settings">
    {showHeader && (
      <div className="section-heading">
        <h2><KeyRound size={16} aria-hidden="true" />{tr("当前设备 · 连接选项", "This device · Connection options")}</h2>
        <small>{deviceId}</small>
      </div>
    )}
    <div className="policy-line">
      <div className="setting-label-with-tip">
        <strong>{tr("接收连接", "Receive connections")}</strong>
        <HelpTip text={receiving ? tr("按下方开启的方式接收请求", "Accept requests using the enabled methods below") : tr("已暂停所有新连接", "All new connections are paused")} />
      </div>
      <button className="switch" aria-label={tr("接收连接", "Receive connections")} aria-pressed={receiving} disabled={busy || !deviceId || !localReady} onClick={() => void action(async () => { await invoke("set_receive_enabled", { enabled: !receiving }); setReceiving(!receiving); })}><i /></button>
    </div>
    {connectionMethodOptions.map(option => {
      const optionTip = option.kind === "security_code"
        ? `${securityCodeHint} ${tr("如开启下方“后台接收 SSH 连接”，其他账号通过本机安全密钥验证后，SSH 请求无需逐次确认。", "If Receive SSH connections in the background is enabled below, other accounts using this device’s security key can connect over SSH without a prompt.")}`
        : option.kind === "password"
          ? tr("临时密码可在 24 小时内使用一次，重新生成会使旧密码失效。这不是连接可以保持的时长。", "A temporary password can be used once within 24 hours. Generating a new password invalidates the old one. This is the time to use the password, not a guaranteed connection duration.")
          : tr("无需密码，由本机接受邀请并选择权限", "Accept invitations and choose permissions on this device");
      return <div className="connection-option" key={option.kind}>
        <div className="policy-line">
          <div className="setting-label-with-tip">
            <strong>{tr(option.zh, option.en)}</strong>
            <HelpTip text={optionTip} />
          </div>
          <button className="switch" aria-label={tr(option.zh, option.en)} aria-pressed={methods[option.kind]} disabled={busy || !deviceId || !localReady} onClick={() => void toggleMethod(option.kind, !methods[option.kind])}><i /></button>
        </div>
        {/* 保存安全密钥与生成临时密码均为关键提交操作，提升为主色调按钮以便快速识别。 */}
        {option.kind === "security_code" && methods.security_code && <div className="access-setting"><form onSubmit={event => { event.preventDefault(); void create("security_code"); }}><input type="password" value={code} onChange={event => setCode(event.target.value)} autoComplete="new-password" minLength={8} maxLength={128} placeholder={tr("至少 8 位", "At least 8 characters")} aria-label={tr("本机安全密钥", "Device security key")} disabled={busy || !credentialsReady} /><button className="primary" disabled={busy || !credentialsReady || new TextEncoder().encode(code).length < 8 || new TextEncoder().encode(code).length > 128}>{current ? tr("修改", "Change") : tr("设置", "Set")}</button></form>{current && <button className="icon-button" aria-label={tr("移除安全密钥", "Remove security key")} disabled={busy} onClick={() => void action(() => invoke("control_plane_revoke_temporary_access", { deviceId, accessId: current.id }))}><Trash2 size={16} /></button>}</div>}
        {option.kind === "password" && methods.password && <div className="access-setting"><button className="primary" disabled={busy || !deviceId || !credentialsReady} onClick={() => void create("password")}><RefreshCw size={15} />{password ? tr("重新生成", "Regenerate") : tr("生成临时密码", "Generate temporary password")}</button>{password && <div className="temporary-password"><code>{password}</code><button className="icon-button" aria-label={tr("复制临时密码", "Copy temporary password")} onClick={() => void navigator.clipboard.writeText(password).then(() => setMessage(tr("临时密码已复制", "Temporary password copied"))).catch(reason => setError(localizeError(reason)))}><Copy size={17} /></button></div>}</div>}
      </div>;
    })}
    <MacRemotePermissions input />
    {iosHost && <div className="connection-option">
      <div className="policy-line">
        <strong>{tr("共享当前应用（仅观看）", "Share this app (view only)")}</strong>
        <button className="outline" type="button" disabled={busy}
          onClick={() => void action(async () => {
            await invoke("set_ios_app_sharing", { enabled: androidPrivacy?.screen_capture !== "granted" });
          })}>
          {androidPrivacy?.screen_capture === "granted" ? tr("停止共享", "Stop sharing") : tr("开始共享", "Start sharing")}
        </button>
      </div>
      <small>{tr("仅共享 Aixnn 的前台画面，切换到后台后停止。", "Only Aixnn is shared. Sharing stops in the background.")}</small>
    </div>}
    {androidHost && (
      <div className="connection-option" aria-label={tr("Android 远程控制权限", "Android remote control permissions")}>
        <div className="policy-line">
          <div className="setting-label-with-tip">
            <strong><Monitor size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />{tr("屏幕共享（MediaProjection）", "Screen sharing (MediaProjection)")}</strong>
            <HelpTip text={androidPrivacy?.screen_capture === "granted" ? tr("已开启，远程控制可实时查看本机画面", "Active. Remote control sessions can view this screen.") : tr("未开启，需在系统弹窗授权后才能被远程查看画面", "Inactive. Authorize screen capture so remote sessions can view this screen.")} />
          </div>
          {androidPrivacy?.screen_capture === "granted" ? (
            <button type="button" className="outline" style={{ whiteSpace: "nowrap", flexShrink: 0 }} disabled={busy} onClick={() => void action(async () => { await invoke("stop_android_screen_capture"); setMessage(tr("已停止屏幕共享", "Screen sharing stopped")); })}>{tr("停止共享", "Stop")}</button>
          ) : (
            <button type="button" className="primary" style={{ whiteSpace: "nowrap", flexShrink: 0 }} disabled={busy} onClick={() => void action(async () => { await invoke("request_android_screen_capture"); setMessage(tr("请在系统弹窗中允许录制屏幕", "Approve screen sharing in the system prompt")); })}>{tr("开启屏幕共享", "Enable")}</button>
          )}
        </div>
        <div className="policy-line">
          <div className="setting-label-with-tip">
            <strong><ShieldCheck size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />{tr("远程触控与输入（无障碍服务）", "Remote touch & input (Accessibility)")}</strong>
            <HelpTip text={androidPrivacy?.accessibility_input === "granted" ? tr("已开启，支持远程点击、滑动与文本输入", "Enabled. Remote taps, swipes, and text input are ready.") : tr("未开启，点击右侧前往系统“无障碍”开启 Aixnn Remote Control", "Disabled. Enable Aixnn Remote Control in system Accessibility settings.")} />
          </div>
          <button type="button" className={androidPrivacy?.accessibility_input === "granted" ? "outline" : "primary"} style={{ whiteSpace: "nowrap", flexShrink: 0 }} disabled={busy} onClick={() => void action(async () => { await invoke("open_android_accessibility_settings"); setMessage(tr("已在系统无障碍设置中打开", "Opened system Accessibility settings")); })}>
            {androidPrivacy?.accessibility_input === "granted" ? tr("设置", "Settings") : tr("前往开启", "Open")}
          </button>
        </div>
      </div>
    )}
    {extraRows}
    {showResetCode && (
      <div className="policy-line">
        <div className="setting-label-with-tip">
          <strong>{tr("重置设备代码", "Reset device code")}</strong>
          <HelpTip text={tr("生成新的 12 位设备代码，旧代码与连接授权将失效", "Generate a new 12-digit device code; the previous code and grants will stop working")} />
        </div>
        <button
          type="button"
          className="outline"
          disabled={busy || !deviceId || !localReady}
          onClick={() => setConfirmReset(true)}
        >
          <RefreshCw size={14} aria-hidden="true" />
          {tr("重置", "Reset")}
        </button>
      </div>
    )}
    <div className="policy-line">
      <div className="setting-label-with-tip">
        <strong>{tr("MagicDNS SSH Token", "MagicDNS SSH Token")}</strong>
        <HelpTip text={tr("签发或吊销带权限校验的 SSH 直连与 WebSSH 访问令牌。", "Issue or revoke scoped tokens for direct SSH and WebSSH.")} />
      </div>
      <button
        type="button"
        className="outline"
        disabled={!credentialsReady || !deviceId}
        onClick={() => setDrawerOpen(true)}
      >
        <KeyRound size={14} aria-hidden="true" />
        {tr("管理", "Manage")}
      </button>
    </div>
    <SshTokenDrawer open={drawerOpen} deviceId={deviceId} onClose={() => setDrawerOpen(false)} />
    {showAixControl && !isMobilePlatform() && <AixControlComponent compact />}
    {showResetCode && confirmReset && (
      <ModalShell
        title={tr("重置设备代码", "Reset device code")}
        icon={<RefreshCw />}
        close={() => { if (!busy) setConfirmReset(false); }}
        closeDisabled={busy}
      >
        <div className="stack">
          <p className="hint">
            {tr(
              "将生成全新的 12 位设备代码与安装凭据，并关闭当前所有远程连接；旧设备代码、旧的 MagicDNS 域名及此前保存的安全密钥都将失效。",
              "This generates a new 12-digit device code and installation credential, and closes all active remote connections. The previous code, MagicDNS hostname, and saved security keys will stop working."
            )}
          </p>
          <div className="modal-actions">
            <button type="button" className="outline" disabled={busy} onClick={() => setConfirmReset(false)}>
              {tr("取消", "Cancel")}
            </button>
            <button
              type="button"
              className="primary"
              disabled={busy}
              onClick={() => void action(async () => {
                if (onResetDeviceId) {
                  await onResetDeviceId();
                } else {
                  await invoke<Snapshot>("reset_local_device_id");
                }
                setConfirmReset(false);
                setMessage(tr("设备代码已重置为新 12 位 ID", "Device code reset to a new 12-digit ID"));
              })}
            >
              {busy ? tr("重置中…", "Resetting…") : tr("确认重置", "Reset code")}
            </button>
          </div>
        </div>
      </ModalShell>
    )}
    {error && <p role="alert">{error}</p>}{message && <p role="status">{message}</p>}
  </section>;
}
