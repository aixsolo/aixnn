import { idleOptions, remoteIdleMinutes, saveRemoteIdleMinutes } from "./remoteIdle";
import "./PersonalRelay.css";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { enable, disable, isEnabled } from "@tauri-apps/plugin-autostart";
import { HelpTip } from "../components/ui";
import { useI18n } from "../i18n";
import { CONNECTION_SETTINGS_CHANGED } from "./connectionMethods";
import { isMobilePlatform } from "./platform";
import { PersonalRelay } from "./PersonalRelay";
import { SystemDevices } from "./SystemDevices";

type ResidentSettings = { enabled: boolean; canEnable: boolean; disablePending: boolean };

/** 后台接收 SSH 连接开关：供「常规」独立挂载与设置页「连接与安全」标签页复用。 */
export function SshResidentSetting() {
  const { tr } = useI18n();
  const [settings, setSettings] = useState<ResidentSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<"unknown" | "disable" | null>(null);
  const request = useRef(0);
  const pendingWrite = useRef<Promise<ResidentSettings> | null>(null);
  const run = async (enabled?: boolean) => {
    if (enabled !== undefined && pendingWrite.current) return;
    const id = ++request.current;
    setBusy(true); setFailed(null);
    try {
      let result: ResidentSettings;
      if (enabled === undefined) {
        setSettings(null);
        if (pendingWrite.current) await pendingWrite.current.catch(() => {});
        if (id !== request.current) return;
        result = await invoke<ResidentSettings>("get_ssh_resident_settings");
      } else {
        pendingWrite.current = invoke<ResidentSettings>("set_ssh_resident_enabled", { enabled });
        try { result = await pendingWrite.current; } finally { pendingWrite.current = null; }
      }
      if (id === request.current) setSettings(result);
    } catch {
      // A failed disable may have changed only the running policy. Never
      // present that as a durable opt-out.
      if (id === request.current) { setFailed(enabled === false ? "disable" : "unknown"); setSettings(null); }
    } finally { if (id === request.current) setBusy(false); }
  };
  useEffect(() => {
    const refresh = () => { void run(); };
    refresh();
    window.addEventListener(CONNECTION_SETTINGS_CHANGED, refresh);
    return () => { ++request.current; window.removeEventListener(CONNECTION_SETTINGS_CHANGED, refresh); };
  }, []);
  const retryDisable = failed === "disable" || settings?.disablePending;
  const baseSshHelp = tr(
    "开启“接收连接”后，持有本机安全密钥的其他已登录账号可发起 SSH 连接，无需逐次确认，即使窗口已关闭。关闭此开关即可恢复对这些请求的确认。退出 Aixnn 即停止接收，不会更改系统 SSH 服务。",
    "With Receive connections on, other signed-in accounts with this device’s security key can connect over SSH without a prompt, even after you close the window. Turn this off to require approval for those requests again. Quitting Aixnn stops receiving. The system SSH service is not changed.",
  );
  const sshPrereqHelp = settings && !retryDisable && !settings.canEnable && !settings.enabled
    ? tr("请以设备所有者身份登录，并在“连接与安全”中开启“接收连接”和“安全密钥”。", "Sign in as the device owner. In Connections & security, turn on Receive connections and Security key.")
    : "";
  const sshTooltip = sshPrereqHelp ? `${baseSshHelp} ${sshPrereqHelp}` : baseSshHelp;
  return <>
    {/* 改用 div 容器 + htmlFor 关联开关，防止点击问号提示按钮误触切换，同时将长副标题收纳进 HelpTip。 */}
    <div className="general-setting">
      <div className="setting-label-with-tip">
        <label id="ssh-resident-label" htmlFor="ssh-resident-switch">{tr("后台接收 SSH 连接", "Receive SSH connections in the background")}</label>
        <HelpTip text={sshTooltip} />
      </div>
      {settings && !retryDisable ? <input id="ssh-resident-switch" type="checkbox" role="switch" aria-labelledby="ssh-resident-label" checked={settings.enabled} disabled={busy || (!settings.enabled && !settings.canEnable)} onChange={event => void run(event.target.checked)} /> : <small>{retryDisable ? tr("关闭未确认", "Disable not confirmed") : failed ? tr("状态未知", "Unknown") : tr("读取中…", "Reading…")}</small>}
    </div>
    {settings && !retryDisable && !settings.canEnable && !settings.enabled && !busy && <button type="button" className="text-button" onClick={() => void run()}>{tr("重新检查", "Check again")}</button>}
    {busy && <p className="hint" role="status">{tr("正在检查 SSH 设置…", "Checking SSH settings…")}</p>}
    {retryDisable && <p role="alert">{tr("未能确认关闭设置已保存，重启后后台 SSH 可能仍然开启。请重试保存。", "The disable setting could not be confirmed. Background SSH may still be on after restart. Retry to save the change.")} <button type="button" className="text-button" disabled={busy} onClick={() => void run(false)}>{tr("重试保存关闭设置", "Retry disabling SSH")}</button></p>}
    {failed === "unknown" && <p role="alert">{tr("无法确认后台 SSH 设置。", "Could not confirm the background SSH setting.")} <button type="button" className="text-button" onClick={() => void run()}>{tr("重新检查", "Check again")}</button></p>}
  </>;
}

/* 默认在独立挂载时保留驱动区与 SSH 项以兼容既有单测；设置中心主视图按职责拆分到
   「常规」（应用偏好、驱动与组件）和「连接与安全」（SSH/访问）。 */
export function GeneralSettings({
  accountId,
  deviceId,
  showDrivers = true,
  showSshResident = true,
  showHeading = true,
  extraRows,
}: {
  accountId?: string;
  deviceId?: string;
  showDrivers?: boolean;
  showSshResident?: boolean;
  showHeading?: boolean;
  extraRows?: ReactNode;
}) {
  const { tr } = useI18n();
  const mobile = isMobilePlatform();
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const request = useRef(0);
  const updateAutostart = async (enabled?: boolean) => {
    const id = ++request.current;
    setLoading(true); setError(false);
    try {
      if (enabled !== undefined) await (enabled ? enable() : disable());
      const value = await isEnabled();
      if (id === request.current) setAutostart(value);
    } catch {
      if (id === request.current) { setAutostart(null); setError(true); }
    } finally { if (id === request.current) setLoading(false); }
  };
  useEffect(() => {
    if (isTauri() && !mobile) void updateAutostart();
    return () => { ++request.current; };
  }, [mobile]);
  const [idleMinutes, setIdleMinutes] = useState(remoteIdleMinutes);
  const [idleSaveFailed, setIdleSaveFailed] = useState(false);
  return <><section className="general-settings" aria-labelledby={showHeading ? "general-heading" : undefined} aria-label={showHeading ? undefined : tr("应用偏好", "Preferences")}>
    {showHeading && <h2 id="general-heading">{tr("常规", "General")}</h2>}
    {!mobile && <>
      {/* 将“开机自动启动”说明文案移入 HelpTip，保持设置项单行紧凑展示。 */}
      <div className="general-setting">
        <div className="setting-label-with-tip">
          <label htmlFor="autostart-switch">{tr("开机自动启动", "Launch at sign-in")}</label>
          <HelpTip text={tr("登录系统时打开 Aixnn。此设置不会授予 SSH 访问权限。", "Open Aixnn when you sign in to this computer. This does not grant SSH access.")} />
        </div>
        {autostart !== null ? <input id="autostart-switch" type="checkbox" role="switch" checked={autostart} disabled={loading} onChange={event => void updateAutostart(event.target.checked)} /> : <small>{loading ? tr("读取中…", "Reading…") : tr("状态未知", "Unknown")}</small>}
      </div>
      {error && <p role="alert">{tr("无法确认自动启动设置。", "Could not confirm the launch at sign-in setting.")} <button type="button" className="text-button" onClick={() => void updateAutostart()}>{tr("重新检查自动启动", "Check launch setting again")}</button></p>}
    </>}
    {isTauri() && showSshResident && <SshResidentSetting key={JSON.stringify([accountId, deviceId])} />}
    <div className="general-setting">
      <div className="setting-label-with-tip">
        <label htmlFor="remote-idle-minutes">{tr("远程桌面空闲自动断开", "Disconnect idle remote desktops")}</label>
        <HelpTip text={tr("控制或观看远程桌面时，连续没有键鼠或触摸操作达到设定时长后自动断开。", "Control and view sessions disconnect after this long without keyboard, pointer or touch activity.")} />
      </div>
      <select id="remote-idle-minutes" value={idleMinutes} onChange={event => {
        const minutes = Number(event.target.value);
        const saved = saveRemoteIdleMinutes(minutes);
        setIdleSaveFailed(!saved);
        if (saved) setIdleMinutes(minutes);
      }}>
        {idleOptions.map(minutes => <option key={minutes} value={minutes}>{tr(`${minutes} 分钟`, `${minutes} min`)}</option>)}
      </select>
    </div>
    {idleSaveFailed && <p role="alert">{tr("无法保存自动断开时间。", "Could not save the idle timeout.")}</p>}
    {extraRows}
    {isTauri() && !mobile && showDrivers && <SystemDevices />}
  </section>
    {accountId && isTauri() && <PersonalRelay key={accountId} tr={tr}
      request={(action, id, input) => invoke("personal_relay", { action, id, input })}
      createOrca={mobile ? undefined : async (localPort, certificate, nodeId) => {
        const link = await invoke<{ url: string }>("orca_relay_link", { localPort, certificate, nodeId });
        return link.url;
      }}
      listOrcaLinks={async () => {
        const res = await invoke<{ items: Array<{
          id: string; relay_node_id?: string | null; relay_name: string; endpoint: string;
          personal: boolean; label?: string | null; created_at: string;
          expires_at?: string | null; revoked_at?: string | null; active: boolean; bridge_running?: boolean;
        }> }>("orca_relay_links");
        return res.items ?? [];
      }}
      revokeOrcaLink={async id => {
        await invoke("orca_relay_revoke", { id });
      }} />}
  </>;
}
