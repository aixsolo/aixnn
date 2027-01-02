import { LocalLinuxVideoHealth } from "./LinuxVideoHealth";
import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Monitor, Mic, Usb, RefreshCw } from "lucide-react";
import { ModalShell } from "../components/ui";
import { tr, localizeError, useI18n } from "../i18n";
import { AixControlComponent } from "./AixControlComponent";
import "./SystemDevices.css";

type Capability = {
  available: boolean; backend: string; detail: string;
  installed?: boolean;
  status?: "ready" | "inactive" | "missing" | "installed" | "unsupported";
  install_action?: string | null;
  install_mode?: "installer" | "download_page" | null;
  setup_action?: string | null;
};
export type SystemDeviceInventory = {
  platform: string;
  virtual_display: Capability; virtual_microphone: Capability; remote_usb: Capability;
  endpoints: { id: string; name: string; kind: string; owned: boolean }[];
  notice?: string | null;
};

export function SystemDevices({
  compact = false,
  displayOnly = false,
  showAixControl = true,
  headingId,
}: {
  compact?: boolean;
  displayOnly?: boolean;
  showAixControl?: boolean;
  headingId?: string;
} = {}) {
  useI18n();
  const [inventory, setInventory] = useState<SystemDeviceInventory | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingAction, setPendingAction] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [managing, setManaging] = useState(false);
  const [setupHelp, setSetupHelp] = useState(false);
  const live = useRef(true), working = useRef(false);
  const run = async (action?: Record<string, string>) => {
    if (working.current) return;
    working.current = true; setBusy(true); setPendingAction(action?.action ?? ""); setError("");
    if (action) setNotice("");
    try {
      const value = action
        ? await invoke<SystemDeviceInventory>("system_devices_action", { request: action })
        : await invoke<SystemDeviceInventory>("system_devices_inventory");
      if (live.current) {
        setInventory(value);
        if (value.notice === "betterdisplay_setup_opened") { setSetupHelp(true); setNotice(""); }
        else if (value.notice) setNotice(value.notice);
        if (value.virtual_display.available) setSetupHelp(false);
      }
    } catch (reason) { if (live.current) setError(localizeError(reason)); }
    finally { working.current = false; if (live.current) { setBusy(false); setPendingAction(""); } }
  };
  useEffect(() => {
    live.current = true; void run();
    // Re-check when the user returns from a system installer.
    const refresh = () => { if (document.visibilityState === "visible") void run(); };
    window.addEventListener("focus", refresh);
    return () => { live.current = false; window.removeEventListener("focus", refresh); };
  }, []);
  const rows = inventory ? [
    { key: "display", label: tr("扩展显示器", "Extended display"), icon: <Monitor size={17} />, capability: inventory.virtual_display },
    { key: "microphone", label: tr("虚拟麦克风", "Virtual microphone"), icon: <Mic size={17} />, capability: inventory.virtual_microphone },
    { key: "usb", label: tr("远程 USB", "Remote USB"), icon: <Usb size={17} />, capability: inventory.remote_usb },
  ] : [];
  const statusLabel = (capability: Capability) => {
    if (capability.available) return tr("已就绪", "Ready");
    if (capability.status === "installed") return tr("已安装", "Installed");
    if (capability.status === "unsupported") return tr("暂不支持", "Not supported");
    if (capability.installed || capability.status === "inactive") return tr("待启用", "Needs setup");
    return capability.install_action ? tr("未安装", "Not installed") : tr("暂不可用", "Unavailable");
  };
  const displayEndpoints = inventory?.endpoints.filter(endpoint => endpoint.kind === "virtual_display") ?? [];
  const noticeLabel = notice === "installer_opened" ? tr("安装程序已打开，完成后将自动检测。", "Installer opened. Status refreshes when you return.")
    : notice === "download_page_opened" ? tr("已打开官方下载页。", "Official download page opened.")
    : notice === "settings_opened" ? tr("已打开驱动设置。", "Driver settings opened.") : notice;
  return <section className="system-devices" aria-busy={busy} aria-label={tr("驱动", "Drivers")}>
    <div className="system-devices-heading"><h3 id={headingId}>{displayOnly ? tr("扩展屏", "Extended display") : tr("虚拟设备驱动", "Virtual drivers")}</h3><button type="button" className="text-button" disabled={busy} onClick={() => void run()}><RefreshCw size={14} aria-hidden="true" />{busy && !pendingAction ? tr("检测中…", "Checking…") : tr("刷新", "Refresh")}</button></div>
    {!inventory && busy && <p role="status" className="hint">{tr("正在检测…", "Checking…")}</p>}
    {!displayOnly && inventory?.platform === "linux" && <LocalLinuxVideoHealth mode="settings" />}
    <div className="system-device-list">{rows.filter(row => !displayOnly || row.key === "display").map(({ key, label, icon, capability }) => {
      const action = capability.available ? null : capability.setup_action || capability.install_action;
      return <div className="system-device-row" key={key}>
        <span className="system-device-name"><span className="system-device-icon" aria-hidden="true">{icon}</span><span className="system-device-title"><strong>{label}</strong></span></span>
        <span className={`driver-status ${capability.available ? "success-text" : ""}`}>{statusLabel(capability)}</span>
        <div className="system-device-action">
          {/* 缺失驱动的安装/下载/开启向导为主路径操作，高亮为主按钮；移除虚拟屏幕改为危险胶囊按钮。 */}
          {action && <button type="button" className="primary" disabled={busy} onClick={() => void run({ action })}>{pendingAction === action ? tr("准备中…", "Preparing…") : capability.setup_action ? tr("设置", "Set up") : capability.install_mode === "download_page" ? tr("下载驱动", "Get driver") : tr("安装", "Install")}</button>}
          {key === "display" && capability.available && <button type="button" className="outline" disabled={busy} onClick={() => setManaging(true)}>{tr("管理", "Manage")}</button>}
        </div>
      </div>;
    })}</div>
    {notice && <p role="status" className="hint">{noticeLabel}</p>}
    {error && !managing && !setupHelp && <p role="alert" className="connection-error">{error}</p>}
    {setupHelp && <DeviceSettingsSurface inline={compact} title={tr("启用扩展显示器", "Enable extended display")} icon={<Monitor />} close={() => setSetupHelp(false)}>
      <p>{tr("请在 BetterDisplay 设置中允许命令行控制，然后返回此处。", "Allow command-line control in BetterDisplay settings, then return here.")}</p>
      <button className="primary" disabled={busy} onClick={() => void run()}>{busy ? tr("检测中…", "Checking…") : tr("重新检测", "Check again")}</button>
      {error && <p role="alert" className="connection-error">{error}</p>}
    </DeviceSettingsSurface>}
    {managing && inventory && <DeviceSettingsSurface inline={compact} title={tr("扩展显示器", "Extended display")} icon={<Monitor />} close={() => setManaging(false)}>
      <div className="system-device-manager">
        {inventory.platform === "macos" && inventory.virtual_display.available && <button className="primary" disabled={busy} onClick={() => void run({ action: "create_virtual_display" })}>{tr("创建虚拟屏幕", "Create virtual display")}</button>}
        {displayEndpoints.length === 0 && <p className="hint">{tr("尚未创建虚拟屏幕", "No virtual displays yet")}</p>}
        {displayEndpoints.map(endpoint => <div className="system-device-endpoint" key={endpoint.id}><span>{endpoint.name}</span>
          {endpoint.owned ? <button className="danger-button" disabled={busy} onClick={() => void run({ action: "remove_virtual_display", id: endpoint.id })}>{tr("移除", "Remove")}</button>
            : inventory.platform !== "macos" && inventory.virtual_display.available ? <button className="outline" disabled={busy} onClick={() => void run({ action: "extend_virtual_display", id: endpoint.id })}>{tr("扩展", "Extend")}</button> : null}
        </div>)}
        {error && <p role="alert" className="connection-error">{error}</p>}
      </div>
    </DeviceSettingsSurface>}
    {!displayOnly && showAixControl && <AixControlComponent compact={compact} />}
  </section>;
}

function DeviceSettingsSurface({ inline, title, icon, close, children }: { inline: boolean; title: string; icon: React.ReactNode; close: () => void; children: React.ReactNode }) {
  if (!inline) return <ModalShell title={title} icon={icon} close={close}>{children}</ModalShell>;
  return <section className="system-device-inline" aria-label={title}><header><strong>{title}</strong><button type="button" className="text-button" onClick={close}>{tr("收起", "Collapse")}</button></header>{children}</section>;
}
