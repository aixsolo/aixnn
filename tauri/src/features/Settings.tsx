import { useEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import packageJson from "../../package.json";
import { ArtBanner, StyleThemePicker } from "../components/Illustration";
import { SpiderLogo } from "../components/SpiderLogo";
import { styleThemeCopy, useStyleTheme } from "../styleTheme";
import { useAppUpdater } from "./appUpdater";
import { AixControlComponent } from "./AixControlComponent";
import { DeviceAccessSettings } from "./DeviceAccessSettings";
import { GeneralSettings, SshResidentSetting } from "./GeneralSettings";
import { LocalDeviceGovernance } from "./LocalDeviceGovernance";
import { PrimaryDeviceSettings } from "./PrimaryDeviceSettings";
import { isMobilePlatform } from "./platform";
import { LocalForwardSettings } from "./RemoteForward";
import { LocalUsbHostPanel } from "./RemoteUsb";
import { SystemDevices } from "./SystemDevices";
import "./Settings.css";
import { authFailureMessage, type AuthOperation } from "./authErrors";
import { openUrl } from "@tauri-apps/plugin-opener";
import { getVersion } from "@tauri-apps/api/app";
import {
  Ban,
  ArrowDownToLine,
  ArrowRight,
  Bot,
  Cable,
  Eye,
  FileCode2,
  HardDrive,
  History,
  KeyRound,
  ListChecks,
  LockKeyhole,
  LogIn,
  Mail,
  Network,
  Radio,
  Palette,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  UserRound,
  Users,
} from "lucide-react";
import type {
  Account,
  AccountProfile,
  Audit,
  AuditExport,
  Capability,
  ControlPlaneConfig,
  DirectNetworkPolicy,
  DirectOfferStatus,
  Grant,
  LocalEndpointStatus,
  NodeEntry,
  PortForwardDestination,
  Role,
  Snapshot,
  SshPreview,
} from "../types";
import {
  formatDate,
  grantableCapabilities,
  isPrivateOrLoopbackHost,
} from "../types";
import { AuditRow, Empty, HelpTip, ModalShell } from "../components/ui";
import { tr, useI18n, localizeMessage, localizeError } from "../i18n";

type SettingsPageProps = {
  accountProfile?: AccountProfile | null;
  snapshot: Snapshot | null;
  onAudit: () => void;
  onControlPlane: () => void;
  onUpdates: () => void;
  onResetDeviceId?: () => Promise<void>;
  accounts?: Account[];
  grants?: Grant[];
  ownerAccountId?: string | null;
  onGrant?: () => void;
  onLifecycleCleanup?: (remoteCleanupPending: boolean) => void;
  onRevoke?: (grant: Grant) => void;
  onLocalChanged?: () => Promise<void>;
  busy?: boolean;
};
type ManagedSshKey = {
  id: string;
  label: string;
  public_key: string;
  fingerprint: string;
  scope: Capability[];
  created_at: string;
  expires_at: string | null;
  rotated_at: string | null;
  revoked_at: string | null;
};
type BootstrapPlatform = {
  operating_system: string;
  architecture: string;
  package_manager_hint: string | null;
  ssh_client_detected: boolean | null;
  ssh_server_detected: boolean | null;
};
type BootstrapPlan = {
  kind: string;
  detection: BootstrapPlatform;
  adapter: {
    id: string;
    supported_os: string;
    package_source: string;
    supported_version_range: string;
    rollback_supported: boolean;
    requires_local_privilege_prompt: boolean;
    execution_supported: boolean;
    package_verification: string;
  } | null;
  authorization: string;
  requires_local_privilege_prompt: boolean;
  configuration: {
    target_path: string;
    constrained_directives: string[];
    prohibited_outcomes: string[];
  } | null;
  rollback: { supported: boolean; steps: string[] };
  actions_are_not_executed: boolean;
  manual_prerequisites: string[];
};
type MacosBootstrapPlan = {
  status: {
    supported: boolean;
    ssh_client_present: boolean;
    sshd_present: boolean;
    config_present: boolean;
    service_label: string;
    service_state: string;
    requires_local_privilege_prompt: boolean;
    reviewed_commands: string[];
  };
  configuration_path: string;
  configuration_sha256: string;
  configuration_preview: string;
  impact: {
    creates_or_replaces: string;
    backup_path: string;
    service_action: string;
    prohibited_changes: string[];
  };
  rollback: { supported: boolean; steps: string[] };
};
type MacosBootstrapResult = {
  backup_path: string;
  previous_file_existed: boolean;
  configuration_path: string;
  configuration_sha256: string;
  audit_summary: string;
};
type NativeBootstrapPlan = {
  adapter: {
    id: string;
    supported_os: string;
    package_source: string;
    supported_version_range: string;
    rollback_supported: boolean;
    requires_local_privilege_prompt: boolean;
    execution_supported: boolean;
    package_verification: string;
  };
  configuration_path: string;
  configuration_sha256: string;
  configuration_preview: string;
  sshd_present: boolean;
  service_name: string;
  service_state: string;
  requires_local_privilege_prompt: boolean;
  rollback: { supported: boolean; steps: string[] };
};
type NativeBootstrapResult = {
  platform: string;
  backup_path: string;
  previous_file_existed: boolean;
  package_was_installed: boolean;
  prior_service_state: string;
  configuration_path: string;
  configuration_sha256: string;
  audit_summary: string;
};

function accountAvatarLabel(email: string) {
  const local = email.split("@")[0]?.replace(/[^a-zA-Z0-9]/g, "") ?? "";
  return (local.slice(0, 2) || email.slice(0, 1) || "A").toUpperCase();
}

type SettingsTab = "general" | "security" | "sharing";

export function SettingsPage({
  accountProfile,
  snapshot,
  onAudit,
  onControlPlane,
  onUpdates,
  onResetDeviceId,
  accounts,
  grants,
  ownerAccountId,
  onGrant,
  onLifecycleCleanup,
  onRevoke,
  onLocalChanged,
  busy,
}: SettingsPageProps) {
  const { tr } = useI18n();
  const styleTheme = useStyleTheme();
  const [styleThemeZh, styleThemeEn] = styleThemeCopy(styleTheme);
  const mobile = isMobilePlatform();
  const updater = useAppUpdater();
  const [activeTab, setActiveTab] = useState<SettingsTab>("general");
  const [primaryPage, setPrimaryPage] = useState(false);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const [mappingTab, setMappingTab] = useState<"forward" | "usb">("forward");
  const [installedVersion, setInstalledVersion] = useState<string>(packageJson.version);

  useEffect(() => {
    if (!isTauri()) return;
    let active = true;
    void getVersion()
      .then((ver) => {
        if (active && ver) setInstalledVersion(ver);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const tabs: Array<{ id: SettingsTab; label: string; icon: React.ReactNode }> = [
    { id: "general", label: tr("常规", "General"), icon: <SlidersHorizontal size={14} aria-hidden="true" /> },
    { id: "security", label: tr("连接与安全", "Security"), icon: <ShieldCheck size={14} aria-hidden="true" /> },
    { id: "sharing", label: tr("映射与共享", "Sharing"), icon: <Cable size={14} aria-hidden="true" /> },
  ];

  const hasUpdate = updater.status === "available" || updater.status === "ready";

  // 「界面风格」直接内嵌到「应用偏好」卡片内，不再单独拆分外观分组。
  const styleThemeRow = (
    <div className="general-setting">
      <div className="setting-label-with-tip">
        <span>{tr("界面风格", "Style theme")}</span>
        <HelpTip text={tr("点击右侧按钮预览并切换界面配色与样式。", "Click the button to preview and switch UI style themes.")} />
      </div>
      <button
        type="button"
        className="outline settings-compact-btn"
        aria-label={tr(`界面风格：${styleThemeZh}`, `Style theme: ${styleThemeEn}`)}
        title={tr("点击预览并选择界面风格", "Click to preview and select style theme")}
        onClick={() => setAppearanceOpen(true)}
      >
        {tr(styleThemeZh, styleThemeEn)}
      </button>
    </div>
  );

  return (
    <div className={primaryPage ? "settings-page has-primary-page" : "settings-page"}>
      <div className="settings-tabs-bar" role="tablist" aria-label={tr("设置分类", "Settings sections")}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`settings-tab-${tab.id}`}
            aria-controls={`settings-panel-${tab.id}`}
            aria-selected={activeTab === tab.id}
            className={`settings-tab-btn${activeTab === tab.id ? " is-active" : ""}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.icon}
            <span>{tab.label}</span>
          </button>
        ))}
      </div>

      <div className="settings-tab-body">
        {activeTab === "general" && (
          <div id="settings-panel-general" role="tabpanel" aria-labelledby="settings-tab-general" className="settings-panel-stack">
            <section className="settings-group" aria-labelledby="settings-account-group">
              <h2 id="settings-account-group" className="settings-group-label"><UserRound size={14} aria-hidden="true" />{tr("账户", "Account")}</h2>
              <div className="settings-card">
                <div className="settings-account-row">
                  <span className="settings-avatar" aria-hidden="true">
                    {accountProfile ? accountAvatarLabel(accountProfile.email) : <UserRound size={18} />}
                  </span>
                  <div className="settings-account-meta">
                    <strong>{accountProfile ? accountProfile.email.split("@")[0] : tr("未登录", "Signed out")}</strong>
                    <small>{accountProfile?.email ?? tr("登录后可同步设备、联系人与控制面设置", "Sign in to sync devices, contacts, and control-plane preferences")}</small>
                  </div>
                  <button type="button" className={`${accountProfile ? "outline" : "primary"} settings-compact-btn`} onClick={onControlPlane}>
                    {accountProfile ? <UserRound size={14} aria-hidden="true" /> : <LogIn size={14} aria-hidden="true" />}
                    {accountProfile ? tr("管理", "Manage") : tr("登录", "Sign in")}
                  </button>
                </div>
              </div>
            </section>

            <section className="settings-group" aria-labelledby="settings-preferences-group">
              <div className="settings-preferences-heading">
                <h2 id="settings-preferences-group" className="settings-group-label"><SlidersHorizontal size={14} aria-hidden="true" />{tr("应用偏好", "Preferences")}</h2>
                <button type="button" className="text-button" onClick={() => {
                  const heading = document.getElementById("settings-environment-group");
                  heading?.focus({ preventScroll: true });
                  heading?.scrollIntoView({ block: "start" });
                }}>{tr("环境组件", "Environment components")}<ArrowDownToLine size={14} aria-hidden="true" /></button>
              </div>
              <GeneralSettings
                accountId={accountProfile?.offline ? undefined : accountProfile?.account_id}
                deviceId={snapshot?.device_id}
                showDrivers={false}
                showSshResident={false}
                showHeading={false}
                extraRows={styleThemeRow}
              />
            </section>

            <section className="settings-group settings-environment" aria-labelledby="settings-environment-group">
              <h2 id="settings-environment-group" className="settings-group-label" tabIndex={-1}>
                <HardDrive size={14} aria-hidden="true" />{tr("环境组件", "Environment components")}
              </h2>
              {mobile ? (
                <p className="hint">{tr("虚拟设备驱动和智能体控制组件需在被控电脑的「设置 → 常规 → 环境组件」中管理。", "Manage virtual drivers and agent control on the target computer in Settings → General → Environment components.")}</p>
              ) : (
                <>
                  <section className="settings-group" aria-labelledby="settings-drivers-group">
                    <SystemDevices showAixControl={false} headingId="settings-drivers-group" />
                  </section>
                  <section className="settings-group" aria-labelledby="settings-agent-group">
                    <h3 id="settings-agent-group" className="settings-group-label"><Bot size={14} aria-hidden="true" />{tr("智能体控制", "Agent control")}</h3>
                    <AixControlComponent />
                  </section>
                </>
              )}
            </section>
          </div>
        )}

        {activeTab === "security" && (
          <div id="settings-panel-security" role="tabpanel" aria-labelledby="settings-tab-security" className="settings-panel-stack">
            <section className="settings-group" aria-labelledby="settings-inbound-group">
              <h2 id="settings-inbound-group" className="settings-group-label"><KeyRound size={14} aria-hidden="true" />{tr("入站连接与验证", "Inbound access")}</h2>
              <DeviceAccessSettings
                deviceId={snapshot?.device_id ?? ""}
                onResetDeviceId={onResetDeviceId}
                showAixControl={false}
                showHeader={false}
                showResetCode={false}
                extraRows={isTauri() ? <SshResidentSetting key={JSON.stringify([accountProfile?.offline ? undefined : accountProfile?.account_id, snapshot?.device_id])} /> : null}
              />
            </section>

            {isTauri() && accountProfile?.account_id && !accountProfile.offline && snapshot?.device_id && (
              <PrimaryDeviceSettings
                onPageChange={setPrimaryPage}
                key={JSON.stringify([accountProfile.account_id, snapshot.device_id])}
                deviceId={snapshot.device_id}
                accountHasPassword={accountProfile.password_configured}
              />
            )}

            <section className="settings-group" aria-labelledby="settings-governance-group">
              <h2 id="settings-governance-group" className="settings-group-label"><ShieldCheck size={14} aria-hidden="true" />{tr("设备安全与审计", "Device security & audit")}</h2>
              <LocalDeviceGovernance
                snapshot={snapshot}
                accounts={accounts}
                grants={grants}
                ownerAccountId={ownerAccountId}
                auditCount={snapshot?.audit_events ?? 0}
                onAudit={onAudit}
                onResetDeviceId={onResetDeviceId}
                onGrant={onGrant}
                onLifecycleCleanup={onLifecycleCleanup}
                onRevoke={onRevoke}
                onLocalChanged={onLocalChanged}
                busy={busy}
              />
            </section>
          </div>
        )}

        {activeTab === "sharing" && (
          <div id="settings-panel-sharing" role="tabpanel" aria-labelledby="settings-tab-sharing" className="settings-panel-stack">
            <div className="segmented compact settings-sub-seg" role="tablist" aria-label={tr("映射类型", "Mapping type")}>
              <button
                type="button"
                role="tab"
                aria-selected={mappingTab === "forward"}
                className={mappingTab === "forward" ? "selected" : ""}
                onClick={() => setMappingTab("forward")}
              >
                {tr("端口转发", "Port forward")}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mappingTab === "usb"}
                className={mappingTab === "usb" ? "selected" : ""}
                onClick={() => setMappingTab("usb")}
              >
                {tr("USB 映射", "USB mapping")}
              </button>
            </div>
            {mappingTab === "forward" ? <LocalForwardSettings /> : <LocalUsbHostPanel />}
          </div>
        )}
      </div>

      {/* 版本号与更新入口统一固定在设置页最底部，不再在常规列表重复展示。 */}
      <footer className="settings-version-footer" aria-label={tr("版本与更新", "Version and updates")}>
        <div className="settings-version-meta">
          <span className="settings-version-text">{tr("AixNN 版本", "AixNN version")} <strong>v{installedVersion}</strong></span>
          {hasUpdate && updater.version && (
            <span className="inline-badge success-text">
              {updater.status === "ready"
                ? updater.installMode === "android_apk"
                  ? tr("待安装", "Ready to install")
                  : tr("待重启", "Restart ready")
                : tr(`新版本 v${updater.version}`, `v${updater.version} available`)}
            </span>
          )}
        </div>
        <button
          type="button"
          className={`${hasUpdate ? "primary" : "outline"} settings-compact-btn`}
          onClick={onUpdates}
        >
          <RefreshCw size={13} aria-hidden="true" />
          {hasUpdate ? tr("查看更新", "View update") : tr("检查更新", "Check updates")}
        </button>
      </footer>

      {appearanceOpen && (
        <ModalShell title={tr("外观", "Appearance")} icon={<Palette />} close={() => setAppearanceOpen(false)} className="settings-dialog" wide>
          <StyleThemePicker />
        </ModalShell>
      )}
    </div>
  );
}

type QuickNetworkConfig = {
  schema_version: number;
  control_plane_origin: string;
  account_id: string;
  endpoint_id: string;
  endpoint_label: string;
  requested_capabilities: string[];
  requires_local_confirmation: boolean;
  starts_at: string | null;
  expires_at: string;
  max_uses: number | null;
  candidate_policy: "local_private_ipv4";
  transport_policy: "direct_quic" | "opaque_relay";
};
type QuickNetworkSummary = Omit<QuickNetworkConfig, "schema_version"> & {
  schema_version: number;
};

export function QuickNetworkConfigModal({
  close,
}: {
  close: () => void;
}) {
  useI18n();
  const [format, setFormat] = useState<"json" | "toml">("json");
  const [serialized, setSerialized] = useState("");
  const [output, setOutput] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [config, setConfig] = useState<QuickNetworkConfig>({
    schema_version: 1,
    control_plane_origin: "https://aixnn.com",
    account_id: "",
    endpoint_id: "",
    endpoint_label: "aixnn desktop",
    requested_capabilities: ["view_status"],
    requires_local_confirmation: true,
    starts_at: null,
    expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    max_uses: 1,
    candidate_policy: "local_private_ipv4",
    transport_policy: "direct_quic",
  });
  const action = async (work: () => Promise<void>) => {
    setBusy(true);
    setStatus("");
    try {
      await work();
    } catch (error) {
      setStatus(localizeError(error));
    } finally {
      setBusy(false);
    }
  };
  const exportConfig = () =>
    action(async () => {
      const command = format === "json"
        ? "export_quick_network_config"
        : "export_quick_network_config_toml";
      const value = await invoke<string>(command, { config });
      setOutput(value);
      setSerialized(value);
      setStatus(tr("设置文件已生成。", "Settings file created."));
    });
  const importConfig = () =>
    action(async () => {
      if (!confirmed) {
        throw new Error(tr("导入配置需要本机确认", "Local confirmation is required before import"));
      }
      const command = format === "json"
        ? "preview_quick_network_config_import"
        : "preview_quick_network_config_toml_import";
      const summary = await invoke<QuickNetworkSummary>(command, {
        request: { serialized, locally_confirmed: true },
      });
      setOutput(JSON.stringify(summary, null, 2));
      setStatus(tr("导入校验通过；未覆盖本机授权或设备策略", "Import validated; local policy was not overwritten"));
      setConfirmed(false);
    });
  const applyConfig = () =>
    action(async () => {
      if (!confirmed) {
        throw new Error(tr("应用配置需要本机确认", "Local confirmation is required before applying configuration"));
      }
      const command = format === "json"
        ? "apply_quick_network_config"
        : "apply_quick_network_config_toml";
      const applied = await invoke<ControlPlaneConfig>(command, {
        request: { serialized, locally_confirmed: true },
      });
      setOutput(JSON.stringify(applied, null, 2));
      setStatus(tr("连接设置已更新，请重新连接设备。", "Connection settings updated. Reconnect your devices."));
      setConfirmed(false);
    });
  const copy = () =>
    action(async () => {
      await navigator.clipboard.writeText(output);
      setStatus(tr("配置已复制", "Configuration copied"));
    });
  const update = <K extends keyof QuickNetworkConfig>(key: K, value: QuickNetworkConfig[K]) =>
    setConfig((current) => ({ ...current, [key]: value }));
  return (
    <ModalShell title={tr("快速组网配置", "Quick-network config")} icon={<Network />} close={close} wide>
      <p>
        {tr("导入前先预览设置，确认后应用。应用后需要重新连接设备。", "Preview the settings before applying them. Reconnect your devices afterward.")}</p>
      <div className="segmented compact">
        <button className={format === "json" ? "selected" : ""} onClick={() => setFormat("json")}>JSON</button>
        <button className={format === "toml" ? "selected" : ""} onClick={() => setFormat("toml")}>TOML</button>
      </div>
      <div className="profile-grid">
        {([
          ["control_plane_origin", tr("服务器地址", "Server address")],
          ["account_id", tr("账户 ID", "Account ID")],
          ["endpoint_id", tr("设备 ID", "Endpoint ID")],
          ["endpoint_label", tr("设备名称", "Endpoint label")],
          ["expires_at", tr("过期时间 ISO", "Expiry ISO")],
        ] as const).map(([key, label]) => (
          <label className="form-label" key={key}>
            {label}
            <input value={String(config[key])} onChange={(event) => update(key, event.target.value as never)} />
          </label>
        ))}
        <label className="form-label">
          {tr("开始时间 ISO（可选）", "Start ISO (optional)")}
          <input value={config.starts_at ?? ""} onChange={(event) => update("starts_at", event.target.value.trim() || null)} />
        </label>
        <label className="form-label">
          {tr("scope（逗号分隔）", "Scope (comma separated)")}
          <input value={config.requested_capabilities.join(",")} onChange={(event) => update("requested_capabilities", event.target.value.split(",").map((item) => item.trim()).filter(Boolean))} />
        </label>
        <label className="form-label">
          {tr("传输方式", "Transport")}
          <select value={config.transport_policy} onChange={(event) => update("transport_policy", event.target.value as QuickNetworkConfig["transport_policy"])}>
            <option value="direct_quic">direct_quic</option>
            <option value="opaque_relay">{tr("opaque_relay（需显式配置）", "opaque_relay (requires explicit configuration)")}</option>
          </select>
        </label>
      </div>
      <label className="check-row">
        <input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
        {tr("我确认在本机预览并校验此配置；不会自动覆盖授权", "I confirm local preview; no authorization is overwritten")}</label>
      <div className="modal-actions">
        <button className="outline" disabled={busy} onClick={exportConfig}>{tr("生成导出", "Export")}</button>
        <button className="primary" disabled={busy || !serialized.trim() || !confirmed} onClick={importConfig}>{tr("校验导入", "Validate import")}</button>
        <button className="outline" disabled={busy || !serialized.trim() || !confirmed} onClick={applyConfig}>{tr("应用设置", "Apply settings")}</button>
      </div>
      <label className="form-label">
        {tr("配置内容", "Configuration")}<textarea value={serialized} onChange={(event) => setSerialized(event.target.value)} placeholder={format === "json" ? tr("粘贴 JSON 配置", "Paste JSON configuration") : tr("粘贴 TOML 配置", "Paste TOML configuration")} />
      </label>
      {output && <><button className="outline full" disabled={busy} onClick={copy}>{tr("复制结果", "Copy result")}</button><pre className="config-preview">{output}</pre></>}
      {status && <p className="profile-audit">{localizeMessage(status)}</p>}
    </ModalShell>
  );
}

export function NodeDirectoryModal({ close }: { close: () => void }) {
  useI18n();
  const [entries, setEntries] = useState<NodeEntry[]>([]);
  const [id, setId] = useState("");
  const [origin, setOrigin] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [environment, setEnvironment] = useState("custom");
  const [region, setRegion] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [status, setStatus] = useState("");
  const [probe, setProbe] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const refresh = async () => setEntries(await invoke<NodeEntry[]>("list_control_plane_nodes"));
  useEffect(() => {
    void refresh().catch((error) => setStatus(localizeError(error)));
  }, []);
  const action = async (work: () => Promise<void>) => {
    setBusy(true);
    setStatus("");
    try { await work(); } catch (error) { setStatus(localizeError(error)); } finally { setBusy(false); }
  };
  const add = () => action(async () => {
    if (!confirmed) throw new Error(tr("添加节点需要本机确认", "Local confirmation is required"));
    await invoke("add_control_plane_node", {
      request: {
        entry: {
          id, origin, display_name: displayName, environment, region,
          source: "custom", public_key_pin: null, expires_at: null,
        }, locally_confirmed: true,
      },
    });
    await refresh();
    setId(""); setOrigin(""); setDisplayName(""); setRegion(""); setConfirmed(false);
    setStatus(tr("自定义节点已保存；尚未代表在线", "Custom node saved; not online until probed"));
  });
  const remove = (entryId: string) => action(async () => {
    if (!confirmed) throw new Error(tr("删除节点需要本机确认", "Local confirmation is required"));
    await invoke("remove_control_plane_node", { request: { id: entryId, locally_confirmed: true } });
    await refresh();
    setConfirmed(false);
  });
  const checkHealth = (entry: NodeEntry) => action(async () => {
    const result = await invoke<{ status: string; service: string }>("probe_control_plane_node", { entry });
    setProbe((current) => ({ ...current, [entry.id]: `${result.service}: ${result.status}` }));
  });
  return (
    <ModalShell title={tr("连接服务器", "Connection servers")} icon={<Network />} close={close} wide>
      <p>{tr("添加服务器后，点击测试连接以检查是否可用。", "Add a server, then test the connection.")}</p>
      {entries.length ? entries.map((entry) => (
        <div className="list-row" key={entry.id}>
          <div><strong>{entry.display_name || entry.id}</strong><small>{entry.origin} · {entry.environment} · {entry.region || tr("未指定区域", "Unspecified region")} · {probe[entry.id] ? localizeMessage(probe[entry.id]) : tr("未探测", "Not probed")}</small></div>
          <div className="modal-actions"><button className="text-button" disabled={busy} onClick={() => void checkHealth(entry)}>{tr("探测", "Probe")}</button>{entry.source !== "official" && <button className="text-button" disabled={busy} onClick={() => void remove(entry.id)}>{tr("删除", "Remove")}</button>}</div>
        </div>
      )) : <Empty icon={<Network />} text={tr("暂无自定义节点", "No custom nodes")} />}
      <div className="divider" />
      <h3>{tr("添加自定义节点", "Add custom node")}</h3>
      <div className="profile-grid">
        <label className="form-label">ID<input value={id} onChange={(event) => setId(event.target.value)} /></label>
        <label className="form-label">{tr("HTTPS 来源地址", "HTTPS Origin")}<input value={origin} onChange={(event) => setOrigin(event.target.value)} placeholder="https://control.example" /></label>
        <label className="form-label">{tr("显示名", "Display name")}<input value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label>
        <label className="form-label">{tr("环境", "Environment")}<input value={environment} onChange={(event) => setEnvironment(event.target.value)} /></label>
        <label className="form-label">{tr("区域", "Region")}<input value={region} onChange={(event) => setRegion(event.target.value)} /></label>
      </div>
      <label className="check-row"><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{tr("我确认添加或删除本机目录节点", "I confirm local directory changes")}</label>
      <button className="primary full" disabled={busy || !confirmed || !id.trim() || !origin.trim() || !displayName.trim()} onClick={() => void add()}>{tr("保存自定义节点", "Save custom node")}</button>
      {status && <p className="profile-audit">{localizeMessage(status)}</p>}
    </ModalShell>
  );
}

export function UpdateModal({ close }: { close: () => void }) {
  useI18n();
  const update = useAppUpdater();
  const { status } = update;
  const [installedVersion, setInstalledVersion] = useState("");
  const [downloadPageError, setDownloadPageError] = useState(false);
  useEffect(() => { if (isTauri()) void getVersion().then(setInstalledVersion).catch(() => {}); }, []);
  const failureMessages = {
    disabled: ["此安装包未配置更新地址。请从官网下载新版安装包，重新安装后即可检查更新。", "This installer has no update endpoint. Download and install a new build to enable update checks."],
    platform: ["线上尚未发布适用于当前系统和架构的签名更新包。可以从官网下载匹配的安装包。", "No signed update has been published for this system and architecture. Download a matching installer from the website."],
    timeout: ["更新服务器响应超时，请检查网络后重试。", "The update server timed out. Check your connection and retry."],
    network: ["无法连接更新服务器或下载更新包，请检查网络后重试。", "Could not reach the update server or download the package. Check your connection and retry."],
    signature: ["更新包签名验证失败，已停止安装。请使用官网安装包，或联系发布方修复签名。", "Update signature verification failed. Installation stopped. Use the website installer or ask the publisher to fix the signature."],
    permission: ["缺少更新安装权限，或系统确认被取消。请检查系统提示后重试。", "Update permission was denied or system confirmation was cancelled. Check the system prompt and retry."],
    manifest: ["更新服务器没有提供有效的发布清单，需要发布方修复。", "The update server did not provide a valid release manifest. The publisher needs to repair it."],
    package: ["更新包格式或安装过程异常。请重试，或使用官网安装包。", "The package format or installation failed. Retry or use the website installer."],
    unknown: ["更新操作失败。请查看下方错误详情，或使用官网安装包。", "The update failed. See the error details below or use the website installer."],
  };
  const [now, setNow] = useState(Date.now());
  const forced = update.policy.mode === "force" && Boolean(update.version);
  useEffect(() => {
    if (!update.installAt) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [update.installAt]);
  const closeWhenIdle = () => { if (!forced && status !== "installing" && status !== "checking") { update.dismiss(); close(); } };
  const busy = status === "installing" || status === "checking";
  const isAndroidApk = update.installMode === "android_apk";
  const isExternalMobile = update.installMode === "external";
  const progress = update.total ? Math.min(100, Math.floor(update.downloaded / update.total * 100)) : undefined;
  const headline = status === "installing"
    ? update.downloadFinished
      ? isAndroidApk
        ? tr("正在校验并唤起安装", "Verifying & opening installer")
        : tr("正在安装更新", "Installing your update")
      : tr("正在下载更新", "Downloading your update")
    : status === "current" ? tr("一切已是最新", "You’re up to date")
    : status === "ready"
      ? isAndroidApk
        ? tr("安装包已准备就绪", "Installer is ready")
        : tr("新版本已准备就绪", "Ready for a fresh start")
    : status === "available" ? tr("新版本，准备好了", "A new version is ready")
    : status === "checking" ? tr("正在查找新版本", "Checking for updates")
    : tr("让体验保持最新", "Keep things up to date");
  const showDownloadPageButton =
    status === "disabled"
    || status === "unavailable"
    || status === "error"
    || status === "unsupported"
    || status === "ready" && isAndroidApk
    || status === "available" && isExternalMobile;
  return (
    <ModalShell
      title={tr("应用更新", "App updates")}
      className="update-modal"
      icon={<RefreshCw size={16} aria-hidden="true" />}
      closeDisabled={forced || busy}
      close={closeWhenIdle}
    >
      <div className="update-hero">
        <span className="update-hero-icon" aria-hidden="true">{status === "current" || status === "ready" ? <ShieldCheck size={28} strokeWidth={1.6} /> : <ArrowDownToLine size={28} strokeWidth={1.6} />}</span>
        <h3 aria-live="polite">{headline}</h3>
        <p>{status === "installing"
          ? isAndroidApk
            ? tr("请保持应用开启，下载并校验完成后将唤起系统安装程序。", "Keep the app open. The Android installer will open after verification.")
            : tr("请保持应用开启，安装完成后即可重启。", "Keep the app open. You can restart once installation finishes.")
          : status === "ready" && isAndroidApk
            ? tr("安装包已通过 SHA-256 校验，请在系统安装界面中确认更新。", "The APK passed SHA-256 verification. Confirm the update in the Android system installer.")
            : tr("持续改进，让每次连接更顺畅。", "The latest improvements for smoother connections.")}</p>
        {(installedVersion || update.version) && <div className="update-version-line">
          {installedVersion && <span>{tr("当前", "Current")} <b>{installedVersion}</b></span>}
          {installedVersion && update.version && <ArrowRight size={14} aria-hidden="true" />}
          {update.version && <span className="update-target-version">v{update.version}</span>}
        </div>}
      </div>
      {update.policy.mode !== "prompt" && update.version && <p role="status">
        {forced ? tr("此版本为强制更新，无法跳过。请保存工作。", "This update is required and cannot be skipped. Save your work.") : tr("此版本将自动安装，可选择稍后。请保存工作。", "This update will install automatically. You can postpone it. Save your work.")}
        {status === "available" && update.installAt && tr(`将在 ${Math.max(0, Math.ceil((update.installAt - now) / 1000))} 秒后安装并重启。`, `Installing and restarting in ${Math.max(0, Math.ceil((update.installAt - now) / 1000))} seconds.`)}
      </p>}
      {update.restartFailed && <p role="alert">{isAndroidApk
        ? tr("无法唤起系统安装程序，请打开官网下载页手动安装。", "Could not open the system installer. Open the download page to install manually.")
        : tr("自动重启失败，请点击立即重启。", "Automatic restart failed. Click Restart now.")}</p>}
      {status === "checking" && <div className="update-checking" role="status"><RefreshCw className="spin" size={15} aria-hidden="true" />{tr("正在连接更新服务…", "Connecting to the update service…")}</div>}
      {status === "available" && update.notes && <section className="update-release-notes"><h4>{tr("本次更新", "What’s new")}</h4><p>{update.notes}</p></section>}
      {status === "installing" && <section className="update-download" aria-label={tr("更新进度", "Update progress")}>
        <div className="update-progress-heading"><span>{update.downloadFinished ? (isAndroidApk ? tr("校验并唤起安装", "Verifying & opening installer") : tr("验证并安装", "Verifying & installing")) : tr("下载更新包", "Downloading update")}</span><strong>{update.downloadFinished ? tr("请稍候", "Almost there") : progress !== undefined ? `${progress}%` : tr("下载中", "Downloading")}</strong></div>
        <progress aria-label={tr("更新下载进度", "Update download progress")} max={100} value={update.downloadFinished ? undefined : progress} />
        <div className="update-progress-meta"><span>{(update.downloaded / 1024 / 1024).toFixed(1)} MB{update.total ? ` / ${(update.total / 1024 / 1024).toFixed(1)} MB` : ""}</span><span>{isAndroidApk ? tr("SHA-256 校验", "SHA-256 verification") : tr("安全签名验证", "Signature verification")}</span></div>
        <ol className="update-steps"><li data-active={!update.downloadFinished}><span>{update.downloadFinished ? <ShieldCheck size={14} aria-hidden="true" /> : "1"}</span>{tr("下载", "Download")}</li><li data-active={update.downloadFinished}><span>2</span>{isAndroidApk ? tr("校验", "Verify") : tr("安装", "Install")}</li><li><span>3</span>{isAndroidApk ? tr("系统安装", "System install") : tr("重启", "Restart")}</li></ol>
      </section>}
      {update.failure && <div role={status === "error" ? "alert" : "status"}>
        <p className="update-status update-status-warning"><ShieldAlert size={20} aria-hidden="true" />{tr(...failureMessages[update.failure.code] as [string, string])}</p>
        <details><summary>{tr("错误详情", "Error details")}</summary><p style={{ overflowWrap: "anywhere" }}>{update.failure.detail}</p></details>
      </div>}
      {downloadPageError && <p role="alert">{tr("无法打开浏览器，请访问 https://aixnn.com/download/。", "Could not open your browser. Visit https://aixnn.com/download/.")}</p>}
      {status === "unsupported" && (
        <p className="profile-audit">
          {tr("检查更新仅在已安装的 aixnn 应用中可用。", "Update checks are available only in the installed aixnn app.")}</p>
      )}
      <div className="modal-actions update-footer">
        <span className="update-footer-note">{status === "installing" ? tr("安装期间请勿退出应用", "Keep the app open during installation") : status === "current" ? tr("有新版本时会通知你", "We’ll notify you about new versions") : tr("安装前请保存当前工作", "Save your work before installing")}</span>
        {showDownloadPageButton && <button className={status === "available" && isExternalMobile ? "primary" : "outline"} onClick={() => void openUrl("https://aixnn.com/download/").catch(() => setDownloadPageError(true))}>{tr("打开官网下载页", "Open download page")}</button>}
        {!busy && <button className="outline update-dismiss" disabled={forced} onClick={() => { update.dismiss(); closeWhenIdle(); }}>
          {tr("关闭", "Close")}</button>}
        {status !== "checking" &&
          status !== "installing" &&
          status !== "ready" && (
            <button className={update.version ? "outline" : "primary"} onClick={() => void update.checkForUpdates()}>
              <RefreshCw size={15} aria-hidden="true" />
              {tr("检查更新", "Check for updates")}</button>
          )}
        {!isExternalMobile && (status === "available" || status === "error" && update.version) && (
          <button className="primary" onClick={() => void update.install()}>
            <ArrowDownToLine size={15} aria-hidden="true" />
            {tr("下载并安装", "Download & install")}</button>
        )}
        {status === "ready" && (
          <button className="primary" onClick={() => void update.restart()}>
            {isAndroidApk ? <ArrowDownToLine size={15} aria-hidden="true" /> : <RotateCcw size={15} aria-hidden="true" />}
            {isAndroidApk ? tr("打开安装程序", "Open installer") : tr("立即重启", "Restart now")}</button>
        )}
      </div>
    </ModalShell>
  );
}

export function EndpointModal({
  close,
  deviceId,
  ownerAccountId,
}: {
  close: () => void;
  deviceId: string;
  ownerAccountId: string | null;
}) {
  useI18n();
  const [offer, setOffer] = useState<DirectOfferStatus | null>(null);
  const [endpoint, setEndpoint] = useState<LocalEndpointStatus | null>(null);
  const [destinations, setDestinations] = useState<PortForwardDestination[]>(
    [],
  );
  const [networkPolicy, setNetworkPolicy] = useState<DirectNetworkPolicy>({
    networks: [],
  });
  const [networkText, setNetworkText] = useState("");
  const endpointActive = useRef(true);
  const refreshSequence = useRef(0);
  const networkTextDirty = useRef(false);
  const [label, setLabel] = useState("");
  const [host, setHost] = useState("127.0.0.1");
  const [port, setPort] = useState("22");
  const [forwardConfirmed, setForwardConfirmed] = useState(false);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const refresh = async () => {
    if (!endpointActive.current) return;
    const sequence = ++refreshSequence.current;
    const [nextOffer, nextEndpoint, nextDestinations, nextNetworkPolicy] =
      await Promise.all([
        invoke<DirectOfferStatus>("direct_offer_agent_status"),
        invoke<LocalEndpointStatus>("local_direct_endpoint_status"),
        invoke<PortForwardDestination[]>("local_port_forward_destinations"),
        invoke<DirectNetworkPolicy>("local_direct_network_policy"),
      ]);
    if (!endpointActive.current || sequence !== refreshSequence.current) return;
    setOffer(nextOffer);
    setEndpoint(nextEndpoint);
    setDestinations(nextDestinations);
    setNetworkPolicy(nextNetworkPolicy);
    if (!networkTextDirty.current) setNetworkText(nextNetworkPolicy.networks.join("\n"));
  };
  useEffect(() => {
    endpointActive.current = true;
    let active = true;
    let inFlight = false;
    const update = () => {
      if (inFlight) return;
      inFlight = true;
      void refresh().catch((error) => {
        if (active) setStatus(localizeError(error));
      }).finally(() => { inFlight = false; });
    };
    update();
    const timer = window.setInterval(update, 1000);
    return () => {
      active = false;
      endpointActive.current = false;
      refreshSequence.current += 1;
      window.clearInterval(timer);
    };
  }, []);
  const action = async (work: () => Promise<void>) => {
    setBusy(true);
    setStatus("");
    try {
      await work();
      await refresh();
    } catch (error) {
      setStatus(localizeError(error));
    } finally {
      setBusy(false);
    }
  };
  const configureForward = () =>
    action(async () => {
      if (!ownerAccountId || !forwardConfirmed)
        throw new Error(
          tr("仅本机所有者确认后才能配置目的地", "Local owner confirmation is required"),
        );
      const numericPort = Number(port);
      if (
        !Number.isInteger(numericPort) ||
        numericPort < 1 ||
        numericPort > 65535
      )
        throw new Error(
          tr("端口必须在 1 到 65535 之间", "Port must be between 1 and 65535"),
        );
      const normalizedHost = host.trim();
      if (!isPrivateOrLoopbackHost(normalizedHost))
        throw new Error(
          tr("仅允许 loopback、私有或链路本地 IP", "Only loopback, private, or link-local IP addresses are allowed"),
        );
      const address =
        normalizedHost.includes(":") && !normalizedHost.startsWith("[")
          ? `[${normalizedHost}]:${numericPort}`
          : `${normalizedHost}:${numericPort}`;
      await invoke("configure_port_forward_destination", {
        request: {
          account_id: ownerAccountId,
          locally_confirmed: true,
          label: label.trim(),
          address,
        },
      });
      setLabel("");
      setForwardConfirmed(false);
      setStatus(tr("本机端点目的地已保存", "Endpoint-owned destination saved"));
    });
  const configureNetworks = () =>
    action(async () => {
      if (!ownerAccountId)
        throw new Error(
          tr("仅本机所有者可以配置网络范围", "Only the local owner can configure networks"),
        );
      const networks = networkText
        .split(/[,\n]/)
        .map((value) => value.trim())
        .filter(Boolean);
      await invoke("configure_direct_network_policy", {
        request: {
          account_id: ownerAccountId,
          locally_confirmed: true,
          networks,
        },
      });
      networkTextDirty.current = false;
      setStatus(
        tr("直连网络范围已保存；空列表表示所有安全的私有/回环/链路本地网络", "Direct network policy saved"),
      );
    });
  return (
    <ModalShell
      title={tr("本机直连端点", "Local direct endpoint")}
      icon={<Radio />}
      close={close}
      wide
    >
      <p>{tr("在这里管理这台设备的连接设置。", "Manage connection settings for this device.")}</p>
      <section className="scope-banner">
        <Radio size={18} />
        <div>
          <strong>
            {tr("直连邀请代理：", "Direct-offer agent: ")}
            {!offer?.running
              ? tr("未运行", "Stopped")
              : offer.ready
                ? tr("已就绪", "Ready")
                : tr("正在确认连接", "Confirming connection")}
          </strong>
          <span>
            {offer?.running
              ? offer.ready
                ? `${offer.transport} · ${offer.expires_at ? tr(`到期 ${formatDate(offer.expires_at)}`, `Expires ${formatDate(offer.expires_at)}`) : tr("已认证信令可用", "Authenticated signaling is live")}`
                : tr("已启动，但 endpoint 保持锁定，直到服务器认证确认或 keepalive 到达。", "Started, but endpoints remain locked until server authentication or keepalive arrives.")
              : tr("开启后，你可以接收连接邀请。", "Turn on to receive connection invitations.")}
          </span>
          <div className="modal-actions">
            {offer?.running ? (
              <button
                className="danger-button"
                disabled={busy}
                onClick={() =>
                  void action(async () => {
                    await invoke("stop_direct_offer_agent");
                    setStatus(tr("直连邀请代理和已发布的本机端点已停止", "Direct-offer agent and any published local endpoint stopped"));
                  })
                }
              >
                {tr("停止 agent", "Stop")}</button>
            ) : (
              <button
                className="primary"
                disabled={busy || !deviceId}
                onClick={() =>
                  void action(async () => {
                    await invoke("start_direct_offer_agent", {
                      request: { device_id: deviceId },
                    });
                    setStatus(tr("直连邀请代理已启动，等待服务器认证", "Direct-offer agent started; waiting for server authentication"));
                  })
                }
              >
                {tr("启动 agent", "Start")}</button>
            )}
          </div>
          {!ownerAccountId && <p className="hint">{tr("登录后本机会自动关联到你的账户。", "This device is linked to your account automatically after sign-in.")}</p>}
          <div className="modal-actions">
            {offer?.desktop_consent ? (
              <button
                className="danger-button"
                disabled={busy}
                onClick={() =>
                  void action(async () => {
                    await invoke("revoke_desktop_consent", {
                      locallyConfirmed: true,
                    });
                    setStatus(
                      tr("桌面采集与输入已撤销", "Desktop capture and input consent revoked"),
                    );
                  })
                }
              >
                {tr("撤销桌面同意", "Revoke desktop consent")}</button>
            ) : (
              <button
                className="outline"
                disabled={busy || !ownerAccountId}
                onClick={() =>
                  void action(async () => {
                    await invoke("configure_desktop_consent", {
                      locallyConfirmed: true,
                    });
                    setStatus(
                      tr("已本机确认允许桌面采集与固定输入", "Desktop capture and fixed input locally consented"),
                    );
                  })
                }
              >
                {tr("本机确认启用桌面", "Enable desktop locally")}</button>
            )}
          </div>
          <span>
            {tr("桌面能力默认关闭；启用后仍需 screen.share/desktop.control 授权、平台权限和 CTUN 绑定。撤销会立即关闭后续帧与输入。", "Desktop capability is off by default and still requires the matching grant, OS permission, and CTUN binding.")}</span>
          <div className="modal-actions">
            {offer?.clipboard_consent ? (
              <button
                className="danger-button"
                disabled={busy}
                onClick={() =>
                  void action(async () => {
                    await invoke("revoke_clipboard_consent", {
                      locallyConfirmed: true,
                    });
                    setStatus(tr("剪贴板读写已撤销", "Clipboard consent revoked"));
                  })
                }
              >
                {tr("撤销剪贴板同意", "Revoke clipboard consent")}</button>
            ) : (
              <button
                className="outline"
                disabled={busy || !ownerAccountId}
                onClick={() =>
                  void action(async () => {
                    await invoke("configure_clipboard_consent", {
                      locallyConfirmed: true,
                    });
                    setStatus(tr("已本机确认允许剪贴板读写", "Clipboard consent enabled"));
                  })
                }
              >
                {tr("本机确认启用剪贴板", "Enable clipboard locally")}</button>
            )}
          </div>
          <span>{tr("剪贴板默认关闭；启用后仍需 clipboard.read 或 clipboard.write 授权。", "Clipboard is off by default and still requires a matching grant.")}</span>
          {offer?.pending_direct_session && (
            <div className="scope-banner"><ShieldCheck size={18} /><div><strong>{tr("有新的连接请求", "New connection request")}</strong><span>{tr("请在桌面右下角的连接提示中选择权限并接受或拒绝。", "Choose permissions and accept or decline in the connection prompt at the bottom right of your desktop.")}</span><button className="outline" disabled={busy} onClick={() => void action(() => invoke("present_device_connection_invitation", { sessionId: offer.pending_direct_session }))}>{tr("查看连接请求", "View connection request")}</button></div></div>
          )}
        </div>
      </section>
      <section className="scope-banner">
        <ShieldCheck size={18} />
        <div>
          <strong>{tr("直连入站网络", "Direct inbound networks")}</strong>
          <span>{tr("每行一个 CIDR；只接受 loopback、私有或链路本地网段。留空使用安全默认范围。", "One CIDR per line; only loopback, private, or link-local networks are accepted. Empty uses the safe default.")}</span>
          <textarea
            value={networkText}
            maxLength={2048}
            placeholder="192.168.1.0/24\n10.0.0.0/8"
            onChange={(event) => { networkTextDirty.current = true; setNetworkText(event.target.value); }}
          />
          <div className="modal-actions">
            <button
              className="primary"
              disabled={busy || !ownerAccountId}
              onClick={() => void configureNetworks()}
            >
              {tr("保存网络策略", "Save network policy")}</button>
            <small>
              {networkPolicy.networks.length} {tr("个显式网段", "explicit networks")}</small>
          </div>
        </div>
      </section>
      <section className="scope-banner">
        <HardDrive size={18} />
        <div>
          <strong>
            {tr("本机/LAN 端点：", "Local/LAN endpoint: ")}
            {endpoint?.running ? tr("运行中", "Running") : tr("未运行", "Stopped")}
          </strong>
          <span>
            {endpoint?.reachability ?? tr("状态读取中", "Loading")}
            {endpoint?.expires_at
              ? tr(` · 到期 ${formatDate(endpoint.expires_at)}`, ` · Expires ${formatDate(endpoint.expires_at)}`)
              : ""}
            {tr("。", ". ")}
            {offer?.ready
              ? tr("仅发布本机/LAN 可达性；NAT/TURN 未配置，不承诺公网可达。", "Local/LAN only; NAT/TURN is not configured.")
              : tr("需等待 direct-offer agent 的服务器认证确认后才能启动。", "Wait for direct-offer agent server authentication before starting.")}
          </span>
          <div className="modal-actions">
            {endpoint?.running ? (
              <button
                className="danger-button"
                disabled={busy}
                onClick={() =>
                  void action(async () => {
                    await invoke("stop_local_direct_endpoint");
                    setStatus(tr("已停止接收连接", "Connections stopped"));
                  })
                }
              >
                {tr("取消发布并停止", "Unpublish & stop")}</button>
            ) : (
              <button
                className="primary"
                disabled={
                  busy ||
                  !deviceId ||
                  !offer?.ready ||
                  Boolean(endpoint?.cleanup_pending)
                }
                onClick={() =>
                  void action(async () => {
                    await invoke("start_local_direct_endpoint", {
                      request: { device_id: deviceId },
                    });
                    setStatus(tr("已开启接收连接", "Ready to receive connections"));
                  })
                }
              >
                {tr("发布并启动", "Publish & start")}</button>
            )}
            {endpoint?.cleanup_pending && (
              <button
                className="outline"
                disabled={busy}
                onClick={() =>
                  void action(async () => {
                    await invoke("retry_local_direct_endpoint_cleanup");
                    setStatus(tr("已停止接收连接", "Connections stopped"));
                  })
                }
              >
                {tr("重试撤回", "Retry withdrawal")}</button>
            )}
          </div>
        </div>
      </section>
      <section className="scope-banner">
        <Network size={18} />
        <div>
          <strong>
            {tr("本机端口转发目的地", "Endpoint-owned forward destinations")}</strong>
          <span>
            {tr("仅本机设备所有者可保存 loopback、私有或链路本地地址。它不是远端输入，不支持公网地址、代理或任意目标。", "Local owner only; no public address, proxy, or remote target.")}</span>
          {destinations.length ? (
            destinations.map((destination) => (
              <div className="list-row" key={destination.label}>
                <Network size={15} />
                <div>
                  <strong>{destination.label}</strong>
                  <small>{destination.address}</small>
                </div>
              </div>
            ))
          ) : (
            <Empty
              icon={<Network />}
              text={tr("尚未配置目的地", "No configured destination")}
            />
          )}
          <label className="form-label">
            {tr("标签", "Label")}<input
              value={label}
              maxLength={64}
              placeholder="db_local"
              onChange={(event) => setLabel(event.target.value)}
            />
          </label>
          <div className="profile-grid">
            <label className="form-label">
              {tr("本机私网主机", "Local private host")}<input
                value={host}
                placeholder="127.0.0.1"
                onChange={(event) => setHost(event.target.value)}
              />
            </label>
            <label className="form-label">
              {tr("端口", "Port")}<input
                inputMode="numeric"
                value={port}
                onChange={(event) => setPort(event.target.value)}
              />
            </label>
          </div>
          <label className="check-row">
            <input
              type="checkbox"
              checked={forwardConfirmed}
              onChange={(event) => setForwardConfirmed(event.target.checked)}
              disabled={!ownerAccountId}
            />
            <span>
              {tr("我作为此设备的本机所有者，确认该目的地由本机端点拥有。", "I confirm this endpoint-owned destination locally.")}</span>
          </label>
          <button
            className="primary full"
            disabled={
              busy ||
              !ownerAccountId ||
              !label.trim() ||
              !host.trim() ||
              !port ||
              !forwardConfirmed
            }
            onClick={() => void configureForward()}
          >
            {tr("保存本机目的地", "Save local destination")}</button>
          {!ownerAccountId && (
            <p className="profile-audit">
              {tr("请先登录，等待本机同步完成。", "Sign in and wait for this device to finish syncing.")}</p>
          )}
        </div>
      </section>
      <button
        className="outline full"
        disabled={busy}
        onClick={() => void action(refresh)}
      >
        {tr("刷新状态", "Refresh status")}</button>
      {status && <p className="profile-audit">{localizeMessage(status)}</p>}
    </ModalShell>
  );
}

export function AccountModal({
  close,
  create,
  busy,
}: {
  close: () => void;
  create: (name: string, role: Role) => void;
  busy: boolean;
}) {
  useI18n();
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("Member");
  return (
    <ModalShell title={tr("本地账户", "Local account")} icon={<Users />} close={close}>
      <p>
        {tr("账户身份与能力分离。创建账户不会授予远程访问。", "Identity and capability are separate; creating an account grants no access.")}</p>
      <label className="form-label">
        {tr("显示名称", "Display name")}<input
          autoFocus
          value={name}
          maxLength={80}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      <label className="form-label">
        {tr("角色", "Role")}<select value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="Member">{tr("成员", "Member")}</option>
          <option value="Administrator">{tr("管理员", "Administrator")}</option>
          <option value="Guest">{tr("访客", "Guest")}</option>
        </select>
      </label>
      <div className="modal-actions">
        <button className="outline" onClick={close}>
          {tr("取消", "Cancel")}</button>
        <button
          className="primary"
          disabled={!name.trim() || busy}
          onClick={() => create(name.trim(), role)}
        >
          {tr("创建", "Create")}</button>
      </div>
    </ModalShell>
  );
}
export function GrantModal({
  accounts,
  ownerAccountId,
  claimed,
  close,
  create,
  busy,
}: {
  accounts: Account[];
  ownerAccountId: string | null;
  claimed: boolean;
  close: () => void;
  create: (request: {
    issuer_account_id: string;
    subject_account_id: string;
    capabilities: Capability[];
    requires_local_confirmation: boolean;
    starts_at: string | null;
    expires_at: string;
    max_uses: number | null;
  }) => void;
  busy: boolean;
}) {
  useI18n();
  const issuer = ownerAccountId ?? "";
  const [subject, setSubject] = useState(
    accounts.find((a) => a.id !== issuer)?.id ?? "",
  );
  const [scope, setScope] = useState<Capability[]>(["ssh_bootstrap"]);
  const [local, setLocal] = useState(true);
  const [startsAt, setStartsAt] = useState("");
  const [expiresAt, setExpiresAt] = useState(() => {
    const date = new Date(Date.now() + 60 * 60 * 1000);
    date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
    return date.toISOString().slice(0, 16);
  });
  const [maxUses, setMaxUses] = useState("");
  const toggle = (cap: Capability) =>
    setScope((all) =>
      all.includes(cap) ? all.filter((c) => c !== cap) : [...all, cap],
    );
  return (
    <ModalShell
      title={tr("新建访问授权", "New grant")}
      icon={<KeyRound />}
      close={close}
    >
      <p>
        {tr("选择允许对方使用的功能和有效期。", "Choose what the other person can do and when access expires.")}</p>
      <label className="form-label">
        {tr("签发者", "Issuer")}<input
          readOnly
          value={
            accounts.find((a) => a.id === issuer)?.display_name ??
            tr("本次运行中未知的所有者", "Owner unknown")
          }
        />
      </label>
      <label className="form-label">
        {tr("被授权者", "Subject")}<select value={subject} onChange={(e) => setSubject(e.target.value)}>
          {accounts
            .filter((a) => a.id !== issuer)
            .map((a) => (
              <option key={a.id} value={a.id}>
                {a.display_name} · {a.id}
              </option>
            ))}
        </select>
      </label>
      <div className="scope-checks">
        {grantableCapabilities.map((c) => (
          <label key={c.id}>
            <input
              type="checkbox"
              checked={scope.includes(c.id)}
              onChange={() => toggle(c.id)}
            />
            {c.label}
          </label>
        ))}
      </div>
      <label className="check-row">
        <input
          type="checkbox"
          checked={local}
          onChange={(e) => setLocal(e.target.checked)}
        />
        <span>
          {tr("每次使用均要求本机确认", "Require local confirmation each use")}</span>
      </label>
      <label className="form-label">
        {tr("开始时间（可选）", "Start time (optional)")}<input type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} />
      </label>
      <label className="form-label">
        {tr("到期时间", "Expiry time")}<input type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} required />
      </label>
      <label className="form-label">
        {tr("使用次数（可选）", "Max uses (optional)")}<input type="number" min="1" value={maxUses} onChange={(e) => setMaxUses(e.target.value)} placeholder={tr("不限制", "unlimited")} />
      </label>
      <div className="modal-actions">
        <button className="outline" onClick={close}>
          {tr("取消", "Cancel")}</button>
        <button
          className="primary"
          disabled={!claimed || !issuer || !subject || !scope.length || busy}
          onClick={() =>
            create({
              issuer_account_id: issuer,
              subject_account_id: subject,
              capabilities: scope,
              requires_local_confirmation: local,
              starts_at: startsAt ? new Date(startsAt).toISOString() : null,
              expires_at: new Date(expiresAt).toISOString(),
              max_uses: maxUses ? Number(maxUses) : null,
            })
          }
        >
          {tr("签发", "Issue")}</button>
      </div>
    </ModalShell>
  );
}

type EndpointCleanupStatus = { remote_cleanup_pending: boolean };
export function ControlPlaneModal({
  close,
  deviceId,
  onLogout,
  onAuthenticated,
  onConfigured,
  mode = "login",
}: {
  close: () => void;
  deviceId: string;
  onLogout: (remoteCleanupPending: boolean) => void;
  onAuthenticated?: () => void;
  onConfigured?: (config: ControlPlaneConfig) => void;
  mode?: "login" | "security" | "mfa";
}) {
  useI18n();
  const [url, setUrl] = useState("https://aixnn.com");
  const [emailCode, setEmailCode] = useState("");
  const [emailCodeSent, setEmailCodeSent] = useState(false);
  const [codeExpiresAt, setCodeExpiresAt] = useState("");
  const [resendAt, setResendAt] = useState(0);
  const [resendSeconds, setResendSeconds] = useState(0);
  const [loginMethod, setLoginMethod] = useState<"password" | "code">("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [logoutRequired, setLogoutRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaEnabled, setMfaEnabled] = useState<boolean | null>(null);
  const [enrollment, setEnrollment] = useState<{
    enrollment_id: string;
    secret: string;
    otpauth_uri: string;
    expires_at: string;
  } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [status, setStatus] = useState("");
  const [statusIsError, setStatusIsError] = useState(false);
  const [config, setConfig] = useState<ControlPlaneConfig | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  useEffect(() => {
    void invoke<ControlPlaneConfig>("control_plane_config")
      .then((value) => {
        setConfig(value);
        if (value.email) setEmail(value.email);
        setUrl(value.base_url);
        if (value.authenticated && mode === "mfa") void refreshMfa().catch(error => { setStatusIsError(true); setStatus(localizeError(error)); });
        if (value.authenticated && mode === "login") { if (onAuthenticated) onAuthenticated(); else close(); }
      })
      .catch(() => { setStatusIsError(true); setStatus(tr("暂时无法加载，请关闭后重试。", "Unable to load. Close this page and try again.")); });
  }, []);
  useEffect(() => {
    const tick = () => setResendSeconds(Math.max(0, Math.ceil((resendAt - Date.now()) / 1000)));
    tick();
    if (!resendAt) return;
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [resendAt]);
  const action = async (work: () => Promise<void>, operation: AuthOperation = "security") => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setStatus("");
    setStatusIsError(false);
    try { await work(); }
    catch (error) {
      setStatusIsError(true);
      const message = operation ? authFailureMessage(error, operation) : null;
      setStatus(message ? tr(...message) : localizeError(error));
    } finally { busyRef.current = false; setBusy(false); }
  };
  const logout = async () => {
    setLogoutRequired(true);
    const result = await invoke<EndpointCleanupStatus>("control_plane_logout");
    onLogout(result.remote_cleanup_pending);
  };
  const configure = () =>
    action(async () => {
      const next = await invoke<ControlPlaneConfig>("configure_control_plane", {
        baseUrl: url,
      });
      setConfig(next);
      onConfigured?.(next);
      setEmailCodeSent(false);
      if (mode === "security" && !next.authenticated) return logout();
      setEmailCode("");
      setPassword("");
      setStatus(tr("服务器地址 已保存于本次运行", "URL configured for this run"));
    });
  const health = () =>
    action(async () => {
      const result = await invoke<{ status: string; service: string }>(
        "control_plane_health",
      );
      setStatus(`${result.service}: ${result.status}`);
    });
  const sendEmailCode = () => action(async () => {
    const expires = await invoke<string>("control_plane_request_email_signin", { email: email.trim() });
    setEmailCodeSent(true);
    setEmailCode("");
    setCodeExpiresAt(expires);
    setResendAt(Date.now() + 30_000);
    setStatus(tr(`登录验证码已发送至 ${email.trim()}，10 分钟内有效。请查收邮件（包括垃圾邮件）。`, `A sign-in code was sent to ${email.trim()}. It expires in 10 minutes. Check your inbox and spam folder.`));
  }, "email_send");
  const refreshMfa = async () => {
    const current = await invoke<{ enabled: boolean }>(
      "control_plane_mfa_status",
    );
    setMfaEnabled(current.enabled);
  };
  const login = () => action(async () => {
    const result = await invoke<{ status: "authenticated" | "mfa_required"; account_id?: string; expires_at: string }>(loginMethod === "password" ? "control_plane_login" : "control_plane_confirm_email_signin", loginMethod === "password" ? { email: email.trim(), password } : { code: emailCode.trim() });
    setEmailCode("");
    if (result.status === "mfa_required") {
      setMfaRequired(true);
      setStatus(tr("你的账户已启用双重验证，请输入验证器代码或恢复代码完成登录。", "Your account requires two-factor authentication. Enter your authenticator or recovery code to finish signing in."));
      return;
    }
    setPassword("");
    if (onAuthenticated) onAuthenticated(); else close();
  }, loginMethod === "password" ? "password_login" : "email_confirm");
  const verifyMfa = () =>
    action(async () => {
      const result = await invoke<{ account_id: string; expires_at: string }>(
        "control_plane_verify_mfa",
        { code: mfaCode },
      );
      setMfaCode("");
      setMfaRequired(false);
      setConfig((current) =>
        current
          ? { ...current, authenticated: true, account_id: result.account_id }
          : current,
      );
      setPassword("");
      if (onAuthenticated) onAuthenticated(); else close();
    }, "mfa");
  const requestReset = () =>
    action(async () => {
      await invoke("control_plane_request_password_reset", { email: email.trim() });
      setStatus(
        mode === "login" ? tr("重置请求已提交。如果账号已存在，请查收最新的重置邮件并在 15 分钟内设置密码。首次使用请切换到验证码登录，登录后即可设置密码。", "Reset requested. If your account exists, open the latest reset email within 15 minutes. For first-time use, switch to code sign-in and set a password afterward.") : tr("密码重置邮件已发送，请在 15 分钟内打开最新邮件中的链接设置新密码。", "A password reset email was sent. Open the latest link within 15 minutes to set your new password."),
      );
    }, "reset_request");
  const beginTotp = () =>
    action(async () => {
      setRecoveryCodes([]);
      setEnrollment(
        await invoke<{
          enrollment_id: string;
          secret: string;
          otpauth_uri: string;
          expires_at: string;
        }>("control_plane_start_totp_enrollment"),
      );
      setMfaCode("");
      setStatus(
        tr("在验证器应用中添加账号，输入下方密钥，再填写应用显示的验证码。", "Add an account in your authenticator using the key below, then enter its verification code."),
      );
    });
  const confirmTotp = () =>
    action(async () => {
      if (!enrollment)
        throw new Error(tr("请先点击开启双重验证。", "Choose Enable two-factor authentication first."));
      const result = await invoke<{ recovery_codes: string[] }>(
        "control_plane_verify_totp_enrollment",
        { enrollmentId: enrollment.enrollment_id, code: mfaCode },
      );
      setMfaCode("");
      setEnrollment(null);
      setRecoveryCodes(result.recovery_codes);
      setMfaEnabled(true);
      setStatus(
        tr("双重验证已开启，请保存恢复代码。", "Two-factor authentication is on. Save your recovery codes."),
      );
    });
  const rotateRecoveryCodes = () =>
    action(async () => {
      const result = await invoke<{ recovery_codes: string[] }>(
        "control_plane_rotate_recovery_codes",
        { password, code: mfaCode },
      );
      setPassword("");
      setMfaCode("");
      setRecoveryCodes(result.recovery_codes);
      setStatus(
        tr("新的恢复代码已生成，请保存并替换旧代码。", "Save the new recovery codes and replace the old ones."),
      );
    });
  const disableTotp = () =>
    action(async () => {
      await invoke("control_plane_disable_totp", { password, code: mfaCode });
      setPassword("");
      setMfaCode("");
      setMfaEnabled(false);
      setRecoveryCodes([]);
      await logout();
    });
  const content = (
    <>
      {mode !== "login" && <button className="text-button" disabled={busy} onClick={close}>{tr("‹ 返回账号信息", "‹ Back to account")}</button>}
      {/* 登录弹窗采用居中轻量 Hero 与分割线布局，聚焦主登录动作；安全设置模式沿用紧凑横幅。 */}
      {mode === "login" ? (
        <div className="auth-hero">
          {/* 登录弹窗头部统一替换为毛绒卡通蜘蛛品牌图标 */}
          <div className="auth-emblem" aria-hidden="true"><SpiderLogo size={44} className="auth-spider-logo" /></div>
          <h3>{tr("登录 aixnn", "Sign in to aixnn")}</h3>
          <p>{tr("登录有效期为 30 天，关闭应用后仍可保持登录。", "Stay signed in for 30 days, including after restarting the app.")}</p>
        </div>
      ) : mode !== "mfa" && <ArtBanner compact title={tr("守护你的账户", "Keep your account safe")} description={tr("通过邮箱修改你的登录密码。", "Change your sign-in password by email.")} />}
      {status && <p role={statusIsError ? "alert" : "status"} aria-live="polite" className={statusIsError ? "profile-audit account-error" : "profile-audit"}>{localizeMessage(status)}</p>}
      {logoutRequired && !busy && <button className="primary" onClick={() => action(logout)}>{tr("重试退出账号", "Retry sign-out")}</button>}
      {mode === "login" && loginMethod === "code" && <p className="hint">{tr("验证码有效期为 10 分钟，重新发送后旧验证码失效。", "Codes expire in 10 minutes. Sending a new code invalidates the previous one.")}</p>}
      {mode === "login" && !config?.authenticated && <>
        {mfaRequired ? <>
          <p>{tr("请输入验证器中的验证码，或使用恢复代码登录。", "Enter a code from your authenticator or use a recovery code.")}</p>
          <label className="form-label">{tr("验证器代码或恢复代码", "Authenticator or recovery code")}<input autoComplete="one-time-code" value={mfaCode} disabled={busy} onChange={event => setMfaCode(event.target.value)} /></label>
          <button className="primary full" disabled={busy || !mfaCode.trim()} onClick={verifyMfa}><ShieldCheck size={15} aria-hidden="true" />{tr("验证并登录", "Verify and sign in")}</button>
          <button className="text-button" disabled={busy} onClick={() => { setMfaRequired(false); setMfaCode(""); setEmailCodeSent(false); setStatus(""); }}>{tr("返回登录", "Back to sign-in")}</button>
        </> : <>
          <label className="form-label">{tr("邮箱", "Email")}<input type="email" autoComplete="email" value={email} disabled={busy || (loginMethod === "code" && emailCodeSent)} onChange={event => setEmail(event.target.value)} /></label>
          {loginMethod === "password" && <label className="form-label">{tr("密码", "Password")}<input type="password" autoComplete="current-password" disabled={busy} value={password} onChange={event => setPassword(event.target.value)} /></label>}
          {loginMethod === "code" && emailCodeSent && <label className="form-label">{tr("6 位登录验证码", "Six-digit sign-in code")}<input autoComplete="one-time-code" inputMode="numeric" maxLength={6} value={emailCode} disabled={busy} onChange={event => setEmailCode(event.target.value.replace(/\D/g, "").slice(0, 6))} /></label>}
          {loginMethod === "code" && emailCodeSent && <p className="hint">{tr(`验证码已发至 ${email.trim()}，请使用最新邮件中的验证码。有效期至 ${new Date(codeExpiresAt).toLocaleTimeString()}。`, `Use the latest code sent to ${email.trim()}. It expires at ${new Date(codeExpiresAt).toLocaleTimeString()}.`)}</p>}
          <div className="auth-stack">
            {loginMethod === "password" ? <button className="primary full" disabled={busy || !email.trim() || !password} onClick={login}><LogIn size={15} aria-hidden="true" />{tr("密码登录", "Sign in with password")}</button> : <>
              {emailCodeSent && <button className="primary full" disabled={busy || !/^\d{6}$/.test(emailCode)} onClick={login}><ShieldCheck size={15} aria-hidden="true" />{tr("验证并登录", "Verify and sign in")}</button>}
              <button className={emailCodeSent ? "outline full" : "primary full"} disabled={busy || resendSeconds > 0 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())} onClick={sendEmailCode}><Mail size={15} aria-hidden="true" />{resendSeconds > 0 ? tr(`${resendSeconds} 秒后重新发送`, `Resend in ${resendSeconds}s`) : emailCodeSent ? tr("重新发送验证码", "Resend code") : tr("发送登录验证码", "Send sign-in code")}</button>
            </>}
            {/* 用细分割线分隔主登录 CTA 与备选登录方式，呼应现代简约登录面板层次。 */}
            <div className="auth-divider"><span>{tr("或使用其他方式登录", "or continue another way")}</span></div>
            <button className="outline full" type="button" disabled={busy} onClick={() => { setLoginMethod(loginMethod === "password" ? "code" : "password"); setPassword(""); setEmailCode(""); setEmailCodeSent(false); setStatus(""); }}>
              {loginMethod === "password" ? tr("使用验证码登录", "Sign in with a code") : tr("使用密码登录", "Sign in with a password")}
            </button>
          </div>
          {(loginMethod === "password" || (loginMethod === "code" && emailCodeSent)) && (
            <div className="auth-secondary-links">
              {loginMethod === "password" && <button className="auth-link" type="button" disabled={busy || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())} onClick={requestReset}>{tr("忘记密码", "Forgot password")}</button>}
              {loginMethod === "code" && emailCodeSent && <button className="auth-link" type="button" disabled={busy} onClick={() => { setEmailCodeSent(false); setEmailCode(""); setStatus(""); }}>{tr("更换邮箱", "Use another email")}</button>}
            </div>
          )}
        </>}
      </>}
      {mode === "login" && <details>
        <summary>{tr("自定义服务器（可选）", "Custom server (optional)")}</summary>
        <label className="form-label">
          {tr("服务器地址", "Server address")}<input
            value={url}
            placeholder="https://aixnn.com"
            onChange={(e) => setUrl(e.target.value)}
          />
        </label>
        <div className="modal-actions">
          <button
            className="outline"
            disabled={busy || !url.trim()}
            onClick={configure}
          >
            {tr("保存", "Save")}</button>
          <button
            className="primary"
            disabled={busy || !config?.base_url}
            onClick={health}
          >
            {tr("测试连接", "Test connection")}</button>
        </div>
      </details>}
      {mode !== "login" && !logoutRequired && config?.authenticated && <>
      <label className="form-label">{tr("账户邮箱", "Account email")}<input type="email" value={email} disabled={busy || !!config.email} onChange={event => setEmail(event.target.value)} /></label>
      <section className="scope-banner">
        <ShieldCheck size={18} />
        <div>
          <strong>{mode === "mfa" ? tr("双重验证", "Two-factor authentication") : tr("修改密码", "Change password")}</strong>
          {mode === "mfa" && <span>
            {tr("开启后，登录时可能需要输入验证器中的验证码。请妥善保存恢复代码，以便在手机不可用时登录。", "You may be asked for a code from your authenticator when signing in. Keep your recovery codes in case you lose access to your phone.")}</span>}
          {mode === "mfa" && mfaEnabled === true && <label className="form-label">{tr("当前密码", "Current password")}<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} /></label>}
          {mode === "security" && <>
            <p>{tr("我们会向你的邮箱发送修改密码的链接，请打开邮件并按提示设置新密码。", "We will email you a link. Open it and follow the steps to choose a new password.")}</p>
            <button className="primary" disabled={busy || !email} onClick={requestReset}>{tr("发送修改密码邮件", "Send password change email")}</button>
          </>}
          {mode === "mfa" && <>
          {mfaEnabled === null && <p role="status">{tr("正在加载…", "Loading…")}</p>}
          {(mfaEnabled || enrollment) && <label className="form-label">
            {tr("认证代码或恢复代码", "Authenticator or recovery code")}<input
              autoComplete="one-time-code"
              value={mfaCode}
              onChange={(event) => setMfaCode(event.target.value)}
            />
          </label>}
          {mode === "mfa" && config?.authenticated && (
            <div className="modal-actions">
              <button
                className="outline"
                disabled={busy}
                onClick={() =>
                  void refreshMfa().catch((error) => setStatus(localizeError(error)))
                }
              >
                {tr("刷新状态", "Refresh status")}</button>
              {mfaEnabled === false && !enrollment && (
                <button className="primary" disabled={busy} onClick={beginTotp}>
                  {tr("开启双重验证", "Enable two-factor authentication")}</button>
              )}
              {mfaEnabled && (
                <>
                  <button
                    className="outline"
                    disabled={busy || !password || !mfaCode}
                    onClick={rotateRecoveryCodes}
                  >
                    {tr("生成新的恢复代码", "Generate new recovery codes")}</button>
                  <button
                    className="danger-button"
                    disabled={busy || !password || !mfaCode}
                    onClick={disableTotp}
                  >
                    {tr("关闭双重验证", "Disable two-factor authentication")}</button>
                </>
              )}
            </div>
          )}
          {enrollment && (
            <section className="security-note">
              <LockKeyhole size={17} />
              <p>
                {tr("在验证器中输入此密钥：", "Enter this key in your authenticator: ")}<code>{enrollment.secret}</code>
                <br />
                {tr("到期：", "Expires: ")}{formatDate(enrollment.expires_at)}{tr("。验证后密钥不再显示。", ". The key is not shown after verification.")}</p>
              <button
                className="primary"
                disabled={busy || !mfaCode}
                onClick={confirmTotp}
              >
                {tr("验证并启用", "Verify & enable")}</button>
            </section>
          )}
          {recoveryCodes.length > 0 && (
            <section className="security-note">
              <ShieldAlert size={17} />
              <p>
                <strong>
                  {tr("立即离线保存这些一次性恢复代码；关闭此窗口后它们不会再次显示。", "Save these one-time recovery codes offline now; they will not be shown again after this view closes.")}</strong>
              </p>
              <pre className="config-preview">{recoveryCodes.join("\n")}</pre>
            </section>
          )}
          </>}
        </div>
      </section></>}
    </>
  );
  const blockClose = busy && (mode === "mfa" || logoutRequired);
  return <ModalShell title={mode === "mfa" ? tr("双重验证", "Two-factor authentication") : mode === "security" ? tr("修改密码", "Change password") : tr("登录 aixnn", "Sign in to aixnn")} icon={<Network />} close={() => { if (!blockClose) close(); }} closeDisabled={blockClose} wide={mode !== "login"} className={mode === "login" ? "auth-modal" : ""}>{content}</ModalShell>;
}

export function ProfileModal({
  snapshot,
  accounts,
  grants,
  close,
}: {
  snapshot: Snapshot | null;
  accounts: Account[];
  grants: Grant[];
  close: () => void;
}) {
  useI18n();
  const [tab, setTab] = useState<"ssh" | "sftp" | "mcp" | "bootstrap">("ssh");
  const [output, setOutput] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [sshKeys, setSshKeys] = useState<ManagedSshKey[]>([]);
  const [sshConfirm, setSshConfirm] = useState(false);
  const [sshKeyId, setSshKeyId] = useState("aixnn-key-1");
  const [sshKeyLabel, setSshKeyLabel] = useState("aixnn local key");
  const [sshExpiry, setSshExpiry] = useState("");
  const [sshScope, setSshScope] = useState<Capability[]>(["ssh_terminal"]);
  const [ssh, setSsh] = useState({
    profile_id: "aixnn-local",
    alias: "aixnn-local",
    host_name: "127.0.0.1",
    user: "local",
    port: "22",
  });
  const [sshConfigPath, setSshConfigPath] = useState("");
  const [sshConfigConfirmed, setSshConfigConfirmed] = useState(false);
  const [bootstrapPlatform, setBootstrapPlatform] =
    useState<BootstrapPlatform | null>(null);
  const [bootstrapPlan, setBootstrapPlan] = useState<BootstrapPlan | null>(
    null,
  );
  const [macosPlan, setMacosPlan] = useState<MacosBootstrapPlan | null>(null);
  const [macosResult, setMacosResult] = useState<MacosBootstrapResult | null>(
    null,
  );
  const [nativePlan, setNativePlan] = useState<NativeBootstrapPlan | null>(
    null,
  );
  const [nativeResult, setNativeResult] =
    useState<NativeBootstrapResult | null>(null);
  const [bootstrapConfirmed, setBootstrapConfirmed] = useState(false);
  const [bootstrapAccountId, setBootstrapAccountId] = useState(
    accounts[0]?.id ?? "",
  );
  const [bootstrapGrantId, setBootstrapGrantId] = useState(
    grants.find((g) => (g.capabilities as string[]).includes("ssh_bootstrap"))
      ?.id ?? "",
  );
  const [mcpProfileId, setMcpProfileId] = useState("");
  const [mcpTools, setMcpTools] = useState<string[]>([]);
  const [mcpRevoked, setMcpRevoked] = useState(false);
  const [grantId, setGrantId] = useState(grants[0]?.id ?? "");
  const grant = grants.find((item) => item.id === grantId);
  const subject = accounts.find((a) => a.id === grant?.subject);
  const refreshKeys = async () => {
    setSshKeys(await invoke<ManagedSshKey[]>("list_managed_ssh_keys"));
  };
  useEffect(() => {
    void refreshKeys().catch((error) =>
      setStatus(localizeError(error)),
    );
  }, []);
  const action = async (work: () => Promise<void>) => {
    setBusy(true);
    setStatus("");
    try {
      await work();
    } catch (error) {
      setStatus(localizeError(error));
    } finally {
      setBusy(false);
    }
  };
  const sshProfile = () => ({
    ...ssh,
    port: ssh.port ? Number(ssh.port) : null,
    identity_file: null,
  });
  const previewSsh = () =>
    action(async () => {
      const preview = await invoke<SshPreview>("preview_managed_ssh_block", {
        existingConfig: "",
        profile: sshProfile(),
      });
      setOutput(preview.managed_block);
    });
  const applySshConfig = (migrate: boolean) =>
    action(async () => {
      const configPath = sshConfigPath.trim();
      if (
        !configPath ||
        configPath.length > 512 ||
        !configPath.startsWith("/") ||
        /[\0\r\n]/.test(configPath)
      )
        throw new Error(
          tr("请输入绝对 SSH 配置路径；不会发现或读取其他路径", "Enter an absolute SSH config path; no path discovery or reads are performed"),
        );
      if (!sshConfigConfirmed)
        throw new Error(
          tr("写入 SSH 配置需要本机确认", "Local confirmation is required before writing SSH config"),
        );
      const command = migrate
        ? "migrate_legacy_managed_ssh_block"
        : "apply_managed_ssh_block";
      const preview = await invoke<SshPreview>(command, {
        request: { config_path: configPath, profile: sshProfile(), locally_confirmed: true },
      });
      setOutput(preview.managed_block);
      setSshConfigConfirmed(false);
      setStatus(tr(`${migrate ? "旧 SSH 配置块已迁移" : "受管 SSH 配置块已应用"} · ${configPath}`, `${migrate ? "Legacy SSH block migrated" : "SSH managed block applied"} · ${configPath}`));
    });
  const createKey = () =>
    action(async () => {
      if (!sshConfirm)
        throw new Error(
          tr("创建 SSH 密钥需要本机确认", "Local confirmation is required"),
        );
      const key = await invoke<ManagedSshKey>("create_managed_ssh_key", {
        request: {
          key_id: sshKeyId.trim(),
          label: sshKeyLabel.trim(),
          scope: sshScope,
          expires_at: sshExpiry ? new Date(sshExpiry).toISOString() : null,
          locally_confirmed: true,
        },
      });
      setSshKeys((current) => [...current, key]);
      setStatus(
        tr("连接密钥已创建", "Connection key created"),
      );
    });
  const keyAction = (
    command:
      | "rotate_managed_ssh_key"
      | "revoke_managed_ssh_key"
      | "delete_managed_ssh_key",
    keyId: string,
  ) =>
    action(async () => {
      await invoke(command, {
        request: { key_id: keyId, locally_confirmed: sshConfirm },
      });
      await refreshKeys();
      setStatus(tr(`${command === "rotate_managed_ssh_key" ? "轮换" : command === "revoke_managed_ssh_key" ? "撤销" : "删除"}已在本机完成`, `${command === "rotate_managed_ssh_key" ? "Rotation" : command === "revoke_managed_ssh_key" ? "Revocation" : "Deletion"} completed locally`));
    });
  const previewAuthorizedKey = (keyId: string) =>
    action(async () => {
      const preview = await invoke<{
        entry: string;
        fingerprint: string;
        remote_write_performed: boolean;
      }>("preview_restricted_authorized_key", {
        request: { key_id: keyId, locally_confirmed: sshConfirm },
      });
      setOutput(tr(
        `${preview.entry}\n\n指纹：${preview.fingerprint}\n已远端写入：${preview.remote_write_performed ? "是" : "否"}`,
        `${preview.entry}\n\nFingerprint: ${preview.fingerprint}\nRemote write performed: ${preview.remote_write_performed ? "yes" : "no"}`,
      ));
    });
  const detectBootstrap = () =>
    action(async () => {
      const detected = await invoke<BootstrapPlatform>(
        "detect_ssh_bootstrap_platform",
      );
      setBootstrapPlatform(detected);
      setStatus(
        tr("仅读取粗粒度平台事实；未探测配置、网络或权限", "Coarse platform preflight only; no config, network, or privilege probe"),
      );
    });
  const bootstrapRequest = () => {
    if (
      !snapshot?.device_id ||
      !bootstrapAccountId ||
      (!bootstrapConfirmed && !bootstrapGrantId)
    )
      throw new Error(
        tr("选择账户并确认本机，或提供有效 ssh.bootstrap 授权", "Select an account and confirm locally, or provide an active ssh.bootstrap grant"),
      );
    return {
      access_grant_id: bootstrapGrantId,
      account_id: bootstrapAccountId,
      device_id: snapshot.device_id,
      locally_confirmed: bootstrapConfirmed,
    };
  };
  const planBootstrap = () =>
    action(async () => {
      const plan = await invoke<BootstrapPlan>("plan_ssh_bootstrap", {
        request: bootstrapRequest(),
      });
      setBootstrapPlan(plan);
      setOutput(JSON.stringify(plan, null, 2));
    });
  const planMacosBootstrap = () =>
    action(async () => {
      const plan = await invoke<MacosBootstrapPlan>(
        "plan_macos_ssh_bootstrap",
        { request: bootstrapRequest() },
      );
      setMacosPlan(plan);
      setMacosResult(null);
      setBootstrapConfirmed(false);
      setOutput(plan.configuration_preview);
    });
  const executeMacosBootstrap = () =>
    action(async () => {
      if (!macosPlan?.status.supported || !bootstrapConfirmed)
        throw new Error(tr("需要 macOS 计划和新的本机确认", "macOS plan and fresh local confirmation are required"));
      const result = await invoke<MacosBootstrapResult>(
        "execute_macos_ssh_bootstrap",
        {
          request: {
            access_grant_id: bootstrapGrantId,
            account_id: bootstrapAccountId,
            device_id: snapshot?.device_id ?? "",
            locally_confirmed: true,
            configuration_sha256: macosPlan.configuration_sha256,
          },
        },
      );
      setMacosResult(result);
      setBootstrapConfirmed(false);
      setOutput(result.audit_summary);
    });
  const rollbackMacosBootstrap = () =>
    action(async () => {
      if (!macosResult || !bootstrapConfirmed)
        throw new Error(
          tr("请先完成终端连接设置，再确认继续。", "Complete terminal setup first, then confirm to continue."),
        );
      const result = await invoke<string>("rollback_macos_ssh_bootstrap", {
        request: {
          access_grant_id: bootstrapGrantId,
          account_id: bootstrapAccountId,
          device_id: snapshot?.device_id ?? "",
          locally_confirmed: true,
          backup_path: macosResult.backup_path,
          remove_configuration: !macosResult.previous_file_existed,
        },
      });
      setBootstrapConfirmed(false);
      setMacosResult(null);
      setOutput(result);
    });
  const platformCommand = (prefix: "plan" | "execute" | "rollback") => {
    if (bootstrapPlatform?.operating_system === "linux")
      return `${prefix}_linux_ssh_bootstrap`;
    if (bootstrapPlatform?.operating_system === "windows")
      return `${prefix}_windows_ssh_bootstrap`;
    throw new Error(tr("需要 Linux 或 Windows 平台预检", "Linux or Windows platform preflight is required"));
  };
  const planNativeBootstrap = () =>
    action(async () => {
      const plan = await invoke<NativeBootstrapPlan>(platformCommand("plan"), {
        request: bootstrapRequest(),
      });
      setNativePlan(plan);
      setNativeResult(null);
      setMacosPlan(null);
      setMacosResult(null);
      setBootstrapConfirmed(false);
      setOutput(plan.configuration_preview);
    });
  const executeNativeBootstrap = () =>
    action(async () => {
      if (!nativePlan || !bootstrapConfirmed)
        throw new Error(
          tr("需要已审阅的 Linux/Windows 计划和新的本机确认", "A reviewed Linux/Windows plan and fresh local confirmation are required"),
        );
      const result = await invoke<NativeBootstrapResult>(
        platformCommand("execute"),
        {
          request: {
            access_grant_id: bootstrapGrantId,
            account_id: bootstrapAccountId,
            device_id: snapshot?.device_id ?? "",
            locally_confirmed: true,
            configuration_sha256: nativePlan.configuration_sha256,
          },
        },
      );
      setNativeResult(result);
      setBootstrapConfirmed(false);
      setOutput(result.audit_summary);
    });
  const rollbackNativeBootstrap = () =>
    action(async () => {
      if (!nativeResult || !bootstrapConfirmed)
        throw new Error(
          tr("请先完成终端连接设置，再确认继续。", "Complete terminal setup first, then confirm to continue."),
        );
      const result = await invoke<string>(platformCommand("rollback"), {
        request: {
          access_grant_id: bootstrapGrantId,
          account_id: bootstrapAccountId,
          device_id: snapshot?.device_id ?? "",
          locally_confirmed: true,
          backup_path: nativeResult.backup_path,
          remove_configuration: !nativeResult.previous_file_existed,
          prior_service_state: nativeResult.prior_service_state,
        },
      });
      setBootstrapConfirmed(false);
      setNativeResult(null);
      setOutput(result);
    });
  const previewMcp = () =>
    action(async () => {
      if (!grant || !snapshot || !subject)
        throw new Error(
          tr("需要有效授权、设备和账户", "Active grant, device, and account are required"),
        );
      const profileId = `mcp-${grant.id}-${Date.now()}`;
      const config = await invoke<string>("create_local_mcp_profile", {
        request: {
          id: profileId,
          account_id: subject.id,
          device_id: snapshot.device_id,
          grant_id: grant.id,
          target_os_user: "local",
          host_alias: "aixnn-local",
          scope: grant.capabilities,
          expires_at: new Date(Date.now() + 86400000).toISOString(),
        },
      });
      setMcpProfileId(profileId);
      setMcpRevoked(false);
      setOutput(config);
      setMcpTools(
        await invoke<string[]>("effective_local_mcp_tools", { profileId }),
      );
    });
  const refreshMcpTools = () =>
    action(async () => {
      if (!mcpProfileId)
        throw new Error(tr("尚未创建本地 MCP profile", "No local MCP profile"));
      setMcpTools(
        await invoke<string[]>("effective_local_mcp_tools", {
          profileId: mcpProfileId,
        }),
      );
    });
  const revokeMcp = () =>
    action(async () => {
      if (!mcpProfileId)
        throw new Error(tr("尚未创建本地 MCP profile", "No local MCP profile"));
      await invoke("revoke_local_mcp_profile", { profileId: mcpProfileId });
      setMcpRevoked(true);
      setMcpTools([]);
      setStatus(
        tr("MCP profile 已撤销；有效工具清空", "MCP profile revoked; effective tools cleared"),
      );
    });
  const toggleScope = (value: Capability) =>
    setSshScope((current) =>
      current.includes(value)
        ? current.filter((item) => item !== value)
        : [...current, value],
    );
  return (
    <ModalShell
      title={tr("配置预览", "Configuration preview")}
      icon={<FileCode2 />}
      close={close}
      wide
    >
      <div className="segmented compact">
        <button
          className={tab === "ssh" ? "selected" : ""}
          onClick={() => setTab("ssh")}
        >
          {tr("SSH 密钥/块", "Keys")}</button>
        <button
          className={tab === "sftp" ? "selected" : ""}
          onClick={() => setTab("sftp")}
        >
          SFTP
        </button>
        <button
          className={tab === "bootstrap" ? "selected" : ""}
          onClick={() => setTab("bootstrap")}
        >
          {tr("引导配置", "Bootstrap")}
        </button>
        <button
          className={tab === "mcp" ? "selected" : ""}
          onClick={() => setTab("mcp")}
        >
          MCP
        </button>
      </div>
      {tab === "ssh" && (
        <>
          <p>
            {tr("创建连接密钥后，按下方提示完成终端连接设置。", "Create a connection key, then follow the steps below.")}</p>
          <div className="profile-grid">
            {(
              [
                ["profile_id", "配置 ID", "Profile ID"],
                ["alias", "主机别名", "Host alias"],
                ["host_name", "主机名", "Host name"],
                ["user", "系统用户", "OS user"],
                ["port", "端口", "Port"],
              ] as const
            ).map(([key, zh, en]) => (
              <label className="form-label" key={key}>
                {tr(zh, en)}
                <input
                  value={ssh[key]}
                  onChange={(e) =>
                    setSsh((value) => ({ ...value, [key]: e.target.value }))
                  }
                />
              </label>
            ))}
          </div>
          <button
            className="primary full"
            disabled={busy}
            onClick={() => void previewSsh()}
          >
            <Terminal size={16} />
            {tr("生成 SSH 预览", "Preview SSH")}</button>
          <section className="scope-banner">
            <FileCode2 size={18} />
            <div>
              <strong>{tr("应用本机 SSH 配置块", "Apply local SSH block")}</strong>
              <span>
                {tr("仅写入您明确选择的本地文件路径；不会读取 ~/.ssh、发现路径或启动 SSH。遇到 legacy AixLink 块时，请单独选择迁移。", "Writes only to the exact local path you select; it never discovers ~/.ssh or starts SSH. Choose migration separately for a legacy AixLink block.")}</span>
              <label className="form-label">
                {tr("精确配置路径", "Exact config path")}<input
                  value={sshConfigPath}
                  maxLength={512}
                  placeholder="/Users/name/.ssh/config"
                  onChange={(event) => setSshConfigPath(event.target.value)}
                />
              </label>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={sshConfigConfirmed}
                  onChange={(event) =>
                    setSshConfigConfirmed(event.target.checked)
                  }
                />
                <span>
                  {tr("我确认在本机写入此 SSH 配置文件。", "I confirm writing this SSH config file locally.")}</span>
              </label>
              <div className="modal-actions">
                <button
                  className="primary"
                  disabled={
                    busy || !sshConfigConfirmed || !sshConfigPath.trim()
                  }
                  onClick={() => void applySshConfig(false)}
                >
                  {tr("应用 managed 块", "Apply block")}</button>
                <button
                  className="outline"
                  disabled={
                    busy || !sshConfigConfirmed || !sshConfigPath.trim()
                  }
                  onClick={() => void applySshConfig(true)}
                >
                  {tr("迁移 legacy 块", "Migrate legacy")}</button>
              </div>
            </div>
          </section>
          <div className="divider" />
          <section className="scope-banner">
            <KeyRound size={18} />
            <div>
              <strong>{tr("受管 SSH 密钥", "Managed SSH keys")}</strong>
              <span>
                {tr("连接密钥由系统安全保存。", "Your system stores connection keys securely.")}</span>
              {sshKeys.length ? (
                sshKeys.map((key) => (
                  <div className="list-row" key={key.id}>
                    <KeyRound size={15} />
                    <div>
                      <strong>
                        {key.label} · {key.id}
                      </strong>
                      <small>
                        {key.fingerprint} · {tr("范围：", "Scope: ")}{key.scope.join(", ")} ·{" "}
                        {key.revoked_at ? tr("已撤销", "Revoked") : tr("有效", "Active")}
                      </small>
                      <div className="modal-actions">
                        <button
                          className="outline"
                          disabled={
                            busy || !sshConfirm || Boolean(key.revoked_at)
                          }
                          onClick={() => void previewAuthorizedKey(key.id)}
                        >
                          <Eye size={14} />
                          {tr("授权预览", "Authorized-key preview")}</button>
                        <button
                          className="danger-button"
                          disabled={
                            busy || !sshConfirm || Boolean(key.revoked_at)
                          }
                          onClick={() =>
                            void keyAction("revoke_managed_ssh_key", key.id)
                          }
                        >
                          {tr("撤销", "Revoke")}</button>
                        <button
                          className="outline"
                          disabled={busy || !sshConfirm}
                          onClick={() =>
                            void keyAction("rotate_managed_ssh_key", key.id)
                          }
                        >
                          <RotateCcw size={14} />
                          {tr("轮换", "Rotate")}</button>
                        <button
                          className="outline"
                          disabled={busy || !sshConfirm}
                          onClick={() =>
                            void keyAction("delete_managed_ssh_key", key.id)
                          }
                        >
                          <Trash2 size={14} />
                          {tr("删除", "Delete")}</button>
                      </div>
                    </div>
                  </div>
                ))
              ) : (
                <Empty
                  icon={<KeyRound />}
                  text={tr("暂无受管 SSH 密钥", "No managed SSH keys")}
                />
              )}
              <label className="form-label">
                {tr("密钥 ID", "Key ID")}<input
                  value={sshKeyId}
                  maxLength={80}
                  onChange={(e) => setSshKeyId(e.target.value)}
                />
              </label>
              <label className="form-label">
                {tr("标签", "Label")}<input
                  value={sshKeyLabel}
                  maxLength={80}
                  onChange={(e) => setSshKeyLabel(e.target.value)}
                />
              </label>
              <label className="form-label">
                {tr("到期时间（可选）", "Expiry (optional)")}
                <input
                  type="datetime-local"
                  value={sshExpiry}
                  onChange={(e) => setSshExpiry(e.target.value)}
                />
              </label>
              <div className="scope-checks">
                {(
                  [
                    ["ssh_terminal", "SSH 终端", "SSH terminal"],
                    ["sftp_read", "SFTP 读取", "SFTP read"],
                    ["sftp_write", "SFTP 写入", "SFTP write"],
                    ["port_forward", "端口转发", "Port forward"],
                  ] as const
                ).map(([value, zh, en]) => (
                  <label key={value}>
                    <input
                      type="checkbox"
                      checked={sshScope.includes(value)}
                      onChange={() => toggleScope(value)}
                    />
                    {tr(zh, en)}
                  </label>
                ))}
              </div>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={sshConfirm}
                  onChange={(e) => setSshConfirm(e.target.checked)}
                />
                <span>
                  {tr("我确认这是本机密钥生命周期操作", "I confirm this local key lifecycle operation")}</span>
              </label>
              <button
                className="primary full"
                disabled={
                  busy ||
                  !sshConfirm ||
                  !sshKeyId.trim() ||
                  !sshKeyLabel.trim() ||
                  !sshScope.length
                }
                onClick={() => void createKey()}
              >
                {tr("创建受管密钥", "Create managed key")}</button>
            </div>
          </section>
        </>
      )}
      {tab === "sftp" && (
        <section className="scope-banner">
          <LockKeyhole size={18} />
          <div>
            <strong>{tr("SFTP 位于会话工具", "SFTP lives in Session Tools")}</strong>
            <span>
              {tr("受限 SFTP 必须使用已连接的 CTUN 不透明句柄；会话工具会提供固定的 list/read/write 操作、路径 allowlist 与每次本机确认。此配置窗口不接受远端主机、用户、端口或任意连接参数。", "Bounded SFTP requires an opaque connected CTUN handle; Session Tools provides fixed list/read/write operations, path allowlisting, and per-operation confirmation. This configuration window accepts no remote host, user, port, or connection parameter.")}</span>
          </div>
        </section>
      )}
      {tab === "bootstrap" && (
        <>
          <p>
            {tr("按提示准备终端连接。系统可能会要求你输入电脑密码。", "Follow the steps to prepare terminal access. Your computer may ask for its password.")}</p>
          <div className="modal-actions">
            <button
              className="outline"
              disabled={busy}
              onClick={() => void detectBootstrap()}
            >
              <ListChecks size={15} />
              {tr("预检平台", "Preflight platform")}</button>
            <button
              className="primary"
              disabled={
                busy ||
                !snapshot?.device_id ||
                !bootstrapAccountId ||
                (!bootstrapConfirmed && !bootstrapGrantId)
              }
              onClick={() => void planBootstrap()}
            >
              {tr("通用审阅计划", "Review plan")}</button>
            <button
              className="outline"
              disabled={
                busy ||
                !bootstrapConfirmed ||
                !bootstrapAccountId ||
                !snapshot?.device_id
              }
              onClick={() => void planMacosBootstrap()}
            >
              {tr("macOS 详细计划", "macOS detail")}</button>
            {["linux", "windows"].includes(
              bootstrapPlatform?.operating_system ?? "",
            ) && (
              <button
                className="outline"
                disabled={
                  busy ||
                  !bootstrapConfirmed ||
                  !bootstrapAccountId ||
                  !snapshot?.device_id
                }
                onClick={() => void planNativeBootstrap()}
              >
                {tr("Linux/Windows 详细计划", "Native detail")}</button>
            )}
          </div>
          <label className="form-label">
            {tr("账户", "Account")}<select
              value={bootstrapAccountId}
              onChange={(e) => setBootstrapAccountId(e.target.value)}
            >
              {accounts.map((account) => (
                <option value={account.id} key={account.id}>
                  {account.display_name} · {account.id}
                </option>
              ))}
            </select>
          </label>
          <label className="form-label">
            {tr("ssh.bootstrap 授权（可选）", "Optional ssh.bootstrap grant")}
            <select
              value={bootstrapGrantId}
              onChange={(e) => setBootstrapGrantId(e.target.value)}
            >
              <option value="">
                {tr("未选择；改用本机确认", "None; use local confirmation")}</option>
              {grants
                .filter((g) =>
                  (g.capabilities as string[]).includes("ssh_bootstrap"),
                )
                .map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.id}
                  </option>
                ))}
            </select>
          </label>
          <label className="check-row">
            <input
              type="checkbox"
              checked={bootstrapConfirmed}
              onChange={(e) => setBootstrapConfirmed(e.target.checked)}
            />
            <span>
              {nativePlan
                ? nativeResult
                  ? tr("我在本机确认回滚已执行的 Linux/Windows 配置", "I confirm rollback of the executed Linux/Windows configuration")
                  : tr("我同意为这台电脑设置终端连接", "Set up terminal access on this computer")
                : macosPlan?.status.supported
                  ? macosResult
                    ? tr("我在本机确认回滚已执行的 macOS 配置", "I confirm rollback of the executed macOS configuration")
                    : tr("我同意为这台电脑设置终端连接", "Set up terminal access on this computer")
                  : tr("我在目标设备上确认只生成审阅计划", "I confirm on the target device; generate review-only plan")}
            </span>
          </label>
          {bootstrapPlatform && (
            <p className="profile-audit">
              {tr("平台：", "Platform: ")}{bootstrapPlatform.operating_system} ·{" "}
              {bootstrapPlatform.architecture} · {tr("软件包提示：", "Package hint: ")}
              {bootstrapPlatform.package_manager_hint ?? tr("无", "None")}{tr("。特意未检测 SSH 客户端或服务端。", ". SSH client/server detection deliberately omitted.")}
            </p>
          )}
          {bootstrapPlan && (
            <pre className="config-preview">
              {JSON.stringify(bootstrapPlan, null, 2)}
            </pre>
          )}
          {macosPlan && (
            <pre className="config-preview">
              {macosPlan.configuration_preview}
              {"\n\n"}SHA-256: {macosPlan.configuration_sha256}
              {"\n"}{tr("路径：", "Path: ")}{macosPlan.configuration_path}
              {"\n"}{tr("回滚：", "Rollback: ")}{macosPlan.rollback.steps.join("; ")}
            </pre>
          )}
          {nativePlan && (
            <pre className="config-preview">
              {nativePlan.configuration_preview}
              {"\n\n"}SHA-256: {nativePlan.configuration_sha256}
              {"\n"}{tr("路径：", "Path: ")}{nativePlan.configuration_path}
              {"\n"}{tr("服务：", "Service: ")}{nativePlan.service_name} (
              {nativePlan.service_state}){"\n"}{tr("软件包可信验证：", "Package trust: ")}
              {nativePlan.adapter.package_verification}
              {"\n"}{tr("回滚：", "Rollback: ")}{nativePlan.rollback.steps.join("; ")}
            </pre>
          )}
          <div className="scope-banner">
            <Ban size={18} />
            <div>
              <strong>{tr("执行入口", "Execution")}</strong>
              <span>
                {tr("设置失败时会恢复之前的配置，你可以稍后重试。", "If setup fails, the previous settings are restored. You can try again later.")}</span>
              {nativePlan ? (
                <>
                  <div className="modal-actions">
                    <button
                      className="primary"
                      disabled={busy || !bootstrapConfirmed}
                      onClick={() => void executeNativeBootstrap()}
                    >
                      {tr(`执行 ${nativePlan.adapter.supported_os} Bootstrap`, `Execute ${nativePlan.adapter.supported_os} Bootstrap`)}
                    </button>
                    {nativeResult && (
                      <button
                        className="outline"
                        disabled={busy || !bootstrapConfirmed}
                        onClick={() => void rollbackNativeBootstrap()}
                      >
                        {tr("回滚已执行配置", "Roll back")}</button>
                    )}
                  </div>
                  <p className="hint">
                    {tr("执行与回滚均需重新勾选本机确认。系统管理员/UAC 提示由操作系统显示；aixnn 从不自行提权。", "Re-check local confirmation for every action. OS admin/UAC prompts are system-owned; aixnn never self-elevates.")}</p>
                </>
              ) : macosPlan?.status.supported ? (
                <>
                  <div className="modal-actions">
                    <button
                      className="primary"
                      disabled={busy || !bootstrapConfirmed}
                      onClick={() => void executeMacosBootstrap()}
                    >
                      {tr("开始设置", "Start setup")}</button>
                    {macosResult && (
                      <button
                        className="outline"
                        disabled={busy || !bootstrapConfirmed}
                        onClick={() => void rollbackMacosBootstrap()}
                      >
                        {tr("回滚已执行配置", "Roll back")}</button>
                    )}
                  </div>
                </>
              ) : (
                <span>
                  {tr("请先在受支持的平台生成详细计划；其他平台会明确返回 unsupported。", "Create a detailed plan on a supported platform first; other platforms explicitly return unsupported.")}</span>
              )}
            </div>
          </div>
        </>
      )}
      {tab === "mcp" && (
        <>
          <p>
            {tr("选择允许使用的功能，然后生成应用连接配置。", "Choose the allowed features, then create an app connection configuration.")}</p>
          {grants.length ? (
            <>
              <label className="form-label">
                {tr("有效授权", "Active grant")}<select
                  value={grantId}
                  onChange={(e) => setGrantId(e.target.value)}
                >
                  {grants.map((g) => (
                    <option value={g.id} key={g.id}>
                      {g.id} · {g.capabilities.join(", ")}
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="primary full"
                disabled={busy || !snapshot || !subject}
                onClick={() => void previewMcp()}
              >
                <FileCode2 size={16} />
                {tr("创建 MCP 配置", "Create MCP config")}</button>
            </>
          ) : (
            <Empty
              icon={<LockKeyhole />}
              text={tr("需要有效授权才能生成 MCP 配置", "An active grant is required")}
            />
          )}
          {mcpProfileId && (
            <section className="scope-banner">
              <ListChecks size={18} />
              <div>
                <strong>
                  {tr("配置：", "Profile: ")}{mcpProfileId}{" "}
                  {mcpRevoked ? tr("· 已撤销", "· Revoked") : tr("· 有效", "· Active")}
                </strong>
                <span>
                  {tr("有效工具", "Effective tools:")}{" "}
                  {mcpTools.length
                    ? mcpTools.join(", ")
                    : tr("无（或尚未计算）", "None (or not yet calculated)")}
                </span>
                <div className="modal-actions">
                  <button
                    className="outline"
                    disabled={busy || mcpRevoked}
                    onClick={() => void refreshMcpTools()}
                  >
                    {tr("刷新有效工具", "Refresh effective tools")}</button>
                  <button
                    className="danger-button"
                    disabled={busy || mcpRevoked}
                    onClick={() => void revokeMcp()}
                  >
                    {tr("撤销 profile", "Revoke profile")}</button>
                </div>
              </div>
            </section>
          )}
          {output && <pre className="config-preview">{localizeMessage(output)}</pre>}
        </>
      )}
      {status && <p className="profile-audit">{localizeMessage(status)}</p>}
    </ModalShell>
  );
}
export function AuditModal({
  audit,
  close,
}: {
  audit: Audit[];
  close: () => void;
}) {
  useI18n();
  const [confirmation, setConfirmation] = useState("");
  const [exported, setExported] = useState("");
  const [integrity, setIntegrity] = useState<boolean | null>(null);
  const [error, setError] = useState("");
  const exportAudit = async () => {
    setError("");
    try {
      const result = await invoke<AuditExport>("export_local_audit", {
        confirmation,
      });
      setExported(JSON.stringify(result, null, 2));
      setConfirmation("");
    } catch (e) {
      setError(localizeError(e));
    }
  };
  const verifyIntegrity = async () => {
    setError("");
    setIntegrity(null);
    try {
      setIntegrity(await invoke<boolean>("verify_audit_integrity"));
    } catch (e) {
      setError(localizeError(e));
    }
  };
  return (
    <ModalShell
      title={tr("审计记录", "Audit trail")}
      icon={<History />}
      close={close}
      wide
    >
      <p className="hint">
        {tr("导出最近的活动记录。记录不包含文件、屏幕或聊天内容。", "Export recent activity. File and screen contents are not included.")}</p>
      <button className="outline full" onClick={() => void verifyIntegrity()}>
        {tr("验证本地审计完整性", "Verify local audit integrity")}</button>
      {integrity !== null && (
        <p
          className={`profile-audit ${integrity ? "success-text" : "warning-text"}`}
        >
          {integrity
            ? tr("审计链完整", "Audit chain is intact")
            : tr("审计链校验失败；不会导出", "Audit chain verification failed; export is blocked")}
        </p>
      )}
      {audit.length ? (
        audit.map((event) => (
          <AuditRow
            key={`${event.occurred_at ?? event.at}-${event.kind}`}
            event={event}
          />
        ))
      ) : (
        <Empty
          icon={<History />}
          text={tr("暂无本地安全事件", "No local security events")}
        />
      )}
      <div className="divider" />
      <label className="form-label">
        {tr("二次确认", "Second confirmation")}<input
          value={confirmation}
          placeholder="EXPORT_AUDIT_METADATA"
          onChange={(e) => setConfirmation(e.target.value)}
        />
      </label>
      <button
        className="outline full"
        disabled={confirmation !== "EXPORT_AUDIT_METADATA"}
        onClick={exportAudit}
      >
        {tr("导出活动记录", "Export activity")}</button>
      {error && <p className="profile-audit">{localizeError(error)}</p>}
      {exported && <pre className="config-preview">{exported}</pre>}
    </ModalShell>
  );
}
