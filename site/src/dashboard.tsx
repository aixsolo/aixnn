import "../../tauri/src/features/PersonalRelay.css";
import { secureEndpoint } from "../../tauri/src/features/secureEndpoint";
/**
 * Tailscale-inspired AIXNN Device Management Dashboard (`/dashboard/`).
 * Manages owned machines, MagicDNS SSH/WebSSH tokens, temporary credentials,
 * cross-account grants, virtual LANs (/24), audit logs, and MFA/account settings.
 * All CSS uses semantic classes (zero inline style props) to satisfy strict CSP `style-src 'self'`.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { PersonalRelay } from "../../tauri/src/features/PersonalRelay";
import { createRoot } from "react-dom/client";
import { usePreferences } from "./preferences";
import { useWebSession, type WebSession } from "./web-session";
import { scheduleSessionExpiry } from "./admin-session";
// 直接从 mascotData 导入，确保 Rollup 仅打包进白名单 chunk（mascotData-[hash].js），不产生额外共享 chunk。
import {
  BLACKHOLE_CORE_DATA_URI,
  BLACKHOLE_SWIRL_DATA_URI,
  SPIDER_LOGO_DATA_URI,
} from "./cartoon/mascotData";
import {
  apiRequest,
  CAPABILITY_OPTIONS,
  DashboardApiError,
  deviceMagicDnsHost,
  filterDevices,
  formatRelativeTime,
  isMfaChallengeOutcome,
  normalizeUserCodeInput,
  summarizeDevices,
  type AccountProfile,
  type AuditEvent,
  type CreateSshTokenResponse,
  type DeviceStatusFilter,
  type Grant,
  type LoginOutcome,
  type MfaStatus,
  type OAuthDeviceInfo,
  type OwnedDevice,
  type RecoveryCodesResponse,
  type SshTokenSummary,
  type TemporaryAccess,
  type TotpEnrollmentStart,
  type TrustedSigninClient,
  type VirtualLan,
  type VirtualLanPeer,
} from "./dashboard-api";
import { DASHBOARD_COPY, type DashboardCopy } from "./dashboard-i18n";
import "./dashboard.css";

type Section = "machines" | "access" | "lans" | "audit";
type AuthTab = "email_code" | "password";
type DetailTab = "overview" | "ssh" | "temp" | "grants";
type AddDeviceTab = "cli" | "approve" | "systemd" | "desktop";
type SettingsTab = "general" | "account" | "mfa" | "clients" | "cli";
type ToastItem = { id: number; kind: "ok" | "error"; text: string };

function TunInstaller({ id, zh, copy, token }: {
  token: string;
  id: string;
  zh: boolean;
  copy: (value: string) => Promise<void>;
}) {
  const [orca, setOrca] = useState(false);
  const [port, setPort] = useState("");
  type Relay = { id: string; installed: boolean; address: string };
  const [relay, setRelay] = useState<Relay | null>();
  useEffect(() => {
    if (!orca) return;
    let active = true;
    setRelay(undefined);
    apiRequest<Relay | null>("/v1/personal-relay", { token })
      .then(node => { if (active) setRelay(node?.installed ? node : null); })
      .catch(() => { if (active) setRelay(null); });
    return () => { active = false; };
  }, [orca, token]);
  const relayPort = relay?.address.split(":")[1];
  const conflict = relayPort === port;
  if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id)) return null;
  const valid = !orca || !!relay && !conflict && /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535;
  const command = valid
    ? `curl -fsSL https://aixnn.com/install.sh | bash -s -- --tun ${id}${orca ? ` --orca-port ${port}` : ""}`
    : "";
  return (
    <details className="dash-subcard">
      <summary>{zh ? "安装 Linux TUN 节点" : "Install a Linux TUN node"}</summary>
      <p className="dash-hint">
        {zh
          ? "需要 sudo、systemd、iproute2 和 /dev/net/tun。首次登录授权后开机自启，网络到期后断开。每台主机仅运行一个 TUN 服务，重新安装将替换原配置。桌面端启动时请设置 AIXNN_VIRTUAL_LAN_PROVIDER=legacy_wss。"
          : "Requires sudo, systemd, iproute2 and /dev/net/tun. Sign in once to start on boot. Access ends at expiry. Reinstalling replaces the host’s single TUN service. Launch desktop peers with AIXNN_VIRTUAL_LAN_PROVIDER=legacy_wss."}
      </p>
      <label className="dash-join-row">
        <input type="checkbox" checked={orca} onChange={e => setOrca(e.target.checked)} />
        {zh ? "为同网成员开启 Orca 反代" : "Share Orca with LAN members"}
      </label>
      {orca && (
        <>
          <label className="dash-field">
            {zh ? "本机 Orca HTTP 端口（1–65535）" : "Local Orca HTTP port (1–65535)"}
            <input className="dash-input" inputMode="numeric" value={port} maxLength={5}
              onChange={e => setPort(e.target.value)} placeholder="3000" />
          </label>
          <p className="dash-hint">
            {relay === undefined ? (zh ? "正在检查专属中继…" : "Checking personal relay…")
              : !relay ? (zh ? "未找到已安装的专属中继。请先在「账号设置 → 常规」完成安装，再重新勾选。" : "Install your personal relay in Settings → General, then select Orca again.")
              : conflict ? (zh ? "本机 Orca 端口与中继端口冲突，请换一个端口。" : "Choose a local Orca port different from the relay port.")
              : zh ? "在专属中继服务器上运行命令，使用同一账号登录并启用 Orca 认证。在客户端将此域名指向中继的虚拟 IP，仅为此地址信任 /etc/aixnn-personal-relay/relay.crt。"
              : "Run on your personal relay under the same account. Enable Orca authentication. Map the hostname to its TUN IP and trust /etc/aixnn-personal-relay/relay.crt for this endpoint only."}
          </p>
          {valid && relay && <pre className="dash-code-block">{`wss://urelay-${relay.id}.tun.aixnn.com:${relayPort}/ws/orca`}</pre>}
        </>
      )}
      {valid && <pre className="dash-code-block">{command}</pre>}
      <button type="button" className="dash-btn primary sm" disabled={!valid} onClick={() => void copy(command)}>
        {zh ? "复制安装命令" : "Copy install command"}
      </button>
    </details>
  );
}

function isExpiredOrRevoked(expiresAt: string, revokedAt: string | null): "revoked" | "expired" | "active" {
  if (revokedAt) return "revoked";
  const ts = Date.parse(expiresAt);
  if (Number.isFinite(ts) && ts <= Date.now()) return "expired";
  return "active";
}

function lifecycleLabel(status: string, t: DashboardCopy): string {
  if (status === "active") return t.statusActive;
  if (status === "isolated") return t.statusIsolated;
  if (status === "retired") return t.statusRetired;
  return t.statusUnclaimed;
}

function DeviceDetailDrawer({
  device,
  initialTab,
  hasPrimary,
  token,
  locale,
  t,
  onClose,
  onDeviceMutated,
  onUnauthorized,
  pushToast,
  copyText,
}: {
  device: OwnedDevice;
  initialTab: DetailTab;
  hasPrimary: boolean | undefined;
  token: string;
  locale: "zh-CN" | "en";
  t: DashboardCopy;
  onClose: () => void;
  onDeviceMutated: () => Promise<void>;
  onUnauthorized: () => void;
  pushToast: (kind: "ok" | "error", text: string) => void;
  copyText: (value: string) => Promise<void>;
}) {
  const [tab, setTab] = useState<DetailTab>(initialTab);
  const [busy, setBusy] = useState(false);
  const [confirmAction, setConfirmAction] = useState<"isolate" | "unbind" | "retire" | "delete" | null>(null);
  const [confirmRevokeKey, setConfirmRevokeKey] = useState<string | null>(null);

  // Unified SSH / WebSSH token state (one token covers Direct SSH gateway, Client MagicDNS, and WebSSH)
  const [sshTokens, setSshTokens] = useState<SshTokenSummary[]>([]);
  const [editingSsh, setEditingSsh] = useState<{ id: string; label: string } | null>(null);
  const [sshTtlSec, setSshTtlSec] = useState(86400);
  const [createdSsh, setCreatedSsh] = useState<CreateSshTokenResponse | null>(null);

  // Temporary access state
  const [tempRecords, setTempRecords] = useState<TemporaryAccess[]>([]);

  // Device grants state
  const [grants, setGrants] = useState<Grant[]>([]);
  const [grantAccountId, setGrantAccountId] = useState("");
  const [grantHours, setGrantHours] = useState(24);
  const [grantCaps, setGrantCaps] = useState<string[]>(["ssh.terminal", "device.connect"]);
  const [grantLocalConfirm, setGrantLocalConfirm] = useState(false);

  useEffect(() => {
    setTab(initialTab);
    setConfirmAction(null);
    setConfirmRevokeKey(null);
    setCreatedSsh(null);
    setEditingSsh(null);
  }, [device.id, initialTab]);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof DashboardApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      const msg = err instanceof Error ? err.message : t.errActionFailed;
      pushToast("error", `${t.errActionFailed}: ${msg}`);
    },
    [onUnauthorized, pushToast, t.errActionFailed],
  );

  const loadDrawerLists = useCallback(async () => {
    try {
      const [tokens, temps, devGrants] = await Promise.all([
        apiRequest<SshTokenSummary[]>(`/v1/devices/${encodeURIComponent(device.id)}/ssh-tokens`, { token }),
        apiRequest<TemporaryAccess[]>(`/v1/devices/${encodeURIComponent(device.id)}/temporary-access`, { token }),
        apiRequest<Grant[]>(`/v1/devices/${encodeURIComponent(device.id)}/grants`, { token }),
      ]);
      setSshTokens(tokens.filter(item => !item.revoked_at));
      setTempRecords(temps);
      setGrants(devGrants);
    } catch (err) {
      handleApiError(err);
    }
  }, [device.id, handleApiError, token]);

  useEffect(() => {
    void loadDrawerLists();
  }, [loadDrawerLists]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const toggleCap = (list: string[], cap: string, setter: (next: string[]) => void) => {
    setter(list.includes(cap) ? list.filter(item => item !== cap) : [...list, cap]);
  };

  const handleLifecycle = async (action: "isolate" | "unbind" | "retire" | "delete") => {
    // Two-step inline confirmation avoids browser native `confirm()`.
    if (confirmAction !== action) {
      setConfirmAction(action);
      return;
    }
    setBusy(true);
    try {
      const path = `/v1/devices/${encodeURIComponent(device.id)}`;
      await apiRequest(action === "delete" ? path : `${path}/${action}`, {
        method: action === "delete" ? "DELETE" : "POST",
        token,
      });
      setConfirmAction(null);
      pushToast("ok", t.toastDeviceUpdated);
      await onDeviceMutated();
      onClose();
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSsh = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await apiRequest<CreateSshTokenResponse>(
        `/v1/devices/${encodeURIComponent(device.id)}/ssh-tokens`,
        {
          method: "POST",
          token,
          body: {
            expires_in_seconds: sshTtlSec,
            never_expires: sshTtlSec === 0,
            allow_native_ssh: true,
            allow_web_ssh: !hasPrimary,
          },
        },
      );
      const webUrl = created.token_info.allow_web_ssh && created.web_url ? secureEndpoint(created.web_url) : "";
      setCreatedSsh({ ...created, web_url: webUrl });
      pushToast("ok", t.toastSshCreated);
      await loadDrawerLists();
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const saveSshLabel = async (event: FormEvent) => {
    event.preventDefault();
    if (!editingSsh || busy) return;
    const { id, label } = editingSsh;
    setBusy(true);
    try {
      await apiRequest(`/v1/devices/${encodeURIComponent(device.id)}/ssh-tokens/${encodeURIComponent(id)}`, {
        method: "PATCH", token, body: { label: label.trim() },
      });
      setEditingSsh(null);
      setSshTokens(items => items.map(item => item.id === id ? { ...item, label: label.trim() || "SSH" } : item));
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (kind: "ssh" | "temp" | "grant", id: string) => {
    const key = `${kind}:${id}`;
    if (confirmRevokeKey !== key) {
      setConfirmRevokeKey(key);
      return;
    }
    setBusy(true);
    try {
      const path =
        kind === "ssh"
          ? `/v1/devices/${encodeURIComponent(device.id)}/ssh-tokens/${encodeURIComponent(id)}/revoke`
          : kind === "temp"
          ? `/v1/devices/${encodeURIComponent(device.id)}/temporary-access/${encodeURIComponent(id)}/revoke`
          : `/v1/grants/${encodeURIComponent(id)}/revoke`;
      await apiRequest(path, { method: "POST", token });
      if (kind === "ssh") {
        setSshTokens(items => items.filter(item => item.id !== id));
        if (createdSsh?.token_info.id === id) setCreatedSsh(null);
        if (editingSsh?.id === id) setEditingSsh(null);
      }
      setConfirmRevokeKey(null);
      pushToast("ok", t.toastRevoked);
      await loadDrawerLists();
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateGrant = async (e: FormEvent) => {
    e.preventDefault();
    if (!grantAccountId.trim() || grantCaps.length === 0) return;
    setBusy(true);
    try {
      const expiresAt = new Date(Date.now() + grantHours * 3600 * 1000).toISOString();
      await apiRequest(`/v1/devices/${encodeURIComponent(device.id)}/grants`, {
        method: "POST",
        token,
        body: {
          subject_account_id: grantAccountId.trim(),
          capabilities: grantCaps,
          expires_at: expiresAt,
          requires_local_confirmation: grantLocalConfirm,
        },
      });
      setGrantAccountId("");
      pushToast("ok", t.toastGrantCreated);
      await loadDrawerLists();
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const magicDns = deviceMagicDnsHost(device.id);

  return (
    <div className="dash-backdrop" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className="dash-drawer" role="dialog" aria-modal="true" aria-label={device.display_name}>
        <div className="dash-drawer-head">
          <div>
            <h2>{device.display_name}</h2>
            <div className="inline-copy-row">
              <code className="mono-code">{magicDns}</code>
              <span className={`dash-badge ${device.online ? "ok" : ""}`}>
                {device.online ? t.statusOnline : t.statusOffline}
              </span>
              <span className={`dash-badge ${device.status === "active" ? "ok" : device.status === "isolated" ? "warn" : "danger"}`}>
                {lifecycleLabel(device.status, t)}
              </span>
            </div>
          </div>
          <button type="button" className="dash-btn sm" onClick={onClose}>
            {t.closeLabel}
          </button>
        </div>

        <div className="dash-tabs" role="tablist">
          {(
            [
              ["overview", t.drawerOverviewTab],
              ["ssh", t.drawerSshTab],
              ["temp", t.drawerTempTab],
              ["grants", t.drawerGrantsTab],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={tab === key}
              className={`dash-tab ${tab === key ? "active" : ""}`}
              onClick={() => setTab(key)}
            >
              {label}
            </button>
          ))}
        </div>

        {tab === "overview" && (
          <>
            <div className="dash-kv-card">
              <div className="dash-kv-row">
                <span>{t.detailDeviceId}</span>
                <code className="mono-code">{device.id}</code>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailMagicDns}</span>
                <code className="mono-code">{magicDns}</code>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailFormFactor}</span>
                <strong>{device.form_factor === "headless_cli" ? t.formHeadlessCli : device.form_factor}</strong>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailStatus}</span>
                <strong>{lifecycleLabel(device.status, t)}</strong>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailReadiness}</span>
                <strong>{device.receiver_readiness === "ready" ? t.readinessReady : t.readinessPending}</strong>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailLastSeen}</span>
                <strong>{formatRelativeTime(device.last_seen_at, locale)}</strong>
              </div>
              <div className="dash-kv-row">
                <span>{t.detailClaimedAt}</span>
                <strong>{device.claimed_at ? formatRelativeTime(device.claimed_at, locale) : "—"}</strong>
              </div>
            </div>

            {device.allowed_owner_scopes.length > 0 && (
              <div className="dash-subcard">
                <strong>{t.detailScopes}</strong>
                <div className="badge-row">
                  {device.allowed_owner_scopes.map(scope => (
                    <span key={scope} className="dash-badge">
                      {t.capabilityLabels[scope] ?? scope}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="dash-subcard">
              <strong>{t.quickConnectTitle}</strong>
              <div className="dash-field">
                <label>{t.cliSshLabel}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{`aixnn-cli ssh ${device.id}`}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(`aixnn-cli ssh ${device.id}`)}>
                    {t.copyIdBtn}
                  </button>
                </div>
              </div>
              <div className="dash-field">
                <label>{t.cliFilesLabel}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{`aixnn-cli files ls ${device.id} /`}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(`aixnn-cli files ls ${device.id} /`)}>
                    {t.copyIdBtn}
                  </button>
                </div>
              </div>
              <div className="dash-field">
                <label>{t.openSshProxyLabel}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{`ssh user@${magicDns} -p 12222`}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(`ssh user@${magicDns} -p 12222`)}>
                    {t.copyDnsBtn}
                  </button>
                </div>
              </div>
            </div>

            {device.status !== "retired" && (
              <div className="dash-subcard">
                <strong>{t.lifecycleTitle}</strong>
                <p className="dash-hint">{t.lifecycleDesc}</p>
                <div className="dash-row-actions">
                  {device.status === "active" && (
                    <button
                      type="button"
                      className="dash-btn sm"
                      disabled={busy}
                      onClick={() => void handleLifecycle("isolate")}
                    >
                      {confirmAction === "isolate" ? t.confirmIsolateBtn : t.isolateBtn}
                    </button>
                  )}
                  <button
                    type="button"
                    className="dash-btn sm"
                    disabled={busy}
                    onClick={() => void handleLifecycle("unbind")}
                  >
                    {confirmAction === "unbind" ? t.confirmUnbindBtn : t.unbindBtn}
                  </button>
                  <button
                    type="button"
                    className="dash-btn sm danger"
                    disabled={busy}
                    onClick={() => void handleLifecycle("retire")}
                  >
                    {confirmAction === "retire" ? t.confirmRetireBtn : t.retireBtn}
                  </button>
                  <button type="button" className="dash-btn sm danger" disabled={busy}
                    onClick={() => void handleLifecycle("delete")}>
                    {confirmAction === "delete" ? t.confirmDeleteDevice : t.deleteDevice}
                  </button>
                </div>
              </div>
            )}
          </>
        )}

        {tab === "ssh" && (
          <>
            {hasPrimary && <p className="dash-hint">{t.primarySshHint}</p>}
            {createdSsh && (
              <div className="dash-alert ok">
                <strong>{t.sshCreatedTitle}</strong>
                <span>{t.sshCreatedDesc}</span>
                <div className="dash-field">
                  <label>
                    {t.sshCommandLabel}
                    {createdSsh.direct_ssh_host && (
                      <> · {`${t.sshGatewayRouteLabel}: ${createdSsh.direct_ssh_host}:${createdSsh.direct_ssh_port ?? 2222}`}</>
                    )}
                  </label>
                  <pre className="dash-code-block">{createdSsh.direct_ssh_command || createdSsh.ssh_command}</pre>
                </div>
                {createdSsh.client_ssh_command && createdSsh.token_info.allow_web_ssh && (
                  <div className="dash-field">
                    <label>{t.clientSshCommandLabel}</label>
                    <pre className="dash-code-block">{createdSsh.client_ssh_command}</pre>
                  </div>
                )}
                {createdSsh.web_url && <div className="dash-field">
                  <label>{t.webSshUrlLabel}</label>
                  <pre className="dash-code-block">{createdSsh.web_url}</pre>
                </div>}
                <div className="dash-row-actions">
                  <button
                    type="button"
                    className="dash-btn sm primary"
                    onClick={() => void copyText(createdSsh.direct_ssh_command || createdSsh.ssh_command)}
                  >
                    {t.sshCommandLabel}
                  </button>
                  {createdSsh.client_ssh_command && createdSsh.token_info.allow_web_ssh && (
                    <button
                      type="button"
                      className="dash-btn sm"
                      onClick={() => void copyText(createdSsh.client_ssh_command || "")}
                    >
                      {t.clientSshCommandLabel}
                    </button>
                  )}
                  {createdSsh.web_url && <>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(createdSsh.web_url)}>
                    {t.webSshUrlLabel}
                  </button>
                  <a className="dash-btn sm" href={createdSsh.web_url} target="_blank" rel="noopener noreferrer">
                    {t.openWebSshBtn}
                  </a>
                  </>}
                </div>
              </div>
            )}

            <form className="dash-subcard" onSubmit={e => void handleCreateSsh(e)}>
              <strong>{t.createSshTokenTitle}</strong>
              <div className="dash-form-grid">
                <div className="dash-field dash-form-full">
                  <label htmlFor="ssh-token-ttl">{t.sshExpiryField}</label>
                  <select
                    id="ssh-token-ttl"
                    className="dash-select"
                    value={sshTtlSec}
                    onChange={e => setSshTtlSec(Number(e.target.value))}
                    disabled={busy}
                  >
                    <option value={3600}>{t.expiry1h}</option>
                    <option value={21600}>{t.expiry6h}</option>
                    <option value={86400}>{t.expiry24h}</option>
                    <option value={604800}>{t.expiry7d}</option>
                    <option value={2592000}>{t.ssh30d}</option>
                    <option value={0}>{t.sshNever}</option>
                  </select>
                </div>
              </div>
              <button type="submit" className="dash-btn primary" disabled={busy}>
                {t.createSshTokenBtn}
              </button>
            </form>

            <div className="dash-subcard">
              <strong>{t.tokenListTitle}</strong>
              {sshTokens.length === 0 ? (
                <p className="dash-hint">{t.noSshTokens}</p>
              ) : (
                sshTokens.map(item => {
                  const st = isExpiredOrRevoked(item.expires_at, item.revoked_at);
                  const confirmKey = `ssh:${item.id}`;
                  return (
                    <div className="dash-kv-card" key={item.id}>
                      <div className="dash-subcard-head">
                        <div>
                          {editingSsh?.id === item.id ? (
                            <form className="dash-row-actions" onSubmit={saveSshLabel}>
                              <input className="dash-input" aria-label={t.sshLabelField} autoFocus maxLength={80}
                                disabled={busy} value={editingSsh.label} onChange={e => setEditingSsh({ id: item.id, label: e.target.value })} />
                              <button className="dash-btn sm" disabled={busy}>{t.sshSave}</button>
                              <button type="button" className="dash-btn sm" disabled={busy} onClick={() => setEditingSsh(null)}>{t.sshCancel}</button>
                            </form>
                          ) : <strong>{item.label}</strong>}{" "}
                          <code className="mono-code">{`mdns-${item.token_prefix}...`}</code>
                        </div>
                        <div className="dash-row-actions">
                          <span className={`dash-badge ${st === "active" ? "ok" : st === "revoked" ? "danger" : "warn"}`}>
                            {st === "active" ? t.activeBadge : st === "revoked" ? t.revokedBadge : t.expiredBadge}
                          </span>
                          {editingSsh?.id !== item.id && (
                            <button type="button" className="dash-btn sm" disabled={busy}
                              onClick={() => setEditingSsh({ id: item.id, label: item.label === "SSH" ? "" : item.label })}>
                              {t.sshEdit}
                            </button>
                          )}
                          {st !== "revoked" && (
                            <button
                              type="button"
                              className="dash-btn sm danger"
                              disabled={busy}
                              onClick={() => void handleRevoke("ssh", item.id)}
                            >
                              {confirmRevokeKey === confirmKey ? t.sshConfirmDelete : t.sshDelete}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="badge-row">
                        {item.allowed_username && <span className="dash-badge">{`@${item.allowed_username}`}</span>}
                        {item.allow_native_ssh && <span className="dash-badge">SSH</span>}
                        {item.allow_web_ssh && !hasPrimary && <span className="dash-badge">WebSSH</span>}
                        <span className="dash-hint">{t.sshExpiryField} · {item.expires_at.startsWith("9999-12-31T23:59:59")
                          ? t.sshNever : new Date(item.expires_at).toLocaleString(locale)}</span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </>
        )}

        {tab === "temp" && (
          <>
            <p className="dash-hint">{t.tempDeviceOnly}</p>
            <div className="dash-subcard">
              {tempRecords.length === 0 ? (
                <p className="dash-hint">{t.noTempAccess}</p>
              ) : (
                tempRecords.map(rec => {
                  const st = isExpiredOrRevoked(rec.expires_at, rec.revoked_at);
                  const confirmKey = `temp:${rec.id}`;
                  return (
                    <div className="dash-kv-card" key={rec.id}>
                      <div className="dash-subcard-head">
                        <div>
                          <strong>{rec.purpose}</strong> <span className="dash-badge">{rec.kind}</span>
                        </div>
                        <div className="dash-row-actions">
                          <span className="dash-hint">{`${rec.uses}/${rec.max_uses} ${t.usesLabel}`}</span>
                          <span className={`dash-badge ${st === "active" ? "ok" : st === "revoked" ? "danger" : "warn"}`}>
                            {st === "active" ? t.activeBadge : st === "revoked" ? t.revokedBadge : t.expiredBadge}
                          </span>
                          {st === "active" && (
                            <button type="button" className="dash-btn sm danger" disabled={busy} onClick={() => void handleRevoke("temp", rec.id)}>
                              {confirmRevokeKey === confirmKey ? t.confirmRevokeBtn : t.revokeBtn}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="badge-row">
                        {Array.isArray(rec.capabilities) &&
                          rec.capabilities.map(cap => (
                            <span key={cap} className="dash-badge">
                              {t.capabilityLabels[cap] ?? cap}
                            </span>
                          ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </>
        )}

        {tab === "grants" && (
          <>
            <form className="dash-subcard" onSubmit={e => void handleCreateGrant(e)}>
              <strong>{t.createGrantTitle}</strong>
              <div className="dash-form-grid">
                <div className="dash-field dash-form-full">
                  <label htmlFor="grant-account">{t.subjectAccountField}</label>
                  <input
                    id="grant-account"
                    className="dash-input"
                    placeholder={t.subjectAccountPlaceholder}
                    value={grantAccountId}
                    onChange={e => setGrantAccountId(e.target.value)}
                  />
                </div>
                <div className="dash-field">
                  <label htmlFor="grant-hours">{t.tempExpiryHoursField}</label>
                  <input
                    id="grant-hours"
                    type="number"
                    min={1}
                    max={720}
                    className="dash-input"
                    placeholder="24"
                    value={grantHours}
                    onChange={e => setGrantHours(Math.max(1, Number(e.target.value) || 1))}
                  />
                </div>
                <label className="dash-checkbox-row">
                  <input type="checkbox" checked={grantLocalConfirm} onChange={e => setGrantLocalConfirm(e.target.checked)} />
                  <span>{t.requireLocalConfirm}</span>
                </label>
              </div>
              <div className="dash-field">
                <label>{t.capabilitiesField}</label>
                <div className="dash-cap-grid">
                  {CAPABILITY_OPTIONS.map(cap => (
                    <label className="dash-cap-chip" key={cap}>
                      <input
                        type="checkbox"
                        checked={grantCaps.includes(cap)}
                        onChange={() => toggleCap(grantCaps, cap, setGrantCaps)}
                      />
                      <span>{t.capabilityLabels[cap] ?? cap}</span>
                    </label>
                  ))}
                </div>
              </div>
              <button type="submit" className="dash-btn primary" disabled={busy || !grantAccountId.trim() || grantCaps.length === 0}>
                {t.createGrantBtn}
              </button>
            </form>

            <div className="dash-subcard">
              <strong>{t.deviceGrantsTitle}</strong>
              {grants.length === 0 ? (
                <p className="dash-hint">{t.noGrants}</p>
              ) : (
                grants.map(grant => {
                  const st = isExpiredOrRevoked(grant.expires_at, grant.revoked_at);
                  const confirmKey = `grant:${grant.id}`;
                  return (
                    <div className="dash-kv-card" key={grant.id}>
                      <div className="dash-subcard-head">
                        <code className="mono-code">{grant.subject_account_id}</code>
                        <div className="dash-row-actions">
                          <span className={`dash-badge ${st === "active" ? "ok" : st === "revoked" ? "danger" : "warn"}`}>
                            {st === "active" ? t.activeBadge : st === "revoked" ? t.revokedBadge : t.expiredBadge}
                          </span>
                          {st === "active" && (
                            <button type="button" className="dash-btn sm danger" disabled={busy} onClick={() => void handleRevoke("grant", grant.id)}>
                              {confirmRevokeKey === confirmKey ? t.confirmRevokeBtn : t.revokeBtn}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="badge-row">
                        {Array.isArray(grant.capabilities) &&
                          grant.capabilities.map(cap => (
                            <span key={cap} className="dash-badge">
                              {t.capabilityLabels[cap] ?? cap}
                            </span>
                          ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </>
        )}
      </aside>
    </div>
  );
}

function AddDeviceModal({
  token,
  t,
  onClose,
  onAuthorized,
  onUnauthorized,
  pushToast,
  copyText,
}: {
  token: string;
  t: DashboardCopy;
  onClose: () => void;
  onAuthorized: () => Promise<void>;
  onUnauthorized: () => void;
  pushToast: (kind: "ok" | "error", text: string) => void;
  copyText: (value: string) => Promise<void>;
}) {
  const [tab, setTab] = useState<AddDeviceTab>("cli");
  const [codeInput, setCodeInput] = useState("");
  const [deviceInfo, setDeviceInfo] = useState<OAuthDeviceInfo | null>(null);
  const [oauthError, setOauthError] = useState("");
  const [oauthResult, setOauthResult] = useState<"approved" | "denied" | null>(null);
  const [oauthBusy, setOauthBusy] = useState(false);

  const handleLookup = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = normalizeUserCodeInput(codeInput);
    if (cleaned.length !== 9) {
      setOauthError(t.oauthLookupErr);
      return;
    }
    setOauthBusy(true);
    setOauthError("");
    setOauthResult(null);
    try {
      const info = await apiRequest<OAuthDeviceInfo>(
        `/v1/oauth/device/info?user_code=${encodeURIComponent(cleaned)}`,
        { token },
      );
      setDeviceInfo(info);
      setCodeInput(info.user_code);
    } catch (err) {
      if (err instanceof DashboardApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setDeviceInfo(null);
      setOauthError(t.oauthLookupErr);
    } finally {
      setOauthBusy(false);
    }
  };

  const handleDecision = async (decision: "approve" | "deny") => {
    if (!deviceInfo) return;
    setOauthBusy(true);
    setOauthError("");
    try {
      await apiRequest("/v1/oauth/device/approve", {
        method: "POST",
        token,
        body: { user_code: deviceInfo.user_code, decision },
      });
      setOauthResult(decision === "approve" ? "approved" : "denied");
      pushToast("ok", decision === "approve" ? t.oauthApprovedMsg : t.oauthDeniedMsg);
      if (decision === "approve") {
        await onAuthorized();
      }
    } catch (err) {
      if (err instanceof DashboardApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setOauthError(t.oauthDecisionErr);
    } finally {
      setOauthBusy(false);
    }
  };

  return (
    <div className="dash-modal-backdrop" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="dash-modal" role="dialog" aria-modal="true" aria-label={t.addModalTitle}>
        <div className="dash-modal-head">
          <h2>{t.addModalTitle}</h2>
          <button type="button" className="dash-btn sm" onClick={onClose}>
            {t.closeLabel}
          </button>
        </div>
        <div className="dash-modal-body">
          <div className="dash-tabs" role="tablist">
            {(
              [
                ["cli", t.addTabCli],
                ["approve", t.addTabApprove],
                ["systemd", t.addTabSystemd],
                ["desktop", t.addTabDesktop],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                className={`dash-tab ${tab === key ? "active" : ""}`}
                onClick={() => setTab(key)}
              >
                {label}
              </button>
            ))}
          </div>

          {tab === "approve" && (
            <div className="dash-subcard">
              <p className="dash-hint">{t.oauthApproveDesc}</p>
              <form className="dash-field" onSubmit={e => void handleLookup(e)}>
                <label htmlFor="dash-oauth-code">{t.oauthCodeLabel}</label>
                <div className="dash-join-row">
                  <input
                    id="dash-oauth-code"
                    className="dash-input"
                    placeholder={t.oauthCodePlaceholder}
                    value={codeInput}
                    onChange={e => {
                      setCodeInput(normalizeUserCodeInput(e.target.value));
                      setDeviceInfo(null);
                      setOauthResult(null);
                      setOauthError("");
                    }}
                    disabled={oauthBusy}
                  />
                  <button type="submit" className="dash-btn primary" disabled={oauthBusy || codeInput.length !== 9}>
                    {oauthBusy ? t.oauthLookingUp : t.oauthLookupBtn}
                  </button>
                </div>
              </form>

              {deviceInfo && (
                <div className="dash-kv-card">
                  <div className="dash-kv-row">
                    <span>{t.oauthClientLabel}</span>
                    <strong>{deviceInfo.client_name || deviceInfo.client_id}</strong>
                  </div>
                  <div className="dash-kv-row">
                    <span>{t.oauthScopeLabel}</span>
                    <code className="mono-code">{deviceInfo.scope}</code>
                  </div>
                  <div className="dash-kv-row">
                    <span>{t.colStatus}</span>
                    <span className={`dash-badge ${deviceInfo.status === "pending" ? "warn" : "ok"}`}>
                      {deviceInfo.status}
                    </span>
                  </div>
                  {deviceInfo.status === "pending" && !oauthResult && (
                    <div className="dash-row-actions">
                      <button
                        type="button"
                        className="dash-btn primary"
                        disabled={oauthBusy}
                        onClick={() => void handleDecision("approve")}
                      >
                        {t.oauthApproveBtn}
                      </button>
                      <button
                        type="button"
                        className="dash-btn danger"
                        disabled={oauthBusy}
                        onClick={() => void handleDecision("deny")}
                      >
                        {t.oauthDenyBtn}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {oauthResult && (
                <div className={`dash-alert ${oauthResult === "approved" ? "ok" : "error"}`} role="status">
                  {oauthResult === "approved" ? t.oauthApprovedMsg : t.oauthDeniedMsg}
                </div>
              )}
              {oauthError && (
                <div className="dash-alert error" role="alert">
                  {oauthError}
                </div>
              )}
            </div>
          )}

          {tab === "cli" && (
            <div className="dash-subcard">
              <p className="dash-hint">{t.addCliDesc}</p>
              <div className="dash-field">
                <label>{t.addCliCmd1Label}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{t.addCliCmd1}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(t.addCliCmd1)}>
                    {t.copyIdBtn}
                  </button>
                </div>
              </div>
              <div className="dash-field">
                <label>{t.addCliCmd2Label}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{t.addCliCmd2}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(t.addCliCmd2)}>
                    {t.copyIdBtn}
                  </button>
                </div>
              </div>
              <div className="dash-field">
                <label>{t.addCliCmd3Label}</label>
                <div className="inline-copy-row">
                  <pre className="dash-code-block">{t.addCliCmd3}</pre>
                  <button type="button" className="dash-btn sm" onClick={() => void copyText(t.addCliCmd3)}>
                    {t.copyIdBtn}
                  </button>
                </div>
              </div>
              <div>
                <a className="dash-btn primary" href="/cli-auth/" target="_blank" rel="noopener noreferrer">
                  {t.openCliAuthBtn}
                </a>
              </div>
            </div>
          )}

          {tab === "systemd" && (
            <div className="dash-subcard">
              <p className="dash-hint">{t.addSystemdDesc}</p>
              <div className="inline-copy-row">
                <pre className="dash-code-block">{t.addSystemdCmd}</pre>
                <button type="button" className="dash-btn sm" onClick={() => void copyText(t.addSystemdCmd)}>
                  {t.copyIdBtn}
                </button>
              </div>
              <div>
                <a className="dash-btn primary" href="/cli-auth/" target="_blank" rel="noopener noreferrer">
                  {t.openCliAuthBtn}
                </a>
              </div>
            </div>
          )}

          {tab === "desktop" && (
            <div className="dash-subcard">
              <p className="dash-hint">{t.addDesktopDesc}</p>
              <div>
                <a className="dash-btn primary" href="/download/">
                  {t.openDownloadBtn}
                </a>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function SettingsModal({
  profile,
  token,
  t,
  onClose,
  onProfileUpdated,
  onUnauthorized,
  pushToast,
  copyText,
}: {
  profile: AccountProfile;
  token: string;
  t: DashboardCopy;
  onClose: () => void;
  onProfileUpdated: () => Promise<void>;
  onUnauthorized: () => void;
  pushToast: (kind: "ok" | "error", text: string) => void;
  copyText: (value: string) => Promise<void>;
}) {
  const zh = t === DASHBOARD_COPY["zh-CN"];
  const [tab, setTab] = useState<SettingsTab>("account");
  const [busy, setBusy] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [mfa, setMfa] = useState<MfaStatus | null>(null);
  const [enrollData, setEnrollData] = useState<TotpEnrollmentStart | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disablePw, setDisablePw] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [clients, setClients] = useState<TrustedSigninClient[]>([]);
  const [confirmClientId, setConfirmClientId] = useState<string | null>(null);

  const loadSettingsData = useCallback(async () => {
    try {
      const [mfaRes, clientList] = await Promise.all([
        apiRequest<MfaStatus>("/v1/auth/mfa", { token }),
        apiRequest<TrustedSigninClient[]>("/v1/auth/trusted-clients", { token }),
      ]);
      setMfa(mfaRes);
      setClients(clientList);
    } catch (err) {
      if (err instanceof DashboardApiError && err.status === 401) onUnauthorized();
    }
  }, [onUnauthorized, token]);

  useEffect(() => {
    void loadSettingsData();
  }, [loadSettingsData]);

  const handleSetPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!newPassword) return;
    setBusy(true);
    try {
      await apiRequest("/v1/auth/password/initial", {
        method: "POST",
        token,
        body: { password: newPassword },
      });
      setNewPassword("");
      pushToast("ok", t.toastPasswordSet);
      await onProfileUpdated();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    } finally {
      setBusy(false);
    }
  };

  const handleStartEnroll = async () => {
    setBusy(true);
    try {
      const res = await apiRequest<TotpEnrollmentStart>("/v1/auth/mfa/totp/enroll", { method: "POST", token });
      setEnrollData(res);
      setRecoveryCodes(null);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyEnroll = async (e: FormEvent) => {
    e.preventDefault();
    if (!enrollData || !totpCode.trim()) return;
    setBusy(true);
    try {
      const res = await apiRequest<RecoveryCodesResponse>("/v1/auth/mfa/totp/verify", {
        method: "POST",
        token,
        body: { enrollment_id: enrollData.enrollment_id, code: totpCode.trim() },
      });
      setRecoveryCodes(res.recovery_codes);
      setEnrollData(null);
      setTotpCode("");
      pushToast("ok", t.toastMfaUpdated);
      await loadSettingsData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    } finally {
      setBusy(false);
    }
  };

  const handleDisableTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (!disablePw || !disableCode.trim()) return;
    setBusy(true);
    try {
      await apiRequest("/v1/auth/mfa/totp/disable", {
        method: "POST",
        token,
        body: { password: disablePw, code: disableCode.trim() },
      });
      setDisablePw("");
      setDisableCode("");
      setRecoveryCodes(null);
      pushToast("ok", t.toastMfaUpdated);
      await loadSettingsData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeClient = async (id: string) => {
    if (confirmClientId !== id) {
      setConfirmClientId(id);
      return;
    }
    setBusy(true);
    try {
      await apiRequest(`/v1/auth/trusted-clients/${encodeURIComponent(id)}/revoke`, { method: "POST", token });
      setConfirmClientId(null);
      pushToast("ok", t.toastRevoked);
      await loadSettingsData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="dash-modal-backdrop" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="dash-modal" role="dialog" aria-modal="true" aria-label={t.settingsTitle}>
        <div className="dash-modal-head">
          <h2>{t.settingsTitle}</h2>
          <button type="button" className="dash-btn sm" onClick={onClose}>
            {t.closeLabel}
          </button>
        </div>
        {/* Centered modal with left vertical module tabs */}
        <div className="dash-settings-layout">
          <nav className="dash-settings-nav" role="tablist">
            {(
              [
                ["general", zh ? "常规" : "General"],
                ["account", t.settingsTabAccount],
                ["mfa", t.settingsTabMfa],
                ["clients", t.settingsTabClients],
                ["cli", t.settingsTabCli],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                className={`dash-settings-nav-btn ${tab === key ? "active" : ""}`}
                onClick={() => setTab(key)}
              >
                {label}
              </button>
            ))}
          </nav>

          <div className="dash-settings-pane">
            {tab === "general" && (
              <PersonalRelay web key={profile.account_id} tr={(cn, en) => zh ? cn : en}
                request={(action, id, input) => apiRequest(id ? `/v1/personal-relay/${encodeURIComponent(id)}` : "/v1/personal-relay", {
                  token, method: action === "status" ? "GET" : "POST",
                  body: action === "status"
                    ? undefined
                    : action === "create"
                      ? (input ?? {})
                      : action === "update"
                        ? { update: input ?? {} }
                        : (input ?? action),
                })}
                listOrcaLinks={async () => {
                  const res = await apiRequest<{ items: import("../../tauri/src/features/PersonalRelay").OrcaLinkItem[] }>("/v1/orca/links", { token });
                  return res.items ?? [];
                }}
                revokeOrcaLink={async id => {
                  await apiRequest(`/v1/orca/links/${encodeURIComponent(id)}/revoke`, { token, method: "POST" });
                }} />
            )}
            {tab === "account" && (
              <>
                <div className="dash-kv-card">
                  <div className="dash-kv-row">
                    <span>{t.accountEmailLabel}</span>
                    <strong>{profile.email}</strong>
                  </div>
                  <div className="dash-kv-row">
                    <span>{t.accountIdLabel}</span>
                    <code className="mono-code">{profile.account_id}</code>
                  </div>
                  <div className="dash-kv-row">
                    <span>{t.passwordConfiguredLabel}</span>
                    <span className={`dash-badge ${profile.password_configured ? "ok" : "warn"}`}>
                      {profile.password_configured ? t.configuredYes : t.configuredNo}
                    </span>
                  </div>
                  <div className="dash-kv-row">
                    <span>{t.sessionExpiresLabel}</span>
                    <strong>{new Date(profile.expires_at).toLocaleString()}</strong>
                  </div>
                </div>
                {!profile.password_configured && (
                  <form className="dash-subcard" onSubmit={e => void handleSetPassword(e)}>
                    <strong>{t.setInitialPasswordTitle}</strong>
                    <input
                      type="password"
                      className="dash-input"
                      placeholder={t.newPasswordPlaceholder}
                      value={newPassword}
                      onChange={e => setNewPassword(e.target.value)}
                      autoComplete="new-password"
                    />
                    <button type="submit" className="dash-btn primary" disabled={busy || newPassword.length < 10}>
                      {t.setPasswordBtn}
                    </button>
                  </form>
                )}
              </>
            )}

            {tab === "mfa" && (
              <>
                <div className="dash-kv-card">
                  <div className="dash-kv-row">
                    <span>{t.mfaStatusLabel}</span>
                    <span className={`dash-badge ${mfa?.enabled ? "ok" : "warn"}`}>
                      {mfa?.enabled ? t.mfaEnabled : t.mfaDisabled}
                    </span>
                  </div>
                </div>

                {recoveryCodes && (
                  <div className="dash-alert ok">
                    <strong>{t.recoveryCodesTitle}</strong>
                    <pre className="dash-code-block">{recoveryCodes.join("\n")}</pre>
                  </div>
                )}

                {!mfa?.enabled && !enrollData && (
                  <button type="button" className="dash-btn primary" disabled={busy} onClick={() => void handleStartEnroll()}>
                    {t.enrollTotpBtn}
                  </button>
                )}

                {enrollData && (
                  <form className="dash-subcard" onSubmit={e => void handleVerifyEnroll(e)}>
                    <div className="dash-field">
                      <label>{t.totpSecretLabel}</label>
                      <div className="inline-copy-row">
                        <code className="mono-code">{enrollData.secret}</code>
                        <button type="button" className="dash-btn sm" onClick={() => void copyText(enrollData.secret)}>
                          {t.copyIdBtn}
                        </button>
                      </div>
                    </div>
                    <input
                      className="dash-input"
                      placeholder={t.totpVerifyPlaceholder}
                      value={totpCode}
                      onChange={e => setTotpCode(e.target.value)}
                      autoComplete="one-time-code"
                    />
                    <button type="submit" className="dash-btn primary" disabled={busy || !totpCode.trim()}>
                      {t.verifyTotpBtn}
                    </button>
                  </form>
                )}

                {mfa?.enabled && (
                  <form className="dash-subcard" onSubmit={e => void handleDisableTotp(e)}>
                    <strong>{t.disableTotpTitle}</strong>
                    <input
                      type="password"
                      className="dash-input"
                      placeholder={t.passwordPlaceholder}
                      value={disablePw}
                      onChange={e => setDisablePw(e.target.value)}
                    />
                    <input
                      className="dash-input"
                      placeholder={t.mfaPlaceholder}
                      value={disableCode}
                      onChange={e => setDisableCode(e.target.value)}
                    />
                    <button type="submit" className="dash-btn danger" disabled={busy || !disablePw || !disableCode.trim()}>
                      {t.disableTotpBtn}
                    </button>
                  </form>
                )}
              </>
            )}

            {tab === "clients" && (
              <div className="dash-subcard">
                <p className="dash-hint">{t.trustedClientsDesc}</p>
                {clients.length === 0 ? (
                  <p className="dash-hint">{t.noTrustedClients}</p>
                ) : (
                  clients.map(client => (
                    <div className="dash-kv-card" key={client.id}>
                      <div className="dash-subcard-head">
                        <div>
                          <strong>{client.label}</strong> <code className="mono-code">{client.id.slice(0, 8)}</code>
                        </div>
                        {!client.revoked_at ? (
                          <button
                            type="button"
                            className="dash-btn sm danger"
                            disabled={busy}
                            onClick={() => void handleRevokeClient(client.id)}
                          >
                            {confirmClientId === client.id ? t.confirmRevokeBtn : t.revokeBtn}
                          </button>
                        ) : (
                          <span className="dash-badge danger">{t.revokedBadge}</span>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {tab === "cli" && (
              <div className="dash-subcard">
                <p className="dash-hint">{t.addCliDesc}</p>
                <pre className="dash-code-block">{t.addCliCmd1}</pre>
                <pre className="dash-code-block">{t.addCliCmd2}</pre>
                <div>
                  <a className="dash-btn primary" href="/cli-auth/" target="_blank" rel="noopener noreferrer">
                    {t.openCliAuthBtn}
                  </a>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function DashboardApp() {
  const auth = useWebSession();
  return <Dashboard key={auth.generation} auth={auth} />;
}

function Dashboard({ auth }: { auth: WebSession }) {
  const { locale, chooseLocale, resolvedTheme, chooseTheme } = usePreferences();
  const t = DASHBOARD_COPY[locale];

  const { session, signIn, signOut, isCurrent } = auth;
  const token = session?.accessToken ?? "";
  const [profile, setProfile] = useState<AccountProfile | null>(null);
  const [section, setSection] = useState<Section>("machines");
  const [loading, setLoading] = useState(false);

  // Login state
  const [authTab, setAuthTab] = useState<AuthTab>("email_code");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [emailChallengeId, setEmailChallengeId] = useState("");
  const [emailCode, setEmailCode] = useState("");
  const [resendCooldown, setResendCooldown] = useState(0);
  const [mfaToken, setMfaToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [authError, setAuthError] = useState(auth.error);
  const [authBusy, setAuthBusy] = useState(false);

  // Console data
  const [devices, setDevices] = useState<OwnedDevice[]>([]);
  const [sharedByMe, setSharedByMe] = useState<Grant[]>([]);
  const [sharedWithMe, setSharedWithMe] = useState<Grant[]>([]);
  const [lans, setLans] = useState<VirtualLan[]>([]);
  const [lanPeers, setLanPeers] = useState<Record<string, VirtualLanPeer[]>>({});
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);

  // Filters & interactive panels
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<DeviceStatusFilter>("all");
  const [accessSubTab, setAccessSubTab] = useState<"by_me" | "with_me">("by_me");
  const [auditSearch, setAuditSearch] = useState("");
  const [selectedDevice, setSelectedDevice] = useState<{ device: OwnedDevice; tab: DetailTab } | null>(null);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [confirmGrantId, setConfirmGrantId] = useState<string | null>(null);
  const [confirmLanId, setConfirmLanId] = useState<string | null>(null);

  // Virtual LAN creation / join forms
  const [newLanName, setNewLanName] = useState("");
  const [newLanHours, setNewLanHours] = useState(24);
  const [joinDeviceByLan, setJoinDeviceByLan] = useState<Record<string, string>>({});

  // Toast queue
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const requestId = useRef(0);

  const pushToast = useCallback((kind: "ok" | "error", text: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts(prev => [...prev, { id, kind, text }]);
    window.setTimeout(() => {
      setToasts(prev => prev.filter(item => item.id !== id));
    }, 3400);
  }, []);

  const copyText = useCallback(
    async (value: string) => {
      try {
        await navigator.clipboard.writeText(value);
        pushToast("ok", t.toastCopied);
      } catch {
        pushToast("error", t.toastCopyFailed);
      }
    },
    [pushToast, t.toastCopied, t.toastCopyFailed],
  );

  const unauthorized = useCallback(() => signOut(t.errSessionExpired), [signOut, t.errSessionExpired]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setResendCooldown(prev => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendCooldown]);

  useEffect(() => {
    if (profile?.expires_at) return scheduleSessionExpiry(profile.expires_at, unauthorized);
  }, [profile?.expires_at, unauthorized]);

  const loadConsoleData = useCallback(async () => {
    if (!token || !isCurrent()) return;
    const id = ++requestId.current;
    const current = () => isCurrent() && requestId.current === id;
    setLoading(true);
    let reported = false;
    const load = async <T,>(path: string, accept: (data: T) => void | Promise<void>) => {
      try {
        const result = await apiRequest<T>(path, { token });
        if (current()) await accept(result);
      } catch (err) {
        if (!current()) return;
        if (err instanceof DashboardApiError && err.status === 401) {
          unauthorized();
        } else if (!reported) {
          reported = true;
          pushToast("error", err instanceof Error ? err.message : t.errNetwork);
        }
      }
    };
    try {
      await Promise.all([
        load<AccountProfile>("/v1/auth/me", setProfile),
        load<OwnedDevice[]>("/v1/devices/mine", setDevices),
        load<Grant[]>("/v1/grants/shared-by-me", setSharedByMe),
        load<Grant[]>("/v1/grants/shared-with-me", setSharedWithMe),
        load<AuditEvent[]>("/v1/audit", setAuditEvents),
        load<VirtualLan[]>("/v1/virtual-lans", async networks => {
          setLans(networks);
          const peers: Record<string, VirtualLanPeer[]> = {};
          await Promise.all(networks.map(lan => load<VirtualLanPeer[]>(
            `/v1/virtual-lans/${encodeURIComponent(lan.id)}/peers`,
            items => { peers[lan.id] = items; },
          )));
          if (current()) setLanPeers(peers);
        }),
      ]);
    } finally {
      if (current()) setLoading(false);
    }
  }, [isCurrent, token, unauthorized, pushToast, t.errNetwork]);

  useEffect(() => {
    void loadConsoleData();
    return () => { requestId.current++; };
  }, [loadConsoleData]);

  const completeLogin = async (outcome: LoginOutcome) => {
    if (isMfaChallengeOutcome(outcome)) {
      setMfaToken(outcome.challenge_token);
      return;
    }
    if ("access_token" in outcome && outcome.access_token) {
      setMfaToken("");
      setMfaCode("");
      signIn({ accessToken: outcome.access_token, expiresAt: outcome.expires_at });
    } else {
      setAuthError(t.errAuthFailed);
    }
  };

  const handleSendCode = async () => {
    if (!email.trim() || !email.includes("@")) {
      setAuthError(t.errEmailRequired);
      return;
    }
    setAuthBusy(true);
    setAuthError("");
    try {
      const data = await apiRequest<{ challenge_id: string }>("/v1/auth/email-code", {
        method: "POST",
        body: { email: email.trim() },
      });
      setEmailChallengeId(data.challenge_id);
      setResendCooldown(60);
      pushToast("ok", t.toastCodeSent);
    } catch {
      setAuthError(t.errAuthFailed);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setAuthError("");
    setAuthBusy(true);
    try {
      if (mfaToken) {
        if (!mfaCode.trim()) {
          setAuthError(t.errMfaRequired);
          return;
        }
        const res = await apiRequest<LoginOutcome>("/v1/auth/mfa/challenge/verify", {
          method: "POST",
          body: { challenge_token: mfaToken, code: mfaCode.trim() },
        });
        await completeLogin(res);
        return;
      }

      if (authTab === "email_code") {
        if (!emailChallengeId || !emailCode.trim()) {
          setAuthError(t.errCodeRequired);
          return;
        }
        const res = await apiRequest<LoginOutcome>("/v1/auth/email-code/confirm", {
          method: "POST",
          body: { challenge_id: emailChallengeId, code: emailCode.trim() },
        });
        await completeLogin(res);
        return;
      }

      if (!email.trim() || !email.includes("@")) {
        setAuthError(t.errEmailRequired);
        return;
      }
      if (!password) {
        setAuthError(t.errPasswordRequired);
        return;
      }
      const res = await apiRequest<LoginOutcome>("/v1/auth/login", {
        method: "POST",
        body: { email: email.trim(), password },
      });
      await completeLogin(res);
    } catch {
      setAuthError(t.errAuthFailed);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = () => {
    signOut();
    void apiRequest("/v1/auth/logout", { method: "POST", token }).catch(() => undefined);
  };

  const handleRevokeSharedGrant = async (grantId: string) => {
    if (confirmGrantId !== grantId) {
      setConfirmGrantId(grantId);
      return;
    }
    try {
      await apiRequest(`/v1/grants/${encodeURIComponent(grantId)}/revoke`, { method: "POST", token });
      setConfirmGrantId(null);
      pushToast("ok", t.toastRevoked);
      await loadConsoleData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    }
  };

  const handleCreateLan = async (e: FormEvent) => {
    e.preventDefault();
    if (!newLanName.trim()) return;
    try {
      const expiresAt = new Date(Date.now() + newLanHours * 3600 * 1000).toISOString();
      await apiRequest("/v1/virtual-lans", {
        method: "POST",
        token,
        body: newLanHours === 0
          ? { name: newLanName.trim(), permanent: true }
          : { name: newLanName.trim(), duration_hours: newLanHours, expires_at: expiresAt },
      });
      setNewLanName("");
      pushToast("ok", t.toastLanCreated);
      await loadConsoleData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    }
  };

  const handleJoinLan = async (lanId: string, selectedDeviceId?: string) => {
    const deviceId = joinDeviceByLan[lanId] || selectedDeviceId;
    if (!deviceId) return;
    try {
      await apiRequest(`/v1/virtual-lans/${encodeURIComponent(lanId)}/devices`, {
        method: "POST",
        token,
        body: { device_id: deviceId },
      });
      pushToast("ok", t.toastLanJoined);
      await loadConsoleData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    }
  };

  const handleLeaveLan = async (lanId: string, deviceId: string) => {
    try {
      await apiRequest(
        `/v1/virtual-lans/${encodeURIComponent(lanId)}/devices/${encodeURIComponent(deviceId)}`,
        { method: "DELETE", token },
      );
      pushToast("ok", t.toastRevoked);
      await loadConsoleData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    }
  };

  const handleDeleteLan = async (lanId: string) => {
    if (confirmLanId !== lanId) {
      setConfirmLanId(lanId);
      return;
    }
    try {
      await apiRequest(`/v1/virtual-lans/${encodeURIComponent(lanId)}`, { method: "DELETE", token });
      setConfirmLanId(null);
      pushToast("ok", t.toastLanDeleted);
      await loadConsoleData();
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : t.errActionFailed);
    }
  };

  const filteredDevices = useMemo(
    () => filterDevices(devices, search, statusFilter),
    [devices, search, statusFilter],
  );
  const kpi = useMemo(() => summarizeDevices(devices, lans), [devices, lans]);
  const activeOwnedDevices = useMemo(
    () => devices.filter(d => d.status === "active"),
    [devices],
  );
  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return auditEvents;
    return auditEvents.filter(
      ev =>
        ev.kind.toLowerCase().includes(q)
        || (ev.device_id && ev.device_id.toLowerCase().includes(q)),
    );
  }, [auditEvents, auditSearch]);

  const activeThemeLabel = resolvedTheme === "dark" ? t.themeToLight : t.themeToDark;

  return (
    <div className="dash-shell">
      <header className="dash-topbar">
        <div className="dash-topbar-inner">
          <div className="dash-brand-group">
            <a className="dash-brand" href="/">
              <img src={SPIDER_LOGO_DATA_URI} className="dash-brand-logo" alt="" />
              <span>{t.brand}</span>
              <span className="dash-brand-tag">{t.badge}</span>
            </a>
            {token && (
              <nav className="dash-nav-tabs" role="tablist">
                {(
                  [
                    ["machines", t.navMachines],
                    ["access", t.navAccess],
                    ["lans", t.navVirtualLans],
                    ["audit", t.navAudit],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={section === key}
                    className={`dash-nav-tab ${section === key ? "active" : ""}`}
                    onClick={() => setSection(key)}
                  >
                    {label}
                  </button>
                ))}
              </nav>
            )}
          </div>

          <div className="dash-actions">
            {token && (
              <>
                <button type="button" className="dash-btn primary" onClick={() => setAddModalOpen(true)}>
                  {t.addDeviceBtn}
                </button>
                <button type="button" className="dash-btn" onClick={() => setSettingsOpen(true)}>
                  {t.settingsBtn}
                </button>
              </>
            )}
            {/* 顶栏精简为账号与控制面操作，避免重复放置下载按钮（添加设备弹窗内已保留下载中心入口）。 */}
            <button
              type="button"
              className="dash-btn sm"
              aria-label={activeThemeLabel}
              onClick={() => chooseTheme(resolvedTheme === "dark" ? "light" : "dark")}
            >
              {resolvedTheme === "dark" ? "☀" : "☾"}
            </button>
            <button
              type="button"
              className="dash-btn sm"
              onClick={() => chooseLocale(locale === "zh-CN" ? "en" : "zh-CN")}
            >
              {t.langSwitch}
            </button>
            {token && (
              <>
                {profile && <span className="dash-account-pill" title={profile.email}>
                  {profile.email}
                </span>}
                <button type="button" className="dash-btn sm" onClick={() => void handleSignOut()}>
                  {t.signOutBtn}
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {!token ? (
        <main className="dash-auth-wrap">
          {/* 左 Slogan / 右登录表单双栏分屏布局，兼容明暗主题与移动端单栏堆叠，零内联样式满足严格 CSP。 */}
          <div className="dash-auth-split">
            <section className="dash-auth-slogan" aria-label={t.loginSloganEyebrow}>
              <div className="dash-auth-brand-row">
                <div className="dash-auth-vortex" aria-hidden="true">
                  <img src={BLACKHOLE_SWIRL_DATA_URI} className="dash-auth-vortex-swirl" alt="" />
                  <img src={BLACKHOLE_CORE_DATA_URI} className="dash-auth-vortex-core" alt="" />
                </div>
                <span className="dash-auth-eyebrow">{t.loginSloganEyebrow}</span>
              </div>

              <h2 className="dash-auth-slogan-title">
                {t.loginSloganTitleStart}
                <br />
                <em>{t.loginSloganTitleEmphasis}</em>
              </h2>
              <p className="dash-auth-slogan-copy">{t.loginSloganDesc}</p>

              <ul className="dash-auth-points">
                {t.loginSloganPoints.map((point, index) => (
                  <li key={point.title} className="dash-auth-point">
                    <span className="dash-auth-point-icon" aria-hidden="true">
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                        {index === 0 ? (
                          <path d="M5 12h14m-6-6 6 6-6 6" />
                        ) : index === 1 ? (
                          <>
                            <path d="m5 7 5 5-5 5" />
                            <path d="M13 17h6" />
                          </>
                        ) : (
                          <>
                            <path d="M12 3 19 6v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" />
                            <path d="m9 12 2 2 4-4" />
                          </>
                        )}
                      </svg>
                    </span>
                    <div>
                      <strong>{point.title}</strong>
                      <span>{point.desc}</span>
                    </div>
                  </li>
                ))}
              </ul>
            </section>

            <section className="dash-auth-card">
              <div>
                <h1>{mfaToken ? t.mfaTitle : t.loginTitle}</h1>
                <p>{mfaToken ? t.mfaDesc : t.loginDesc}</p>
              </div>

            {!mfaToken && (
              <div className="dash-tabs full" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === "email_code"}
                  className={`dash-tab ${authTab === "email_code" ? "active" : ""}`}
                  onClick={() => { setAuthTab("email_code"); setAuthError(""); }}
                >
                  {t.tabEmailCode}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === "password"}
                  className={`dash-tab ${authTab === "password" ? "active" : ""}`}
                  onClick={() => { setAuthTab("password"); setAuthError(""); }}
                >
                  {t.tabPassword}
                </button>
              </div>
            )}

            <form className="dash-field" onSubmit={e => void handleLoginSubmit(e)}>
              {mfaToken ? (
                <div className="dash-field">
                  <label htmlFor="dash-mfa">{t.mfaLabel}</label>
                  <input
                    id="dash-mfa"
                    className="dash-input"
                    placeholder={t.mfaPlaceholder}
                    value={mfaCode}
                    onChange={e => setMfaCode(e.target.value)}
                    autoComplete="one-time-code"
                    disabled={authBusy}
                  />
                </div>
              ) : (
                <>
                  <div className="dash-field">
                    <label htmlFor="dash-email">{t.emailLabel}</label>
                    <input
                      id="dash-email"
                      type="email"
                      className="dash-input"
                      placeholder={t.emailPlaceholder}
                      value={email}
                      onChange={e => setEmail(e.target.value)}
                      autoComplete="email"
                      disabled={authBusy}
                    />
                  </div>
                  {authTab === "email_code" ? (
                    <>
                      <button
                        type="button"
                        className="dash-btn"
                        disabled={authBusy || resendCooldown > 0}
                        onClick={() => void handleSendCode()}
                      >
                        {authBusy && !emailChallengeId
                          ? t.sendingCode
                          : resendCooldown > 0
                          ? `${resendCooldown}${t.resendIn}`
                          : t.sendCodeBtn}
                      </button>
                      {emailChallengeId && (
                        <div className="dash-field">
                          <label htmlFor="dash-email-code">{t.emailCodeLabel}</label>
                          <p className="dash-hint">{t.codeSentHint}</p>
                          <input
                            id="dash-email-code"
                            className="dash-input"
                            placeholder={t.emailCodePlaceholder}
                            value={emailCode}
                            onChange={e => setEmailCode(e.target.value)}
                            autoComplete="one-time-code"
                            disabled={authBusy}
                          />
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="dash-field">
                      <label htmlFor="dash-password">{t.passwordLabel}</label>
                      <input
                        id="dash-password"
                        type="password"
                        className="dash-input"
                        placeholder={t.passwordPlaceholder}
                        value={password}
                        onChange={e => setPassword(e.target.value)}
                        autoComplete="current-password"
                        disabled={authBusy}
                      />
                    </div>
                  )}
                </>
              )}

              {authError && <div className="dash-alert error" role="alert">{authError}</div>}

              {(mfaToken || authTab === "password" || emailChallengeId) && (
                <button type="submit" className="dash-btn primary" disabled={authBusy}>
                  {authBusy ? t.signingIn : mfaToken ? t.mfaVerifyBtn : t.signInBtn}
                </button>
              )}
            </form>
            </section>
          </div>
        </main>
      ) : (
        <main className="dash-main">
          {section === "machines" && (
            <>
              <div className="dash-page-head">
                <div>
                  <h1>{t.machinesHeading}</h1>
                  <p>{t.machinesSub}</p>
                </div>
                <button
                  type="button"
                  className="dash-btn"
                  disabled={loading}
                  onClick={() => void loadConsoleData()}
                >
                  {loading ? t.refreshingBtn : t.refreshBtn}
                </button>
              </div>

              <div className="dash-kpi-grid">
                <div className="dash-kpi-card">
                  <span className="dash-kpi-label">{t.kpiTotal}</span>
                  <strong className="dash-kpi-value">{kpi.total}</strong>
                </div>
                <div className="dash-kpi-card">
                  <span className="dash-kpi-label">{t.kpiOnline}</span>
                  <strong className="dash-kpi-value">{kpi.online}</strong>
                </div>
                <div className="dash-kpi-card">
                  <span className="dash-kpi-label">{t.kpiReady}</span>
                  <strong className="dash-kpi-value">{kpi.ready}</strong>
                </div>
                <div className="dash-kpi-card">
                  <span className="dash-kpi-label">{t.kpiLans}</span>
                  <strong className="dash-kpi-value">{kpi.activeLans}</strong>
                </div>
              </div>

              <section className="dash-card">
                <div className="dash-toolbar">
                  <input
                    type="search"
                    className="dash-search-input"
                    placeholder={t.searchPlaceholder}
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                  />
                  <div className="dash-filter-pills" role="tablist">
                    {(
                      [
                        ["all", t.filterAll],
                        ["online", t.filterOnline],
                        ["offline", t.filterOffline],
                        ["isolated", t.filterIsolated],
                        ["retired", t.filterRetired],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        role="tab"
                        aria-selected={statusFilter === key}
                        className={`dash-filter-pill ${statusFilter === key ? "active" : ""}`}
                        onClick={() => setStatusFilter(key)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {devices.length === 0 ? (
                  <div className="dash-empty">{t.emptyMachines}</div>
                ) : filteredDevices.length === 0 ? (
                  <div className="dash-empty">{t.emptyFiltered}</div>
                ) : (
                  <div className="dash-table-wrap">
                    <table className="dash-table">
                      <thead>
                        <tr>
                          <th>{t.colMachine}</th>
                          <th>{t.colAddresses}</th>
                          <th>{t.colStatus}</th>
                          <th>{t.colReadiness}</th>
                          <th>{t.colLastSeen}</th>
                          <th>{t.colActions}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredDevices.map(dev => {
                          const dotClass =
                            dev.status === "isolated"
                              ? "isolated"
                              : dev.status === "retired" || dev.status === "unclaimed"
                              ? "retired"
                              : dev.online
                              ? "online"
                              : "offline";
                          const host = deviceMagicDnsHost(dev.id);
                          return (
                            <tr key={dev.id}>
                              <td>
                                <div className="machine-name-cell">
                                  <div className="machine-title-row">
                                    <span className={`status-dot ${dotClass}`} />
                                    <span>{dev.display_name}</span>
                                  </div>
                                  <div className="badge-row">
                                    <span className="dash-badge">
                                      {dev.form_factor === "headless_cli" ? t.formHeadlessCli : dev.form_factor === "desktop" ? t.formDesktop : dev.form_factor}
                                    </span>
                                  </div>
                                </div>
                              </td>
                              <td>
                                <div className="address-stack">
                                  <div className="inline-copy-row">
                                    <code className="mono-code">{dev.id}</code>
                                    <button type="button" className="dash-btn sm" onClick={() => void copyText(dev.id)}>
                                      {t.copyIdBtn}
                                    </button>
                                  </div>
                                  <div className="inline-copy-row">
                                    <code className="mono-code">{host}</code>
                                    <button type="button" className="dash-btn sm" onClick={() => void copyText(host)}>
                                      {t.copyDnsBtn}
                                    </button>
                                  </div>
                                </div>
                              </td>
                              <td>
                                <div className="badge-row">
                                  <span className={`dash-badge ${dev.online ? "ok" : ""}`}>
                                    {dev.online ? t.statusOnline : t.statusOffline}
                                  </span>
                                  <span className={`dash-badge ${dev.status === "active" ? "ok" : dev.status === "isolated" ? "warn" : "danger"}`}>
                                    {lifecycleLabel(dev.status, t)}
                                  </span>
                                </div>
                              </td>
                              <td>
                                <div className="badge-row">
                                  <span className={`dash-badge ${dev.receiver_readiness === "ready" ? "ok" : ""}`}>
                                    {dev.receiver_readiness === "ready" ? t.readinessReady : t.readinessPending}
                                  </span>
                                  {dev.allowed_owner_scopes.slice(0, 3).map(scope => (
                                    <span key={scope} className="dash-badge">
                                      {t.capabilityLabels[scope] ?? scope}
                                    </span>
                                  ))}
                                  {dev.allowed_owner_scopes.length > 3 && (
                                    <span className="dash-badge">{`+${dev.allowed_owner_scopes.length - 3}`}</span>
                                  )}
                                </div>
                              </td>
                              <td>{formatRelativeTime(dev.last_seen_at, locale)}</td>
                              <td>
                                <div className="dash-row-actions">
                                  <button
                                    type="button"
                                    className="dash-btn sm primary"
                                    onClick={() => setSelectedDevice({ device: dev, tab: "overview" })}
                                  >
                                    {t.manageBtn}
                                  </button>
                                  <button
                                    type="button"
                                    className="dash-btn sm"
                                    onClick={() => setSelectedDevice({ device: dev, tab: "ssh" })}
                                  >
                                    {t.sshTokenQuickBtn}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {section === "access" && (
            <>
              <div className="dash-page-head">
                <div>
                  <h1>{t.accessHeading}</h1>
                  <p>{t.accessSub}</p>
                </div>
                <div className="dash-tabs" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={accessSubTab === "by_me"}
                    className={`dash-tab ${accessSubTab === "by_me" ? "active" : ""}`}
                    onClick={() => setAccessSubTab("by_me")}
                  >
                    {`${t.sharedByMeTab} (${sharedByMe.length})`}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={accessSubTab === "with_me"}
                    className={`dash-tab ${accessSubTab === "with_me" ? "active" : ""}`}
                    onClick={() => setAccessSubTab("with_me")}
                  >
                    {`${t.sharedWithMeTab} (${sharedWithMe.length})`}
                  </button>
                </div>
              </div>

              <section className="dash-card">
                {(accessSubTab === "by_me" ? sharedByMe : sharedWithMe).length === 0 ? (
                  <div className="dash-empty">{t.noGrants}</div>
                ) : (
                  <div className="dash-table-wrap">
                    <table className="dash-table">
                      <thead>
                        <tr>
                          <th>{t.colDevice}</th>
                          <th>{t.colAccount}</th>
                          <th>{t.colCapabilities}</th>
                          <th>{t.colExpiresUses}</th>
                          <th>{t.colStatus}</th>
                          <th>{t.colActions}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(accessSubTab === "by_me" ? sharedByMe : sharedWithMe).map(grant => {
                          const st = isExpiredOrRevoked(grant.expires_at, grant.revoked_at);
                          const account = accessSubTab === "by_me" ? grant.subject_account_id : grant.issuer_account_id;
                          return (
                            <tr key={grant.id}>
                              <td><code className="mono-code">{grant.device_id}</code></td>
                              <td><code className="mono-code">{account}</code></td>
                              <td>
                                <div className="badge-row">
                                  {Array.isArray(grant.capabilities) &&
                                    grant.capabilities.map(c => (
                                      <span key={c} className="dash-badge">{t.capabilityLabels[c] ?? c}</span>
                                    ))}
                                </div>
                              </td>
                              <td>{`${new Date(grant.expires_at).toLocaleString()} · ${grant.uses}${grant.max_uses ? `/${grant.max_uses}` : ""}`}</td>
                              <td>
                                <span className={`dash-badge ${st === "active" ? "ok" : st === "revoked" ? "danger" : "warn"}`}>
                                  {st === "active" ? t.activeBadge : st === "revoked" ? t.revokedBadge : t.expiredBadge}
                                </span>
                              </td>
                              <td>
                                {accessSubTab === "by_me" && st === "active" && (
                                  <button type="button" className="dash-btn sm danger" onClick={() => void handleRevokeSharedGrant(grant.id)}>
                                    {confirmGrantId === grant.id ? t.confirmRevokeBtn : t.revokeBtn}
                                  </button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {section === "lans" && (
            <>
              <div className="dash-page-head">
                <div>
                  <h1>{t.lansHeading}</h1>
                  <p>{t.lansSub}</p>
                </div>
              </div>

              <form className="dash-card dash-card-padded" onSubmit={e => void handleCreateLan(e)}>
                <strong>{t.createLanTitle}</strong>
                <div className="dash-form-grid">
                  <div className="dash-field">
                    <label htmlFor="lan-name">{t.lanNameField}</label>
                    <input
                      id="lan-name" maxLength={80}
                      className="dash-input"
                      placeholder={t.lanNamePlaceholder}
                      value={newLanName}
                      onChange={e => setNewLanName(e.target.value)}
                    />
                  </div>
                  <div className="dash-field">
                    <label htmlFor="lan-expiry">{t.lanExpiryField}</label>
                    <select
                      id="lan-expiry"
                      className="dash-select"
                      value={newLanHours}
                      onChange={e => setNewLanHours(Number(e.target.value))}
                    >
                      <option value={1}>{t.expiry1h}</option>
                      <option value={6}>{t.expiry6h}</option>
                      <option value={24}>{t.expiry24h}</option>
                      <option value={168}>{t.expiry7d}</option>
                      <option value={720}>{t.expiry30d}</option>
                      <option value={0}>{t.expiryPermanent}</option>
                    </select>
                  </div>
                </div>
                <div>
                  <button type="submit" className="dash-btn primary" disabled={!newLanName.trim()}>
                    {t.createLanBtn}
                  </button>
                </div>
              </form>

              {lans.length === 0 ? (
                <div className="dash-card"><div className="dash-empty">{t.noLans}</div></div>
              ) : (
                <div className="dash-lan-grid">
                  {lans.map(lan => {
                    const peers = lanPeers[lan.id] ?? [];
                    const joinedIds = new Set(peers.map(p => p.device_id));
                    const availableDevices = activeOwnedDevices.filter(d => !joinedIds.has(d.id));
                    const selectedJoin = joinDeviceByLan[lan.id] || availableDevices[0]?.id || "";
                    return (
                      <section className="dash-card dash-card-padded" key={lan.id}>
                        <div className="dash-subcard-head">
                          <div>
                            <strong>{lan.name}</strong>{" "}
                            <span className="dash-badge ok">{lan.cidr}</span>
                          </div>
                          {lan.owner_account_id === profile?.account_id && (
                            <button
                              type="button"
                              className="dash-btn sm danger"
                              onClick={() => void handleDeleteLan(lan.id)}
                            >
                              {confirmLanId === lan.id ? t.confirmDeleteLanBtn : t.deleteLanBtn}
                            </button>
                          )}
                        </div>
                        <p className="dash-hint">{`${t.lanExpiryField}: ${lan.permanent ? t.expiryPermanent : new Date(lan.expires_at).toLocaleString()}`}</p>

                        <div className="dash-subcard">
                          <strong>{t.lanPeersLabel}</strong>
                          {peers.length === 0 ? (
                            <p className="dash-hint">{t.noPeers}</p>
                          ) : (
                            peers.map(peer => (
                              <div className="dash-kv-row" key={peer.device_id}>
                                <div>
                                  <strong>{peer.display_name}</strong>{" "}
                                  <code className="mono-code">{peer.virtual_ip}</code>
                                  {peer.tunnel_connected != null && <span className={`dash-badge ${peer.tunnel_connected ? "ok" : "warn"}`}>
                                    {peer.tunnel_connected ? t.tunnelConnected : t.tunnelDisconnected}
                                  </span>}
                                </div>
                                <button
                                  type="button"
                                  className="dash-btn sm"
                                  onClick={() => void handleLeaveLan(lan.id, peer.device_id)}
                                >
                                  {t.removePeerBtn}
                                </button>
                              </div>
                            ))
                          )}
                        </div>

                        {lan.membership_status === "accepted" && (
                          <TunInstaller token={token} id={lan.id} zh={locale === "zh-CN"} copy={copyText} />
                        )}

                        {availableDevices.length > 0 && (
                          <div className="dash-join-row">
                            <select
                              className="dash-select"
                              aria-label={t.joinDevicePlaceholder}
                              value={selectedJoin}
                              onChange={e =>
                                setJoinDeviceByLan(prev => ({ ...prev, [lan.id]: e.target.value }))
                              }
                            >
                              {availableDevices.map(dev => (
                                <option key={dev.id} value={dev.id}>
                                  {`${dev.display_name} (${dev.id})`}
                                </option>
                              ))}
                            </select>
                            <button
                              type="button"
                              className="dash-btn primary"
                              onClick={() => void handleJoinLan(lan.id, selectedJoin)}
                            >
                              {t.joinDeviceBtn}
                            </button>
                          </div>
                        )}
                      </section>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {section === "audit" && (
            <>
              <div className="dash-page-head">
                <div>
                  <h1>{t.auditHeading}</h1>
                  <p>{t.auditSub}</p>
                </div>
              </div>
              <section className="dash-card">
                <div className="dash-toolbar">
                  <input
                    type="search"
                    className="dash-search-input"
                    placeholder={t.auditSearchPlaceholder}
                    value={auditSearch}
                    onChange={e => setAuditSearch(e.target.value)}
                  />
                </div>
                {filteredAudit.length === 0 ? (
                  <div className="dash-empty">{t.noAuditEvents}</div>
                ) : (
                  <div className="dash-table-wrap">
                    <table className="dash-table">
                      <thead>
                        <tr>
                          <th>{t.colEvent}</th>
                          <th>{t.colTargetDevice}</th>
                          <th>{t.colDetail}</th>
                          <th>{t.colOccurredAt}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredAudit.slice(0, 100).map(ev => (
                          <tr key={ev.id}>
                            <td><span className="dash-badge">{ev.kind}</span></td>
                            <td><code className="mono-code">{ev.device_id || "—"}</code></td>
                            <td><code className="mono-code">{JSON.stringify(ev.detail)}</code></td>
                            <td>{formatRelativeTime(ev.occurred_at, locale)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </main>
      )}

      {selectedDevice && token && (
        <DeviceDetailDrawer
          device={devices.find(d => d.id === selectedDevice.device.id) ?? selectedDevice.device}
          key={selectedDevice.device.id}
          hasPrimary={profile?.has_primary_device}
          initialTab={selectedDevice.tab}
          token={token}
          locale={locale}
          t={t}
          onClose={() => setSelectedDevice(null)}
          onDeviceMutated={() => loadConsoleData()}
          onUnauthorized={unauthorized}
          pushToast={pushToast}
          copyText={copyText}
        />
      )}

      {addModalOpen && token && (
        <AddDeviceModal
          token={token}
          t={t}
          onClose={() => setAddModalOpen(false)}
          onAuthorized={() => loadConsoleData()}
          onUnauthorized={unauthorized}
          pushToast={pushToast}
          copyText={copyText}
        />
      )}

      {settingsOpen && profile && token && (
        <SettingsModal
          profile={profile}
          token={token}
          t={t}
          onClose={() => setSettingsOpen(false)}
          onProfileUpdated={() => loadConsoleData()}
          onUnauthorized={unauthorized}
          pushToast={pushToast}
          copyText={copyText}
        />
      )}

      <div className="dash-toast-stack" aria-live="polite">
        {toasts.map(item => (
          <div key={item.id} className={`dash-toast ${item.kind}`}>
            {item.text}
          </div>
        ))}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<DashboardApp />);
