import { SshTokenDrawer, TokenLabel, formatTokenDate } from "./SshTokenDrawer";
import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Check,
  Copy,
  Globe,
  KeyRound,
  Monitor,
  Plus,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type {
  AccountDeviceSshTokenSummary,
  DeviceSshTokenCreated,
  RemoteDevice,
} from "../types";
import { shortId } from "../types";
import { localizeError, tr, useI18n } from "../i18n";
import { useDeviceRemarks } from "./deviceRemarks";
import { magicDnsHost, sshCommand } from "./sshEndpoint";
import "./SshTokenDrawer.css";
import "./MagicDnsPanel.css";

type ToastState = { kind: "ok" | "error"; text: string } | null;

export function MagicDnsPanel({
  devices,
  localDeviceId,
  serverBaseUrl,
  authenticated,
  refreshKey = 0,
  onSignIn,
}: {
  devices: RemoteDevice[];
  localDeviceId: string;
  serverBaseUrl?: string | null;
  authenticated: boolean;
  refreshKey?: number;
  onSignIn: () => void;
}) {
  const { effectiveLanguage } = useI18n();
  const { getRemark } = useDeviceRemarks();
  const [tokens, setTokens] = useState<AccountDeviceSshTokenSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [deviceFilter, setDeviceFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastState>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  // 仅在当前内存会话保留刚签发且未吊销的直连命令，绝不写入本地存储，便于列表中一键再次复制。
  const [recentIssued, setRecentIssued] = useState<Record<string, DeviceSshTokenCreated>>({});

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [targetDeviceId, setTargetDeviceId] = useState("");
  const showToast = useCallback((kind: "ok" | "error", text: string) => {
    setToast({ kind, text });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 3600);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const activeDevices = useMemo(
    () => devices.filter((device) => device.status === "active"),
    [devices],
  );

  const loadTokens = useCallback(async () => {
    if (!authenticated) {
      setTokens([]);
      return;
    }
    setLoading(true);
    try {
      const items = await invoke<AccountDeviceSshTokenSummary[]>(
        "control_plane_list_all_ssh_tokens",
      );
      setTokens(items.filter(item => !item.revoked_at));
    } catch (reason) {
      showToast("error", localizeError(reason));
    } finally {
      setLoading(false);
    }
  }, [authenticated, showToast]);

  useEffect(() => {
    void loadTokens();
  }, [loadTokens, refreshKey]);

  const copyText = async (value: string, feedback: string, key?: string) => {
    try {
      await navigator.clipboard.writeText(value);
      if (key) {
        setCopiedKey(key);
        window.setTimeout(() => setCopiedKey((current) => (current === key ? null : current)), 2200);
      }
      showToast("ok", feedback);
    } catch (reason) {
      showToast("error", localizeError(reason));
    }
  };

  const openCreateDrawer = (presetDeviceId?: string) => {
    if (!authenticated) {
      onSignIn();
      return;
    }
    const candidate =
      presetDeviceId ||
      (deviceFilter !== "all" ? deviceFilter : "") ||
      activeDevices.find((item) => item.id === localDeviceId)?.id ||
      activeDevices[0]?.id ||
      "";
    setTargetDeviceId(candidate);
    setDrawerOpen(true);
  };

  const forgetToken = (tokenId: string) => {
    setTokens(items => items.filter(item => item.id !== tokenId));
    setRecentIssued(prev => {
      const next = { ...prev };
      delete next[tokenId];
      return next;
    });
  };

  const handleRevoke = async (deviceId: string, tokenId: string) => {
    // 面板内两步确认代替浏览器原生 confirm()，防止误点立刻切断正在进行的 AI / 运维 SSH 会话。
    if (confirmRevokeId !== tokenId) {
      setConfirmRevokeId(tokenId);
      return;
    }
    setSubmitting(true);
    try {
      await invoke("control_plane_revoke_ssh_token", { deviceId, tokenId });
      setConfirmRevokeId(null);
      forgetToken(tokenId);
      showToast("ok", tr("已吊销凭证并立即断开关联 SSH / WebSSH 会话", "Token revoked and active sessions closed"));
      await loadTokens();
    } catch (reason) {
      showToast("error", localizeError(reason));
    } finally {
      setSubmitting(false);
    }
  };

  const referenceDeviceId =
    deviceFilter !== "all" ? deviceFilter : localDeviceId || activeDevices[0]?.id || "";
  const referenceMagicHost = magicDnsHost(referenceDeviceId, serverBaseUrl);
  const referenceClientCmd = referenceMagicHost ? sshCommand(referenceMagicHost) : "";

  const filteredTokens = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return tokens.filter((item) => {
      if (deviceFilter !== "all" && item.device_id !== deviceFilter) return false;
      if (!q) return true;
      const remark = getRemark(item.device_id);
      return `${item.label} ${item.token_prefix} ${item.device_name} ${remark} ${item.device_id} ${item.allowed_username ?? ""}`
        .toLowerCase()
        .includes(q);
    });
  }, [tokens, deviceFilter, searchQuery, getRemark]);

  if (!authenticated) {
    return (
      <section className="device-section magicdns-panel" aria-label={tr("MagicDNS 管理", "MagicDNS Management")}>
        <div className="list-empty">
          <KeyRound size={24} />
          <strong>{tr("登录后管理 MagicDNS 直连 SSH", "Sign in to manage MagicDNS Direct SSH")}</strong>
          <button type="button" className="primary magicdns-compact-btn" onClick={onSignIn}>
            {tr("登录账户", "Sign in")}
          </button>
        </div>
      </section>
    );
  }

  return (
    <section className="device-section magicdns-panel" aria-label={tr("MagicDNS 管理", "MagicDNS Management")}>
      {toast && (
        <div className={`magicdns-toast-banner ${toast.kind === "error" ? "error" : ""}`} role="status">
          {toast.kind === "ok" ? <Check size={14} /> : <X size={14} />}
          <span>{toast.text}</span>
        </div>
      )}

      <div className="magicdns-toolbar">
        <div className="magicdns-filters">
          <select
            className="magicdns-select"
            aria-label={tr("按设备筛选", "Filter by device")}
            value={deviceFilter}
            onChange={(event) => setDeviceFilter(event.target.value)}
          >
            <option value="all">{tr(`全部设备 (${devices.length})`, `All devices (${devices.length})`)}</option>
            {devices.map((device) => {
              const display = getRemark(device.id) || device.display_name || shortId(device.id);
              return (
                <option key={device.id} value={device.id}>
                  {`${display} (${device.id})`}
                </option>
              );
            })}
          </select>

          <label className="device-search" style={{ margin: 0 }}>
            <Search size={15} />
            <input
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              placeholder={tr("按备注、设备名、前缀或用户名搜索…", "Search label, device, prefix, or user…")}
              aria-label={tr("搜索 MagicDNS 令牌", "Search MagicDNS tokens")}
            />
          </label>
        </div>

        <div className="magicdns-toolbar-actions">
          <button
            type="button"
            className="outline magicdns-compact-btn"
            disabled={loading}
            onClick={() => void loadTokens()}
          >
            <RefreshCw size={14} className={loading ? "spin" : ""} />
            {tr("刷新", "Refresh")}
          </button>
          <button
            type="button"
            className="primary magicdns-compact-btn"
            disabled={activeDevices.length === 0}
            onClick={() => openCreateDrawer()}
          >
            <Plus size={14} />
            {tr("新建直连 SSH", "New Direct SSH")}
          </button>
        </div>
      </div>

      {referenceClientCmd && (
        <div className="magicdns-reference-card">
          <div className="magicdns-reference-copy">
            <strong>
              <Monitor size={13} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              {tr("客户端 MagicDNS（12 位设备 ID · 与客户端鉴权一致）", "Client MagicDNS (12-digit ID · app auth)")}
            </strong>
            <small>
              {tr(
                "已安装 AIXNN / aixnn-cli 的设备保留账号授权或安全码校验直连；未安装客户端或 AI 自动化请使用下方签发的带校验直连 SSH 命令。",
                "Machines with AIXNN / aixnn-cli keep same-account & security-key auth. Use issued tokens below for zero-install / AI SSH.",
              )}
            </small>
          </div>
          <div className="magicdns-reference-actions">
            {referenceMagicHost && (
              <div className="magicdns-reference-cmd">
                <code>{referenceMagicHost}</code>
                <button
                  type="button"
                  className="icon-button"
                  aria-label={tr("复制客户端 MagicDNS 主机名", "Copy client MagicDNS hostname")}
                  onClick={() =>
                    void copyText(
                      referenceMagicHost,
                      tr("已复制客户端 MagicDNS 主机名", "Client MagicDNS hostname copied"),
                      "ref-host",
                    )
                  }
                >
                  {copiedKey === "ref-host" ? <Check size={14} /> : <Copy size={14} />}
                </button>
              </div>
            )}
            <div className="magicdns-reference-cmd">
              <code>{referenceClientCmd}</code>
              <button
                type="button"
                className="icon-button"
                aria-label={tr("复制客户端 MagicDNS 命令", "Copy client MagicDNS command")}
                onClick={() =>
                  void copyText(
                    referenceClientCmd,
                    tr("已复制客户端 MagicDNS 命令", "Client MagicDNS command copied"),
                    "ref-cmd",
                  )
                }
              >
                {copiedKey === "ref-cmd" ? <Check size={14} /> : <Copy size={14} />}
              </button>
            </div>
          </div>
        </div>
      )}

      {loading && tokens.length === 0 ? (
        <p className="hint">{tr("正在加载 MagicDNS 凭证…", "Loading MagicDNS tokens…")}</p>
      ) : filteredTokens.length === 0 ? (
        <div className="list-empty">
          <KeyRound size={24} />
          <strong>
            {tokens.length === 0
              ? tr("暂无 MagicDNS SSH Token", "No MagicDNS SSH tokens yet")
              : tr("没有匹配的 MagicDNS 凭证", "No matching MagicDNS tokens")}
          </strong>
          {activeDevices.length > 0 && (
            <button
              type="button"
              className="primary magicdns-compact-btn"
              onClick={() => openCreateDrawer()}
            >
              <Plus size={14} />
              {tr("生成第一个直连 SSH Token", "Generate first Direct SSH Token")}
            </button>
          )}
        </div>
      ) : (
        <div className="magicdns-token-list">
          {filteredTokens.map((item) => {
            const expired = Date.parse(item.expires_at) <= Date.now();
            const remark = getRemark(item.device_id);
            const deviceDisplay = remark || item.device_name || shortId(item.device_id);
            return (
              <article className="magicdns-token-card" key={item.id}>
                <div className="magicdns-token-head">
                  <div className="magicdns-token-identity">
                    <div className="magicdns-token-title">
                      <TokenLabel item={item} onSaved={label => {
                        setTokens(items => items.map(t => t.id === item.id ? { ...t, label } : t));
                      }} />
                      <code>{`mdns-${item.token_prefix}...`}</code>
                    </div>
                    <div className="magicdns-device-meta">
                      <span
                        className={`magicdns-online-dot ${item.device_online ? "is-online" : ""}`}
                        aria-hidden="true"
                      />
                      <span>{deviceDisplay}</span>
                      <span>·</span>
                      <span>{item.device_id}</span>
                      <span>·</span>
                      <span>
                        {item.device_online
                          ? tr("在线", "Online")
                          : tr("离线", "Offline")}
                      </span>
                    </div>
                  </div>

                  <div className="magicdns-token-actions">
                    {!expired && recentIssued[item.id] && (
                      <button
                        type="button"
                        className="primary magicdns-btn-sm"
                        onClick={() =>
                          void copyText(
                            recentIssued[item.id].direct_ssh_command || recentIssued[item.id].ssh_command,
                            tr("已复制直连 SSH 命令", "Direct SSH command copied"),
                            `card:${item.id}`,
                          )
                        }
                      >
                        {copiedKey === `card:${item.id}` ? <Check size={12} /> : <Copy size={12} />}
                        {tr("复制直连 SSH", "Copy Direct SSH")}
                      </button>
                    )}
                    <button
                      type="button"
                      className="outline magicdns-btn-sm"
                      onClick={() => openCreateDrawer(item.device_id)}
                    >
                      <Plus size={12} />
                      {tr("新签", "Mint new")}
                    </button>
                    {!item.revoked_at && (
                      <button
                        type="button"
                        className="danger-button magicdns-btn-sm"
                        disabled={submitting}
                        onClick={() => void handleRevoke(item.device_id, item.id)}
                      >
                        <Trash2 size={12} />
                        {confirmRevokeId === item.id
                          ? tr("确认删除", "Confirm deletion")
                          : tr("删除", "Delete")}
                      </button>
                    )}
                  </div>
                </div>

                <div className="ssh-token-badges">
                  <span className={`ssh-token-badge ${expired ? "revoked" : "active"}`}>
                    {expired ? tr("已过期", "Expired") : tr("生效中", "Active")}
                  </span>
                  {item.allowed_username && (
                    <span className="ssh-token-badge">@{item.allowed_username}</span>
                  )}
                  {item.allow_native_ssh && (
                    <span className="ssh-token-badge">
                      <Terminal size={10} /> {tr("SSH 直连 / 客户端", "Direct & Client SSH")}
                    </span>
                  )}
                  {item.allow_web_ssh && (
                    <span className="ssh-token-badge">
                      <Globe size={10} /> {tr("WebSSH", "WebSSH")}
                    </span>
                  )}
                </div>

                <div className="ssh-token-meta">
                  <span>
                    {tr("有效期：", "Expires: ")}
                    {formatTokenDate(item.expires_at, effectiveLanguage)}
                  </span>
                  {item.last_used_at && (
                    <span>
                      {tr("最近使用：", "Last used: ")}
                      {formatTokenDate(item.last_used_at, effectiveLanguage)}
                    </span>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}

      <SshTokenDrawer
        open={drawerOpen}
        deviceId={targetDeviceId}
        targets={activeDevices.map(device => ({
          id: device.id,
          name: getRemark(device.id) || device.display_name || shortId(device.id),
        }))}
        onDeviceChange={setTargetDeviceId}
        onClose={() => setDrawerOpen(false)}
        onTokenCreated={created => {
          setRecentIssued(prev => ({ ...prev, [created.token_info.id]: created }));
          void loadTokens();
        }}
        onLabelSaved={() => void loadTokens()}
        onTokenRevoked={forgetToken}
      />
    </section>
  );
}
