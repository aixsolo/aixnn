import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check, Copy, KeyRound, Pencil, Plus, Trash2, X } from "lucide-react";
import type { CreateDeviceSshTokenRequest, DeviceSshTokenCreated, DeviceSshTokenSummary } from "../types";
import { localizeError, tr, useI18n } from "../i18n";
import { secureEndpoint } from "./secureEndpoint";
import { useSshIssuePolicy } from "./useSshIssuePolicy";
import "./SshTokenDrawer.css";

const VALIDITY_OPTIONS = [
  [3600, "1 小时", "1 hour"],
  [21600, "6 小时", "6 hours"],
  [86400, "24 小时", "24 hours"],
  [604800, "7 天", "7 days"],
  [2592000, "30 天", "30 days"],
  [0, "无限期", "Never"],
] as const;

export function formatTokenDate(iso: string, lang: "zh" | "en") {
  if (iso.startsWith("9999-12-31T23:59:59")) return tr("无限期", "Never");
  return new Date(iso).toLocaleString(lang === "zh" ? "zh-CN" : "en-US", {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
  });
}

export function TokenLabel({ item, onSaved }: {
  item: DeviceSshTokenSummary;
  onSaved: (label: string) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const edit = tr("编辑备注", "Edit note");
  if (draft === null) return (
    <div className="ssh-label-row">
      <strong>{item.label}</strong>
      <button type="button" className="icon-button" aria-label={edit} title={edit}
        onClick={() => { setError(""); setDraft(item.label === "SSH" ? "" : item.label); }}>
        <Pencil size={13} />
      </button>
    </div>
  );

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    const label = draft.trim() || "SSH";
    if (new TextEncoder().encode(label).length > 80) {
      setError(tr("备注最多 80 字节", "Use at most 80 bytes"));
      return;
    }
    setSaving(true);
    try {
      await invoke("control_plane_update_ssh_token_label", { deviceId: item.device_id, tokenId: item.id, label });
      onSaved(label);
      setDraft(null);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setSaving(false);
    }
  };
  return (
    <form className="ssh-label-row" onSubmit={save}>
      <input autoFocus value={draft} disabled={saving} maxLength={80} aria-label={edit}
        placeholder={tr("添加备注", "Add note")} onChange={event => setDraft(event.target.value)}
        onKeyDown={event => {
          if (event.key === "Escape") { event.stopPropagation(); setDraft(null); }
        }} />
      <button className="icon-button" type="submit" disabled={saving} aria-label={tr("保存", "Save")}><Check size={15} /></button>
      <button className="icon-button" type="button" disabled={saving} aria-label={tr("取消", "Cancel")} onClick={() => setDraft(null)}><X size={15} /></button>
      {error && <small role="alert">{error}</small>}
    </form>
  );
}

type DrawerProps = {
  open: boolean;
  deviceId: string;
  targets?: { id: string; name: string }[];
  onDeviceChange?: (id: string) => void;
  onClose: () => void;
  onTokenCreated?: (created: DeviceSshTokenCreated) => void;
  onTokenRevoked?: (tokenId: string) => void;
  onLabelSaved?: () => void;
};

export function SshTokenDrawer(props: DrawerProps) {
  // Unmount one-time secrets on close or device change.
  return props.open ? <TokenManager key={props.deviceId} {...props} /> : null;
}

function TokenManager({ deviceId, targets, onDeviceChange, onClose, onTokenCreated, onTokenRevoked, onLabelSaved }: DrawerProps) {
  const { effectiveLanguage } = useI18n();
  const { hasPrimary } = useSshIssuePolicy();
  const [tokens, setTokens] = useState<DeviceSshTokenSummary[]>([]);
  const [loading, setLoading] = useState(Boolean(deviceId));
  const [busy, setBusy] = useState(false);
  const [confirmId, setConfirmId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState("");
  const [ttl, setTtl] = useState(604800);
  const [issued, setIssued] = useState<DeviceSshTokenCreated | null>(null);

  useEffect(() => {
    if (!deviceId) return;
    let active = true;
    void invoke<DeviceSshTokenSummary[]>("control_plane_list_ssh_tokens", { deviceId })
      .then(items => { if (active) setTokens(items.filter(item => !item.revoked_at)); })
      .catch(reason => { if (active) setError(localizeError(reason)); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [deviceId]);

  useEffect(() => {
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [onClose]);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(""), 2200);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const copy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
    } catch {
      setError(tr("请手动复制命令", "Please copy the command manually"));
    }
  };

  const create = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy || loading || !deviceId) return;
    setError("");
    setBusy(true);
    setConfirmId(null);
    try {
      const request: CreateDeviceSshTokenRequest = {
        label: "SSH", allowed_username: null, expires_in_seconds: ttl, never_expires: ttl === 0,
        allow_native_ssh: true, allow_web_ssh: !hasPrimary,
      };
      const created = await invoke<DeviceSshTokenCreated>("control_plane_create_ssh_token", { deviceId, request });
      setTokens(items => [created.token_info, ...items]);
      setIssued(created);
      onTokenCreated?.(created);
      void copy("direct", created.direct_ssh_command || created.ssh_command);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (tokenId: string) => {
    if (tokenId !== confirmId) { setConfirmId(tokenId); return; }
    setError("");
    setBusy(true);
    try {
      await invoke("control_plane_revoke_ssh_token", { deviceId, tokenId });
      setTokens(items => items.filter(item => item.id !== tokenId));
      if (issued?.token_info.id === tokenId) setIssued(null);
      setConfirmId(null);
      onTokenRevoked?.(tokenId);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const copyRow = (key: string, title: string, value: string) => (
    <div className="ssh-drawer-copy-row">
      <span>{title}</span>
      <div className={key === "direct" ? "ssh-drawer-code-line primary-copy" : "ssh-drawer-code-line"}>
        <code>{value}</code>
        <button type="button" className="icon-button" aria-label={tr("复制", "Copy ") + title} onClick={() => void copy(key, value)}>
          {copied === key ? <Check size={15} /> : <Copy size={15} />}
        </button>
      </div>
    </div>
  );
  let webUrl = "";
  if (issued?.token_info.allow_web_ssh && issued.web_url) {
    try { webUrl = secureEndpoint(issued.web_url); } catch { /* Keep the native command usable. */ }
  }

  return (
    <div className="ssh-drawer-backdrop" onClick={event => { if (event.target === event.currentTarget) onClose(); }}>
      <aside className="ssh-drawer-panel" role="dialog" aria-modal="true" aria-labelledby="ssh-token-title">
        <header className="ssh-drawer-header">
          <div>
            <div className="ssh-drawer-title"><KeyRound size={17} /><h2 id="ssh-token-title">{tr("MagicDNS SSH 令牌", "MagicDNS SSH Token")}</h2></div>
            <p className="ssh-drawer-subtitle">{tr("持有命令即可通过 OpenSSH 连接，无需安装 AixNN。请私下分享。", "Anyone with the command can connect using OpenSSH without installing AixNN. Share it privately.")}</p>
          </div>
          <button type="button" className="ssh-drawer-close" aria-label={tr("关闭", "Close")} onClick={onClose}><X size={16} /></button>
        </header>
        <div className="ssh-drawer-body">
          <form className="ssh-token-form" onSubmit={create}>
            {targets && (
              <div className="ssh-drawer-field">
                <label htmlFor="ssh-target">{tr("目标设备", "Target device")}</label>
                <select id="ssh-target" value={deviceId} disabled={busy} onChange={event => onDeviceChange?.(event.target.value)}>
                  {targets.map(item => <option key={item.id} value={item.id}>{item.name} · {item.id}</option>)}
                </select>
              </div>
            )}
            <div className="ssh-drawer-field">
              <label htmlFor="ssh-ttl">{tr("有效期", "Expires in")}</label>
              <div className="ssh-issue-row">
                <select id="ssh-ttl" value={ttl} disabled={busy} onChange={event => setTtl(Number(event.target.value))}>
                  {VALIDITY_OPTIONS.map(([seconds, zh, en]) => <option key={seconds} value={seconds}>{tr(zh, en)}</option>)}
                </select>
                <button className="primary" type="submit" disabled={busy || loading || !deviceId}>
                  <Plus size={15} />{tr("生成直连 SSH", "Generate SSH")}
                </button>
              </div>
              {ttl === 0 && <small>{tr("此 Token 不会自动过期，删除后失效。", "This token stays valid until deleted.")}</small>}
            </div>
          </form>
          {error && <div role="alert" className="ssh-drawer-toast error">{error}</div>}
          {issued && (
            <section className="ssh-drawer-secret-card" aria-live="polite">
              <h3>{copied === "direct" ? tr("直连命令已复制", "Direct command copied") : tr("请保存命令，关闭后无法再次查看", "Save the command before closing")}</h3>
              {copyRow("direct", tr("SSH 直连命令", "Direct SSH command"), issued.direct_ssh_command || issued.ssh_command)}
              {issued.client_ssh_command && !hasPrimary && issued.token_info.allow_web_ssh && copyRow("client", tr("客户端 MagicDNS", "Client MagicDNS"), issued.client_ssh_command)}
              {webUrl && copyRow("web", tr("浏览器 WebSSH", "Browser WebSSH"), webUrl)}
              {copyRow("raw", "Token", issued.token)}
            </section>
          )}
          <section className="ssh-existing">
            <h3>{tr("已有 Token", "Existing tokens")} ({tokens.length})</h3>
            {loading ? <p className="hint">{tr("加载中…", "Loading…")}</p>
              : !tokens.length && !error && <p className="hint">{tr("暂无 Token", "No tokens yet")}</p>}
            {tokens.map(item => {
              const expired = Date.parse(item.expires_at) <= Date.now();
              const confirming = confirmId === item.id;
              return (
                <article className="ssh-token-card" key={item.id}>
                  <div className="ssh-token-top">
                    <div className="ssh-token-title">
                      <TokenLabel item={item} onSaved={label => {
                        setTokens(items => items.map(t => t.id === item.id ? { ...t, label } : t));
                        onLabelSaved?.();
                      }} />
                      <small>{`mdns-${item.token_prefix}…`}</small>
                    </div>
                    <div className="ssh-drawer-list-actions">
                      {confirming && <button type="button" className="text-button" onClick={() => setConfirmId(null)}>{tr("取消", "Cancel")}</button>}
                      <button type="button" className="danger-button ssh-drawer-copy-btn" disabled={busy} onClick={() => void remove(item.id)}>
                        <Trash2 size={13} />{confirming ? tr("确认删除", "Confirm deletion") : tr("删除", "Delete")}
                      </button>
                    </div>
                  </div>
                  {confirming && <small>{tr("删除后将断开关联会话。", "Deleting disconnects linked sessions.")}</small>}
                  <div className="ssh-token-badges">
                    <span className={expired ? "ssh-token-badge revoked" : "ssh-token-badge active"}>{expired ? tr("已过期", "Expired") : tr("生效中", "Active")}</span>
                    {item.allow_native_ssh && <span className="ssh-token-badge">{tr("SSH 直连", "Direct SSH")}</span>}
                    {item.allow_web_ssh && !hasPrimary && <span className="ssh-token-badge">{tr("浏览器 WebSSH", "WebSSH")}</span>}
                    {item.allowed_username && <span className="ssh-token-badge">@{item.allowed_username}</span>}
                  </div>
                  <div className="ssh-token-meta">
                    <span>{tr("有效期 · ", "Expires · ")}{formatTokenDate(item.expires_at, effectiveLanguage)}</span>
                    {item.last_used_at && <span>{tr("最近使用 ", "Last used ")}{formatTokenDate(item.last_used_at, effectiveLanguage)}</span>}
                  </div>
                </article>
              );
            })}
          </section>
        </div>
      </aside>
    </div>
  );
}
