import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check, Copy, Globe, Link2, RefreshCw, Server, ShieldCheck, Trash2, X } from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";
import type { OrcaLinkItem } from "./PersonalRelay";
import "./OrcaRelayDrawer.css";

type DrawerTab = "create" | "list";
type RelayTarget = "platform" | "personal";

type PersonalRelayStatus = {
  id: string;
  name: string;
  address: string;
  enabled: boolean;
  installed: boolean;
  online: boolean;
  orca_endpoint?: string | null;
  cloudflare_tls?: boolean;
};

type OrcaLinksResponse = {
  items: OrcaLinkItem[];
  platform_limit?: number;
  platform_active_count?: number;
};

type CreatedOrcaLink = {
  id: string;
  url: string;
  endpoint: string;
  personal: boolean;
  cloudflare_tls?: boolean;
  relay_name?: string;
  label?: string | null;
};

type ToastState = { kind: "ok" | "error"; text: string } | null;

function maskOrcaUrl(url: string): string {
  const marker = "token=orc1_";
  const idx = url.indexOf(marker);
  if (idx === -1) return url;
  const tail = url.slice(idx + marker.length);
  if (tail.length <= 8) return `${url.slice(0, idx + marker.length)}****`;
  return `${url.slice(0, idx + marker.length)}****${tail.slice(-4)}`;
}

/**
 * Slide-over Drawer (shadcn/ui conventions + Tabs) to create and revoke
 * permanent Orca reverse-proxy WSS links on either the Platform relay
 * (strictly 1 active link per account) or the user's own personal relay.
 */
export function OrcaRelayDrawer({
  open,
  onClose,
  onNotice,
}: {
  open: boolean;
  onClose: () => void;
  onNotice?: (zh: string, en: string) => void;
}) {
  useI18n();
  const [tab, setTab] = useState<DrawerTab>("create");
  const [target, setTarget] = useState<RelayTarget>("platform");
  const [label, setLabel] = useState("");
  const [localPort, setLocalPort] = useState("6768");
  const [certificate, setCertificate] = useState("");
  const [personalNode, setPersonalNode] = useState<PersonalRelayStatus | null>(null);
  const [links, setLinks] = useState<OrcaLinkItem[]>([]);
  const [platformLimit, setPlatformLimit] = useState(1);
  const [platformActiveCount, setPlatformActiveCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedOrcaLink | null>(null);
  const [copiedKey, setCopiedKey] = useState("");
  const [toast, setToast] = useState<ToastState>(null);

  const showToast = useCallback((kind: "ok" | "error", text: string) => {
    setToast({ kind, text });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  const loadData = useCallback(async (pickDefaultTarget = false) => {
    setLoading(true);
    try {
      const [linksRes, relayRes] = await Promise.allSettled([
        invoke<OrcaLinksResponse>("orca_relay_links"),
        invoke<PersonalRelayStatus | null>("personal_relay", { action: "status" }),
      ]);
      if (linksRes.status === "fulfilled" && linksRes.value) {
        const items = linksRes.value.items ?? [];
        setLinks(items);
        setPlatformLimit(linksRes.value.platform_limit ?? 1);
        setPlatformActiveCount(
          linksRes.value.platform_active_count ??
            items.filter(item => item.active && !item.personal).length,
        );
      }
      if (relayRes.status === "fulfilled") {
        const node = relayRes.value ?? null;
        setPersonalNode(node);
        // Prefer an online personal relay by default so users keep the 1-link platform slot free.
        if (pickDefaultTarget && node?.enabled && node?.online) {
          setTarget("personal");
        }
      }
    } catch (reason) {
      showToast("error", localizeError(reason));
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    if (!open) return;
    setConfirmRevokeId(null);
    setToast(null);
    void loadData(true);
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, loadData, onClose]);

  if (!open) return null;

  const personalReady = Boolean(personalNode?.installed && personalNode?.enabled && personalNode?.online);
  const platformLimitReached = platformActiveCount >= platformLimit;
  const parsedPort = /^[1-9]\d{0,4}$/.test(localPort.trim()) && Number(localPort.trim()) <= 65535
    ? Number(localPort.trim())
    : null;
  const needsCertInput = target === "personal" && personalNode != null && !personalNode.cloudflare_tls;
  const canCreate =
    !submitting &&
    parsedPort !== null &&
    ((target === "platform" && !platformLimitReached) || (target === "personal" && personalReady));

  const copyText = async (value: string, key: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(cur => (cur === key ? "" : cur)), 2200);
      showToast("ok", tr("已复制 WSS 反代链接。", "Copied WSS proxy link."));
    } catch (reason) {
      showToast("error", localizeError(reason));
    }
  };

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canCreate || parsedPort === null) return;
    setSubmitting(true);
    setToast(null);
    try {
      const result = await invoke<CreatedOrcaLink>("orca_relay_link", {
        localPort: parsedPort,
        certificate: needsCertInput ? certificate.trim() : "",
        nodeId: target === "personal" ? personalNode?.id ?? null : null,
        target,
        label: label.trim() || null,
      });
      setCreated(result);
      setLabel("");
      try {
        await navigator.clipboard.writeText(result.url);
        setCopiedKey("created");
      } catch {
        // Ignore clipboard errors; the masked link and Copy button stay visible below.
      }
      const zhMsg = result.personal
        ? "已创建个人节点永久 Orca 反代 WSS 链接。"
        : "已创建平台节点永久 Orca 反代 WSS 链接（1/1）。";
      const enMsg = result.personal
        ? "Created a permanent Orca proxy WSS link on your personal relay."
        : "Created a permanent Orca proxy WSS link on the platform relay (1/1).";
      showToast("ok", tr(zhMsg, enMsg));
      onNotice?.(zhMsg, enMsg);
      await loadData(false);
    } catch (reason) {
      const msg = String(reason);
      if (msg.includes("platform_orca_link_limit_reached")) {
        showToast(
          "error",
          tr(
            "平台节点仅支持保留 1 条有效链接，请先在「已签发链接」中吊销旧链接。",
            "Platform relay allows only 1 active link. Revoke the existing link first.",
          ),
        );
      } else if (msg.includes("personal_relay_unavailable")) {
        showToast(
          "error",
          tr("个人自建节点当前不在线，请检查节点状态。", "Your personal relay is offline."),
        );
      } else {
        showToast("error", localizeError(reason));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (id: string) => {
    setSubmitting(true);
    setToast(null);
    try {
      await invoke("orca_relay_revoke", { id });
      setConfirmRevokeId(null);
      if (created?.id === id) setCreated(null);
      const zhMsg = "已吊销该 Orca 反代链接。";
      const enMsg = "Revoked the Orca proxy link.";
      showToast("ok", tr(zhMsg, enMsg));
      onNotice?.(zhMsg, enMsg);
      await loadData(false);
    } catch (reason) {
      showToast("error", localizeError(reason));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="orca-drawer-backdrop"
      role="presentation"
      onClick={event => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <section
        className="orca-drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label={tr("Orca 反代理 WSS 链接", "Orca proxy WSS links")}
      >
        <header className="orca-drawer-header">
          <div>
            <div className="orca-drawer-title">
              <Link2 size={16} aria-hidden="true" />
              <h2>{tr("Orca 反代理 WSS 链接", "Orca proxy WSS links")}</h2>
            </div>
            <p className="orca-drawer-subtitle">
              {tr(
                "签发链接默认永久有效，可随时手动吊销。平台节点限 1 条，个人自建节点不限条数。",
                "Links never expire by default and can be revoked anytime. Platform allows 1 active link; personal relays are unlimited.",
              )}
            </p>
          </div>
          <button
            type="button"
            className="orca-drawer-close"
            aria-label={tr("关闭", "Close")}
            onClick={onClose}
          >
            <X size={15} aria-hidden="true" />
          </button>
        </header>

        <div className="orca-drawer-tabs" role="tablist" aria-label={tr("Orca 链接操作", "Orca link views")}>
          <button
            type="button"
            role="tab"
            className="orca-drawer-tab"
            aria-selected={tab === "create"}
            onClick={() => setTab("create")}
          >
            {tr("创建反代链接", "Create link")}
          </button>
          <button
            type="button"
            role="tab"
            className="orca-drawer-tab"
            aria-selected={tab === "list"}
            onClick={() => {
              setTab("list");
              void loadData(false);
            }}
          >
            {tr(`已签发链接 (${links.filter(item => item.active).length})`, `Issued links (${links.filter(item => item.active).length})`)}
          </button>
        </div>

        {toast && (
          <div className={`orca-drawer-toast ${toast.kind}`} role={toast.kind === "error" ? "alert" : "status"}>
            {toast.text}
          </div>
        )}

        <div className="orca-drawer-body">
          {tab === "create" ? (
            <form className="orca-drawer-form" onSubmit={event => void handleCreate(event)}>
              <div className="orca-target-grid" role="radiogroup" aria-label={tr("选择转发节点", "Select relay target")}>
                <button
                  type="button"
                  role="radio"
                  aria-checked={target === "platform"}
                  className={`orca-target-card ${target === "platform" ? "is-selected" : ""}`}
                  onClick={() => setTarget("platform")}
                >
                  <div className="orca-target-head">
                    <span className="orca-target-title">
                      <Globe size={14} aria-hidden="true" />
                      {tr("平台节点（限 1 条）", "Platform relay (max 1)")}
                    </span>
                    <span className={`ai-status-pill ${platformLimitReached ? "" : "is-live"}`}>
                      {tr(`已用 ${platformActiveCount}/${platformLimit}`, `${platformActiveCount}/${platformLimit} used`)}
                    </span>
                  </div>
                  <span className="orca-target-meta">
                    {tr("wss://aixnn.com/ws/orca · Cloudflare 受信任证书", "wss://aixnn.com/ws/orca · Trusted Cloudflare TLS")}
                  </span>
                </button>

                <button
                  type="button"
                  role="radio"
                  aria-checked={target === "personal"}
                  className={`orca-target-card ${target === "personal" ? "is-selected" : ""}`}
                  onClick={() => setTarget("personal")}
                >
                  <div className="orca-target-head">
                    <span className="orca-target-title">
                      <Server size={14} aria-hidden="true" />
                      {tr("我的自建节点（不限条数）", "My personal relay (unlimited)")}
                    </span>
                    <span className={`ai-status-pill ${personalReady ? "is-live" : ""}`}>
                      {personalReady
                        ? tr("在线", "Online")
                        : personalNode
                          ? tr("离线 / 未启用", "Offline / Disabled")
                          : tr("未创建", "Not created")}
                    </span>
                  </div>
                  <span className="orca-target-meta">
                    {personalNode
                      ? `${personalNode.name} · ${personalNode.orca_endpoint || personalNode.address}`
                      : tr(
                          "请先在「设置 → 常规 → 个人流量转发节点」一键生成安装命令",
                          "Create one in Settings → General → Personal traffic relay",
                        )}
                  </span>
                </button>
              </div>

              {target === "platform" && platformLimitReached && (
                <div className="orca-drawer-alert" role="status">
                  <span>
                    {tr(
                      "平台节点当前已存在 1 条有效链接。请先吊销旧链接后再创建新链接，或改用你的个人自建节点。",
                      "You already have 1 active platform link. Revoke it first or switch to your personal relay.",
                    )}
                  </span>
                  <div className="orca-drawer-actions">
                    <button
                      type="button"
                      className="outline orca-drawer-btn sm"
                      onClick={() => setTab("list")}
                    >
                      {tr("查看并吊销旧链接", "Manage existing link")}
                    </button>
                  </div>
                </div>
              )}

              {target === "personal" && personalNode && personalNode.cloudflare_tls && (
                <div className="orca-drawer-alert">
                  <span className="orca-target-title">
                    <ShieldCheck size={14} aria-hidden="true" />
                    {tr("Cloudflare 受信任证书（无需自签）", "Cloudflare trusted TLS (no self-signed cert)")}
                  </span>
                </div>
              )}

              <label className="orca-drawer-field">
                {tr("链接备注（可选）", "Link label (optional)")}
                <input
                  type="text"
                  maxLength={80}
                  value={label}
                  onChange={event => setLabel(event.target.value)}
                  placeholder={tr("例如：iPhone Orca", "e.g. iPhone Orca")}
                />
              </label>

              <label className="orca-drawer-field">
                {tr("本机 Orca 监听端口", "Local Orca port")}
                <input
                  inputMode="numeric"
                  maxLength={5}
                  value={localPort}
                  onChange={event => setLocalPort(event.target.value)}
                  placeholder={tr("默认 6768", "Default 6768")}
                  required
                />
              </label>

              {needsCertInput && (
                <label className="orca-drawer-field">
                  {tr("中继公钥证书路径（自签名时填写）", "Relay certificate path (for self-signed TLS)")}
                  <input
                    type="text"
                    value={certificate}
                    onChange={event => setCertificate(event.target.value)}
                    placeholder={tr("例如：/path/to/relay.crt", "e.g. /path/to/relay.crt")}
                  />
                </label>
              )}

              <div className="orca-drawer-actions">
                <button
                  type="submit"
                  className="primary orca-drawer-btn"
                  disabled={!canCreate}
                >
                  {submitting
                    ? tr("正在创建…", "Creating…")
                    : tr("生成永久反代 WSS 链接", "Generate permanent proxy WSS link")}
                </button>
              </div>

              {created && (
                <div className="orca-drawer-result">
                  <div className="orca-link-card-head">
                    <strong>{tr("已生成反代 WSS 链接", "Proxy WSS link created")}</strong>
                    <span className="ai-status-pill is-live">
                      {created.personal ? tr("个人节点", "Personal") : tr("平台节点", "Platform")}
                    </span>
                  </div>
                  <code>{maskOrcaUrl(created.url)}</code>
                  <div className="orca-drawer-actions">
                    <button
                      type="button"
                      className="outline orca-drawer-btn sm"
                      onClick={() => void copyText(created.url, "created")}
                    >
                      {copiedKey === "created" ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                      {copiedKey === "created" ? tr("已复制", "Copied") : tr("复制完整链接", "Copy full link")}
                    </button>
                  </div>
                  <small className="orca-target-meta">
                    {tr(
                      "在官方 Orca 主机「移动端配对 → 直接连接 → 自定义地址」中粘贴该 WSS 地址，再将 Orca 生成的链接或二维码分享给手机。",
                      "Paste this WSS address into official Orca host direct mobile pairing, then share the generated Orca link or QR code.",
                    )}
                  </small>
                </div>
              )}
            </form>
          ) : (
            <>
              <div className="orca-drawer-actions">
                <button
                  type="button"
                  className="outline orca-drawer-btn sm"
                  disabled={loading || submitting}
                  onClick={() => void loadData(false)}
                >
                  <RefreshCw size={13} aria-hidden="true" />
                  {tr("刷新", "Refresh")}
                </button>
              </div>
              {loading && <small className="orca-target-meta">{tr("正在读取链接…", "Loading links…")}</small>}
              {!loading && links.length === 0 && (
                <small className="orca-target-meta">{tr("暂无已签发的 Orca 链接。", "No issued Orca links yet.")}</small>
              )}
              {links.map(item => (
                <article key={item.id} className="orca-link-card">
                  <div className="orca-link-card-head">
                    <div className="orca-link-badges">
                      <span className={`ai-badge-pill ${item.personal ? "" : "is-signal"}`}>
                        {item.personal ? tr("个人节点", "Personal") : tr("平台节点", "Platform")}
                      </span>
                      <span className={`ai-status-pill ${item.active ? "is-live" : ""}`}>
                        {item.active ? tr("生效中", "Active") : tr("已吊销", "Revoked")}
                      </span>
                      {item.bridge_running && (
                        <span className="ai-status-pill is-live">{tr("本机桥接中", "Bridge active")}</span>
                      )}
                    </div>
                    {item.active && (
                      confirmRevokeId === item.id ? (
                        <div className="orca-drawer-actions">
                          <button
                            type="button"
                            className="danger-button orca-drawer-btn sm"
                            disabled={submitting}
                            onClick={() => void handleRevoke(item.id)}
                          >
                            {tr("确认吊销", "Confirm")}
                          </button>
                          <button
                            type="button"
                            className="outline orca-drawer-btn sm"
                            onClick={() => setConfirmRevokeId(null)}
                          >
                            {tr("取消", "Cancel")}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="danger-button orca-drawer-btn sm"
                          disabled={submitting}
                          onClick={() => setConfirmRevokeId(item.id)}
                        >
                          <Trash2 size={12} aria-hidden="true" />
                          {tr("吊销", "Revoke")}
                        </button>
                      )
                    )}
                  </div>
                  <strong>{item.label || item.relay_name || item.id.slice(0, 8)}</strong>
                  <small>{item.endpoint}</small>
                  <small>
                    {item.expires_at
                      ? `${tr("到期", "Expires")}: ${item.expires_at}`
                      : tr("永久有效", "Never expires")}
                  </small>
                </article>
              ))}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
