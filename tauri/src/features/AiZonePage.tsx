import { secureEndpoint } from "./secureEndpoint";
import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  KeyRound,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Sparkles,
  Square,
  Trash2,
  UserCheck,
} from "lucide-react";
import { HelpTip } from "../components/ui";
import { localizeError, tr, useI18n } from "../i18n";
import type {
  AccountTestResult,
  AiShareStateSnapshot,
  DeviceToolQuotaPolicy,
  InstalledAiTool,
  LanPeer,
  RemoteDevice,
} from "../types";
import { shortId } from "../types";
import {
  AiToolManageModal,
  formatTokenCount,
  type KnownDeviceEntry,
} from "./AiToolManageModal";
import { aiNetworkStore, buildAiNodeLinks, useAiNetwork } from "./aiNetwork";
import type { DeviceTool } from "./DeviceConnection";
import { useDeviceRemarks } from "./deviceRemarks";
import { OrcaRelayDrawer } from "./OrcaRelayDrawer";
import { magicDnsHost } from "./sshEndpoint";
import "./AiZone.css";

type AiZonePageProps = {
  visible: boolean;
  accountScope?: string;
  serverHost?: string | null;
  localDeviceId: string;
  onOpenDevice: (deviceId: string, name: string, tool?: DeviceTool) => void;
  onNotice?: (zh: string, en: string) => void;
};

/** 将旧版 6~11 位纯数字设备 ID 零填充至 12 位，避免同台设备（如 954162703 与 000954162703）重复显示。 */
function canonicalDeviceId(raw: string): string {
  const clean = raw.trim();
  return /^[0-9]{6,11}$/.test(clean) ? clean.padStart(12, "0") : clean;
}

/** 将 Token 明文在前端脱敏为星号格式（如 `aixnn_ai_****Smwh`），复制时仍写入完整真实值。 */
function maskTokenSecret(raw: string): string {
  const clean = raw.trim();
  if (!clean) return "****";
  if (clean.startsWith("aixnn_ai_") && clean.length > 14) {
    return `aixnn_ai_****${clean.slice(-4)}`;
  }
  if (clean.length > 8) {
    return `${clean.slice(0, 4)}****${clean.slice(-4)}`;
  }
  return "****";
}

/** 兼容 IPv4、域名与裸 IPv6 地址拼接 `host:port`。 */
function formatHostPort(host: string, port: number): string {
  const clean = host.trim();
  const formatted = clean.includes(":") && !clean.startsWith("[") ? `[${clean}]` : clean;
  return `${formatted}:${port}`;
}

export function AiZonePage({
  visible,
  accountScope,
  serverHost,
  localDeviceId,
  onNotice,
}: AiZonePageProps) {
  useI18n();
  const { nodes, tunnels } = useAiNetwork();
  const { getRemark } = useDeviceRemarks();
  const [snapshot, setSnapshot] = useState<AiShareStateSnapshot | null>(null);
  const [knownDevices, setKnownDevices] = useState<KnownDeviceEntry[]>([]);
  const [globalTokensExpanded, setGlobalTokensExpanded] = useState(false);
  const [creatingGlobalToken, setCreatingGlobalToken] = useState(false);
  const [newTokenLabel, setNewTokenLabel] = useState("");
  const [confirmRevokeTokenId, setConfirmRevokeTokenId] = useState<string | null>(null);

  const [expandedDisabledTools, setExpandedDisabledTools] = useState<Record<string, boolean>>({});
  const [deviceModalTarget, setDeviceModalTarget] = useState<{
    toolId: string;
    device: DeviceToolQuotaPolicy | null;
  } | null>(null);
  const [popoverToolId, setPopoverToolId] = useState<string | null>(null);
  const [accountTestResult, setAccountTestResult] = useState<Record<string, AccountTestResult>>({});
  const [confirmRemoveAcct, setConfirmRemoveAcct] = useState<string | null>(null);
  const [orcaDrawerOpen, setOrcaDrawerOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState("");
  const [copiedKey, setCopiedKey] = useState("");
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");

  const loadKnownDevices = async () => {
    const [ownedRes, recentRes, lanRes] = await Promise.allSettled([
      invoke<RemoteDevice[]>("control_plane_owned_devices"),
      invoke<Array<{ id: string; display_name: string }>>("recently_connected_devices"),
      invoke<LanPeer[]>("discover_lan_devices"),
    ]);

    const selfCanon = localDeviceId ? canonicalDeviceId(localDeviceId) : "";
    const map = new Map<string, KnownDeviceEntry & { canon: string; nameKey: string }>();
    // 追踪已记录的离线同名设备，避免同一容器/虚拟机反复注册造成的离线重复行。
    const seenOfflineNames = new Set<string>();

    if (ownedRes.status === "fulfilled" && Array.isArray(ownedRes.value)) {
      for (const dev of ownedRes.value) {
        if (!dev.id) continue;
        const canon = canonicalDeviceId(dev.id);
        if (selfCanon && canon === selfCanon) continue;
        const status = dev.status?.toLowerCase() ?? "active";
        if (status !== "active" && status !== "unclaimed") continue;
        const rawName = (dev.display_name || shortId(dev.id)).trim();
        const nameKey = rawName.toLowerCase();
        const isOnline = dev.online === true;
        if (!isOnline && seenOfflineNames.has(nameKey)) continue;
        if (!isOnline) seenOfflineNames.add(nameKey);
        if (!map.has(canon)) {
          map.set(canon, {
            canon,
            nameKey,
            device_id: dev.id,
            device_name: rawName,
            connected: isOnline,
            source: "account",
          });
        }
      }
    }
    if (recentRes.status === "fulfilled" && Array.isArray(recentRes.value)) {
      for (const rec of recentRes.value) {
        if (!rec.id) continue;
        const canon = canonicalDeviceId(rec.id);
        if (selfCanon && canon === selfCanon) continue;
        const rawName = (rec.display_name || shortId(rec.id)).trim();
        const nameKey = rawName.toLowerCase();
        if (!map.has(canon) && !seenOfflineNames.has(nameKey)) {
          seenOfflineNames.add(nameKey);
          map.set(canon, {
            canon,
            nameKey,
            device_id: rec.id,
            device_name: rawName,
            connected: false,
            source: "recent",
          });
        }
      }
    }
    if (lanRes.status === "fulfilled" && Array.isArray(lanRes.value)) {
      for (const peer of lanRes.value) {
        if (!peer.device_id) continue;
        const canon = canonicalDeviceId(peer.device_id);
        if (selfCanon && canon === selfCanon) continue;
        const rawName = (peer.display_name || shortId(peer.device_id)).trim();
        const nameKey = rawName.toLowerCase();
        if (!map.has(canon) && !seenOfflineNames.has(nameKey)) {
          seenOfflineNames.add(nameKey);
          map.set(canon, {
            canon,
            nameKey,
            device_id: peer.device_id,
            device_name: rawName,
            connected: false,
            source: "lan",
          });
        }
      }
    }
    setKnownDevices(
      Array.from(map.values()).map(({ canon: _c, nameKey: _n, ...rest }) => rest),
    );
  };

  const loadState = async (scan = false) => {
    setLoading(true);
    setError("");
    try {
      const [next] = await Promise.all([
        invoke<AiShareStateSnapshot>(scan ? "ai_share_scan_tools" : "ai_share_get_state"),
        loadKnownDevices(),
      ]);
      setSnapshot(next);
      if (scan) {
        setStatusMessage(
          tr(
            `已刷新本机 AI 工具：发现 ${next.tools.length} 项`,
            `Scanned local AI tools: ${next.tools.length} installed`,
          ),
        );
      }
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!visible) return;
    void loadState(false);
  }, [visible]);

  const tools = snapshot?.tools ?? [];
  const globalTokens = snapshot?.global_tokens ?? [];
  const globalTokenMap = useMemo(
    () => new Map(globalTokens.map(tok => [tok.device_id, tok])),
    [globalTokens],
  );
  const enabledCount = tools.filter(t => t.enabled).length;
  const totalWhitelisted = tools.reduce((sum, t) => sum + t.whitelisted_count, 0);
  const totalTokens = snapshot?.total_tokens_forwarded ?? 0;
  const defaultTokenLimit = snapshot?.default_token_limit ?? 10_000_000;

  // Orca 中继在常规设置管理，历史自定义线路也不显示 Orca。
  const legacyNodes = useMemo(
    () => nodes.filter(node => node.preset !== "orca"),
    [nodes],
  );

  // 将全局 Token 与已知物理设备合并传入「添加设备」弹窗，统一在工具卡片下方做白名单和 1000 万限额管理。
  const allKnownEntries = useMemo<KnownDeviceEntry[]>(() => {
    const tokenEntries: KnownDeviceEntry[] = globalTokens.map(tok => ({
      device_id: tok.device_id,
      device_name: tok.label,
      connected: false,
      source: "token",
      isToken: true,
      tokenMask: maskTokenSecret(tok.token),
    }));
    return [...tokenEntries, ...knownDevices];
  }, [globalTokens, knownDevices]);

  const modalTool: InstalledAiTool | null = useMemo(() => {
    if (!deviceModalTarget) return null;
    return tools.find(t => t.id === deviceModalTarget.toolId) ?? null;
  }, [deviceModalTarget, tools]);

  const mergedDevicesForTool = (tool: InstalledAiTool): DeviceToolQuotaPolicy[] => {
    const byCanon = new Map<string, DeviceToolQuotaPolicy>();
    const knownByCanon = new Map<string, KnownDeviceEntry>();
    for (const dev of allKnownEntries) {
      knownByCanon.set(canonicalDeviceId(dev.device_id), dev);
    }

    for (const row of tool.devices) {
      const canon = canonicalDeviceId(row.device_id);
      const matched = knownByCanon.get(canon);
      const tokenItem = globalTokenMap.get(row.device_id);
      const remark = getRemark(row.device_id);
      const displayName = tokenItem
        ? tokenItem.label
        : remark ||
          (matched && matched.device_name !== row.device_id ? matched.device_name : row.device_name);
      byCanon.set(canon, {
        ...row,
        device_name: displayName,
        connected: row.connected || Boolean(matched?.connected),
      });
    }

    for (const dev of allKnownEntries) {
      const canon = canonicalDeviceId(dev.device_id);
      if (!byCanon.has(canon)) {
        const displayName = dev.isToken ? dev.device_name : getRemark(dev.device_id) || dev.device_name;
        byCanon.set(canon, {
          device_id: dev.device_id,
          device_name: displayName,
          whitelisted: false,
          token_limit: defaultTokenLimit,
          reset_period: "daily",
          input_tokens: 0,
          output_tokens: 0,
          total_tokens: 0,
          last_reset_day: "",
          last_used_at: null,
          connected: dev.connected,
          active_streams: 0,
        });
      }
    }

    return Array.from(byCanon.values()).sort((a, b) => {
      if (a.whitelisted !== b.whitelisted) return a.whitelisted ? -1 : 1;
      const aTok = globalTokenMap.has(a.device_id);
      const bTok = globalTokenMap.has(b.device_id);
      if (aTok !== bTok) return aTok ? -1 : 1;
      if (a.connected !== b.connected) return a.connected ? -1 : 1;
      return a.device_name.localeCompare(b.device_name);
    });
  };

  /** 渲染单行设备或全局 Token（已启用与折叠展开的未启用项共用，支持一致的开关与编辑管理）。 */
  const renderDeviceRow = (tool: InstalledAiTool, row: DeviceToolQuotaPolicy) => {
    const limitLabel = row.token_limit !== null ? formatTokenCount(row.token_limit) : tr("不限", "Unl");
    const tokenItem = globalTokenMap.get(row.device_id);
    const isTokenRow = Boolean(tokenItem);
    const displayLabel = tokenItem ? tokenItem.label : row.device_name;
    return (
      <div key={row.device_id} className="ai-card-device-row">
        <div className="ai-card-device-info">
          {isTokenRow && (
            <span
              className="ai-badge-pill is-signal ai-icon-pill"
              aria-label={tr("全局令牌", "Global Token")}
              title={tr("全局令牌", "Global Token")}
            >
              <KeyRound size={12} aria-hidden="true" />
            </span>
          )}
          <strong>{displayLabel}</strong>
          <code className="ai-device-id-tag">
            {tokenItem ? maskTokenSecret(tokenItem.token) : shortId(row.device_id)}
          </code>
          {(!isTokenRow || row.active_streams > 0) && (
            <span className={`ai-status-pill ${row.connected || row.active_streams > 0 ? "is-live" : ""}`}>
              {row.active_streams > 0
                ? tr(`转发中 (${row.active_streams})`, `Streaming (${row.active_streams})`)
                : row.connected
                  ? tr("已链接", "Linked")
                  : tr("离线", "Offline")}
            </span>
          )}
          <span className="ai-badge-pill">
            {formatTokenCount(row.total_tokens)} / {limitLabel}
          </span>
        </div>

        <div className="ai-card-device-actions">
          <button
            type="button"
            className="switch ai-mini-switch"
            aria-label={tr(`允许 ${displayLabel} 访问 ${tool.name_zh}`, `Allow ${displayLabel} for ${tool.name_en}`)}
            aria-pressed={row.whitelisted}
            disabled={Boolean(busyKey)}
            onClick={() => void toggleDeviceWhitelist(tool, { ...row, device_name: displayLabel })}
          >
            <i />
          </button>
          <button
            type="button"
            className="outline ai-small-btn ai-icon-action-btn"
            aria-label={tr(`编辑 ${displayLabel}`, `Edit ${displayLabel}`)}
            title={tr(`编辑 ${displayLabel}`, `Edit ${displayLabel}`)}
            onClick={() => setDeviceModalTarget({ toolId: tool.id, device: { ...row, device_name: displayLabel } })}
          >
            <Pencil size={13} aria-hidden="true" />
          </button>
        </div>
      </div>
    );
  };

  const toggleGlobal = async () => {
    if (!snapshot || busyKey) return;
    setBusyKey("global");
    setError("");
    try {
      const next = await invoke<AiShareStateSnapshot>("ai_share_set_global_enabled", {
        enabled: !snapshot.global_enabled,
      });
      setSnapshot(next);
      onNotice?.(
        next.global_enabled ? tr("已恢复 AI 转发共享", "AI tool sharing resumed") : tr("已暂停全部 AI 转发共享", "All AI tool sharing paused"),
        next.global_enabled ? "AI tool sharing resumed" : "All AI tool sharing paused",
      );
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const toggleToolShare = async (tool: InstalledAiTool) => {
    if (busyKey) return;
    const nextEnabled = !tool.enabled;
    setBusyKey(`toggle:${tool.id}`);
    setError("");
    setStatusMessage("");
    try {
      if (nextEnabled && tool.imported_accounts.length === 0 && tool.detected_login) {
        await invoke("ai_share_import_local_account", { toolId: tool.id });
      }
      const next = await invoke<AiShareStateSnapshot>("ai_share_set_tool_enabled", {
        request: { tool_id: tool.id, enabled: nextEnabled },
      });
      setSnapshot(next);
      const toggleEn = nextEnabled ? `Enabled sharing for ${tool.name_en}` : `Disabled sharing for ${tool.name_en}`;
      const toggleMsg = nextEnabled
        ? tr(`已开启 ${tool.name_zh} 分享`, toggleEn)
        : tr(`已关闭 ${tool.name_zh} 分享`, toggleEn);
      onNotice?.(toggleMsg, toggleEn);
      if (nextEnabled && tool.imported_accounts.length === 0 && !tool.detected_login) {
        setStatusMessage(
          tr(
            `${tool.name_zh} 已开启开关，请在工具内完成账号登录后点击刷新以导入凭证。`,
            `${tool.name_en} enabled; sign in inside the CLI tool and refresh to import.`,
          ),
        );
      }
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const toggleDeviceWhitelist = async (tool: InstalledAiTool, row: DeviceToolQuotaPolicy) => {
    if (busyKey) return;
    const nextWhitelisted = !row.whitelisted;
    setBusyKey(`dev:${tool.id}:${row.device_id}`);
    setError("");
    try {
      // 字段严格匹配 Rust `AiShareDevicePolicyRequest`（由 verify-desktop-request-dtos.mjs 校验）。
      await invoke("ai_share_upsert_device_policy", {
        request: {
          tool_id: tool.id,
          device_id: row.device_id,
          device_name: row.device_name,
          whitelisted: nextWhitelisted,
          token_limit: row.token_limit ?? defaultTokenLimit,
          reset_period: row.reset_period,
        },
      });
      await loadState(false);
      const msgEn = nextWhitelisted
        ? `Whitelisted ${row.device_name} for ${tool.name_en}`
        : `Paused ${row.device_name} for ${tool.name_en}`;
      onNotice?.(
        nextWhitelisted
          ? tr(`已允许 ${row.device_name} 使用 ${tool.name_zh}`, msgEn)
          : tr(`已关闭 ${row.device_name} 的 ${tool.name_zh} 权限`, msgEn),
        msgEn,
      );
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const confirmImportAccount = async (tool: InstalledAiTool) => {
    if (busyKey) return;
    setBusyKey(`import:${tool.id}`);
    setError("");
    try {
      await invoke("ai_share_import_local_account", { toolId: tool.id });
      await loadState(false);
      setPopoverToolId(null);
      const okEn = `Imported local login for ${tool.name_en}`;
      setStatusMessage(tr(`已导入 ${tool.name_zh} 本机账号到加密保险箱`, okEn));
      onNotice?.(tr(`已导入 ${tool.name_zh} 本机账号`, okEn), okEn);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const testAccount = async (tool: InstalledAiTool) => {
    if (busyKey) return;
    setBusyKey(`test:${tool.id}`);
    setError("");
    try {
      const res = await invoke<AccountTestResult>("ai_share_test_account", { toolId: tool.id });
      setAccountTestResult(prev => ({ ...prev, [tool.id]: res }));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const removeAccount = async (tool: InstalledAiTool, recordId: string) => {
    if (busyKey) return;
    setBusyKey(`rm:${recordId}`);
    setError("");
    try {
      await invoke("ai_share_remove_account", { toolId: tool.id, recordId });
      setConfirmRemoveAcct(null);
      setPopoverToolId(null);
      await loadState(false);
      onNotice?.(tr("已移除导入的账号凭证", "Removed imported credential"), "Removed imported credential");
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const createGlobalToken = async () => {
    if (busyKey) return;
    const label = newTokenLabel.trim();
    if (!label) {
      setError(tr("请先输入 Token 备注名称", "Please enter a token remark"));
      return;
    }
    setBusyKey("create-global-token");
    setError("");
    try {
      const next = await invoke<AiShareStateSnapshot>("ai_share_create_global_token", {
        label,
      });
      setSnapshot(next);
      setNewTokenLabel("");
      setCreatingGlobalToken(false);
      setGlobalTokensExpanded(true);
      setStatusMessage(
        tr(
          `已新建全局 Token「${label}」，可在下方任意 AI 工具的设备列表中按需开启授权。`,
          `Created global token "${label}". Enable it inside any tool card below to grant access.`,
        ),
      );
      onNotice?.(tr(`已新建全局 Token「${label}」`, `Created token "${label}"`), `Created token "${label}"`);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const revokeGlobalToken = async (tokId: string, label: string) => {
    if (busyKey) return;
    setBusyKey(`revoke-tok:${tokId}`);
    setError("");
    try {
      const next = await invoke<AiShareStateSnapshot>("ai_share_revoke_global_token", {
        tokenId: tokId,
      });
      setSnapshot(next);
      setConfirmRevokeTokenId(null);
      onNotice?.(tr(`已吊销全局 Token「${label}」`, `Revoked token "${label}"`), `Revoked token "${label}"`);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusyKey("");
    }
  };

  const copyText = async (key: string, value: string, zhLabel: string, enLabel: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      onNotice?.(tr(`已复制${zhLabel}`, `Copied ${enLabel}`), `Copied ${enLabel}`);
      window.setTimeout(() => setCopiedKey(cur => (cur === key ? "" : cur)), 1800);
    } catch (reason) {
      setError(localizeError(reason));
    }
  };

  const core = snapshot?.core_status;
  const gwPort = snapshot?.gateway_port ?? 18319;
  const magicHost = serverHost ? magicDnsHost(localDeviceId, serverHost) : null;
  const externalHost = magicHost || snapshot?.public_ips?.[0] || null;
  const lanHost = snapshot?.lan_ips?.[0] || "127.0.0.1";
  const externalApiUrl = externalHost ? `https://${formatHostPort(externalHost, gwPort)}/v1` : null;
  const lanApiUrl = secureEndpoint(`http://${formatHostPort(lanHost, gwPort)}/v1`);
  const baseMagicLinkUrl = externalApiUrl || lanApiUrl;
  const showSummaryMagicLinks = Boolean(snapshot?.global_enabled && enabledCount > 0);

  return (
    <div className="ai-zone-workspace">
      <div className="workspace-tabs-bar">
        <div className="device-tabs" role="tablist" aria-label={tr("AI 工具转发与分享", "AI Token Forwarding")}>
          <button
            role="tab"
            id="ai-network-tab"
            aria-controls="ai-network-panel"
            aria-selected={true}
            type="button"
          >
            {tr("本机 AI 工具转发", "Local AI Token Forwarding")}
          </button>
        </div>
        <div className="list-actions">
          <HelpTip
            text={tr(
              "自动识别本机已安装的 AI 工具与已登录账号；开启开关后通过加密隧道或全局 Token 魔法链接向授权设备/免装客户端转发（默认单设备上限 1000 万 Token，仅计数不计费）。",
              "Automatically lists installed AI tools and local logins. Share via encrypted tunnel or Global Tokens with 10M default count-only limit.",
            )}
          />
        </div>
      </div>

      <div id="ai-network-panel" role="tabpanel" aria-labelledby="ai-network-tab">
        <section className="ai-zone-summary-card">
          <div className="ai-metrics-row">
            <span>
              {tr("已安装工具：", "Installed tools: ")}
              <strong>{tools.length}</strong>
            </span>
            <span>
              {tr("已开启分享：", "Sharing on: ")}
              <strong>{enabledCount}</strong>
            </span>
            <span>
              {tr("白名单授权：", "Whitelisted grants: ")}
              <strong>{totalWhitelisted}</strong>
            </span>
            <span>
              {tr("已转发 Token 计数：", "Forwarded tokens: ")}
              <strong>{totalTokens.toLocaleString()}</strong>
            </span>
          </div>

          {/* 核心版本状态徽标与总开关保持同一水平行，紧凑清晰。 */}
          <div className="ai-summary-control-row">
            <span className="ai-status-pill is-live">
              {core?.version
                ? tr(`自动核心 v${core.version}`, `Auto core v${core.version}`)
                : tr("内置网关就绪", "Built-in gateway ready")}
            </span>

            <div className="ai-global-switch-wrap">
              <span>{snapshot?.global_enabled ? tr("总开关已开启", "Global sharing on") : tr("已暂停全部转发", "All sharing paused")}</span>
              <button
                type="button"
                className="switch"
                aria-label={tr("AI 转发总开关", "Global AI sharing switch")}
                aria-pressed={Boolean(snapshot?.global_enabled)}
                disabled={!snapshot || Boolean(busyKey)}
                onClick={() => void toggleGlobal()}
              >
                <i />
              </button>
            </div>
          </div>

          {/* 仅当开启分享后显示对外魔法链接与可展开的全局 Token 列表。 */}
          {showSummaryMagicLinks && (
            <div className="ai-magic-links-box">
              <div className="ai-magic-link-head">
                <span className="ai-node-title">
                  <Link2 size={14} aria-hidden="true" />
                  <strong>{tr("对外魔法链接", "External Magic Links")}</strong>
                </span>
                <small className="ai-node-meta">
                  {tr("已开启服务通用端点（OpenAI / Anthropic / Gemini）", "Universal API endpoint for enabled tools")}
                </small>
              </div>

              {/* 内外网链接置于同一卡片组并以虚线上下隔离，纯图标复制按钮不额外占位导致越界。 */}
              <div className="ai-link-group">
                {externalApiUrl ? (
                  <button
                    type="button"
                    className="ai-link-row"
                    aria-label={tr("复制外网链接", "Copy external link")}
                    title={tr("点击复制外网链接", "Copy external link")}
                    onClick={() => void copyText("magic-ext", externalApiUrl, "外网魔法链接", "external magic link")}
                  >
                    <span className="ai-badge-pill is-signal">{tr("外网", "Ext")}</span>
                    <code>{externalApiUrl}</code>
                    <span className="ai-copy-tag" aria-hidden="true">
                      {copiedKey === "magic-ext" ? <Check size={14} /> : <Copy size={14} />}
                    </span>
                  </button>
                ) : (
                  <div className="ai-link-row">
                    <span className="ai-badge-pill">{tr("外网", "Ext")}</span>
                    <small className="ai-node-meta">
                      {tr("登录后或检测到公网 IP 后自动显示。", "Available after sign-in or WAN IP detection.")}
                    </small>
                  </div>
                )}

                <button
                  type="button"
                  className="ai-link-row"
                  aria-label={tr("复制局域网链接", "Copy LAN link")}
                  title={tr("点击复制局域网链接", "Copy LAN link")}
                  onClick={() => void copyText("magic-lan", lanApiUrl, "局域网链接", "LAN link")}
                >
                  <span className="ai-badge-pill">{tr("局域网", "LAN")}</span>
                  <code>{lanApiUrl}</code>
                  <span className="ai-copy-tag" aria-hidden="true">
                    {copiedKey === "magic-lan" ? <Check size={14} /> : <Copy size={14} />}
                  </span>
                </button>
              </div>

              {/* 可展开的全局 Token 管理区：新建的 Token 会自动出现在下方所有工具设备列表内统一管控。 */}
              <div className="ai-global-tokens-section">
                <div className="ai-global-tokens-head">
                  <button
                    type="button"
                    className="ai-disabled-devices-toggle"
                    aria-expanded={globalTokensExpanded}
                    onClick={() => setGlobalTokensExpanded(v => !v)}
                  >
                    {globalTokensExpanded ? <ChevronUp size={13} aria-hidden="true" /> : <ChevronDown size={13} aria-hidden="true" />}
                    <KeyRound size={13} aria-hidden="true" />
                    <span>
                      {tr(
                        `全局 Token（${globalTokens.length}）· 免装直连凭证`,
                        `Global Tokens (${globalTokens.length}) · Clientless Auth`,
                      )}
                    </span>
                  </button>

                  <button
                    type="button"
                    className="outline ai-small-btn ai-icon-action-btn"
                    aria-label={tr("新建 Token", "New Token")}
                    title={tr("新建 Token", "New Token")}
                    disabled={Boolean(busyKey)}
                    onClick={() => {
                      setGlobalTokensExpanded(true);
                      setCreatingGlobalToken(v => !v);
                    }}
                  >
                    <Plus size={14} aria-hidden="true" />
                  </button>
                </div>

                {creatingGlobalToken && (
                  <div className="ai-global-token-form">
                    <input
                      value={newTokenLabel}
                      disabled={Boolean(busyKey)}
                      onChange={e => setNewTokenLabel(e.target.value)}
                      onKeyDown={e => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          void createGlobalToken();
                        }
                      }}
                      placeholder={tr("输入备注名称（如：手机 / 公司 Mac）", "Remark label (e.g. Phone / Work Mac)")}
                    />
                    <button
                      type="button"
                      className="primary ai-small-btn"
                      disabled={Boolean(busyKey)}
                      onClick={() => void createGlobalToken()}
                    >
                      {tr("确认生成", "Create")}
                    </button>
                    <button
                      type="button"
                      className="outline ai-small-btn"
                      disabled={Boolean(busyKey)}
                      onClick={() => {
                        setCreatingGlobalToken(false);
                        setNewTokenLabel("");
                      }}
                    >
                      {tr("取消", "Cancel")}
                    </button>
                  </div>
                )}

                {globalTokensExpanded && (
                  <div className="ai-global-token-list">
                    {globalTokens.length === 0 ? (
                      <small className="hint">
                        {tr(
                          "暂无全局 Token；点击右上角「新建 Token」生成后，可在下方各工具卡片的设备列表中勾选授权与限额。",
                          "No global tokens yet. Click New Token to create one and authorize it inside any tool card below.",
                        )}
                      </small>
                    ) : (
                      globalTokens.map(tok => {
                        const maskedTok = maskTokenSecret(tok.token);
                        const tokDirectLink = `${baseMagicLinkUrl}?token=${tok.token}`;
                        const confirming = confirmRevokeTokenId === tok.id;
                        return (
                          <div key={tok.id} className="ai-global-token-row">
                            <div className="ai-global-token-meta">
                              <strong>{tok.label}</strong>
                              <code className="ai-device-id-tag">{maskedTok}</code>
                              <span className="ai-badge-pill">
                                {tok.enabled_tools.length > 0
                                  ? tr(`已授权 ${tok.enabled_tools.length} 个工具`, `${tok.enabled_tools.length} tools`)
                                  : tr("待授权工具", "No tools enabled")}
                              </span>
                              <span className="ai-badge-pill">
                                {tr("已用", "Used")} {formatTokenCount(tok.total_tokens)}
                              </span>
                            </div>

                            <div className="ai-global-token-actions">
                              <button
                                type="button"
                                className="outline ai-small-btn ai-icon-action-btn"
                                aria-label={tr("复制链接", "Copy link")}
                                title={tr("复制链接", "Copy link")}
                                onClick={() =>
                                  void copyText(`gtok-url:${tok.id}`, tokDirectLink, "直连链接", `${tok.label} link`)
                                }
                              >
                                {copiedKey === `gtok-url:${tok.id}` ? <Check size={13} /> : <Copy size={13} />}
                              </button>
                              <button
                                type="button"
                                className="outline ai-small-btn ai-icon-action-btn"
                                aria-label={tr("复制 Token", "Copy token")}
                                title={tr("复制 Token", "Copy token")}
                                onClick={() =>
                                  void copyText(`gtok-raw:${tok.id}`, tok.token, "全局 Token", `${tok.label} token`)
                                }
                              >
                                {copiedKey === `gtok-raw:${tok.id}` ? <Check size={13} /> : <KeyRound size={13} />}
                              </button>
                              {!confirming ? (
                                <button
                                  type="button"
                                  className="danger-button ai-small-btn ai-icon-action-btn"
                                  aria-label={tr("吊销", "Revoke")}
                                  title={tr("吊销", "Revoke")}
                                  disabled={Boolean(busyKey)}
                                  onClick={() => setConfirmRevokeTokenId(tok.id)}
                                >
                                  <Trash2 size={13} aria-hidden="true" />
                                </button>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    className="danger-button ai-small-btn"
                                    disabled={Boolean(busyKey)}
                                    onClick={() => void revokeGlobalToken(tok.id, tok.label)}
                                  >
                                    {tr("确认吊销", "Confirm")}
                                  </button>
                                  <button
                                    type="button"
                                    className="outline ai-small-btn"
                                    disabled={Boolean(busyKey)}
                                    onClick={() => setConfirmRevokeTokenId(null)}
                                  >
                                    {tr("取消", "Cancel")}
                                  </button>
                                </>
                              )}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        {/* 去掉冗杂筛选标签，只保留清晰分区标题与右侧刷新小图标。 */}
        <div className="ai-section-header">
          <strong className="ai-section-title">
            {tr(`本机 AI 工具（${tools.length}）`, `Local AI Tools (${tools.length})`)}
          </strong>

          <button
            type="button"
            className="icon-button ai-rescan-icon-btn"
            disabled={loading || Boolean(busyKey)}
            onClick={() => void loadState(true)}
            aria-label={tr("刷新扫描本机工具", "Rescan local AI tools")}
            title={tr("刷新扫描本机工具", "Rescan local AI tools")}
          >
            <RefreshCw size={15} className={loading ? "spin" : ""} aria-hidden="true" />
          </button>
        </div>

        {statusMessage && <p role="status" className="connection-feedback">{statusMessage}</p>}
        {error && <p role="alert" className="connection-error">{error}</p>}

        {!tools.length ? (
          <div className="ai-empty-card">
            <Sparkles size={22} aria-hidden="true" />
            <h2>
              {loading
                ? tr("正在扫描本机已安装的 AI 工具…", "Scanning installed local AI tools…")
                : tr("本机暂未检测到已安装的 AI 工具", "No installed AI tools detected")}
            </h2>
            <p className="hint">
              {tr(
                "AI 专区自动扫描本机已安装的 Claude、Codex、Kimi、Antigravity、DeepSeek、WorkBuddy、Grokbot 与 Muse；无需手动新增。",
                "AI Zone automatically displays installed Claude, Codex, Kimi, Antigravity, DeepSeek, WorkBuddy, Grokbot, and Muse tools.",
              )}
            </p>
            <button
              type="button"
              className="outline ai-compact-btn"
              disabled={loading}
              onClick={() => void loadState(true)}
            >
              <RefreshCw size={14} aria-hidden="true" />
              {tr("重新扫描", "Rescan")}
            </button>
          </div>
        ) : (
          <div className="ai-tool-grid">
            {tools.map(tool => {
              const hasImported = tool.imported_accounts.length > 0;
              const activeAcct = tool.imported_accounts.find(a => a.active) ?? tool.imported_accounts[0];
              const detected = tool.detected_login;
              const popoverOpen = popoverToolId === tool.id;
              const deviceRows = mergedDevicesForTool(tool);
              const testRes = accountTestResult[tool.id];

              return (
                <article key={tool.id} className={`ai-tool-card ${tool.enabled ? "is-enabled" : ""}`}>
                  <div className="ai-tool-card-head">
                    <div className="ai-tool-title-block">
                      <div className="ai-node-title">
                        <strong>{tr(tool.name_zh, tool.name_en)}</strong>
                        {tool.version && <span className="ai-badge-pill">{tool.version}</span>}
                        {hasImported && activeAcct ? (
                          <button
                            type="button"
                            className="ai-badge-pill ai-import-trigger is-imported"
                            aria-expanded={popoverOpen}
                            onClick={() => {
                              setConfirmRemoveAcct(null);
                              setPopoverToolId(cur => (cur === tool.id ? null : tool.id));
                            }}
                          >
                            <UserCheck size={12} aria-hidden="true" />
                            {activeAcct.label} · {tr("已导入", "Imported")}
                          </button>
                        ) : detected ? (
                          <button
                            type="button"
                            className="ai-badge-pill ai-import-trigger"
                            aria-expanded={popoverOpen}
                            onClick={() => {
                              setConfirmRemoveAcct(null);
                              setPopoverToolId(cur => (cur === tool.id ? null : tool.id));
                            }}
                          >
                            <Plus size={12} aria-hidden="true" />
                            {detected.label} · {tr("待导入", "Import")}
                          </button>
                        ) : tool.id !== "orca" ? (
                          <span className="ai-badge-pill">{tr("未检测到本机登录", "Not logged in")}</span>
                        ) : null}
                      </div>
                      <small className="ai-node-meta">
                        {tool.id === "orca"
                          ? tr("Orca 反代理 WSS 中继 · 永久有效可手动吊销", "Orca reverse-proxy WSS relay · permanent & revocable")
                          : tool.executable_path || tool.config_dir || tool.id}
                      </small>
                    </div>

                    <div className="ai-tool-switch-wrap">
                      <span className={`ai-status-pill ${tool.enabled ? "is-live" : ""}`}>
                        {tool.enabled ? tr("已开启", "On") : tr("关闭", "Off")}
                      </span>
                      <button
                        type="button"
                        className="switch"
                        aria-label={tr(`分享 ${tool.name_zh}`, `Share ${tool.name_en}`)}
                        aria-pressed={tool.enabled}
                        disabled={Boolean(busyKey)}
                        onClick={() => void toggleToolShare(tool)}
                      >
                        <i />
                      </button>
                    </div>
                  </div>

                  {/* 点击「待导入」或「已导入」徽标展开的 Popover 确认框，避免跳转独立页面或模态窗。 */}
                  {popoverOpen && (hasImported && activeAcct ? (
                    <div className="ai-account-popover" role="dialog" aria-label={tr("已导入账号详情", "Imported account details")}>
                      <div className="ai-account-popover-head">
                        <strong>{activeAcct.label}</strong>
                        <span className="ai-badge-pill">{activeAcct.auth_kind}</span>
                      </div>
                      <small className="ai-node-meta">
                        {tr("脱敏预览：", "Preview: ")}
                        <code>{activeAcct.token_preview}</code>
                        {activeAcct.last_status ? ` · ${activeAcct.last_status}` : ""}
                      </small>
                      {testRes && (
                        <small className={testRes.ok ? "connection-feedback" : "connection-error"}>
                          {testRes.detail}
                        </small>
                      )}
                      <div className="ai-account-popover-actions">
                        <button
                          type="button"
                          className="outline ai-small-btn"
                          disabled={Boolean(busyKey)}
                          onClick={() => void testAccount(tool)}
                        >
                          {tr("测试连通", "Test")}
                        </button>
                        {detected && (
                          <button
                            type="button"
                            className="outline ai-small-btn"
                            disabled={Boolean(busyKey)}
                            onClick={() => void confirmImportAccount(tool)}
                          >
                            {tr("重新同步", "Sync")}
                          </button>
                        )}
                        {confirmRemoveAcct === activeAcct.id ? (
                          <>
                            <button
                              type="button"
                              className="danger-button ai-small-btn"
                              disabled={Boolean(busyKey)}
                              onClick={() => void removeAccount(tool, activeAcct.id)}
                            >
                              {tr("确认移除", "Confirm")}
                            </button>
                            <button
                              type="button"
                              className="outline ai-small-btn"
                              onClick={() => setConfirmRemoveAcct(null)}
                            >
                              {tr("取消", "Cancel")}
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="danger-button ai-small-btn"
                            disabled={Boolean(busyKey)}
                            onClick={() => setConfirmRemoveAcct(activeAcct.id)}
                          >
                            {tr("移除", "Remove")}
                          </button>
                        )}
                      </div>
                    </div>
                  ) : detected ? (
                    <div className="ai-account-popover" role="dialog" aria-label={tr("确认导入本机账号", "Confirm local account import")}>
                      <div className="ai-account-popover-head">
                        <strong>{tr("确认导入本机已登录账号？", "Import detected local login?")}</strong>
                        <span className="ai-badge-pill">{detected.auth_kind}</span>
                      </div>
                      <small className="ai-node-meta">
                        {detected.label} · <code>{detected.source_hint}</code>
                      </small>
                      <small className="hint">
                        {tr("只读导入至本机加密保险箱，不会修改或退出原有登录态。", "Read-only import into local encrypted vault without altering native logins.")}
                      </small>
                      <div className="ai-account-popover-actions">
                        <button
                          type="button"
                          className="outline ai-small-btn"
                          disabled={Boolean(busyKey)}
                          onClick={() => setPopoverToolId(null)}
                        >
                          {tr("取消", "Cancel")}
                        </button>
                        <button
                          type="button"
                          className="primary ai-small-btn"
                          disabled={Boolean(busyKey)}
                          onClick={() => void confirmImportAccount(tool)}
                        >
                          {tr("确认导入", "Confirm Import")}
                        </button>
                      </div>
                    </div>
                  ) : null)}

                  {tool.id === "orca" && (
                    <div className="orca-card-proxy-bar">
                      <div className="orca-card-proxy-copy">
                        <strong>{tr("Orca 反代理 WSS 链接", "Orca proxy WSS links")}</strong>
                        <small>
                          {tr(
                            "支持选择平台节点（限 1 条）或个人自建节点创建永久链接",
                            "Create permanent links via platform (max 1) or your personal relay",
                          )}
                        </small>
                      </div>
                      <button
                        type="button"
                        className="primary orca-drawer-btn sm"
                        onClick={() => setOrcaDrawerOpen(true)}
                      >
                        <Link2 size={13} aria-hidden="true" />
                        {tr("创建反代 WSS 链接", "Create proxy WSS link")}
                      </button>
                    </div>
                  )}

                  {/* 设备列表直接置于工具卡片条目内：默认仅展示已启用（白名单）设备，未启用设备需点击展开。 */}
                  <div className="ai-card-devices">
                    <div className="ai-card-devices-head">
                      <span>
                        {tr("已启用设备", "Enabled devices")} ({deviceRows.filter(d => d.whitelisted).length}/{deviceRows.length}) · {tr("已用", "Used")} {formatTokenCount(tool.total_tokens_forwarded)}
                      </span>
                      <button
                        type="button"
                        className="outline ai-small-btn ai-icon-action-btn"
                        aria-label={tr(`为 ${tool.name_zh} 添加设备`, `Add device for ${tool.name_en}`)}
                        title={tr("添加设备或令牌", "Add device or token")}
                        onClick={() => setDeviceModalTarget({ toolId: tool.id, device: null })}
                      >
                        <Plus size={14} aria-hidden="true" />
                      </button>
                    </div>

                    {(() => {
                      const enabledRows = deviceRows.filter(d => d.whitelisted);
                      const disabledRows = deviceRows.filter(d => !d.whitelisted);
                      const showDisabled = Boolean(expandedDisabledTools[tool.id]);
                      return (
                        <>
                          {enabledRows.length > 0 ? (
                            <div className="ai-card-device-list">
                              {enabledRows.map(row => renderDeviceRow(tool, row))}
                            </div>
                          ) : (
                            <small className="hint">
                              {tr("暂无已启用设备", "No enabled devices yet.")}
                            </small>
                          )}

                          {disabledRows.length > 0 && (
                            <div className="ai-card-disabled-section">
                              <button
                                type="button"
                                className="ai-disabled-devices-toggle"
                                aria-expanded={showDisabled}
                                onClick={() =>
                                  setExpandedDisabledTools(prev => ({
                                    ...prev,
                                    [tool.id]: !prev[tool.id],
                                  }))
                                }
                              >
                                {showDisabled ? (
                                  <ChevronUp size={13} aria-hidden="true" />
                                ) : (
                                  <ChevronDown size={13} aria-hidden="true" />
                                )}
                                <span>
                                  {showDisabled
                                    ? tr(`收起未启用设备（${disabledRows.length}）`, `Hide disabled devices (${disabledRows.length})`)
                                    : tr(`展开未启用设备（${disabledRows.length}）`, `Show disabled devices (${disabledRows.length})`)}
                                </span>
                              </button>
                              {showDisabled && (
                                <div className="ai-card-device-list">
                                  {disabledRows.map(row => renderDeviceRow(tool, row))}
                                </div>
                              )}
                            </div>
                          )}
                        </>
                      );
                    })()}
                  </div>
                </article>
              );
            })}
          </div>
        )}

        {/* 历史自定义线路 */}
        {legacyNodes.length > 0 && (
          <details className="ai-legacy-details">
            <summary>
              {tr(`历史自定义 AI 线路（${legacyNodes.length}）`, `Legacy custom AI lines (${legacyNodes.length})`)}
            </summary>
            <div className="ai-node-list">
              {legacyNodes.map(node => {
                const runtime = tunnels[node.id] ?? null;
                const links = buildAiNodeLinks(node, runtime);
                return (
                  <article key={node.id} className="ai-node-card">
                    <div className="ai-node-head">
                      <strong>{node.name}</strong>
                      <span className="ai-node-meta">
                        {node.deviceName} · <code>{shortId(node.deviceId)}</code>
                      </span>
                    </div>
                    {links.primaryLocalLink && (
                      <button
                        type="button"
                        className="ai-primary-link"
                        onClick={() =>
                          void copyText(
                            `legacy:${node.id}`,
                            links.primaryLocalLink,
                            "线路链接",
                            "line URL",
                          )
                        }
                      >
                        <code>{links.primaryLocalLink}</code>
                        <span className="ai-copy-tag">
                          {copiedKey === `legacy:${node.id}` ? <Check size={14} /> : <Copy size={14} />}
                          {copiedKey === `legacy:${node.id}` ? tr("已复制", "Copied") : tr("复制", "Copy")}
                        </span>
                      </button>
                    )}
                    <div className="ai-card-actions">
                      {runtime && (
                        <button
                          type="button"
                          className="outline ai-small-btn"
                          onClick={() => void aiNetworkStore.stopNodeTunnel(node.id)}
                        >
                          <Square size={13} aria-hidden="true" />
                          {tr("停止穿透", "Stop tunnel")}
                        </button>
                      )}
                      <button
                        type="button"
                        className="danger-button ai-small-btn"
                        onClick={() => void aiNetworkStore.removeNode(node.id)}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                        {tr("移除", "Remove")}
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          </details>
        )}
      </div>

      {modalTool && (
        <AiToolManageModal
          tool={modalTool}
          device={deviceModalTarget?.device ?? null}
          knownDevices={allKnownEntries}
          defaultTokenLimit={defaultTokenLimit}
          onClose={() => setDeviceModalTarget(null)}
          onRefresh={() => loadState(false)}
          onNotice={onNotice}
        />
      )}

      <OrcaRelayDrawer
        open={orcaDrawerOpen}
        onClose={() => setOrcaDrawerOpen(false)}
        onNotice={onNotice}
      />
    </div>
  );
}
