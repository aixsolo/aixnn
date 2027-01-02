import { ToolAuthorization, type ConnectAuthorization } from "./ToolAuthorization";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Check,
  Copy,
  LoaderCircle,
  Network,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
} from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";
import type {
  AiShareStateSnapshot,
  DeviceConnectionInfo,
  RemoteAiCatalog,
  RemoteAiProxyHandle,
} from "../types";
import "./AiZone.css";

type Props = {
  deviceId: string;
  deviceName: string;
  local: boolean;
  serverHost?: string | null;
  info?: DeviceConnectionInfo | null;
  ctunId?: string;
  connected?: boolean;
  aiPermitted?: boolean;
  accessReady?: boolean;
  sameAccount?: boolean;
  saved?: boolean;
  connecting?: boolean;
  connectStageLabel?: string;
  connectError?: string;
  onConnectAi?: ConnectAuthorization;
  renderSetup?: (content: ReactNode) => ReactNode;
  onReady?: () => void;
  setupRequested?: boolean;
  onOpenAiNetwork?: () => void;
};

/** 格式化纯 Token 计数（无计费/金额信息）。 */
function formatTokens(count: number): string {
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(2)}M`;
  if (count >= 10_000) return `${(count / 10_000).toFixed(1)}w`;
  return count.toLocaleString();
}

/**
 * 单设备详情页的「AI 工具分享 / AI Tool Sharing」工作区：
 * - 本机视角（`local === true`）：展示已安装的本机 AI 工具与总转发 Token 计数，并引导进入全局 AI 专区管理；
 * - 远端视角（`local === false`）：通过已授权 `ai_share` 的 CTUN 会话拉取对端允许的 AI 工具目录与配额，
 *   一键启动本机回环代理（支持 OpenAI / Anthropic / Gemini / Orca WS），并给出无头容器使用的 `aixnn-cli ai-proxy` 命令。
 */
export function DeviceAiZone({
  deviceId,
  deviceName,
  local,
  info,
  ctunId = "",
  connected = false,
  aiPermitted = false,
  accessReady = true,
  sameAccount = false,
  saved = false,
  connecting = false,
  connectStageLabel = "",
  connectError = "",
  onConnectAi,
  renderSetup,
  onReady,
  setupRequested = false,
  onOpenAiNetwork,
}: Props) {
  useI18n();
  const readyRef = useRef(onReady);
  readyRef.current = onReady;

  const [localSnapshot, setLocalSnapshot] = useState<AiShareStateSnapshot | null>(null);
  const [catalog, setCatalog] = useState<RemoteAiCatalog | null>(null);
  const [proxyHandle, setProxyHandle] = useState<RemoteAiProxyHandle | null>(null);
  const [customPort, setCustomPort] = useState("18317");
  const [credential, setCredential] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  // 进入本机视图或已连接且对方允许 AI 分享时自动切换为工作区状态。
  useEffect(() => {
    if (!setupRequested) return;
    if (local || (connected && (aiPermitted || Boolean(info?.permissions?.ai_share)))) {
      readyRef.current?.();
    }
  }, [setupRequested, local, connected, aiPermitted, info?.permissions?.ai_share]);

  const loadLocalSummary = async () => {
    setLoading(true);
    setError("");
    try {
      const snap = await invoke<AiShareStateSnapshot>("ai_share_get_state");
      setLocalSnapshot(snap);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setLoading(false);
    }
  };

  const loadRemoteCatalog = async () => {
    if (!ctunId) return;
    setLoading(true);
    setError("");
    try {
      const next = await invoke<RemoteAiCatalog>("ai_share_fetch_remote_catalog", { ctunId });
      setCatalog(next);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (local) {
      void loadLocalSummary();
    } else if (connected && ctunId && (aiPermitted || Boolean(info?.permissions?.ai_share))) {
      void loadRemoteCatalog();
    } else {
      setCatalog(null);
    }
  }, [local, connected, ctunId, aiPermitted, info?.permissions?.ai_share]);

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setNotice(tr("已复制到剪贴板。", "Copied to clipboard."));
      window.setTimeout(() => setCopiedId(current => (current === id ? "" : current)), 1600);
    } catch {
      setError(tr("无法自动复制，请手动选择复制。", "Unable to copy automatically."));
    }
  };

  const startProxy = async () => {
    if (!ctunId) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const parsed = Number(customPort.trim());
      const localPort = Number.isInteger(parsed) && parsed > 0 && parsed <= 65535 ? parsed : null;
      // 字段名严格匹配 Rust `AiShareRemoteProxyStartRequest`（由 verify-desktop-request-dtos.mjs 校验）。
      const handle = await invoke<RemoteAiProxyHandle>("ai_share_start_remote_proxy", {
        request: {
          ctun_id: ctunId,
          device_id: deviceId,
          local_port: localPort,
        },
      });
      setProxyHandle(handle);
      setNotice(tr(`已启动本机回环 AI 代理：${handle.listen_addr}`, `Started local loopback AI proxy on ${handle.listen_addr}`));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const stopProxy = async () => {
    if (!proxyHandle) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("ai_share_stop_remote_proxy", { proxyId: proxyHandle.id });
      setProxyHandle(null);
      setNotice(tr("已停止本机 AI 转发代理。", "Stopped local AI forwarding proxy."));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  // 本机视角：展示摘要信息与跳转 AI 专区管理开关。
  if (local) {
    const installedCount = localSnapshot?.tools.length ?? 0;
    const enabledCount = localSnapshot?.tools.filter(item => item.enabled).length ?? 0;
    return (
      <div className="ai-zone-device">
        <section className="ai-zone-summary-card">
          <div className="ai-summary-top">
            <div>
              <h2>{tr("本机 AI 工具分享状态", "Local AI tool sharing status")}</h2>
              <p className="hint">
                {tr(
                  "仅分享本机已安装的 AI 工具与已导入账号；默认全部关闭，可在 AI 专区逐个开启并配置设备白名单与 Token 限额。",
                  "Shares installed local AI tools and imported accounts only. Disabled by default until toggled on in AI Zone.",
                )}
              </p>
            </div>
            {onOpenAiNetwork && (
              <button type="button" className="primary ai-compact-btn" onClick={onOpenAiNetwork}>
                <Sparkles size={15} aria-hidden="true" />
                {tr("打开 AI 专区管理", "Open AI Zone")}
              </button>
            )}
          </div>

          <div className="ai-metrics-row">
            <span>{tr("全局分享开关：", "Global sharing: ")}<strong>{localSnapshot?.global_enabled ? tr("已开启", "Enabled") : tr("已关闭", "Disabled")}</strong></span>
            <span>{tr("已安装工具：", "Installed tools: ")}<strong>{installedCount}</strong></span>
            <span>{tr("已启用分享：", "Shared tools: ")}<strong>{enabledCount}</strong></span>
            <span>{tr("累计转发计数：", "Forwarded tokens: ")}<strong>{formatTokens(localSnapshot?.total_tokens_forwarded ?? 0)}</strong></span>
          </div>

          {localSnapshot && localSnapshot.tools.length > 0 && (
            <div className="ai-preset-bar">
              {localSnapshot.tools.map(tool => (
                <span key={tool.id} className={`ai-badge-pill ${tool.enabled ? "is-signal" : ""}`}>
                  {tr(tool.name_zh, tool.name_en)} · {tool.enabled ? tr("已启用", "On") : tr("关闭", "Off")}
                </span>
              ))}
            </div>
          )}

          {loading && <p className="hint">{tr("正在读取本机 AI 工具状态…", "Loading local AI tool status…")}</p>}
          {error && <p className="connection-error" role="alert">{error}</p>}
        </section>
      </div>
    );
  }

  const effectivePermitted = aiPermitted || Boolean(info?.permissions?.ai_share);
  const startAuthorization: ConnectAuthorization = (mode, code) => {
    setCredential("");
    onConnectAi?.(mode, code);
  };
  const setupPanel = (
    <section className="ai-tunnel-box">
      <div className="ai-node-title">
        <ShieldCheck size={16} aria-hidden="true" />
        <strong>{tr("连接此设备的 AI 工具分享", "Connect to this device’s AI tool sharing")}</strong>
      </div>
      {!accessReady || connecting ? (
        <p className="hint" role="status">
          <LoaderCircle size={15} className="spin" aria-hidden="true" />
          {connecting ? connectStageLabel || tr("正在建立连接…", "Connecting…") : tr("正在检查连接信息…", "Checking connection details…")}
        </p>
      ) : onConnectAi && <ToolAuthorization credential={credential} onCredential={setCredential}
        sameAccount={sameAccount} saved={saved} busy={connecting} connect={startAuthorization} />}
      <div className="ai-action-row">
        {onOpenAiNetwork && (
          <button type="button" className="outline ai-compact-btn" onClick={onOpenAiNetwork}>
            <Network size={15} aria-hidden="true" />
            {tr("查看本机 AI 专区", "Open local AI Zone")}
          </button>
        )}
      </div>
      {(connectError || error) && <p className="connection-error" role="alert">{connectError || error}</p>}
    </section>
  );

  // setupRequested 且未建链/未放行时，通过 DeviceConnection 的设置弹窗渲染连接发起面板。
  if (setupRequested && (!connected || !effectivePermitted)) {
    return <>{renderSetup ? renderSetup(setupPanel) : setupPanel}</>;
  }

  const cliCommand = `aixnn-cli ai-proxy --device ${deviceId} --listen 127.0.0.1:${proxyHandle?.local_port ?? 18317}`;

  return (
    <div className="ai-zone-device">
      {notice && <p className="connection-feedback" role="status">{notice}</p>}
      {(error || connectError) && <p className="connection-error" role="alert">{error || connectError}</p>}

      {!connected ? (
        setupPanel
      ) : !effectivePermitted ? (
        <section className="ai-zone-summary-card">
          <div className="ai-node-title">
            <ShieldCheck size={16} aria-hidden="true" />
            <strong>{tr("对方尚未在本会话开启「AI 工具分享」", "AI tool sharing is not yet enabled on this session")}</strong>
          </div>
          <p className="hint">
            {tr(
              "请在对方设备的连接控制栏 → 更多访问权限中勾选「AI 工具分享」并选择允许的工具，或点击下方按钮单独重新请求 AI 工具分享。",
              "Ask the host to enable AI Tool Sharing in their Connection Control Bar and check specific tools, or reconnect specifically for AI sharing.",
            )}
          </p>
          {connecting ? <p className="hint" role="status">{connectStageLabel || tr("正在建立连接…", "Connecting…")}</p> : onConnectAi && <ToolAuthorization
            credential={credential} onCredential={setCredential} sameAccount={sameAccount}
            saved={saved} busy={connecting} connect={startAuthorization} />}
        </section>
      ) : (
        <>
          <section className="ai-zone-summary-card">
            <div className="ai-summary-top">
              <div>
                <h2>{tr("对方已授权的 AI 工具", "Host-approved AI tools")}</h2>
                <p className="hint">
                  {tr(
                    "启动本机回环代理后，本机 Claude / Codex / OpenCode / Orca / Muse / GrokBot 可直接指向下方本地地址，全程不接触对方原始密钥。",
                    "Start the local loopback proxy so your local CLIs, Orca, Muse, and GrokBot call the remote tools without ever seeing host secrets.",
                  )}
                </p>
              </div>
              <button type="button" className="outline ai-compact-btn" disabled={loading} onClick={() => void loadRemoteCatalog()}>
                <RefreshCw size={14} className={loading ? "spin" : ""} aria-hidden="true" />
                {tr("刷新目录", "Refresh catalog")}
              </button>
            </div>

            {catalog && catalog.allowed_tools.length > 0 ? (
              <div className="ai-device-policy-list">
                {catalog.allowed_tools.map(tool => {
                  const limitLabel = tool.token_limit !== null ? formatTokens(tool.token_limit) : tr("不限", "Unlimited");
                  const remLabel = tool.remaining_tokens !== null ? formatTokens(tool.remaining_tokens) : tr("不限", "Unlimited");
                  return (
                    <div key={tool.id} className="ai-device-policy-card">
                      <div className="ai-device-policy-head">
                        <div className="ai-node-title">
                          <strong>{tr(tool.name_zh, tool.name_en)}</strong>
                          {tool.protocols.map(proto => (
                            <span key={proto} className="ai-badge-pill">{proto}</span>
                          ))}
                        </div>
                        <span className="ai-status-pill is-live">
                          {tr(`剩余 ${remLabel}`, `Remaining ${remLabel}`)}
                        </span>
                      </div>
                      <div className="ai-metrics-row">
                        <span>{tr("已用计数：", "Used: ")}<strong>{formatTokens(tool.used_tokens)}</strong></span>
                        <span>{tr("限额：", "Limit: ")}<strong>{limitLabel}</strong></span>
                        <span>{tr("重置周期：", "Period: ")}<strong>{tool.reset_period === "daily" ? tr("每日", "Daily") : tr("累计", "Cumulative")}</strong></span>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="hint">
                {loading
                  ? tr("正在从远端读取已允许的 AI 工具目录…", "Fetching allowed AI tools from peer…")
                  : tr("对方尚未对你开放任何 AI 工具，或未开启全局共享开关。", "Peer has not shared any AI tools with this device yet.")}
              </p>
            )}
          </section>

          <section className="ai-zone-summary-card">
            <div className="ai-subcard-head">
              <strong>{tr("本机转发代理（含 Orca / Muse / GrokBot 支持）", "Local loopback proxy (incl. Orca / Muse / GrokBot)")}</strong>
              {proxyHandle && <span className="ai-status-pill is-live">{tr("运行中", "Running")}</span>}
            </div>

            <div className="ai-quota-grid">
              <label className="ai-field">
                <span>{tr("本机监听端口", "Local listen port")}</span>
                <input
                  type="number"
                  min={1024}
                  max={65535}
                  value={customPort}
                  disabled={busy || Boolean(proxyHandle)}
                  placeholder={tr("默认 18317", "Default 18317")}
                  onChange={event => setCustomPort(event.target.value)}
                />
              </label>
              <div className="ai-field">
                <span>{tr("当前状态", "Proxy state")}</span>
                <div className="ai-metrics-row">
                  <strong>{proxyHandle ? proxyHandle.listen_addr : tr("未启动", "Stopped")}</strong>
                </div>
              </div>
              <div className="ai-quota-save-col">
                {!proxyHandle ? (
                  <button type="button" className="primary ai-compact-btn" disabled={busy || !ctunId} onClick={() => void startProxy()}>
                    <Play size={14} aria-hidden="true" />
                    {tr("启动本机代理", "Start local proxy")}
                  </button>
                ) : (
                  <button type="button" className="danger-button ai-compact-btn" disabled={busy} onClick={() => void stopProxy()}>
                    <Square size={14} aria-hidden="true" />
                    {tr("停止代理", "Stop proxy")}
                  </button>
                )}
              </div>
            </div>

            {proxyHandle && (
              <dl className="ai-routes-list">
                <div>
                  <dt>{tr("OpenAI / Codex / Muse 接口", "OpenAI / Codex / Muse")}</dt>
                  <dd>
                    <code>{proxyHandle.openai_base_url}</code>
                    <button
                      type="button"
                      className="outline ai-small-btn"
                      onClick={() => void copyText("openai", `export OPENAI_BASE_URL=${proxyHandle.openai_base_url} OPENAI_API_KEY=aixnn-local-proxy`)}
                    >
                      {copiedId === "openai" ? <Check size={13} /> : <Copy size={13} />}
                      {tr("复制环境变量", "Copy env")}
                    </button>
                  </dd>
                </div>
                <div>
                  <dt>{tr("Anthropic / Claude 接口", "Anthropic / Claude")}</dt>
                  <dd>
                    <code>{proxyHandle.anthropic_base_url}</code>
                    <button
                      type="button"
                      className="outline ai-small-btn"
                      onClick={() => void copyText("anthropic", `export ANTHROPIC_BASE_URL=${proxyHandle.anthropic_base_url} ANTHROPIC_AUTH_TOKEN=aixnn-local-proxy`)}
                    >
                      {copiedId === "anthropic" ? <Check size={13} /> : <Copy size={13} />}
                      {tr("复制环境变量", "Copy env")}
                    </button>
                  </dd>
                </div>
                <div>
                  <dt>{tr("Gemini 接口", "Gemini")}</dt>
                  <dd>
                    <code>{proxyHandle.gemini_base_url}</code>
                    <button
                      type="button"
                      className="outline ai-small-btn"
                      onClick={() => void copyText("gemini", `export GEMINI_API_BASE=${proxyHandle.gemini_base_url}`)}
                    >
                      {copiedId === "gemini" ? <Check size={13} /> : <Copy size={13} />}
                      {tr("复制环境变量", "Copy env")}
                    </button>
                  </dd>
                </div>
                {proxyHandle.orca_ws_url && (
                  <div>
                    <dt>{tr("Orca WS / GrokBot 通道", "Orca WS / GrokBot")}</dt>
                    <dd>
                      <code>{proxyHandle.orca_ws_url}</code>
                      <button
                        type="button"
                        className="outline ai-small-btn"
                        onClick={() => void copyText("orca", proxyHandle.orca_ws_url ?? "")}
                      >
                        {copiedId === "orca" ? <Check size={13} /> : <Copy size={13} />}
                        {tr("复制 WS 地址", "Copy WS URL")}
                      </button>
                    </dd>
                  </div>
                )}
              </dl>
            )}

            <div className="ai-subcard">
              <div className="ai-subcard-head">
                <span className="ai-node-title">
                  <Terminal size={14} aria-hidden="true" />
                  <strong>{tr("无头环境 / 容器 / GrokBot VM 命令", "Headless / sandbox / GrokBot VM CLI")}</strong>
                </span>
              </div>
              <button type="button" className="ai-primary-link" onClick={() => void copyText("cli", cliCommand)}>
                <code>{cliCommand}</code>
                <span className="ai-copy-tag">
                  {copiedId === "cli" ? <Check size={14} /> : <Copy size={14} />}
                  {copiedId === "cli" ? tr("已复制", "Copied") : tr("复制", "Copy")}
                </span>
              </button>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
