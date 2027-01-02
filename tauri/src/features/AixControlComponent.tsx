import { ToolAuthorization, type ConnectAuthorization } from "./ToolAuthorization";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Bot,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  Play,
  RefreshCw,
  RotateCw,
  Save,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";
import { Drawer, HelpTip, Popover } from "../components/ui";
import type {
  AixControlFleetBroadcastReport,
  AixControlFleetTarget,
  AixControlRemoteMcpBridgeHandle,
  AixControlStatus,
  AixControlUpdateCheck,
  AixControlUpdateResult,
  DeviceConnectionInfo,
  RemoteAixControlStatus,
} from "../types";
import "./AixControlComponent.css";

/** 脱敏展示 Bearer Token（仅保留前后片段），点击复制时写入完整真实密钥。 */
function maskToken(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 12) return "****";
  return `${clean.slice(0, 8)}****${clean.slice(-4)}`;
}

/**
 * 本机设备组件 `aix-control` 管理卡片：
 * - 默认关闭（未启用时不联网下载）；
 * - 开启后若本机未安装，按需从 `https://dive.aixuc.com` 下载并做 SHA-256 校验；
 * - 版本检查与升级直接委托给 `aix-control update check|apply` 自行管理；
 * - 展示零硬编码透传的 MCP 接入配置（默认 `aixnn mcp control` stdio，或可选本地 HTTP MCP）。
 */
export function AixControlComponent({ compact = false }: { compact?: boolean } = {}) {
  useI18n();
  const [status, setStatus] = useState<AixControlStatus | null>(null);
  const [updateInfo, setUpdateInfo] = useState<AixControlUpdateCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingLabel, setPendingLabel] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [copiedKey, setCopiedKey] = useState("");
  const [mcpDrawerOpen, setMcpDrawerOpen] = useState(false);
  const [aiDrawerOpen, setAiDrawerOpen] = useState(false);
  const live = useRef(true);

  const loadStatus = async () => {
    try {
      const next = await invoke<AixControlStatus>("get_aix_control_status");
      if (live.current) setStatus(next);
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    }
  };

  useEffect(() => {
    live.current = true;
    void loadStatus();
    return () => {
      live.current = false;
    };
  }, []);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setNotice(tr("已复制到剪贴板。", "Copied to clipboard."));
      window.setTimeout(() => setCopiedKey(cur => (cur === key ? "" : cur)), 1600);
    } catch {
      setError(tr("无法自动复制，请手动选择复制。", "Unable to copy automatically."));
    }
  };

  const toggleEnabled = async () => {
    if (!status || busy) return;
    const nextEnabled = !status.enabled;
    setBusy(true);
    setError("");
    setNotice("");
    setPendingLabel(
      nextEnabled && !status.installed
        ? tr("正在从 dive.aixuc.com 按需下载 aix-control…", "Downloading aix-control on demand from dive.aixuc.com…")
        : nextEnabled
          ? tr("正在启用 aix-control…", "Enabling aix-control…")
          : tr("正在停止并关闭 aix-control…", "Stopping and disabling aix-control…"),
    );
    try {
      const updated = await invoke<AixControlStatus>("set_aix_control_enabled", {
        enabled: nextEnabled,
      });
      if (!live.current) return;
      setStatus(updated);
      setNotice(
        nextEnabled
          ? tr("已启用智能体控制组件，MCP 透传通道已就绪。", "Agent control component enabled. MCP passthrough is ready.")
          : tr("已关闭智能体控制组件并停止相关子进程。", "Agent control component disabled and subprocesses stopped."),
      );
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) {
        setBusy(false);
        setPendingLabel("");
      }
    }
  };

  const checkUpdate = async () => {
    if (busy || !status?.installed) return;
    setBusy(true);
    setError("");
    setNotice("");
    setPendingLabel(tr("正在向 dive.aixuc.com 检查更新…", "Checking dive.aixuc.com for updates…"));
    try {
      const res = await invoke<AixControlUpdateCheck>("check_aix_control_update");
      if (!live.current) return;
      setUpdateInfo(res);
      setNotice(
        res.update_available
          ? tr(`发现新版本 ${res.latest_version}（当前 ${res.current_version}）。`, `Update available: ${res.latest_version} (current ${res.current_version}).`)
          : tr(`当前已是最新版本（${res.current_version}）。`, `Already up to date (${res.current_version}).`),
      );
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) {
        setBusy(false);
        setPendingLabel("");
      }
    }
  };

  const applyUpdate = async () => {
    if (busy || !status?.installed) return;
    setBusy(true);
    setError("");
    setNotice("");
    setPendingLabel(tr("正在由 aix-control 从 dive.aixuc.com 下载更新…", "Updating aix-control from dive.aixuc.com…"));
    try {
      const res = await invoke<AixControlUpdateResult>("update_aix_control");
      if (!live.current) return;
      setStatus(res.status);
      setUpdateInfo(null);
      setNotice(
        res.update.updated
          ? tr(`已更新至版本 ${res.update.new_version}，MCP 接口已自动同步。`, `Updated to ${res.update.new_version}. MCP interface synced automatically.`)
          : tr("当前已是最新版本，无需更新。", "Already on the latest version."),
      );
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) {
        setBusy(false);
        setPendingLabel("");
      }
    }
  };

  const switchMode = async (mode: "cli" | "mcp-http") => {
    if (busy || !status?.enabled) return;
    setBusy(true);
    setError("");
    setNotice("");
    setPendingLabel(tr("正在切换运行模式…", "Switching runtime mode…"));
    try {
      const updated = await invoke<AixControlStatus>("set_aix_control_mode", { mode });
      if (live.current) {
        setStatus(updated);
        setNotice(
          mode === "mcp-http"
            ? tr("已切换为本地回环 HTTP MCP 模式。", "Switched to local loopback HTTP MCP mode.")
            : tr("已切换为 Sidecar CLI 模式（零常驻端口）。", "Switched to Sidecar CLI mode (zero resident port)."),
        );
      }
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) {
        setBusy(false);
        setPendingLabel("");
      }
    }
  };

  const enabled = Boolean(status?.enabled);
  const installed = Boolean(status?.installed);
  const downloading = Boolean(status?.downloading || (busy && pendingLabel.includes("dive.aixuc.com")));
  const pillClass = downloading ? "aixctl-pill is-busy" : enabled ? "aixctl-pill is-active" : "aixctl-pill";
  const pillText = downloading
    ? tr("同步中…", "Syncing…")
    : enabled
      ? tr("已启用", "Enabled")
      : installed
        ? tr("已安装 · 已关闭", "Installed · Off")
        : tr("未安装 · 按需下载", "Not installed · On demand");

  const httpToken = status?.mcpHttpToken?.trim() || "";
  const localMcpSnippet = JSON.stringify(
    status?.mode === "mcp-http" && status.mcpHttpEndpoint
      ? {
          mcpServers: {
            "aixnn-control-local": {
              type: "http",
              url: status.mcpHttpEndpoint,
              ...(httpToken
                ? { headers: { Authorization: `Bearer ${httpToken}` } }
                : {}),
            },
          },
        }
      : {
          mcpServers: {
            "aixnn-control-local": {
              command: "aixnn",
              args: ["mcp", "control"],
            },
          },
        },
    null,
    2,
  );
  // 界面展示时对 Bearer Token 脱敏，点击复制按钮仍写入完整真实密钥
  const localMcpDisplaySnippet = httpToken
    ? localMcpSnippet.replace(httpToken, maskToken(httpToken))
    : localMcpSnippet;

  return (
    <section
      className={`aixctl-card${compact ? " is-compact" : ""}`}
      aria-busy={busy}
      aria-label={tr("智能体控制组件", "Agent Control Component")}
    >
      {/* 精简头部：副标题收纳进 HelpTip 浮层，保持单行清爽。 */}
      <div className="aixctl-head">
        <div className="aixctl-title-group">
          <span className="aixctl-icon" aria-hidden="true">
            <Bot size={15} />
          </span>
          <div className="setting-label-with-tip">
            <strong>{tr("智能体控制组件（aix-control）", "Agent Control Component (aix-control)")}</strong>
            <HelpTip
              text={tr(
                "开启后按需下载，将其控制能力直接透传到 MCP 供智能体调用。",
                "Downloads on demand when enabled and passes control tools straight through to MCP for agents.",
              )}
            />
          </div>
        </div>
        <div className="aixctl-head-actions">
          <span className={pillClass}>{pillText}</span>
          <button
            type="button"
            className="switch"
            aria-label={tr("启用智能体控制组件", "Enable agent control component")}
            aria-pressed={enabled}
            disabled={busy || !status}
            onClick={() => void toggleEnabled()}
          >
            <i />
          </button>
        </div>
      </div>

      {/* 精简控制条：版本与更新收进 Popover，运行模式紧凑切换。 */}
      <div className="aixctl-actions-row">
        <Popover
          triggerLabel={
            status?.version
              ? `${status.version}`
              : installed
                ? tr("版本与更新", "Version & updates")
                : tr("未下载", "Not downloaded")
          }
          triggerIcon={<RefreshCw size={12} className={busy ? "spin" : ""} aria-hidden="true" />}
          triggerClassName="outline aixctl-btn aixctl-btn-sm"
          title={tr("版本与更新", "Version & updates")}
        >
          <div className="aixctl-popover-meta">
            <div>
              <span>{tr("版本管理域名", "Update domain")}</span>
              <code>{status?.updateDomain ?? "dive.aixuc.com"}</code>
            </div>
            <div>
              <span>{tr("当前版本", "Installed version")}</span>
              <strong>{status?.version ?? (installed ? tr("已安装", "Installed") : tr("未下载", "Not downloaded"))}</strong>
            </div>
          </div>
          <div className="aixctl-popover-actions">
            <button
              type="button"
              className="outline aixctl-btn aixctl-btn-sm"
              disabled={busy}
              onClick={() => void loadStatus()}
            >
              <RefreshCw size={12} className={busy ? "spin" : ""} aria-hidden="true" />
              {tr("刷新状态", "Refresh")}
            </button>
            {installed && (
              <>
                <button
                  type="button"
                  className="outline aixctl-btn aixctl-btn-sm"
                  disabled={busy}
                  onClick={() => void checkUpdate()}
                >
                  <RefreshCw size={12} aria-hidden="true" />
                  {tr("检查更新", "Check updates")}
                </button>
                <button
                  type="button"
                  className={updateInfo?.update_available ? "primary aixctl-btn aixctl-btn-sm" : "outline aixctl-btn aixctl-btn-sm"}
                  disabled={busy}
                  onClick={() => void applyUpdate()}
                >
                  <Download size={12} aria-hidden="true" />
                  {updateInfo?.update_available
                    ? tr(`更新至 ${updateInfo.latest_version}`, `Update to ${updateInfo.latest_version}`)
                    : tr("执行自更新", "Self-update")}
                </button>
              </>
            )}
          </div>
        </Popover>

        {enabled && (
          <div className="segmented compact aixctl-mode-seg" role="tablist" aria-label={tr("运行模式", "Runtime mode")}>
            <button
              type="button"
              role="tab"
              aria-selected={status?.mode !== "mcp-http"}
              className={status?.mode !== "mcp-http" ? "selected" : ""}
              disabled={busy}
              onClick={() => void switchMode("cli")}
            >
              {tr("Sidecar CLI", "Sidecar CLI")}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={status?.mode === "mcp-http"}
              className={status?.mode === "mcp-http" ? "selected" : ""}
              disabled={busy}
              onClick={() => void switchMode("mcp-http")}
            >
              {tr("HTTP MCP", "HTTP MCP")}
            </button>
          </div>
        )}

        {!compact && enabled && (
          <div className="aixctl-drawer-triggers">
            <button
              type="button"
              className="outline aixctl-btn aixctl-btn-sm"
              onClick={() => setMcpDrawerOpen(true)}
            >
              <Terminal size={12} aria-hidden="true" />
              {tr("MCP 配置与令牌", "MCP config & token")}
            </button>
            <button
              type="button"
              className="outline aixctl-btn aixctl-btn-sm"
              onClick={() => setAiDrawerOpen(true)}
            >
              <Sparkles size={12} aria-hidden="true" />
              {tr("AI 识别与直控", "AI vision & control")}
            </button>
          </div>
        )}
      </div>

      {/* 低频的 MCP JSON 与令牌配置收入右侧抽屉，顶部关闭按钮固定。 */}
      <Drawer
        open={!compact && enabled && mcpDrawerOpen}
        title={tr("MCP 配置与令牌", "MCP config & token")}
        icon={<Terminal size={15} aria-hidden="true" />}
        close={() => setMcpDrawerOpen(false)}
      >
        <div className="aixctl-code-box">
          <div className="aixctl-code-box-head">
            <span>
              <Terminal size={12} aria-hidden="true" />{" "}
              {tr("本机 MCP 透传配置（随 aix-control 更新自动同步）", "Local MCP passthrough config (auto-syncs with aix-control)")}
            </span>
            <button
              type="button"
              className="outline aixctl-btn aixctl-btn-sm"
              onClick={() => void copyText("local-mcp", localMcpSnippet)}
            >
              {copiedKey === "local-mcp" ? <Check size={12} /> : <Copy size={12} />}
              {tr("复制配置", "Copy config")}
            </button>
          </div>
          <pre>
            <code>{localMcpDisplaySnippet}</code>
          </pre>
        </div>
        <LocalMcpTokenBox />
      </Drawer>

      {/* AI 识别与直控表单较长，收入独立抽屉并按标签页分区，主视图不再纵向堆叠。 */}
      <Drawer
        open={!compact && enabled && aiDrawerOpen}
        title={tr("本机 AI 识别与直控", "Local AI Vision & Direct Control")}
        icon={<Sparkles size={15} aria-hidden="true" />}
        close={() => setAiDrawerOpen(false)}
      >
        <LocalAiControlPanel />
      </Drawer>

      {(pendingLabel || notice) && (
        <p className="hint aixctl-inline-hint" role="status">
          {busy && <LoaderCircle size={13} className="spin" aria-hidden="true" />} {pendingLabel || notice}
        </p>
      )}
      {error && (
        <p className="connection-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}


type ProviderKind = "openai-compatible" | "codex-cli" | "claude-cli";

type ProviderPublicConfig = {
  kind: ProviderKind;
  base_url?: string | null;
  has_api_key?: boolean;
  api_key_masked?: string | null;
  api_key_source?: string;
  api_key_env?: string | null;
  model?: string | null;
  cli_path?: string | null;
  max_rounds?: number;
  cleartext_lan_warning?: boolean;
};

const LOCAL_PROVIDER_PRESETS = [
  { label: "OpenAI", baseUrl: "https://api.openai.com/v1", model: "gpt-4o", envName: "OPENAI_API_KEY" },
  { label: "OpenRouter", baseUrl: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini", envName: "OPENROUTER_API_KEY" },
  { label: "DeepSeek", baseUrl: "https://api.deepseek.com/v1", model: "deepseek-chat", envName: "DEEPSEEK_API_KEY" },
  { label: "Ollama", baseUrl: "http://127.0.0.1:11434/v1", model: "qwen3-vl:2b", envName: "OLLAMA_API_KEY" },
  { label: "LM Studio", baseUrl: "http://127.0.0.1:1234/v1", model: "local-model", envName: "OPENAI_COMPATIBLE_API_KEY" },
];

type McpTokenPayload = {
  token_masked?: string;
  token?: string;
  token_path?: string;
};

type LocalCliBackend = {
  installed?: boolean;
  binary_path?: string | null;
  auth_status?: string;
  ready?: boolean;
};

type DetectPayload = {
  config?: ProviderPublicConfig;
  backends?: {
    openai_compatible?: { configured?: boolean; has_api_key?: boolean };
    codex_cli?: LocalCliBackend;
    claude_cli?: LocalCliBackend;
  };
};

type ProbedModel = {
  id: string;
  likely_vision?: boolean;
  vision_verified?: boolean | null;
};

type ProbeResult = {
  ok?: boolean;
  kind?: ProviderKind;
  installed?: boolean;
  binary_path?: string;
  version?: string;
  auth_status?: string;
  cleartext_lan_warning?: boolean;
  tested_model?: string;
  vision_verified?: boolean | null;
  vision_error?: string | null;
  error?: string | null;
  models?: ProbedModel[];
};

type DesktopAskResult = {
  ok?: boolean;
  status?: string;
  engine?: string;
  reply?: string;
  rounds?: number;
  planned_steps?: unknown[];
  pending_steps?: unknown[];
  trace?: unknown[];
  instant?: unknown;
  gate_report?: unknown;
};

/**
 * 本地 HTTP MCP 令牌配置块，独立收纳于「MCP 配置与令牌」Drawer 内。
 */
function LocalMcpTokenBox() {
  useI18n();
  const [mcpTokenMasked, setMcpTokenMasked] = useState("");
  const [customMcpToken, setCustomMcpToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const live = useRef(true);

  useEffect(() => {
    live.current = true;
    void invoke<McpTokenPayload>("run_aix_control_cli", {
      args: ["mcp", "token", "get"],
      useSidecar: true,
    })
      .then(tok => {
        if (live.current && tok?.token_masked) setMcpTokenMasked(tok.token_masked);
      })
      .catch(() => {
        // 旧版 aix-control 若暂不支持 mcp token 子命令则静默忽略
      });
    return () => {
      live.current = false;
    };
  }, []);

  const updateLocalMcpToken = async (action: "set" | "rotate") => {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const args =
        action === "rotate"
          ? ["mcp", "token", "rotate"]
          : ["mcp", "token", "set", "--token", customMcpToken.trim()];
      const res = await invoke<McpTokenPayload>("run_aix_control_cli", {
        args,
        useSidecar: true,
      });
      if (!live.current) return;
      if (res.token_masked) setMcpTokenMasked(res.token_masked);
      setCustomMcpToken("");
      setNotice(
        action === "rotate"
          ? tr("已轮换本机 HTTP MCP 令牌，请同步更新客户端。", "Rotated local HTTP MCP token. Update clients.")
          : tr("已保存自定义 HTTP MCP 令牌。", "Saved custom HTTP MCP token."),
      );
    } catch (reason) {
      if (live.current) setError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  return (
    <div className="aixctl-code-box">
      <div className="aixctl-code-box-head">
        <span>
          <KeyRound size={12} aria-hidden="true" />{" "}
          {tr(`本地 HTTP MCP 令牌（当前：${mcpTokenMasked || "未读取"}）`, `Local HTTP MCP token (current: ${mcpTokenMasked || "unread"})`)}
        </span>
        <button
          type="button"
          className="outline aixctl-btn aixctl-btn-sm"
          disabled={busy}
          onClick={() => void updateLocalMcpToken("rotate")}
        >
          <RotateCw size={12} aria-hidden="true" />
          {tr("轮换令牌", "Rotate")}
        </button>
      </div>
      <div className="aixctl-actions-row" style={{ flexWrap: "nowrap" }}>
        <input
          type="password"
          value={customMcpToken}
          disabled={busy}
          autoComplete="off"
          placeholder={tr("输入自定义 MCP 令牌（至少 12 位）", "Custom MCP token (min 12 chars)")}
          onChange={event => setCustomMcpToken(event.target.value)}
        />
        <button
          type="button"
          className="outline aixctl-btn aixctl-btn-sm"
          disabled={busy || customMcpToken.trim().length < 12}
          onClick={() => void updateLocalMcpToken("set")}
        >
          <Save size={12} aria-hidden="true" />
          {tr("设置", "Save")}
        </button>
      </div>
      {notice && <p className="hint aixctl-inline-hint" role="status">{notice}</p>}
      {error && <p className="connection-error" role="alert">{error}</p>}
    </div>
  );
}

/**
 * 本机 AI 识别与直控配置面板：
 * - 通过既有 `run_aix_control_cli` 命令调用 `aix-control provider` 与 `desktop ask`，零额外 Tauri 命令漂移；
 * - 支持 OpenAI 兼容 API（含 API Token 脱敏与视觉探活）以及本机已登录的 Codex CLI / Claude CLI；
 * - 内部拆分为「模型配置」与「任务执行」双标签页，避免抽屉内表单过长。
 */
function LocalAiControlPanel() {
  useI18n();
  const [innerTab, setInnerTab] = useState<"provider" | "ask">("provider");
  const [activeKind, setActiveKind] = useState<ProviderKind>("openai-compatible");
  const [savedConfig, setSavedConfig] = useState<ProviderPublicConfig | null>(null);
  const [backends, setBackends] = useState<DetectPayload["backends"] | null>(null);
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [secretMode, setSecretMode] = useState<"token" | "env">("token");
  const [apiKeyEnv, setApiKeyEnv] = useState("OPENAI_API_KEY");
  const [showKey, setShowKey] = useState(false);
  const [maxRounds, setMaxRounds] = useState(8);
  const [model, setModel] = useState("");
  const [cliPath, setCliPath] = useState("");
  const [probedModels, setProbedModels] = useState<ProbedModel[]>([]);
  const [probeSummary, setProbeSummary] = useState<ProbeResult | null>(null);
  const [askGoal, setAskGoal] = useState("");
  const [askMode, setAskMode] = useState<"dry-run" | "background" | "drive" | "guide">("dry-run");
  const [askResult, setAskResult] = useState<DesktopAskResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [panelNotice, setPanelNotice] = useState("");
  const [panelError, setPanelError] = useState("");
  const live = useRef(true);

  const loadDetected = async () => {
    try {
      const res = await invoke<DetectPayload>("run_aix_control_cli", {
        args: ["provider", "detect"],
        useSidecar: true,
      });
      if (!live.current) return;
      setBackends(res.backends ?? null);
      if (res.config) {
        setSavedConfig(res.config);
        setActiveKind(res.config.kind || "openai-compatible");
        setBaseUrl(res.config.base_url ?? "");
        setModel(res.config.model ?? "");
        setCliPath(res.config.cli_path ?? "");
        setMaxRounds(res.config.max_rounds ?? 8);
        if (res.config.api_key_env) {
          setSecretMode("env");
          setApiKeyEnv(res.config.api_key_env);
        } else {
          setSecretMode("token");
        }
      }
    } catch (reason) {
      if (live.current) setPanelError(localizeError(reason));
    }
  };

  useEffect(() => {
    live.current = true;
    void loadDetected();
    return () => {
      live.current = false;
    };
  }, []);

  const saveProvider = async (kindOverride?: ProviderKind, clearKey = false) => {
    const targetKind = kindOverride ?? activeKind;
    setBusy(true);
    setPanelError("");
    setPanelNotice("");
    try {
      const args = [
        "provider",
        "set",
        "--kind",
        targetKind,
        "--max-rounds",
        String(Math.min(20, Math.max(1, maxRounds || 8))),
      ];
      if (targetKind === "openai-compatible") {
        if (baseUrl.trim()) args.push("--base-url", baseUrl.trim());
        if (clearKey) {
          args.push("--clear-api-key");
        } else if (secretMode === "env") {
          if (apiKeyEnv.trim()) args.push("--api-key-env", apiKeyEnv.trim());
        } else if (apiKeyInput.trim()) {
          args.push("--api-key", apiKeyInput.trim());
        }
      } else {
        args.push("--cli-path", cliPath.trim());
      }
      if (model.trim()) args.push("--model", model.trim());
      const res = await invoke<{ config?: ProviderPublicConfig }>("run_aix_control_cli", {
        args,
        useSidecar: true,
      });
      if (!live.current) return;
      if (res.config) setSavedConfig(res.config);
      setApiKeyInput("");
      setActiveKind(targetKind);
      setPanelNotice(
        clearKey
          ? tr("已清除保存的 API 令牌。", "Cleared saved API token.")
          : tr("已保存本机 AI 识别与操作配置。", "Saved local AI vision & control configuration."),
      );
      void loadDetected();
    } catch (reason) {
      if (live.current) setPanelError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const probeProvider = async (testVision: boolean) => {
    setBusy(true);
    setPanelError("");
    setPanelNotice("");
    setProbeSummary(null);
    try {
      const args = ["provider", "probe", "--kind", activeKind];
      if (activeKind === "openai-compatible") {
        if (baseUrl.trim()) args.push("--base-url", baseUrl.trim());
        if (apiKeyInput.trim()) args.push("--api-key", apiKeyInput.trim());
        if (model.trim()) args.push("--model", model.trim());
        if (testVision) args.push("--test-vision");
      } else if (cliPath.trim()) {
        args.push("--cli-path", cliPath.trim());
      }
      const res = await invoke<ProbeResult>("run_aix_control_cli", {
        args,
        useSidecar: true,
      });
      if (!live.current) return;
      setProbeSummary(res);
      if (Array.isArray(res.models)) {
        setProbedModels(res.models);
      }
      if (res.ok) {
        setPanelNotice(
          activeKind === "openai-compatible"
            ? res.vision_verified
              ? tr(`视觉能力探测通过（${res.tested_model ?? model}）。`, `Vision check passed (${res.tested_model ?? model}).`)
              : tr("已连接到 OpenAI 兼容接口。", "Connected to OpenAI-compatible server.")
            : tr("本机 CLI 已就绪，可直接用于识别与操作。", "Local CLI is ready for direct recognition and control."),
        );
      } else {
        setPanelError(
          res.vision_error ||
            res.error ||
            tr("探测未通过，请检查地址、令牌或本机登录状态。", "Probe did not pass. Check endpoint, token, or local CLI login."),
        );
      }
    } catch (reason) {
      if (live.current) setPanelError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const runAsk = async (allowConfirm = false) => {
    const goal = askGoal.trim();
    if (!goal || busy) return;
    setBusy(true);
    setPanelError("");
    setPanelNotice("");
    try {
      const args = [
        "desktop",
        "ask",
        "--text",
        goal,
        "--mode",
        askMode,
        "--provider",
        activeKind,
      ];
      if (model.trim()) args.push("--model", model.trim());
      if (allowConfirm) args.push("--allow-confirm");
      const res = await invoke<DesktopAskResult>("run_aix_control_cli", {
        args,
        useSidecar: true,
      });
      if (!live.current) return;
      setAskResult(res);
      if (res.status === "needs_confirmation") {
        setPanelNotice(
          tr("安全门禁已暂停高风险步骤，请核对后决定是否确认执行。", "Safety gate paused sensitive steps. Review before confirming."),
        );
      } else if (res.status === "dry_run_planned") {
        setPanelNotice(
          tr("已完成演练规划（未发送任何真实键鼠操作）。", "Dry-run plan ready (no real input was dispatched)."),
        );
      } else {
        setPanelNotice(
          tr("本机识别与操作任务已结束。", "Local recognition & control task finished."),
        );
      }
    } catch (reason) {
      if (live.current) setPanelError(localizeError(reason));
    } finally {
      if (live.current) setBusy(false);
    }
  };

  const codexInfo = backends?.codex_cli;
  const claudeInfo = backends?.claude_cli;

  return (
    <div className="aixctl-ai-panel" aria-label={tr("本机 AI 识别与直控", "Local AI Vision & Direct Control")}>
      <div className="aixctl-ai-head">
        <div className="segmented compact aixctl-mode-seg" role="tablist" aria-label={tr("AI 控制分页", "AI control tabs")}>
          <button
            type="button"
            role="tab"
            aria-selected={innerTab === "provider"}
            className={innerTab === "provider" ? "selected" : ""}
            onClick={() => setInnerTab("provider")}
          >
            {tr("模型配置", "Model config")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={innerTab === "ask"}
            className={innerTab === "ask" ? "selected" : ""}
            onClick={() => setInnerTab("ask")}
          >
            {tr("任务执行", "Run task")}
          </button>
        </div>
        <button
          type="button"
          className="outline aixctl-btn aixctl-btn-sm"
          disabled={busy}
          onClick={() => void loadDetected()}
        >
          <RefreshCw size={12} className={busy ? "spin" : ""} aria-hidden="true" />
          {tr("重新探测", "Redetect")}
        </button>
      </div>

      {innerTab === "provider" && (
        <>
          <div className="segmented compact" role="tablist" aria-label={tr("识别后端", "Recognition backend")}>
            <button
              type="button"
              role="tab"
              aria-selected={activeKind === "openai-compatible"}
              className={activeKind === "openai-compatible" ? "selected" : ""}
              disabled={busy}
              onClick={() => setActiveKind("openai-compatible")}
            >
              {tr("OpenAI 兼容", "OpenAI API")}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeKind === "codex-cli"}
              className={activeKind === "codex-cli" ? "selected" : ""}
              disabled={busy}
              onClick={() => setActiveKind("codex-cli")}
            >
              {codexInfo?.ready
                ? tr("Codex · 就绪", "Codex · Ready")
                : tr("Codex CLI", "Codex CLI")}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeKind === "claude-cli"}
              className={activeKind === "claude-cli" ? "selected" : ""}
              disabled={busy}
              onClick={() => setActiveKind("claude-cli")}
            >
              {claudeInfo?.ready
                ? tr("Claude · 就绪", "Claude · Ready")
                : tr("Claude CLI", "Claude CLI")}
            </button>
          </div>

          {activeKind === "openai-compatible" ? (
            <>
              <div className="aixctl-tools-list" aria-label={tr("接口预设", "Provider presets")}>
                {LOCAL_PROVIDER_PRESETS.map(preset => (
                  <button
                    key={preset.label}
                    type="button"
                    className={`aixctl-model-chip${baseUrl === preset.baseUrl ? " is-selected" : ""}`}
                    disabled={busy}
                    onClick={() => {
                      setBaseUrl(preset.baseUrl);
                      setModel(preset.model);
                      setApiKeyEnv(preset.envName);
                    }}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <div className="segmented compact" role="tablist" aria-label={tr("密钥来源", "Secret source")}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={secretMode === "token"}
                  className={secretMode === "token" ? "selected" : ""}
                  disabled={busy}
                  onClick={() => setSecretMode("token")}
                >
                  {tr("直接保存 API 密钥", "Save API token")}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={secretMode === "env"}
                  className={secretMode === "env" ? "selected" : ""}
                  disabled={busy}
                  onClick={() => setSecretMode("env")}
                >
                  {tr("引用环境变量名", "Environment variable")}
                </button>
              </div>
              <div className="aixctl-field-grid">
                <label className="aixctl-field">
                  <span>{tr("接口地址（Base URL）", "API Base URL")}</span>
                  <input
                    type="url"
                    value={baseUrl}
                    disabled={busy}
                    placeholder={tr(
                      "https://api.openai.com/v1 或 http://127.0.0.1:11434/v1",
                      "https://api.openai.com/v1 or http://127.0.0.1:11434/v1",
                    )}
                    onChange={event => setBaseUrl(event.target.value)}
                  />
                </label>
                {secretMode === "token" ? (
                  <label className="aixctl-field">
                    <span>
                      {savedConfig?.has_api_key
                        ? tr(`API 令牌（已保存：${savedConfig.api_key_masked ?? "****"}）`, `API token (saved: ${savedConfig.api_key_masked ?? "****"})`)
                        : tr("API 令牌（本地服务可留空）", "API token (optional for local)")}
                    </span>
                    <div className="aixctl-actions-row" style={{ flexWrap: "nowrap", gap: 4 }}>
                      <input
                        type={showKey ? "text" : "password"}
                        value={apiKeyInput}
                        disabled={busy}
                        autoComplete="off"
                        placeholder={tr("输入新的 API Token（留空保持不变）", "Paste API token (leave blank to keep)")}
                        onChange={event => setApiKeyInput(event.target.value)}
                      />
                      <button
                        type="button"
                        className="outline aixctl-btn aixctl-btn-sm"
                        aria-label={showKey ? tr("隐藏密钥", "Hide token") : tr("显示密钥", "Show token")}
                        onClick={() => setShowKey(s => !s)}
                      >
                        {showKey ? <EyeOff size={12} /> : <Eye size={12} />}
                      </button>
                    </div>
                  </label>
                ) : (
                  <label className="aixctl-field">
                    <span>{tr("环境变量名", "Env var name")}</span>
                    <input
                      type="text"
                      value={apiKeyEnv}
                      disabled={busy}
                      placeholder={tr("如 OPENAI_API_KEY", "e.g. OPENAI_API_KEY")}
                      onChange={event => setApiKeyEnv(event.target.value)}
                    />
                  </label>
                )}
                <label className="aixctl-field">
                  <span>{tr("视觉模型名称", "Vision model")}</span>
                  <input
                    type="text"
                    value={model}
                    disabled={busy}
                    placeholder={tr("例如 gpt-4o / qwen3-vl:2b", "e.g. gpt-4o / qwen3-vl:2b")}
                    onChange={event => setModel(event.target.value)}
                  />
                </label>
                <label className="aixctl-field">
                  <span>{tr("最大轮次（1–20）", "Max rounds (1–20)")}</span>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={maxRounds}
                    disabled={busy}
                    placeholder={tr("默认 8", "Default 8")}
                    onChange={event => setMaxRounds(Number(event.target.value) || 8)}
                  />
                </label>
              </div>
              {(savedConfig?.cleartext_lan_warning || probeSummary?.cleartext_lan_warning) && (
                <p className="aixctl-warn-text" role="status">
                  {tr(
                    "注意：当前局域网地址使用明文 HTTP，截图与令牌将在内网未加密传输，建议改用 HTTPS。",
                    "Note: this LAN endpoint uses plain HTTP. Screenshots and tokens are unencrypted on your network.",
                  )}
                </p>
              )}
              {probedModels.length > 0 && (
                <div className="aixctl-tools-list" aria-label={tr("探测到的模型", "Discovered models")}>
                  {probedModels.slice(0, 12).map(m => (
                    <button
                      key={m.id}
                      type="button"
                      className={`aixctl-model-chip${model === m.id ? " is-selected" : ""}${m.vision_verified ? " is-verified" : ""}`}
                      title={
                        m.vision_verified
                          ? tr("已通过视觉探测", "Vision check passed")
                          : tr("点击选用此模型", "Click to select this model")
                      }
                      onClick={() => setModel(m.id)}
                    >
                      {m.id}
                    </button>
                  ))}
                </div>
              )}
              <div className="aixctl-actions-row">
                <button
                  type="button"
                  className="outline aixctl-btn aixctl-btn-sm"
                  disabled={busy || !baseUrl.trim()}
                  onClick={() => void probeProvider(true)}
                >
                  <Eye size={12} aria-hidden="true" />
                  {tr("检测连接与视觉", "Test vision")}
                </button>
                <button
                  type="button"
                  className="primary aixctl-btn aixctl-btn-sm"
                  disabled={busy || !baseUrl.trim()}
                  onClick={() => void saveProvider("openai-compatible")}
                >
                  <Save size={12} aria-hidden="true" />
                  {tr("保存配置", "Save config")}
                </button>
                {savedConfig?.has_api_key && (
                  <button
                    type="button"
                    className="outline aixctl-btn aixctl-btn-sm"
                    disabled={busy}
                    onClick={() => void saveProvider("openai-compatible", true)}
                  >
                    <Trash2 size={12} aria-hidden="true" />
                    {tr("清除令牌", "Clear key")}
                  </button>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="aixctl-meta-grid">
                <div className="aixctl-meta-item">
                  <span>{tr("本机检测状态", "Detection status")}</span>
                  <strong>
                    {activeKind === "codex-cli"
                      ? codexInfo?.installed
                        ? tr(`已安装（${codexInfo.auth_status ?? "unknown"}）`, `Installed (${codexInfo.auth_status ?? "unknown"})`)
                        : tr("未检测到可信 codex CLI", "Trusted codex CLI not found")
                      : claudeInfo?.installed
                        ? tr(`已安装（${claudeInfo.auth_status ?? "unknown"}）`, `Installed (${claudeInfo.auth_status ?? "unknown"})`)
                        : tr("未检测到可信 claude CLI", "Trusted claude CLI not found")}
                  </strong>
                </div>
                <div className="aixctl-meta-item">
                  <span>{tr("可执行路径", "Executable path")}</span>
                  <code>
                    {(activeKind === "codex-cli" ? codexInfo?.binary_path : claudeInfo?.binary_path) ??
                      tr("未发现", "Not found")}
                  </code>
                </div>
              </div>
              <div className="aixctl-field-grid">
                <label className="aixctl-field">
                  <span>{tr("自定义 CLI 绝对路径（可选）", "Custom CLI absolute path (optional)")}</span>
                  <input
                    type="text"
                    value={cliPath}
                    disabled={busy}
                    placeholder={
                      activeKind === "codex-cli"
                        ? tr("留空自动探测 codex", "Leave blank to auto-detect codex")
                        : tr("留空自动探测 claude", "Leave blank to auto-detect claude")
                    }
                    onChange={event => setCliPath(event.target.value)}
                  />
                </label>
                <label className="aixctl-field">
                  <span>{tr("模型覆盖（可选）", "Model override (optional)")}</span>
                  <input
                    type="text"
                    value={model}
                    disabled={busy}
                    placeholder={tr("留空使用 CLI 默认模型", "Leave blank for CLI default model")}
                    onChange={event => setModel(event.target.value)}
                  />
                </label>
              </div>
              <div className="aixctl-actions-row">
                <button
                  type="button"
                  className="outline aixctl-btn aixctl-btn-sm"
                  disabled={busy}
                  onClick={() => void probeProvider(false)}
                >
                  <ShieldCheck size={12} aria-hidden="true" />
                  {tr("检测登录状态", "Check status")}
                </button>
                <button
                  type="button"
                  className="primary aixctl-btn aixctl-btn-sm"
                  disabled={busy}
                  onClick={() => void saveProvider(activeKind)}
                >
                  <Save size={12} aria-hidden="true" />
                  {tr("设为当前方式", "Use this provider")}
                </button>
              </div>
            </>
          )}
        </>
      )}

      {innerTab === "ask" && (
        <>
          <div className="aixctl-ask-stack">
            <label className="aixctl-field">
              <span>{tr("本机识别与操作指令", "Local task prompt")}</span>
              <input
                type="text"
                value={askGoal}
                disabled={busy}
                placeholder={tr(
                  "输入本机任务，如「向下滚动」或「帮我点击设置按钮」",
                  "Enter a task, e.g. 'scroll down' or 'click the Settings button'",
                )}
                onChange={event => setAskGoal(event.target.value)}
                onKeyDown={event => {
                  if (event.key === "Enter") void runAsk(false);
                }}
              />
            </label>
            <div className="aixctl-ask-controls">
              <label className="aixctl-field">
                <span>{tr("执行模式", "Control mode")}</span>
                <select
                  value={askMode}
                  disabled={busy}
                  aria-label={tr("选择执行模式", "Select control mode")}
                  onChange={event =>
                    setAskMode(event.target.value as "dry-run" | "background" | "drive" | "guide")
                  }
                >
                  <option value="dry-run">{tr("仅演练（默认）", "Dry-run (default)")}</option>
                  <option value="background">{tr("后台模式", "Background")}</option>
                  <option value="drive">{tr("驱动键鼠", "Drive input")}</option>
                  <option value="guide">{tr("仅标注指引", "Guide only")}</option>
                </select>
              </label>
              <button
                type="button"
                className="primary aixctl-btn"
                disabled={busy || !askGoal.trim()}
                onClick={() => void runAsk(false)}
              >
                {busy ? <LoaderCircle size={13} className="spin" aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
                {tr("执行识别与操作", "Run task")}
              </button>
            </div>
          </div>

          {askResult && (
            <div className="aixctl-code-box">
              <div className="aixctl-code-box-head">
                <span>
                  {tr(
                    `状态：${askResult.status ?? "unknown"} · 引擎：${askResult.engine ?? activeKind}`,
                    `Status: ${askResult.status ?? "unknown"} · Engine: ${askResult.engine ?? activeKind}`,
                  )}
                </span>
                {askResult.status === "needs_confirmation" && (
                  <button
                    type="button"
                    className="primary aixctl-btn aixctl-btn-sm"
                    disabled={busy}
                    onClick={() => void runAsk(true)}
                  >
                    <Check size={12} aria-hidden="true" />
                    {tr("确认并执行", "Confirm & run")}
                  </button>
                )}
              </div>
              <pre>
                <code>{JSON.stringify(askResult, null, 2)}</code>
              </pre>
            </div>
          )}
        </>
      )}

      {panelNotice && (
        <p className="hint aixctl-inline-hint" role="status">
          {panelNotice}
        </p>
      )}
      {panelError && (
        <p className="connection-error" role="alert">
          {panelError}
        </p>
      )}
    </div>
  );
}

type RemoteMcpProps = {
  deviceId: string;
  deviceName: string;
  local: boolean;
  info?: DeviceConnectionInfo | null;
  ctunId?: string;
  connected?: boolean;
  permitted?: boolean;
  accessReady?: boolean;
  sameAccount?: boolean;
  saved?: boolean;
  connecting?: boolean;
  connectStageLabel?: string;
  connectError?: string;
  onConnect?: ConnectAuthorization;
  renderSetup?: (content: ReactNode) => ReactNode;
  onReady?: () => void;
  setupRequested?: boolean;
};

type RemoteToolEntry = { name: string; description?: string };

/**
 * 单设备详情页「智能体控制 (MCP)」工作区：
 * - 本机视角（`local === true`）：复用 `AixControlComponent` 管理组件开关与 `dive.aixuc.com` 更新；
 * - 远端视角（`local === false`）：通过 CTUN `AXMC1\n` 直接透传被控端 `aix-control` MCP，
 *   支持实时拉取远端 `tools/list`、连通性探测以及启停本机回环 Streamable HTTP MCP 透传桥。
 */
export function DeviceAixControl({
  deviceId,
  deviceName,
  local,
  info,
  ctunId = "",
  connected = false,
  permitted = false,
  accessReady = true,
  sameAccount = false,
  saved = false,
  connecting = false,
  connectStageLabel = "",
  connectError = "",
  onConnect,
  renderSetup,
  onReady,
  setupRequested = false,
}: RemoteMcpProps) {
  useI18n();
  const readyRef = useRef(onReady);
  readyRef.current = onReady;

  const [credential, setCredential] = useState("");
  const [remoteStatus, setRemoteStatus] = useState<RemoteAixControlStatus | null>(
    info?.aix_control ?? null,
  );
  const [remoteTools, setRemoteTools] = useState<RemoteToolEntry[]>([]);
  const [bridge, setBridge] = useState<AixControlRemoteMcpBridgeHandle | null>(null);
  const [customPort, setCustomPort] = useState("");
  const [probeOutput, setProbeOutput] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [copiedKey, setCopiedKey] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const effectivePermitted = permitted || Boolean(info?.permissions?.aix_control);

  useEffect(() => {
    if (!setupRequested) return;
    if (local || (connected && effectivePermitted)) {
      readyRef.current?.();
    }
  }, [setupRequested, local, connected, effectivePermitted]);

  const refreshRemote = async () => {
    if (!ctunId) return;
    setLoading(true);
    setError("");
    try {
      const st = await invoke<RemoteAixControlStatus>("aix_control_remote_status", { ctunId });
      setRemoteStatus(st);
      if (st.enabled && st.installed) {
        const reply = await invoke<{ result?: { tools?: RemoteToolEntry[] } }>(
          "aix_control_remote_mcp_rpc",
          {
            ctunId,
            payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
          },
        );
        const tools = reply?.result?.tools;
        setRemoteTools(Array.isArray(tools) ? tools : []);
      } else {
        setRemoteTools([]);
      }
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!local && connected && ctunId && effectivePermitted) {
      void refreshRemote();
    }
  }, [local, connected, ctunId, effectivePermitted]);

  // 会话切换或重新进入工作区时同步后端活跃透传桥状态，防止 UI 与实际监听端口失同步
  useEffect(() => {
    if (local || !connected || !ctunId) {
      setBridge(null);
      return;
    }
    let active = true;
    void invoke<AixControlRemoteMcpBridgeHandle[]>("aix_control_list_remote_mcp_bridges")
      .then(list => {
        if (!active) return;
        const matched = list.find(item => item.ctunId === ctunId) ?? null;
        setBridge(matched);
      })
      .catch(() => {
        // 忽略读取失败，保留用户手动操作入口
      });
    return () => {
      active = false;
    };
  }, [local, connected, ctunId]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setNotice(tr("已复制到剪贴板。", "Copied to clipboard."));
      window.setTimeout(() => setCopiedKey(cur => (cur === key ? "" : cur)), 1600);
    } catch {
      setError(tr("无法自动复制，请手动选择复制。", "Unable to copy automatically."));
    }
  };

  const startBridge = async () => {
    if (!ctunId || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const parsed = Number(customPort.trim());
      const localPort =
        customPort.trim() && Number.isInteger(parsed) && parsed > 0 && parsed <= 65535
          ? parsed
          : null;
      // 字段名严格对齐 Rust `AixControlRemoteMcpStartRequest`（受 DTO 校验脚本检查）。
      const handle = await invoke<AixControlRemoteMcpBridgeHandle>(
        "aix_control_start_remote_mcp_bridge",
        {
          request: {
            ctun_id: ctunId,
            device_id: deviceId,
            local_port: localPort,
          },
        },
      );
      setBridge(handle);
      setNotice(
        tr(
          `已启动远程 MCP 透传桥：${handle.mcpUrl}`,
          `Started remote MCP passthrough bridge at ${handle.mcpUrl}`,
        ),
      );
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const stopBridge = async () => {
    if (!bridge || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await invoke("aix_control_stop_remote_mcp_bridge", { bridgeId: bridge.id });
      setBridge(null);
      setNotice(tr("已停止远程 MCP 透传桥。", "Stopped remote MCP passthrough bridge."));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const runProbe = async () => {
    if (!ctunId || busy) return;
    setBusy(true);
    setError("");
    setProbeOutput("");
    try {
      const reply = await invoke<unknown>("aix_control_remote_mcp_rpc", {
        ctunId,
        payload: {
          jsonrpc: "2.0",
          id: Date.now(),
          method: "tools/call",
          params: { name: "node_info", arguments: {} },
        },
      });
      setProbeOutput(JSON.stringify(reply, null, 2));
      setNotice(tr("远端 MCP 连通性探测成功。", "Remote MCP connectivity probe succeeded."));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  if (local) {
    return (
      <div className="aixctl-remote-wrap">
        <AixControlComponent />
      </div>
    );
  }

  const startAuthorization: ConnectAuthorization = (mode, code) => {
    setCredential("");
    onConnect?.(mode, code);
  };
  const setupPanel = (
    <section className="aixctl-card">
      <div className="aixctl-head">
        <div className="aixctl-title-group">
          <span className="aixctl-icon" aria-hidden="true">
            <ShieldCheck size={16} />
          </span>
          <div className="aixctl-title-copy">
            <strong>{tr("连接远端智能体控制（MCP）", "Connect remote Agent Control (MCP)")}</strong>
            <small>
              {tr(
                `建立与「${deviceName || deviceId}」的会话后，方可使用该设备授予的智能体控制权限。`,
                `After connecting to "${deviceName || deviceId}", you can use the Agent Control permissions it grants.`,
              )}
            </small>
          </div>
        </div>
      </div>

      {!accessReady || connecting ? (
        <p className="hint" role="status">
          <LoaderCircle size={14} className="spin" aria-hidden="true" />{" "}
          {connecting ? connectStageLabel || tr("正在建立连接…", "Connecting…") : tr("正在检查连接信息…", "Checking connection details…")}
        </p>
      ) : onConnect && <ToolAuthorization credential={credential} onCredential={setCredential}
        sameAccount={sameAccount} saved={saved} busy={connecting} connect={startAuthorization} />}
      {(connectError || error) && (
        <p className="connection-error" role="alert">
          {connectError || error}
        </p>
      )}
    </section>
  );

  if (setupRequested && (!connected || !effectivePermitted)) {
    return <>{renderSetup ? renderSetup(setupPanel) : setupPanel}</>;
  }

  if (!connected) return setupPanel;

  if (!effectivePermitted) {
    return (
      <section className="aixctl-card">
        <div className="aixctl-title-copy">
          <strong>{tr("对方尚未授予「智能体控制 (MCP)」权限", "Agent Control (MCP) permission not granted")}</strong>
          <small>
            {tr(
              "请在对方设备的连接控制栏中勾选「智能体控制 (MCP)」，或点击下方重新发起请求。",
              "Ask the target device owner to enable Agent Control (MCP) in the connection control bar, or request access again below.",
            )}
          </small>
        </div>
        {connecting ? <p className="hint" role="status">{connectStageLabel || tr("正在建立连接…", "Connecting…")}</p> : onConnect && <ToolAuthorization
          credential={credential} onCredential={setCredential} sameAccount={sameAccount}
          saved={saved} busy={connecting} connect={startAuthorization} />}
      </section>
    );
  }

  return (
    <div className="aixctl-remote-wrap">
      <section className="aixctl-card">
        <div className="aixctl-head">
          <div className="aixctl-title-group">
            <span className="aixctl-icon" aria-hidden="true">
              <Bot size={16} />
            </span>
            <div className="aixctl-title-copy">
              <strong>{tr("远端 aix-control 状态", "Remote aix-control status")}</strong>
              <small>
                {tr(
                  "工具清单直接从被控端实时读取，随对方通过 dive.aixuc.com 更新自动同步。",
                  "Tool schemas are fetched live from the controlled endpoint and auto-sync when updated via dive.aixuc.com.",
                )}
              </small>
            </div>
          </div>
          <button
            type="button"
            className="outline aixctl-btn"
            disabled={loading}
            onClick={() => void refreshRemote()}
          >
            <RefreshCw size={13} className={loading ? "spin" : ""} aria-hidden="true" />
            {tr("刷新工具", "Refresh tools")}
          </button>
        </div>

        <div className="aixctl-meta-grid">
          <div className="aixctl-meta-item">
            <span>{tr("组件状态", "Component state")}</span>
            <strong>
              {remoteStatus?.enabled
                ? tr("已启用", "Enabled")
                : tr("被控端未启用", "Disabled on target")}
            </strong>
          </div>
          <div className="aixctl-meta-item">
            <span>{tr("远端版本", "Remote version")}</span>
            <strong>{remoteStatus?.version ?? (remoteStatus?.installed ? tr("已安装", "Installed") : tr("未安装", "Not installed"))}</strong>
          </div>
          <div className="aixctl-meta-item">
            <span>{tr("版本管理域名", "Update domain")}</span>
            <code>{remoteStatus?.update_domain ?? "dive.aixuc.com"}</code>
          </div>
        </div>

        {remoteStatus && !remoteStatus.enabled && (
          <p className="hint" role="status">
            {tr(
              "请在被控设备的「设置 → 常规 → 环境组件」中开启 aix-control 组件（首次开启会自动从 dive.aixuc.com 按需下载）。",
              "Enable aix-control on the target device under Settings → General → Environment components (it downloads on demand from dive.aixuc.com).",
            )}
          </p>
        )}

        {remoteTools.length > 0 && (
          <div className="aixctl-tools-list" aria-label={tr("远端可用 MCP 工具", "Remote MCP tools")}>
            {remoteTools.map(tool => (
              <span key={tool.name} className="aixctl-tool-chip" title={tool.description || tool.name}>
                {tool.name}
              </span>
            ))}
          </div>
        )}
      </section>

      <section className="aixctl-card">
        <div className="aixctl-head">
          <div className="aixctl-title-copy">
            <strong>{tr("本机 HTTP MCP 透传桥", "Local HTTP MCP passthrough bridge")}</strong>
            <small>
              {tr(
                "仅监听 127.0.0.1 并强制 Bearer 鉴权，供智能体直接控制被控设备。",
                "Binds strictly to 127.0.0.1 with Bearer auth so agents can control the remote device directly.",
              )}
            </small>
          </div>
          {bridge && <span className="aixctl-pill is-active">{tr("透传运行中", "Bridge active")}</span>}
        </div>

        <div className="aixctl-field-grid">
          <label className="aixctl-field">
            <span>{tr("本机监听端口", "Local listen port")}</span>
            <input
              type="number"
              min={1024}
              max={65535}
              value={customPort}
              disabled={busy || Boolean(bridge)}
              placeholder={tr("留空自动分配，如 18892", "Leave blank for auto, e.g. 18892")}
              onChange={event => setCustomPort(event.target.value)}
            />
          </label>
          <div className="aixctl-actions-row">
            {!bridge ? (
              <button
                type="button"
                className="primary aixctl-btn"
                disabled={busy || !remoteStatus?.enabled}
                onClick={() => void startBridge()}
              >
                <Play size={13} aria-hidden="true" />
                {tr("启动远程 MCP 透传", "Start remote MCP bridge")}
              </button>
            ) : (
              <button type="button" className="danger-button aixctl-btn" disabled={busy} onClick={() => void stopBridge()}>
                <Square size={13} aria-hidden="true" />
                {tr("停止透传", "Stop bridge")}
              </button>
            )}
            <button
              type="button"
              className="outline aixctl-btn"
              disabled={busy || !remoteStatus?.enabled}
              onClick={() => void runProbe()}
            >
              <RefreshCw size={13} aria-hidden="true" />
              {tr("测试连通性", "Test connectivity")}
            </button>
          </div>
        </div>

        {bridge && (
          <>
            <div className="aixctl-meta-grid">
              <div className="aixctl-meta-item">
                <span>{tr("MCP 地址", "MCP URL")}</span>
                <code>{bridge.mcpUrl}</code>
              </div>
              <div className="aixctl-meta-item">
                <span>{tr("访问令牌（已脱敏）", "Bearer token (masked)")}</span>
                <code>{maskToken(bridge.bearerToken)}</code>
              </div>
            </div>
            <div className="aixctl-code-box">
              <div className="aixctl-code-box-head">
                <span>{tr("智能体 MCP 客户端配置", "Agent MCP client config")}</span>
                <div className="aixctl-actions-row">
                  <button
                    type="button"
                    className="outline aixctl-btn aixctl-btn-sm"
                    onClick={() => void copyText("bridge-token", bridge.bearerToken)}
                  >
                    {copiedKey === "bridge-token" ? <Check size={12} /> : <Copy size={12} />}
                    {tr("复制令牌", "Copy token")}
                  </button>
                  <button
                    type="button"
                    className="outline aixctl-btn aixctl-btn-sm"
                    onClick={() => void copyText("bridge-cfg", bridge.mcpClientConfigJson)}
                  >
                    {copiedKey === "bridge-cfg" ? <Check size={12} /> : <Copy size={12} />}
                    {tr("复制配置", "Copy config")}
                  </button>
                </div>
              </div>
              <pre>
                <code>{bridge.mcpClientConfigJson.replace(bridge.bearerToken, maskToken(bridge.bearerToken))}</code>
              </pre>
            </div>
          </>
        )}

        {probeOutput && (
          <div className="aixctl-code-box">
            <div className="aixctl-code-box-head">
              <span>{tr("探测响应", "Probe response")}</span>
            </div>
            <pre>
              <code>{probeOutput}</code>
            </pre>
          </div>
        )}
      </section>

      {remoteStatus?.enabled && (
        <>
          <RemoteAiActionsPanel ctunId={ctunId} />
          <RemoteFleetSwarmPanel currentCtunId={ctunId} currentDeviceId={deviceId} currentDeviceName={deviceName} />
        </>
      )}

      {notice && (
        <p className="connection-feedback" role="status">
          {notice}
        </p>
      )}
      {(error || connectError) && (
        <p className="connection-error" role="alert">
          {error || connectError}
        </p>
      )}
    </div>
  );
}

/**
 * 远端设备直接识别控制与远端密钥配置（经由加密 CTUN `AXMC1\n` 透传到被控端 `aix-control` MCP）。
 */
function RemoteAiActionsPanel({ ctunId }: { ctunId: string }) {
  useI18n();
  const [goal, setGoal] = useState("");
  const [mode, setMode] = useState<"dry-run" | "background" | "drive" | "guide">("dry-run");
  const [result, setResult] = useState<DesktopAskResult | null>(null);
  const [showRemoteCfg, setShowRemoteCfg] = useState(false);
  const [remoteBaseUrl, setRemoteBaseUrl] = useState("");
  const [remoteApiKey, setRemoteApiKey] = useState("");
  const [remoteModel, setRemoteModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const callRemoteTool = async (name: string, args: Record<string, unknown>) => {
    const resp = await invoke<{ result?: { content?: Array<{ type: string; text?: string }>; isError?: boolean } }>(
      "aix_control_remote_mcp_rpc",
      {
        ctunId,
        payload: {
          jsonrpc: "2.0",
          id: Date.now(),
          method: "tools/call",
          params: { name, arguments: args },
        },
      },
    );
    const text = resp?.result?.content?.find(c => c.type === "text")?.text ?? "";
    if (resp?.result?.isError) {
      throw new Error(text || tr("远端 MCP 工具执行失败。", "Remote MCP tool call failed."));
    }
    return text ? (JSON.parse(text) as Record<string, unknown>) : {};
  };

  const runRemoteAsk = async (allowConfirm = false) => {
    if (!goal.trim() || !ctunId) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const parsed = (await callRemoteTool("desktop_ask", {
        goal: goal.trim(),
        mode,
        allow_confirm: allowConfirm,
      })) as DesktopAskResult;
      setResult(parsed);
      setNotice(
        parsed.status === "needs_confirmation"
          ? tr("远端安全门禁已暂停，请确认后执行。", "Remote safety gate paused. Confirm to proceed.")
          : tr("远端识别与控制已完成。", "Remote task finished."),
      );
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const saveRemoteProvider = async () => {
    if (!remoteBaseUrl.trim() || !ctunId) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const args: Record<string, unknown> = {
        op: "set",
        kind: "openai-compatible",
        base_url: remoteBaseUrl.trim(),
      };
      if (remoteApiKey.trim()) args.api_key = remoteApiKey.trim();
      if (remoteModel.trim()) args.model = remoteModel.trim();
      await callRemoteTool("provider_config", args);
      setRemoteApiKey("");
      setNotice(tr("已通过加密通道更新远端 AI 密钥与模型。", "Updated remote AI key and model over encrypted CTUN."));
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="aixctl-card">
      <div className="aixctl-head">
        <div className="aixctl-title-copy">
          <strong>
            <Sparkles size={13} aria-hidden="true" />{" "}
            {tr("远端直接识别与控制", "Remote Direct Recognition & Control")}
          </strong>
          <small>
            {tr(
              "指令经加密通道直接调用被控端 desktop_ask，安全门禁始终在对方本机生效。",
              "Calls desktop_ask on the target over encrypted CTUN; safety gates always run on the target.",
            )}
          </small>
        </div>
        <button
          type="button"
          className="outline aixctl-btn aixctl-btn-sm"
          onClick={() => setShowRemoteCfg(s => !s)}
        >
          <KeyRound size={12} aria-hidden="true" />
          {tr("配置远端密钥", "Remote API key")}
        </button>
      </div>

      {showRemoteCfg && (
        <div className="aixctl-field-grid">
          <label className="aixctl-field">
            <span>{tr("远端接口地址", "Remote Base URL")}</span>
            <input
              type="url"
              value={remoteBaseUrl}
              disabled={busy}
              placeholder={tr("https://api.openai.com/v1", "https://api.openai.com/v1")}
              onChange={event => setRemoteBaseUrl(event.target.value)}
            />
          </label>
          <label className="aixctl-field">
            <span>{tr("远端 API 密钥", "Remote API token")}</span>
            <input
              type="password"
              value={remoteApiKey}
              autoComplete="off"
              disabled={busy}
              placeholder={tr("经加密隧道下发（留空保持不变）", "Sent over encrypted CTUN")}
              onChange={event => setRemoteApiKey(event.target.value)}
            />
          </label>
          <label className="aixctl-field">
            <span>{tr("远端模型名称", "Remote model")}</span>
            <input
              type="text"
              value={remoteModel}
              disabled={busy}
              placeholder={tr("如 gpt-4o / qwen3-vl:2b", "e.g. gpt-4o / qwen3-vl:2b")}
              onChange={event => setRemoteModel(event.target.value)}
            />
          </label>
          <div className="aixctl-actions-row">
            <button
              type="button"
              className="primary aixctl-btn aixctl-btn-sm"
              disabled={busy || !remoteBaseUrl.trim()}
              onClick={() => void saveRemoteProvider()}
            >
              <Save size={12} aria-hidden="true" />
              {tr("下发配置", "Apply")}
            </button>
          </div>
        </div>
      )}

      <div className="aixctl-ask-row">
        <label className="aixctl-field">
          <span>{tr("远端任务指令", "Remote task prompt")}</span>
          <input
            type="text"
            value={goal}
            disabled={busy}
            placeholder={tr("输入远端任务，如「向下滚动」", "Enter a remote task, e.g. 'scroll down'")}
            onChange={event => setGoal(event.target.value)}
            onKeyDown={event => {
              if (event.key === "Enter") void runRemoteAsk(false);
            }}
          />
        </label>
        <label className="aixctl-field">
          <span>{tr("执行模式", "Mode")}</span>
          <select
            value={mode}
            disabled={busy}
            aria-label={tr("选择远端执行模式", "Select remote mode")}
            onChange={event => setMode(event.target.value as "dry-run" | "background" | "drive" | "guide")}
          >
            <option value="dry-run">{tr("仅演练", "Dry-run")}</option>
            <option value="background">{tr("后台模式", "Background")}</option>
            <option value="drive">{tr("驱动键鼠", "Drive input")}</option>
            <option value="guide">{tr("仅标注", "Guide only")}</option>
          </select>
        </label>
        <button
          type="button"
          className="primary aixctl-btn"
          disabled={busy || !goal.trim()}
          onClick={() => void runRemoteAsk(false)}
        >
          {busy ? <LoaderCircle size={13} className="spin" aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
          {tr("执行", "Run")}
        </button>
      </div>

      {result && (
        <div className="aixctl-code-box">
          <div className="aixctl-code-box-head">
            <span>{tr(`状态：${result.status ?? "ok"}`, `Status: ${result.status ?? "ok"}`)}</span>
            {result.status === "needs_confirmation" && (
              <button
                type="button"
                className="primary aixctl-btn aixctl-btn-sm"
                disabled={busy}
                onClick={() => void runRemoteAsk(true)}
              >
                <Check size={12} aria-hidden="true" />
                {tr("确认并执行", "Confirm & run")}
              </button>
            )}
          </div>
          <pre>
            <code>{JSON.stringify(result, null, 2)}</code>
          </pre>
        </div>
      )}

      {notice && (
        <p className="hint" role="status">
          {notice}
        </p>
      )}
      {error && (
        <p className="connection-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

/**
 * 多设备并发 Fleet Swarm 编排面板：列出所有活跃且已授权 `aix_control` 的 CTUN 节点，
 * 通过 `aix_control_fleet_mcp_broadcast` 并发执行同一 MCP 工具并隔离单节点故障。
 */
function RemoteFleetSwarmPanel({
  currentCtunId,
  currentDeviceId,
  currentDeviceName,
}: {
  currentCtunId: string;
  currentDeviceId: string;
  currentDeviceName?: string;
}) {
  useI18n();
  const [targets, setTargets] = useState<AixControlFleetTarget[]>([
    { ctun_id: currentCtunId, device_id: currentDeviceId, device_name: currentDeviceName ?? null },
  ]);
  const [selectedIds, setSelectedIds] = useState<string[]>([currentCtunId]);
  const [toolName, setToolName] = useState<"desktop_ask" | "node_info" | "vhid_status" | "desktop_skills">("node_info");
  const [askMode, setAskMode] = useState<"dry-run" | "background" | "drive">("dry-run");
  const [goal, setGoal] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<AixControlFleetBroadcastReport | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const refreshTargets = async () => {
    setBusy(true);
    setError("");
    try {
      const list = await invoke<AixControlFleetTarget[]>("aix_control_list_active_fleet_targets");
      const merged = list.length > 0
        ? list.map(item =>
            item.ctun_id === currentCtunId
              ? { ...item, device_name: item.device_name ?? currentDeviceName ?? null }
              : item,
          )
        : [{ ctun_id: currentCtunId, device_id: currentDeviceId, device_name: currentDeviceName ?? null }];
      setTargets(merged);
      setSelectedIds(prev => {
        const kept = prev.filter(id => merged.some(m => m.ctun_id === id));
        return kept.length > 0 ? kept : merged.map(m => m.ctun_id);
      });
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const toggleTarget = (ctunId: string) => {
    setSelectedIds(prev =>
      prev.includes(ctunId) ? prev.filter(id => id !== ctunId) : [...prev, ctunId],
    );
  };

  const runBroadcast = async () => {
    const chosen = targets.filter(t => selectedIds.includes(t.ctun_id));
    if (chosen.length === 0 || busy) return;
    if (toolName === "desktop_ask" && !goal.trim()) {
      setError(tr("请输入要并发执行的任务指令。", "Enter a task goal to broadcast."));
      return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const args: Record<string, unknown> =
        toolName === "desktop_ask"
          ? { goal: goal.trim(), mode: askMode }
          : toolName === "desktop_skills"
            ? { op: "list" }
            : {};
      // 请求字段名严格对齐 Rust `AixControlFleetBroadcastRequest`（snake_case）。
      const res = await invoke<AixControlFleetBroadcastReport>("aix_control_fleet_mcp_broadcast", {
        request: {
          targets: chosen,
          tool_name: toolName,
          arguments: args,
          timeout_ms: 30_000,
        },
      });
      setReport(res);
      setNotice(
        tr(
          `并发完成：${res.succeeded}/${res.total} 成功 · 总耗时 ${res.totalElapsedMs}ms`,
          `Broadcast complete: ${res.succeeded}/${res.total} succeeded · ${res.totalElapsedMs}ms total`,
        ),
      );
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="aixctl-card">
      <div className="aixctl-head">
        <div className="aixctl-title-copy">
          <strong>{tr("多机并行编排（Fleet Swarm）", "Multi-Device Fleet Swarm")}</strong>
          <small>
            {tr(
              "一条指令并发下发至多台已授权 CTUN 设备，单节点失败或超时完全隔离。",
              "Fan out one MCP tool across multiple authorized CTUN devices with per-node fault isolation.",
            )}
          </small>
        </div>
        <div className="aixctl-actions-row">
          <button
            type="button"
            className="outline aixctl-btn aixctl-btn-sm"
            disabled={busy || targets.length === 0}
            onClick={() =>
              setSelectedIds(prev =>
                prev.length === targets.length ? [] : targets.map(t => t.ctun_id),
              )
            }
          >
            {selectedIds.length === targets.length
              ? tr("全不选", "Clear")
              : tr("全选", "All")}
          </button>
          <button
            type="button"
            className="outline aixctl-btn aixctl-btn-sm"
            disabled={busy}
            onClick={() => void refreshTargets()}
          >
            <RefreshCw size={12} className={busy ? "spin" : ""} aria-hidden="true" />
            {tr("刷新在线设备", "Refresh fleet")}
          </button>
        </div>
      </div>

      <div className="aixctl-tools-list" role="group" aria-label={tr("选择目标设备", "Select target devices")}>
        {targets.map(t => {
          const checked = selectedIds.includes(t.ctun_id);
          return (
            <label
              key={t.ctun_id}
              className={`aixctl-tool-chip ${checked ? "is-selected" : ""}`}
              style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}
            >
              <input
                type="checkbox"
                checked={checked}
                disabled={busy}
                onChange={() => toggleTarget(t.ctun_id)}
              />
              <span>{t.device_name || t.device_id}</span>
            </label>
          );
        })}
      </div>

      <div className="aixctl-field-grid">
        <label className="aixctl-field">
          <span>{tr("广播工具", "Broadcast tool")}</span>
          <select
            value={toolName}
            disabled={busy}
            onChange={e => setToolName(e.target.value as typeof toolName)}
          >
            <option value="node_info">{tr("节点信息 (node_info)", "Node info (node_info)")}</option>
            <option value="vhid_status">{tr("虚拟 HID 状态 (vhid_status)", "VHID status (vhid_status)")}</option>
            <option value="desktop_skills">{tr("已学技能列表 (desktop_skills)", "Learned skills (desktop_skills)")}</option>
            <option value="desktop_ask">{tr("智能控制演练 (desktop_ask)", "AI ask dry-run (desktop_ask)")}</option>
          </select>
        </label>
        {toolName === "desktop_ask" && (
          <>
            <label className="aixctl-field">
              <span>{tr("执行模式", "Run mode")}</span>
              <select
                value={askMode}
                disabled={busy}
                onChange={e => setAskMode(e.target.value as typeof askMode)}
              >
                <option value="dry-run">{tr("演练 (dry-run)", "Dry-run")}</option>
                <option value="background">{tr("后台 (background)", "Background")}</option>
                <option value="drive">{tr("驱动 (drive)", "Drive")}</option>
              </select>
            </label>
            <label className="aixctl-field">
              <span>{tr("任务指令", "Task goal")}</span>
              <input
                type="text"
                value={goal}
                disabled={busy}
                placeholder={tr("例如：向下滚动 或 打开设置", "e.g. scroll down or open Settings")}
                onChange={e => setGoal(e.target.value)}
              />
            </label>
          </>
        )}
        <div className="aixctl-actions-row">
          <button
            type="button"
            className="primary aixctl-btn"
            disabled={busy || selectedIds.length === 0}
            onClick={() => void runBroadcast()}
          >
            {busy ? <LoaderCircle size={13} className="spin" aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
            {tr(`并发执行 (${selectedIds.length})`, `Broadcast (${selectedIds.length})`)}
          </button>
        </div>
      </div>

      {report && (
        <div className="aixctl-code-box">
          <div className="aixctl-code-box-head">
            <span>
              {tr(
                `${report.toolName} · ${report.succeeded}/${report.total} 成功 · ${report.totalElapsedMs}ms`,
                `${report.toolName} · ${report.succeeded}/${report.total} ok · ${report.totalElapsedMs}ms`,
              )}
            </span>
          </div>
          <div className="aixctl-meta-grid">
            {report.results.map(item => {
              const isOpen = expandedId === item.ctunId;
              return (
                <div key={item.ctunId} className="aixctl-meta-item" style={{ gap: 4 }}>
                  <span>
                    {item.deviceName || item.deviceId} · {item.elapsedMs}ms
                  </span>
                  <div className="aixctl-actions-row">
                    <strong style={{ color: item.ok ? "var(--success, #22c55e)" : "var(--danger, #ef4444)" }}>
                      {item.ok ? tr("成功", "OK") : item.error || tr("失败", "Error")}
                    </strong>
                    {item.payload !== undefined && item.payload !== null && (
                      <button
                        type="button"
                        className="outline aixctl-btn aixctl-btn-sm"
                        onClick={() => setExpandedId(isOpen ? null : item.ctunId)}
                      >
                        {isOpen ? tr("收起", "Hide") : tr("详情", "JSON")}
                      </button>
                    )}
                  </div>
                  {isOpen && (
                    <pre style={{ margin: "4px 0 0", maxHeight: 160, overflow: "auto", fontSize: 11 }}>
                      <code>{JSON.stringify(item.payload, null, 2)}</code>
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {notice && (
        <p className="hint" role="status">
          {notice}
        </p>
      )}
      {error && (
        <p className="connection-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
