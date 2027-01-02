import { useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { KeyRound, Plus, PowerOff, RotateCcw, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { ModalShell } from "../components/ui";
import { localizeError, tr, useI18n } from "../i18n";
import type {
  DeviceToolQuotaPolicy,
  InstalledAiTool,
  QuotaResetPeriod,
} from "../types";
import { shortId } from "../types";

export type KnownDeviceEntry = {
  device_id: string;
  device_name: string;
  connected: boolean;
  source: "policy" | "active" | "account" | "recent" | "lan" | "token";
  isToken?: boolean;
  tokenMask?: string;
};

type AiToolManageModalProps = {
  tool: InstalledAiTool;
  /** `null` 表示从条目内「+ 添加设备」触发的新增设备模式；非空表示编辑指定设备。 */
  device: DeviceToolQuotaPolicy | null;
  knownDevices: KnownDeviceEntry[];
  defaultTokenLimit: number;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onNotice?: (zh: string, en: string) => void;
};

const LIMIT_PRESETS = [
  { value: 1_000_000, zh: "100 万", en: "1M" },
  { value: 5_000_000, zh: "500 万", en: "5M" },
  { value: 10_000_000, zh: "1000 万（默认）", en: "10M (Default)" },
  { value: 50_000_000, zh: "5000 万", en: "50M" },
  { value: null, zh: "不限", en: "Unlimited" },
] as const;

export function formatTokenCount(count: number): string {
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(count % 1_000_000 === 0 ? 0 : 1)}M`;
  if (count >= 1_000) return `${(count / 1_000).toFixed(count % 1_000 === 0 ? 0 : 1)}K`;
  return String(count);
}

/**
 * 聚焦式「设置设备」弹窗（去掉原三栏重复内容与复杂链接配置）：
 * 仅用于编辑单台设备的白名单权限、Token 计数限额（默认 1000 万，仅计数不计费）、清零及断开，或新增预授权设备。
 */
export function AiToolManageModal({
  tool,
  device,
  knownDevices,
  defaultTokenLimit,
  onClose,
  onRefresh,
  onNotice,
}: AiToolManageModalProps) {
  useI18n();
  const isAdd = device === null;
  const isTokenDevice = Boolean(!isAdd && device?.device_id.startsWith("aitok-"));

  const availableNewDevices = useMemo(() => {
    // 仅过滤已在当前工具开启白名单的设备/令牌，允许已停用或尚未配置的工具随时重新选取任意全局令牌或设备。
    const whitelistedIds = new Set(tool.devices.filter(d => d.whitelisted).map(d => d.device_id));
    return knownDevices.filter(d => !whitelistedIds.has(d.device_id));
  }, [knownDevices, tool.devices]);

  const [selectedDeviceId, setSelectedDeviceId] = useState(() =>
    isAdd ? availableNewDevices[0]?.device_id ?? "" : device.device_id,
  );
  const [manualId, setManualId] = useState("");
  const [manualName, setManualName] = useState("");
  const [whitelisted, setWhitelisted] = useState(() => (isAdd ? true : device.whitelisted));
  const [limitInput, setLimitInput] = useState(() => {
    if (isAdd) return String(defaultTokenLimit);
    return device.token_limit === null ? "" : String(device.token_limit);
  });
  const [resetPeriod, setResetPeriod] = useState<QuotaResetPeriod>(() =>
    isAdd ? "daily" : device.reset_period,
  );
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const parsedLimit = (): number | null => {
    const raw = limitInput.trim();
    if (!raw) return null;
    const n = Number(raw);
    if (!Number.isFinite(n) || n < 0) return defaultTokenLimit;
    return Math.floor(n);
  };

  const resolvedTarget = (() => {
    if (!isAdd && device) {
      return { id: device.device_id, name: device.device_name };
    }
    if (manualId.trim()) {
      const id = manualId.trim();
      return { id, name: manualName.trim() || id };
    }
    const picked = availableNewDevices.find(d => d.device_id === selectedDeviceId);
    if (picked) {
      return { id: picked.device_id, name: manualName.trim() || picked.device_name };
    }
    return null;
  })();

  const savePolicy = async () => {
    if (!resolvedTarget) {
      setError(tr("请选择设备或输入设备 ID", "Select a device or enter a device ID"));
      return;
    }
    setBusy(true);
    setError("");
    try {
      // 字段严格匹配 Rust `AiShareDevicePolicyRequest` 契约。
      await invoke("ai_share_upsert_device_policy", {
        request: {
          tool_id: tool.id,
          device_id: resolvedTarget.id,
          device_name: resolvedTarget.name,
          whitelisted,
          token_limit: parsedLimit(),
          reset_period: resetPeriod,
        },
      });
      await onRefresh();
      const okEn = `Saved settings for ${resolvedTarget.name}`;
      onNotice?.(tr(`已保存 ${resolvedTarget.name} 的访问设置`, okEn), okEn);
      onClose();
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const resetUsage = async () => {
    if (!device) return;
    setBusy(true);
    setError("");
    try {
      await invoke("ai_share_reset_device_usage", {
        toolId: tool.id,
        deviceId: device.device_id,
      });
      await onRefresh();
      const okEn = `Reset token counter for ${device.device_name}`;
      onNotice?.(tr(`已清零 ${device.device_name} 的 Token 计数`, okEn), okEn);
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const disconnectDevice = async (closeDeviceSession: boolean) => {
    if (!device) return;
    setBusy(true);
    setError("");
    try {
      // 字段严格匹配 Rust `AiShareDeviceTargetRequest` 契约。
      await invoke("ai_share_disconnect_device", {
        request: {
          tool_id: tool.id,
          device_id: device.device_id,
          close_device_session: closeDeviceSession,
        },
      });
      await onRefresh();
      const okEn = closeDeviceSession
        ? `Disconnected ${device.device_name}`
        : `Revoked ${tool.name_en} access for ${device.device_name}`;
      onNotice?.(
        closeDeviceSession
          ? tr(`已断开设备 ${device.device_name}`, okEn)
          : tr(`已停用 ${device.device_name} 的 ${tool.name_zh} 权限`, okEn),
        okEn,
      );
      onClose();
    } catch (reason) {
      setError(localizeError(reason));
    } finally {
      setBusy(false);
    }
  };

  const numericLimit = parsedLimit();
  const ratio =
    device && numericLimit && numericLimit > 0
      ? Math.min(100, Math.round((device.total_tokens / numericLimit) * 100))
      : 0;

  return (
    <ModalShell
      className="ai-device-modal"
      title={
        isAdd
          ? `${tr(tool.name_zh, tool.name_en)} · ${tr("添加授权设备", "Add Device")}`
          : `${tr("设置设备", "Device Settings")} · ${device.device_name}`
      }
      icon={isAdd ? <Plus size={18} /> : <SlidersHorizontal size={18} />}
      closeDisabled={busy}
      close={onClose}
    >
      <div className="ai-tab-panel">
        {error && <p role="alert" className="connection-error">{error}</p>}

        {isAdd ? (
          <section className="ai-subcard">
            <div className="ai-form-grid">
              {availableNewDevices.length > 0 && (
                <label className="ai-field">
                  <span>{tr("选择设备或全局令牌", "Select device or global token")}</span>
                  <select
                    value={selectedDeviceId}
                    onChange={e => setSelectedDeviceId(e.target.value)}
                    disabled={busy || Boolean(manualId.trim())}
                  >
                    {availableNewDevices.map(item => (
                      <option key={item.device_id} value={item.device_id}>
                        {item.isToken ? tr("[令牌] ", "[Token] ") : ""}
                        {item.device_name} ({item.tokenMask ?? shortId(item.device_id)})
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <label className="ai-field">
                <span>{tr("或手动输入设备 ID", "Or enter device ID")}</span>
                <input
                  value={manualId}
                  onChange={e => setManualId(e.target.value)}
                  placeholder={tr("输入 12 位设备 ID", "Enter 12-digit device ID")}
                  disabled={busy}
                />
              </label>
              <label className="ai-field">
                <span>{tr("设备备注名（可选）", "Device alias (optional)")}</span>
                <input
                  value={manualName}
                  onChange={e => setManualName(e.target.value)}
                  placeholder={tr("例如：Win 开发机", "e.g. Dev Workstation")}
                  disabled={busy}
                />
              </label>
            </div>
          </section>
        ) : (
          <section className="ai-subcard">
            <div className="ai-device-policy-head">
              <div className="ai-device-identity">
                {isTokenDevice && (
                  <span
                    className="ai-badge-pill is-signal ai-icon-pill"
                    aria-label={tr("全局令牌", "Global Token")}
                    title={tr("全局令牌", "Global Token")}
                  >
                    <KeyRound size={12} aria-hidden="true" />
                  </span>
                )}
                <strong>{device.device_name}</strong>
                <code>
                  {isTokenDevice
                    ? knownDevices.find(k => k.device_id === device.device_id)?.tokenMask ?? shortId(device.device_id)
                    : device.device_id}
                </code>
              </div>
              <span
                className={`ai-status-pill ${
                  device.active_streams > 0 || device.connected ? "is-live" : ""
                }`}
              >
                {device.active_streams > 0
                  ? tr(`转发中 (${device.active_streams})`, `Streaming (${device.active_streams})`)
                  : isTokenDevice
                    ? tr("全局 Token", "Global Token")
                    : device.connected
                      ? tr("已链接", "Linked")
                      : tr("离线", "Offline")}
              </span>
            </div>
          </section>
        )}

        <section className="ai-subcard">
          <div className="ai-device-policy-head">
            <div>
              <strong>{tr("允许调用此 AI 工具", "Allow access to this AI tool")}</strong>
              <small className="ai-node-meta">
                {tr(
                  `工具：${tool.name_zh}（仅计数，不涉及计费）`,
                  `Tool: ${tool.name_en} (count-only, no billing)`,
                )}
              </small>
            </div>
            <button
              type="button"
              className="switch"
              aria-label={tr("允许访问白名单", "Whitelist device")}
              aria-pressed={whitelisted}
              disabled={busy}
              onClick={() => setWhitelisted(v => !v)}
            >
              <i />
            </button>
          </div>

          <div className="ai-quota-grid">
            <label className="ai-field">
              <span>{tr("允许 Token 上限（默认 1000 万）", "Token limit (default 10M)")}</span>
              <input
                inputMode="numeric"
                value={limitInput}
                disabled={busy}
                onChange={e => setLimitInput(e.target.value)}
                placeholder={tr("例如 10000000（留空不限）", "e.g. 10000000 (blank = unlimited)")}
              />
            </label>
            <label className="ai-field">
              <span>{tr("计数周期", "Counting period")}</span>
              <select
                value={resetPeriod}
                disabled={busy}
                onChange={e => setResetPeriod(e.target.value as QuotaResetPeriod)}
              >
                <option value="daily">{tr("每日重置", "Daily reset")}</option>
                <option value="cumulative">{tr("累计上限", "Cumulative")}</option>
              </select>
            </label>
          </div>

          <div className="ai-preset-bar">
            {LIMIT_PRESETS.map(preset => {
              const targetStr = preset.value === null ? "" : String(preset.value);
              const isSelected = limitInput.trim() === targetStr;
              return (
                <button
                  key={preset.en}
                  type="button"
                  className={`ai-preset-chip ai-small-chip ${isSelected ? "is-active" : ""}`}
                  disabled={busy}
                  onClick={() => setLimitInput(targetStr)}
                >
                  {tr(preset.zh, preset.en)}
                </button>
              );
            })}
          </div>

          {!isAdd && device && (
            <div className="ai-usage-row">
              <div className="ai-usage-labels">
                <span>
                  {tr("已使用：", "Used: ")}
                  <strong>{formatTokenCount(device.total_tokens)}</strong>
                  {` (${tr("输入", "in")} ${formatTokenCount(device.input_tokens)} / ${tr("输出", "out")} ${formatTokenCount(device.output_tokens)})`}
                </span>
                <div className="ai-inline-action-pair">
                  <span>
                    {numericLimit
                      ? `${tr("上限", "Limit")} ${formatTokenCount(numericLimit)}`
                      : tr("不限", "Unlimited")}
                  </span>
                  <button
                    type="button"
                    className="outline ai-small-btn"
                    disabled={busy || device.total_tokens === 0}
                    onClick={() => void resetUsage()}
                  >
                    <RotateCcw size={12} aria-hidden="true" />
                    {tr("清零计数", "Reset")}
                  </button>
                </div>
              </div>
              {numericLimit && numericLimit > 0 && (
                <div className="ai-progress-track">
                  <div
                    className={`ai-progress-fill ${ratio >= 95 ? "is-warn" : ""}`}
                    style={{ width: `${ratio}%` }}
                  />
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      <div className="modal-actions">
        {!isAdd && device ? (
          !confirmDisconnect ? (
            <button
              type="button"
              className="danger-button ai-compact-btn ai-modal-footer-left"
              disabled={busy}
              onClick={() => setConfirmDisconnect(true)}
            >
              <PowerOff size={13} aria-hidden="true" />
              {isTokenDevice ? tr("移除本工具授权", "Revoke tool") : tr("断开设备", "Disconnect")}
            </button>
          ) : (
            <div className="ai-inline-confirm ai-modal-footer-left">
              <button
                type="button"
                className="danger-button ai-small-btn"
                disabled={busy}
                onClick={() => void disconnectDevice(false)}
              >
                {tr("仅停用本工具", "Revoke tool")}
              </button>
              {!isTokenDevice && (
                <button
                  type="button"
                  className="danger-button ai-small-btn"
                  disabled={busy}
                  onClick={() => void disconnectDevice(true)}
                >
                  {tr("同时断开连接", "Drop session")}
                </button>
              )}
              <button
                type="button"
                className="outline ai-small-btn"
                disabled={busy}
                onClick={() => setConfirmDisconnect(false)}
              >
                {tr("取消", "Cancel")}
              </button>
            </div>
          )
        ) : (
          <span className="ai-modal-footer-note">
            <ShieldCheck size={14} aria-hidden="true" />
            {tr("凭证仅存本机加密保险箱", "Credentials stay in local encrypted vault")}
          </span>
        )}
        <button type="button" className="outline ai-compact-btn" disabled={busy} onClick={onClose}>
          {tr("取消", "Cancel")}
        </button>
        <button type="button" className="primary ai-compact-btn" disabled={busy} onClick={() => void savePolicy()}>
          {tr("保存设置", "Save")}
        </button>
      </div>
    </ModalShell>
  );
}
