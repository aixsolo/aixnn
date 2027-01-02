import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Wrench } from "lucide-react";
import type { DebugAction, DebugInventory, DebugResult, Grant, RemoteGrant, RemoteCtunCapability, RemoteCtunWorkspace } from "../types";
import { shortId } from "../types";
import { ModalShell, Empty } from "../components/ui";
import { tr, useI18n, localizeMessage, localizeError } from "../i18n";

type DebugModalProps = { deviceId: string; grants: Grant[]; close: () => void };

export function validDebugGrant(grant: Grant, deviceId: string, now = Date.now()): boolean {
  return grant.device === deviceId && !grant.revoked && grant.capabilities.includes("usb_debug_execute") &&
    (grant.starts_at === null || Date.parse(grant.starts_at) <= now) &&
    (grant.expires_at === null || Date.parse(grant.expires_at) > now) &&
    (grant.max_uses === null || grant.uses < grant.max_uses);
}

export function canIssueAdditionalTurnGrant(grant: RemoteGrant | undefined, workspace: RemoteCtunWorkspace, now = Date.now()): boolean {
  return Boolean(grant && workspace.session?.state === "issued" &&
    Date.parse(workspace.session.expires_at) > now && grant.id === workspace.source_grant_id &&
    grant.device_id === workspace.source_device_id && workspace.capability &&
    grant.capabilities.includes(workspace.capability) && !grant.revoked_at &&
    Date.parse(grant.starts_at) <= now && Date.parse(grant.expires_at) > now &&
    (grant.max_uses === null || grant.uses < grant.max_uses));
}

export type ToolId = "terminal" | "files" | "forward" | "proxy" | "desktop" | "clipboard" | "debug";
const toolCapabilities: Record<Exclude<ToolId, "debug">, readonly RemoteCtunCapability[]> = {
  terminal: ["ssh.terminal"],
  files: ["sftp.read", "sftp.write"],
  forward: ["port.forward"],
  proxy: ["network.proxy"],
  desktop: ["desktop.control", "screen.share"],
  clipboard: ["clipboard.read", "clipboard.write"],
};
export function deviceToolIds(deviceId: string, grants: RemoteGrant[], workspace: RemoteCtunWorkspace, debugAvailable: boolean, now = Date.now()): ToolId[] {
  const capabilities = new Set(grants.filter(grant => grant.device_id === deviceId && !grant.revoked_at &&
    Date.parse(grant.starts_at) <= now && Date.parse(grant.expires_at) > now &&
    (grant.max_uses === null || grant.uses < grant.max_uses)).flatMap(grant => grant.capabilities));
  // A consumed one-use grant may still authorize its already connected session.
  const sourceGrant = grants.find(grant => grant.id === workspace.source_grant_id && grant.device_id === deviceId);
  const sessionValid = !workspace.session || Date.parse(workspace.session.expires_at) > now;
  const sourceValid = !sourceGrant || !sourceGrant.revoked_at && Date.parse(sourceGrant.starts_at) <= now && Date.parse(sourceGrant.expires_at) > now;
  if (workspace.source_device_id === deviceId && workspace.capability && sessionValid && sourceValid &&
      (workspace.direct_ctun || workspace.session?.state === "issued")) capabilities.add(workspace.capability);
  const result = (Object.keys(toolCapabilities) as Exclude<ToolId, "debug">[])
    .filter(tool => toolCapabilities[tool].some(capability => capabilities.has(capability)));
  return debugAvailable ? [...result, "debug"] : result;
}
export type ToolEntryPlan =
  | { kind: "sign_in" | "manage" | "debug_setup" | "debug_open" | "connected" | "session_pending" | "pending_other" | "switch_session"; capability?: RemoteCtunCapability }
  | { kind: "prepare"; grantId: string; capability: RemoteCtunCapability };
/** Pure navigation decision: no grant issuance, connection, consent, or remote command. */
export function planToolEntry(tool: ToolId, signedIn: boolean, grants: RemoteGrant[], workspace: RemoteCtunWorkspace, debugAvailable: boolean, now = Date.now()): ToolEntryPlan {
  if (tool === "debug") return debugAvailable ? { kind: "debug_open" } : { kind: "debug_setup" };
  if (!signedIn) return { kind: "sign_in" };
  const preferred = toolCapabilities[tool];
  if (workspace.direct_ctun) {
    return workspace.capability && preferred.includes(workspace.capability)
      ? { kind: "connected", capability: workspace.capability }
      : { kind: "switch_session" };
  }
  if (workspace.session?.state === "issued" && Date.parse(workspace.session.expires_at) > now) {
    if (workspace.capability && preferred.includes(workspace.capability))
      return { kind: "session_pending", capability: workspace.capability };
    return { kind: "pending_other" };
  }
  for (const capability of preferred) {
    const grant = grants.find((candidate) =>
      !candidate.revoked_at && Date.parse(candidate.starts_at) <= now && Date.parse(candidate.expires_at) > now &&
      (candidate.max_uses === null || candidate.uses < candidate.max_uses) && candidate.capabilities.includes(capability));
    if (grant) return { kind: "prepare", grantId: grant.id, capability };
  }
  return { kind: "manage" };
}

function displayStatus(status: string): string {
  const labels: Record<string, readonly [string, string]> = {
    issued: ["已签发", "Issued"], consumed: ["已使用", "Consumed"], failed: ["失败", "Failed"],
    ready: ["就绪", "Ready"], confirmation_required: ["需要确认", "Confirmation required"],
    stale: ["已过期", "Stale"], unavailable: ["不可用", "Unavailable"],
    direct_pinned: ["固定身份直连", "Pinned direct"], turn_quic: ["TURN QUIC", "TURN QUIC"],
    opaque_quic_relay: ["不透明 QUIC 中继", "Opaque QUIC relay"],
    opaque_quic_relay_udp: ["不透明 QUIC 中继（UDP）", "Opaque QUIC relay (UDP)"],
    opaque_quic_relay_wss: ["不透明 QUIC 中继（WSS）", "Opaque QUIC relay (WSS)"],
    listening_loopback_once: ["等待一次 loopback 连接", "Listening for one loopback connection"],
    completed: ["已完成", "Completed"], cancelled: ["已取消", "Cancelled"], timed_out: ["已超时", "Timed out"],
    running: ["运行中", "Running"], backpressured: ["受到流量限制", "Backpressured"],
    granted: ["已授权", "Granted"], denied: ["未授权", "Denied"], unsupported: ["不支持", "Unsupported"],
  };
  const pair = labels[status];
  return pair ? tr(pair[0], pair[1]) : localizeMessage(status);
}

export { DeviceConnection as SessionTools } from "./DeviceConnection";

export function DebugModal({ deviceId, grants, close }: DebugModalProps) {
  useI18n();
  const usableGrants = grants.filter((grant) => validDebugGrant(grant, deviceId));
  const [grantId, setGrantId] = useState(usableGrants[0]?.id ?? "");
  const [confirmed, setConfirmed] = useState(false);
  const [inventory, setInventory] = useState<DebugInventory | null>(null);
  const [targetHandle, setTargetHandle] = useState("");
  const [action, setAction] = useState<DebugAction>("device_state");
  const [result, setResult] = useState<DebugResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const grant = usableGrants.find((item) => item.id === grantId);
  const request = () =>
    grant
      ? {
          access_grant_id: grant.id,
          account_id: grant.subject,
          device_id: deviceId,
          locally_confirmed: true,
        }
      : null;
  const inventoryTargets = async () => {
    const authorization = request();
    if (!authorization || !confirmed) return;
    setBusy(true);
    setError("");
    setResult(null);
    setInventory(null);
    setTargetHandle("");
    try {
      const next = await invoke<DebugInventory>("list_debug_adb_targets", {
        request: { ...authorization, timeout_ms: 3000 },
      });
      setInventory(next);
      if (next.targets.length) setTargetHandle(next.targets[0].handle);
    } catch (e) {
      setError(localizeError(e));
    } finally {
      setBusy(false);
    }
  };
  const execute = async () => {
    const authorization = request();
    if (!authorization || !confirmed || !targetHandle) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const next = await invoke<DebugResult>("execute_declared_debug_action", {
        request: {
          ...authorization,
          target_handle: targetHandle,
          action,
          parameters: "none",
          timeout_ms: 3000,
        },
      });
      setResult(next);
    } catch (e) {
      setError(localizeError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <ModalShell
      title={tr("受控调试", "Controlled debug")}
      icon={<Wrench />}
      close={close}
      wide
    >
      <p>
        {tr("只会执行三个固定的只读诊断。界面不接受命令、参数、ADB\n        序列号或其他设备标识；设备仅以本次清单签发的短期内部选择项表示。", "Only\n        three declared read-only diagnostics are available.")}
      </p>
      <label className="form-label">
        {tr("精确访问授权", "Exact access grant")}
        <select
          value={grantId}
          onChange={(e) => {
            setGrantId(e.target.value);
            setConfirmed(false);
            setInventory(null);
            setTargetHandle("");
            setResult(null);
          }}
        >
          {usableGrants.map((item) => (
            <option key={item.id} value={item.id}>
              {shortId(item.id)} · {tr("需要本机确认", "local confirmation required")}
            </option>
          ))}
        </select>
      </label>
      <label className="check-row">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
        />
        <span>
          {tr("我正在此设备上确认本次只读调试。每次重新列出目标或运行诊断都需要此本机确认。", "I locally confirm this read-only diagnostic on this device.")}
        </span>
      </label>
      <button
        className="outline full"
        disabled={!grant || !confirmed || busy}
        onClick={inventoryTargets}
      >
        {tr("列出已批准目标", "List approved targets")}
      </button>
      {inventory && (
        <p className="profile-audit">
          {localizeError(inventory.message)}（{displayStatus(inventory.status)}）
        </p>
      )}
      {inventory?.targets.length ? (
        <>
          <label className="form-label">
            {tr("已批准目标", "Approved target")}
            <select
              value={targetHandle}
              onChange={(e) => setTargetHandle(e.target.value)}
            >
              {inventory.targets.map((target) => (
                <option key={target.handle} value={target.handle}>
                  {target.label}
                </option>
              ))}
            </select>
          </label>
          <label className="form-label">
            {tr("固定只读操作", "Declared read-only action")}
            <select
              value={action}
              onChange={(e) => setAction(e.target.value as DebugAction)}
            >
              <option value="device_state">{tr("设备状态", "Device state")}</option>
              <option value="product_model">{tr("产品型号", "Product model")}</option>
              <option value="android_version">
                {tr("Android 版本", "Android version")}
              </option>
            </select>
          </label>
          <button
            className="primary full"
            disabled={!confirmed || !targetHandle || busy}
            onClick={execute}
          >
            <Wrench size={16} />
            {tr("运行已声明诊断", "Run declared diagnostic")}
          </button>
        </>
      ) : (
        inventory && (
          <Empty
            icon={<Wrench />}
            text={tr("没有可用的已批准目标；未发送调试操作。", "No approved target; no debug action was sent.")}
          />
        )
      )}
      {error && <p className="profile-audit">{error}</p>}
      {result && (
        <>
          <p className="profile-audit">
            {localizeError(result.message)}（{displayStatus(result.status)}）
          </p>
          {result.output && (
            <pre
              className="config-preview"
              aria-label={tr("已声明诊断输出", "Declared diagnostic output")}
            >
              {result.output}
            </pre>
          )}
        </>
      )}
    </ModalShell>
  );
}
