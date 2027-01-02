import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AlertTriangle, Copy, LoaderCircle, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { tr, localizeError, useI18n } from "../i18n";
import { formatUsbErrorSummary, parseUsbErrorNotice, type UsbErrorNotice } from "./usbErrors";
import { HelpTip } from "../components/ui";
import { CONNECTION_SETTINGS_CHANGED } from "./connectionMethods";
import { authorizeTool, ToolAuthorization, type ConnectAuthMode } from "./ToolAuthorization";
import {
  cancelApprovalWait,
  createAttemptId,
  describeConnectionStage,
  requiresToolAuthorization,
  waitingForApproval,
  isCredentialAuthFailure,
  isSameAccountDeniedError,
  subscribeConnectProgress,
  type ConnectionStage,
} from "./connectionProgress";
import type { SystemDeviceInventory } from "./SystemDevices";

export type MappedToolProps = {
  deviceId: string;
  disabled: boolean;
  local?: boolean;
  sameAccount?: boolean;
  renderSetup?: (content: ReactNode) => ReactNode;
  onReady?: () => void;
  setupRequested?: boolean;
};

export type RemoteUsbDevice = {
  busid: string;
  vendor_id?: number;
  product_id?: number;
  speed?: number;
  device_class?: number;
  interfaces?: number;
};

type Kind = "forward" | "usb";
type ForwardHandle = { id: string; local_port: number; state?: string };
type UsbHandle = { id: string; busid: string; port?: number; ctun_id?: string };

export type ForwardRow = {
  id: string;
  target: string;
  localPort: string;
  active: boolean;
  toggling: boolean;
  forwardId?: string;
  boundPort?: number;
};

type SavedForwardRule = { id: string; target: string; localPort: string };

export type UsbRow = {
  busid: string;
  vendor_id?: number;
  product_id?: number;
  active: boolean;
  toggling: boolean;
  importId?: string;
  ctunId?: string;
  port?: number;
};

type SavedUsbRule = { busid: string; vendor_id?: number; product_id?: number };

type ForwardSession = {
  kind: "forward";
  ctunId: string;
  options: string[];
  rows: ForwardRow[];
  stopping?: boolean;
};

type UsbSession = {
  kind: "usb";
  primaryCtunId: string;
  primaryUsed: boolean;
  options: RemoteUsbDevice[];
  rows: UsbRow[];
  stopping?: boolean;
};

type Session = ForwardSession | UsbSession;
type PendingMapped = {
  promise: Promise<Session | null>;
  attemptId: string;
  mode: ConnectAuthMode;
  cancelled: boolean;
};

// Module-level store keeps active mappings alive across panel closes and route switches.
const sessions = new Map<string, Session>();
const pending = new Map<string, PendingMapped>();
let rowSequence = 1;
const nextRowId = () => `map-${Date.now()}-${rowSequence++}`;

function storageArea(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

function forwardStorageKey(deviceId: string): string {
  return `aixnn-port-forwards:v1:${deviceId}`;
}

function usbStorageKey(deviceId: string): string {
  return `aixnn-usb-mappings:v1:${deviceId}`;
}

function loadSavedForwardRules(deviceId: string): SavedForwardRule[] {
  const storage = storageArea();
  if (!storage || !deviceId) return [];
  try {
    const raw = storage.getItem(forwardStorageKey(deviceId));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is SavedForwardRule =>
        Boolean(item) &&
        typeof item.id === "string" &&
        typeof item.target === "string" &&
        typeof item.localPort === "string",
    );
  } catch {
    return [];
  }
}

function saveForwardRules(deviceId: string, rows: ForwardRow[]) {
  const storage = storageArea();
  if (!storage || !deviceId) return;
  try {
    const rules: SavedForwardRule[] = rows.map(row => ({
      id: row.id,
      target: row.target,
      localPort: row.localPort,
    }));
    storage.setItem(forwardStorageKey(deviceId), JSON.stringify(rules));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

function loadSavedUsbRules(deviceId: string): SavedUsbRule[] {
  const storage = storageArea();
  if (!storage || !deviceId) return [];
  try {
    const raw = storage.getItem(usbStorageKey(deviceId));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is SavedUsbRule => Boolean(item) && typeof item.busid === "string",
    );
  } catch {
    return [];
  }
}

function saveUsbRules(deviceId: string, rows: UsbRow[]) {
  const storage = storageArea();
  if (!storage || !deviceId) return;
  try {
    const rules: SavedUsbRule[] = rows.map(row => ({
      busid: row.busid,
      vendor_id: row.vendor_id,
      product_id: row.product_id,
    }));
    storage.setItem(usbStorageKey(deviceId), JSON.stringify(rules));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

function formatUsbCode(device: { vendor_id?: number; product_id?: number }): string | null {
  if (typeof device.vendor_id !== "number" || typeof device.product_id !== "number") return null;
  return `${device.vendor_id.toString(16).padStart(4, "0")}:${device.product_id.toString(16).padStart(4, "0")}`;
}

function parseOptionalPort(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^\d{1,5}$/.test(trimmed)) {
    throw new Error(tr("本地端口必须是 1 到 65535 之间的数字", "Local port must be a number between 1 and 65535"));
  }
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new Error(tr("本地端口必须在 1 到 65535 之间", "Local port must be between 1 and 65535"));
  }
  return value;
}

async function stopForwardHandle(forwardId: string) {
  await invoke("cancel_remote_ctun_port_forward", {
    request: { forward_id: forwardId },
  });
}

async function stopUsbHandle(importId: string) {
  await invoke("stop_remote_usb_import", { importId });
}

async function forwardActive(forwardId: string): Promise<boolean> {
  return invoke<boolean>("remote_ctun_forward_status", { forwardId });
}

async function usbActive(importId: string): Promise<boolean> {
  return invoke<boolean>("remote_usb_import_active", { importId });
}

async function startForwardRow(session: ForwardSession, row: ForwardRow): Promise<ForwardRow> {
  if (!session.options.includes(row.target)) {
    throw new Error(tr("目标服务当前不可用，请先在对方设备开启", "Select an available service configured on the remote device"));
  }
  const localPort = parseOptionalPort(row.localPort);
  const handle = await invoke<ForwardHandle>("start_remote_ctun_port_forward", {
    request: {
      ctun_id: session.ctunId,
      destination_label: row.target,
      local_port: localPort,
    },
  });
  const stillPresent = session.rows.some(item => item.id === row.id);
  if (session.stopping || !stillPresent) {
    await stopForwardHandle(handle.id).catch(() => {});
    throw new Error("Connection was stopped");
  }
  return {
    ...row,
    active: true,
    toggling: false,
    forwardId: handle.id,
    boundPort: handle.local_port,
  };
}

async function startUsbRow(
  deviceId: string,
  session: UsbSession,
  row: UsbRow,
  mode?: ConnectAuthMode,
  credential = "",
  options?: {
    attemptId?: string;
    onStage?: (stage: ConnectionStage) => void;
    isCancelled?: () => boolean;
  },
): Promise<UsbRow> {
  if (!session.options.some(item => item.busid === row.busid)) {
    throw new Error(tr("对方当前未共享该 USB 设备", "This USB device is not currently shared by the target device"));
  }
  const activeCount = session.rows.filter(item => item.active).length;
  if (activeCount >= 4) {
    throw new Error(tr("最多同时映射 4 个 USB 设备", "At most 4 USB devices can be mapped at once"));
  }
  // Each USB/IP import binds one dedicated CTUN stream; reuse the initial idle CTUN first,
  // then mint an independent durable USB CTUN for each additional concurrent device.
  let targetCtunId = "";
  let allocatedExtra = false;
  if (!session.primaryUsed && session.primaryCtunId) {
    session.primaryUsed = true;
    targetCtunId = session.primaryCtunId;
  } else {
    if (!mode) throw new Error(tr("请先为此 USB 映射选择授权方式。", "Choose an authorization method for this USB mapping first."));
    const extra = await authorizeTool(deviceId, "usb", credential, mode === "security_code", {
      mode,
      attemptId: options?.attemptId,
      onStage: options?.onStage,
    });
    targetCtunId = extra.id;
    allocatedExtra = true;
    if (options?.isCancelled?.()) {
      await invoke("close_remote_ctun_session", { ctunId: targetCtunId }).catch(() => {});
      throw new Error("Connection cancelled");
    }
  }
  try {
    if (session.stopping || options?.isCancelled?.()) {
      throw new Error("Connection was stopped");
    }
    const handle = await invoke<UsbHandle>("start_remote_usb_import", {
      request: { ctun_id: targetCtunId, busid: row.busid },
    });
    if (session.stopping || options?.isCancelled?.()) {
      await stopUsbHandle(handle.id).catch(() => {});
      throw new Error("Connection was stopped");
    }
    return {
      ...row,
      active: true,
      toggling: false,
      importId: handle.id,
      ctunId: targetCtunId,
      port: handle.port,
    };
  } catch (error) {
    if (allocatedExtra || targetCtunId === session.primaryCtunId) {
      if (targetCtunId === session.primaryCtunId) {
        session.primaryCtunId = "";
      }
      await invoke("close_remote_ctun_session", { ctunId: targetCtunId }).catch(() => {});
    }
    throw error;
  }
}

async function release(key: string) {
  const session = sessions.get(key);
  if (!session) return;
  session.stopping = true;
  if (session.kind === "forward") {
    for (const row of session.rows) {
      if (row.active && row.forwardId) {
        if (await forwardActive(row.forwardId).catch(() => false)) {
          await stopForwardHandle(row.forwardId).catch(() => {});
        }
      }
    }
    await invoke("close_remote_ctun_session", { ctunId: session.ctunId }).catch(() => {});
  } else {
    const ctuns = new Set<string>();
    if (session.primaryCtunId) ctuns.add(session.primaryCtunId);
    for (const row of session.rows) {
      if (row.active && row.importId) {
        if (await usbActive(row.importId).catch(() => false)) {
          await stopUsbHandle(row.importId).catch(() => {});
        }
      }
      if (row.ctunId) ctuns.add(row.ctunId);
    }
    for (const ctunId of ctuns) {
      await invoke("close_remote_ctun_session", { ctunId }).catch(() => {});
    }
  }
  sessions.delete(key);
}

/**
 * Clickable status badge acting as an accessible switch (`role="switch"`).
 * Used consistently across remote and local port forwarding and USB mapping rows.
 */
export function MappingStatusBadge({
  active,
  busy = false,
  disabled = false,
  activeLabel,
  offLabel,
  busyLabel,
  ariaLabel,
  onClick,
}: {
  active: boolean;
  busy?: boolean;
  disabled?: boolean;
  activeLabel: string;
  offLabel: string;
  busyLabel?: string;
  ariaLabel: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={active}
      aria-label={ariaLabel}
      disabled={disabled || busy}
      className={`mapping-status-badge ${active ? "is-active" : "is-off"}`}
      onClick={onClick}
    >
      <span className="mapping-badge-dot" aria-hidden="true" />
      <span>{busy ? (busyLabel ?? tr("切换中…", "Updating…")) : active ? activeLabel : offLabel}</span>
    </button>
  );
}

type ResidentSettingsState = { enabled: boolean; canEnable: boolean; disablePending: boolean };

/**
 * Shared background-residency switch for host-side Port Forwarding and USB Mapping,
 * matching GeneralSettings' background SSH policy semantics and failure recovery.
 */
export function ResidentPolicyToggle({
  getCommand,
  setCommand,
  label,
  help,
}: {
  getCommand: "get_forward_resident_settings" | "get_usb_resident_settings";
  setCommand: "set_forward_resident_enabled" | "set_usb_resident_enabled";
  label: string;
  help: string;
}) {
  useI18n();
  const [settings, setSettings] = useState<ResidentSettingsState | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<"unknown" | "disable" | null>(null);
  const request = useRef(0);
  const pendingWrite = useRef<Promise<ResidentSettingsState> | null>(null);

  const run = async (enabled?: boolean) => {
    if (enabled !== undefined && pendingWrite.current) return;
    const id = ++request.current;
    setBusy(true);
    setFailed(null);
    try {
      let result: ResidentSettingsState;
      if (enabled === undefined) {
        setSettings(null);
        if (pendingWrite.current) await pendingWrite.current.catch(() => {});
        if (id !== request.current) return;
        result = await invoke<ResidentSettingsState>(getCommand);
      } else {
        pendingWrite.current = invoke<ResidentSettingsState>(setCommand, { enabled });
        try {
          result = await pendingWrite.current;
        } finally {
          pendingWrite.current = null;
        }
      }
      if (id === request.current) setSettings(result);
    } catch {
      if (id === request.current) {
        setFailed(enabled === false ? "disable" : "unknown");
        setSettings(null);
      }
    } finally {
      if (id === request.current) setBusy(false);
    }
  };

  useEffect(() => {
    const refresh = () => {
      void run();
    };
    refresh();
    window.addEventListener(CONNECTION_SETTINGS_CHANGED, refresh);
    return () => {
      ++request.current;
      window.removeEventListener(CONNECTION_SETTINGS_CHANGED, refresh);
    };
  }, [getCommand, setCommand]);

  const retryDisable = failed === "disable" || settings?.disablePending;
  const active = Boolean(settings && !retryDisable && settings.enabled);
  const prereqHelp = settings && !retryDisable && !settings.canEnable && !settings.enabled
    ? tr(
        "请以设备所有者身份登录，并在“连接与隐私”中开启“接收连接”和“安全密钥”。",
        "Sign in as the device owner and enable Receive connections and Security key.",
      )
    : "";
  const tooltipText = prereqHelp ? `${help} ${prereqHelp}` : help;

  return (
    <div className="resident-card">
      <div className="resident-card-row">
        {/* 后台端口转发与 USB 共享开关的说明及前提条件统一收纳至 Tooltip，避免卡片内文案过多折行。 */}
        <div className="resident-card-copy">
          <div className="setting-label-with-tip">
            <strong>{label}</strong>
            <HelpTip text={tooltipText} />
          </div>
        </div>
        {settings && !retryDisable ? (
          <MappingStatusBadge
            active={active}
            busy={busy}
            disabled={!settings.enabled && !settings.canEnable}
            activeLabel={tr("长期开启", "Always on")}
            offLabel={tr("已关闭", "Off")}
            ariaLabel={label}
            onClick={() => void run(!settings.enabled)}
          />
        ) : (
          <small>
            {retryDisable
              ? tr("关闭未确认", "Disable not confirmed")
              : failed
                ? tr("状态未知", "Unknown")
                : tr("读取中…", "Reading…")}
          </small>
        )}
      </div>
      {settings && !retryDisable && !settings.canEnable && !settings.enabled && !busy && (
        <button type="button" className="text-button" onClick={() => void run()}>
          {tr("重新检查", "Check again")}
        </button>
      )}
      {retryDisable && (
        <p role="alert" className="connection-error">
          {tr(
            "未能确认关闭设置已保存，重启后后台接收可能仍然开启。请重试保存。",
            "Disable could not be confirmed on disk. Retry saving before restarting.",
          )}{" "}
          <button type="button" className="text-button" disabled={busy} onClick={() => void run(false)}>
            {tr("重试保存关闭设置", "Retry saving disable")}
          </button>
        </p>
      )}
      {failed === "unknown" && (
        <p role="alert" className="connection-error">
          {tr("无法确认后台长期接收设置。", "Could not confirm background resident setting.")}{" "}
          <button type="button" className="text-button" onClick={() => void run()}>
            {tr("重新检查", "Check again")}
          </button>
        </p>
      )}
    </div>
  );
}

export function RemoteMappedTool(props: MappedToolProps & { kind: Kind }) {
  return <MappedSession key={`${props.kind}:${props.deviceId}:${props.disabled}`} {...props} />;
}

function MappedSession({
  deviceId,
  disabled,
  kind,
  sameAccount,
  renderSetup,
  onReady,
  setupRequested = true,
}: MappedToolProps & { kind: Kind }) {
  useI18n();
  const key = `${kind}:${deviceId}`;
  const [session, setSession] = useState<Session | null>(null);
  const [credential, setCredential] = useState("");
  const [usbAuthorizationRow, setUsbAuthorizationRow] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [isOwned, setIsOwned] = useState(sameAccount);
  const [authReady, setAuthReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [needsAuthorization, setNeedsAuthorization] = useState(false);
  const [autoTried, setAutoTried] = useState(false);
  const [manualStopped, setManualStopped] = useState(false);
  const [error, setError] = useState("");
  const [usbErrorNotice, setUsbErrorNotice] = useState<UsbErrorNotice | null>(null);
  const [notice, setNotice] = useState("");
  const [readiness, setReadiness] = useState<{ ready: boolean; detail: string } | null>(null);
  const [inventory, setInventory] = useState<SystemDeviceInventory | null>(null);
  const [progressState, setProgressState] = useState<{
    stage: ConnectionStage;
    authKind?: string | null;
    transport?: string | null;
  }>({ stage: "authenticating" });
  const [usbRowProgress, setUsbRowProgress] = useState<{
    busid: string;
    stage: ConnectionStage;
    authKind?: string | null;
    transport?: string | null;
  } | null>(null);
  const live = useRef(true);
  const working = useRef(false);
  const attemptGen = useRef(0);
  const activeAttemptId = useRef<string | undefined>(undefined);
  const usbRowAttempts = useRef<Record<string, { attemptId: string; cancelled: boolean }>>({});
  const autoAttempted = useRef(false);
  const manualDisconnect = useRef(false);

  const adopt = (value: Session) => {
    if (!live.current || value.stopping) return;
    if (value.kind === "forward") {
      setSession({ ...value, rows: value.rows.map(row => ({ ...row })) });
    } else {
      setSession({ ...value, rows: value.rows.map(row => ({ ...row })) });
    }
  };

  const run = async (task: () => Promise<void>) => {
    if (working.current || !live.current) return;
    const gen = attemptGen.current;
    working.current = true;
    setBusy(true);
    setError("");
    setUsbErrorNotice(null);
    try {
      await task();
    } catch (e) {
      if (live.current && gen === attemptGen.current) {
        const parsed = kind === "usb" ? parseUsbErrorNotice(e) : null;
        if (parsed) {
          setUsbErrorNotice(parsed);
          setError("");
        } else {
          setUsbErrorNotice(null);
          setError(localizeError(e));
        }
      }
    } finally {
      if (gen === attemptGen.current) {
        working.current = false;
        if (live.current) {
          setBusy(false);
          setConnecting(false);
        }
      }
    }
  };

  /** 显式取消正在等待审批/建链的端口转发或 USB 映射连接，释放模块级 pending 锁并通知原生侧中止等待。 */
  const cancelConnect = () => {
    const entry = pending.get(key);
    const attemptId = entry?.attemptId ?? activeAttemptId.current;
    if (entry) {
      entry.cancelled = true;
      pending.delete(key);
    }
    activeAttemptId.current = undefined;
    attemptGen.current += 1;
    working.current = false;
    manualDisconnect.current = true;
    setManualStopped(true);
    setBusy(false);
    setConnecting(false);
    setError("");
    setUsbErrorNotice(null);
    cancelApprovalWait(attemptId);
  };

  /** 取消第 2~4 个 USB 设备独立通道的审批/建链等待。 */
  const cancelUsbRowAuth = (busid: string) => {
    const tracked = usbRowAttempts.current[busid];
    if (tracked) {
      tracked.cancelled = true;
      cancelApprovalWait(tracked.attemptId);
      delete usbRowAttempts.current[busid];
    }
    setUsbRowProgress(current => (current?.busid === busid ? null : current));
    const latest = sessions.get(key);
    if (latest && latest.kind === "usb") {
      latest.rows = latest.rows.map(item =>
        item.busid === busid ? { ...item, toggling: false } : item,
      );
      adopt(latest);
    }
  };

  const refresh = async () => {
    if (kind !== "usb") return;
    const [status, devices] = await Promise.allSettled([
      invoke<{ ready: boolean; detail: string }>("remote_usb_import_readiness"),
      invoke<SystemDeviceInventory>("system_devices_inventory"),
    ]);
    if (!live.current) return;
    if (status.status === "fulfilled") setReadiness(status.value);
    else throw status.reason;
    if (devices.status === "fulfilled") setInventory(devices.value);
  };

  const connect = (mode: ConnectAuthMode, code = "") =>
    void run(async () => {
      if (disabled || (kind === "usb" && !readiness?.ready)) return;
      const gen = attemptGen.current;
      autoAttempted.current = true;
      setAutoTried(true);
      setConnecting(true);
      setCredential("");
      let entry = pending.get(key);
      const attemptId = entry?.attemptId ?? createAttemptId();
      activeAttemptId.current = attemptId;
      const effectiveMode = entry?.mode ?? mode;
      setProgressState({ stage: "authenticating", authKind: effectiveMode, transport: null });
      const unsubscribe = subscribeConnectProgress(event => {
        if (!live.current || gen !== attemptGen.current || event.device_id !== deviceId) return;
        if (event.attempt_id && event.attempt_id !== attemptId) return;
        setProgressState({
          stage: event.stage,
          authKind: event.auth_kind ?? effectiveMode,
          transport: event.transport ?? null,
        });
      });
      try {
        if (!entry) {
          const nextEntry: PendingMapped = {
            attemptId,
            mode,
            cancelled: false,
            promise: Promise.resolve(null),
          };
          nextEntry.promise = (async (): Promise<Session | null> => {
            const connection = await authorizeTool(deviceId, kind, code, mode === "security_code", {
              mode,
              attemptId,
              onStage: stage => {
                if (live.current && gen === attemptGen.current && !nextEntry.cancelled) {
                  setProgressState({ stage, authKind: mode, transport: null });
                }
              },
            });
            if (nextEntry.cancelled) {
              await invoke("close_remote_ctun_session", { ctunId: connection.id }).catch(() => {});
              return null;
            }
            try {
              if (live.current && gen === attemptGen.current && !nextEntry.cancelled) {
                setProgressState({ stage: "starting_service", authKind: mode, transport: connection.state });
              }
              if (kind === "forward") {
                const options = await invoke<string[]>("list_remote_forward_destinations", {
                  ctunId: connection.id,
                });
                if (nextEntry.cancelled) {
                  await invoke("close_remote_ctun_session", { ctunId: connection.id }).catch(() => {});
                  return null;
                }
                const savedRules = loadSavedForwardRules(deviceId);
                const rows: ForwardRow[] = savedRules.length
                  ? savedRules.map(rule => ({
                      id: rule.id,
                      target: rule.target,
                      localPort: rule.localPort,
                      active: false,
                      toggling: false,
                    }))
                  : options.map(target => ({
                      id: nextRowId(),
                      target,
                      localPort: "",
                      active: false,
                      toggling: false,
                    }));
                const value: ForwardSession = {
                  kind: "forward",
                  ctunId: connection.id,
                  options,
                  rows,
                };
                sessions.set(key, value);
                // Single newly discovered target connects automatically for 1-click UX;
                // multi-target configurations let the user toggle each row individually.
                if (options.length === 1 && savedRules.length === 0 && rows.length === 1) {
                  const started = await startForwardRow(value, rows[0]);
                  value.rows[0] = started;
                }
                saveForwardRules(deviceId, value.rows);
                return value;
              } else {
                const devices = await invoke<RemoteUsbDevice[]>("list_remote_usb_devices", {
                  ctunId: connection.id,
                });
                if (nextEntry.cancelled) {
                  await invoke("close_remote_ctun_session", { ctunId: connection.id }).catch(() => {});
                  return null;
                }
                const savedRules = loadSavedUsbRules(deviceId);
                const mergedRows: UsbRow[] = devices.map(dev => ({
                  busid: dev.busid,
                  vendor_id: dev.vendor_id,
                  product_id: dev.product_id,
                  active: false,
                  toggling: false,
                }));
                for (const rule of savedRules) {
                  if (!mergedRows.some(row => row.busid === rule.busid)) {
                    mergedRows.push({
                      busid: rule.busid,
                      vendor_id: rule.vendor_id,
                      product_id: rule.product_id,
                      active: false,
                      toggling: false,
                    });
                  }
                }
                const value: UsbSession = {
                  kind: "usb",
                  primaryCtunId: connection.id,
                  primaryUsed: false,
                  options: devices,
                  rows: mergedRows,
                };
                sessions.set(key, value);
                if (devices.length === 1 && mergedRows.length === 1) {
                  const started = await startUsbRow(deviceId, value, mergedRows[0]);
                  value.rows[0] = started;
                }
                saveUsbRules(deviceId, value.rows);
                return value;
              }
            } catch (e) {
              await invoke("close_remote_ctun_session", { ctunId: connection.id }).catch(() => {});
              sessions.delete(key);
              throw e;
            }
          })().finally(() => {
            if (pending.get(key) === nextEntry) pending.delete(key);
          });
          pending.set(key, nextEntry);
          entry = nextEntry;
        }
        const resolved = await entry.promise;
        if (resolved && !entry.cancelled && gen === attemptGen.current) {
          adopt(resolved);
          if (live.current && kind === "usb" && mode === "auto" && !saved) {
            void invoke<boolean>("device_security_code_saved", { deviceId })
              .then(remembered => { if (live.current) setSaved(remembered); }).catch(() => {});
          }
        }
      } catch (e) {
        if (entry?.cancelled || gen !== attemptGen.current) return;
        if (live.current && (mode === "reconnect" || mode === "security_code")) {
          setNeedsAuthorization(requiresToolAuthorization(e));
          if (mode === "reconnect") setSaved(false);
          if ((e instanceof Error ? e.message : e) === "reconnect_authorization_required") return;
        }
        if (live.current && isSameAccountDeniedError(e)) {
          setIsOwned(false);
        }
        // 仅在安全码/同账号直连确实遭遇凭据鉴权失败时清理本地保存态，避免无效重连死循环。
        if (live.current && (mode === "security_code" || mode === "same_account") && isCredentialAuthFailure(e)) {
          setSaved(false);
        }
        throw e;
      } finally {
        unsubscribe();
        if (activeAttemptId.current === attemptId) activeAttemptId.current = undefined;
        if (live.current && gen === attemptGen.current) {
          setConnecting(false);
        }
      }
    });

  useEffect(() => {
    live.current = true;
    autoAttempted.current = false;
    manualDisconnect.current = false;
    setAuthReady(false);
    setConnecting(false);
    setAutoTried(false);
    setManualStopped(false);
    if (!disabled) {
      void run(async () => {
        await refresh();
        const [rememberedRes, ownedRes] = await Promise.allSettled([
          invoke<boolean>("device_security_code_saved", { deviceId }),
          sameAccount !== undefined
            ? Promise.resolve(sameAccount)
            : invoke<boolean | null>("device_is_owned", { deviceId }).catch(() => null),
        ]);
        if (live.current) {
          if (rememberedRes.status === "fulfilled") setSaved(rememberedRes.value);
          if (ownedRes.status === "fulfilled") setIsOwned(ownedRes.value ?? undefined);
          setAuthReady(true);
        }
        const entry = pending.get(key);
        let existing: Session | undefined;
        if (entry) {
          autoAttempted.current = true;
          setAutoTried(true);
          // 切回面板时若存在在途建链任务，保持连接进度态、重新订阅实时阶段并支持显式取消。
          const gen = attemptGen.current;
          activeAttemptId.current = entry.attemptId;
          setConnecting(true);
          setProgressState({ stage: "authenticating", authKind: entry.mode, transport: null });
          const unsubscribe = subscribeConnectProgress(event => {
            if (!live.current || gen !== attemptGen.current || event.device_id !== deviceId) return;
            if (event.attempt_id && event.attempt_id !== entry.attemptId) return;
            setProgressState({
              stage: event.stage,
              authKind: event.auth_kind ?? entry.mode,
              transport: event.transport ?? null,
            });
          });
          try {
            const resolved = await entry.promise;
            if (resolved && !entry.cancelled && gen === attemptGen.current) {
              existing = resolved;
            }
          } catch (reason) {
            if (!live.current || entry.cancelled || gen !== attemptGen.current) return;
            setAuthReady(true);
            setNeedsAuthorization(requiresToolAuthorization(reason) || entry.mode === "invitation" || entry.mode === "auto");
            if ((reason instanceof Error ? reason.message : reason) !== "reconnect_authorization_required") throw reason;
          } finally {
            unsubscribe();
            if (activeAttemptId.current === entry.attemptId) activeAttemptId.current = undefined;
            if (live.current && gen === attemptGen.current) setConnecting(false);
          }
        } else {
          existing = sessions.get(key);
        }
        if (existing) {
          if (existing.kind === "forward") {
            // Reconcile each row independently so one stopped forward never tears down siblings.
            await Promise.all(
              existing.rows.map(async (row, index) => {
                if (row.active && row.forwardId) {
                  const isAlive = await forwardActive(row.forwardId).catch(() => false);
                  if (!isAlive) {
                    existing.rows[index] = {
                      ...row,
                      active: false,
                      toggling: false,
                      forwardId: undefined,
                      boundPort: undefined,
                    };
                  }
                }
              }),
            );
          } else {
            await Promise.all(
              existing.rows.map(async (row, index) => {
                if (row.active && row.importId) {
                  const isAlive = await usbActive(row.importId).catch(() => false);
                  if (!isAlive) {
                    const staleCtun = row.ctunId;
                    existing.rows[index] = {
                      ...row,
                      active: false,
                      toggling: false,
                      importId: undefined,
                      ctunId: undefined,
                      port: undefined,
                    };
                    if (staleCtun) {
                      await invoke("close_remote_ctun_session", { ctunId: staleCtun }).catch(() => {});
                    }
                  }
                }
              }),
            );
          }
          adopt(existing);
        }
      });
    }
    const check = () => {
      if (!disabled) void run(refresh);
    };
    window.addEventListener("focus", check);
    return () => {
      live.current = false;
      window.removeEventListener("focus", check);
    };
  }, []);

  useEffect(() => {
    if (sameAccount !== undefined) setIsOwned(sameAccount);
  }, [sameAccount]);

  // Try existing credentials or a scoped approval before showing any form.
  useEffect(() => {
    if (!authReady || disabled || !setupRequested || session || working.current || pending.get(key)) return;
    if (manualDisconnect.current || autoAttempted.current) return;
    if (kind === "usb" && !readiness?.ready) return;
    connect(isOwned === false && saved ? "security_code" : "reconnect");
  }, [authReady, disabled, setupRequested, session, isOwned, saved, kind, readiness?.ready]);

  const hasActiveRows = Boolean(
    session && session.rows.some(row => row.active && !row.toggling),
  );

  // Poll every active row independently so remote-side revocation updates only that row's badge.
  useEffect(() => {
    if (!hasActiveRows) return;
    let stopped = false;
    let polling = false;
    const timer = window.setInterval(async () => {
      if (polling || stopped) return;
      const current = sessions.get(key);
      if (!current || current.stopping) return;
      polling = true;
      try {
        let changed = false;
        if (current.kind === "forward") {
          for (let i = 0; i < current.rows.length; i += 1) {
            const row = current.rows[i];
            if (row.active && !row.toggling && row.forwardId) {
              const alive = await forwardActive(row.forwardId).catch(() => false);
              if (!alive && !stopped) {
                current.rows[i] = {
                  ...row,
                  active: false,
                  forwardId: undefined,
                  boundPort: undefined,
                };
                changed = true;
              }
            }
          }
        } else {
          for (let i = 0; i < current.rows.length; i += 1) {
            const row = current.rows[i];
            if (row.active && !row.toggling && row.importId) {
              const alive = await usbActive(row.importId).catch(() => false);
              if (!alive && !stopped) {
                const staleCtun = row.ctunId;
                current.rows[i] = {
                  ...row,
                  active: false,
                  importId: undefined,
                  ctunId: undefined,
                  port: undefined,
                };
                changed = true;
                if (staleCtun) {
                  await invoke("close_remote_ctun_session", { ctunId: staleCtun }).catch(() => {});
                }
              }
            }
          }
        }
        if (changed && !stopped) adopt(current);
      } catch (e) {
        if (!stopped && live.current) setError(localizeError(e));
      } finally {
        polling = false;
      }
    }, 1000);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [hasActiveRows, key]);

  useEffect(() => {
    if (session && setupRequested) onReady?.();
  }, [Boolean(session), setupRequested]);

  const updateForwardRowField = (rowId: string, patch: Partial<Pick<ForwardRow, "target" | "localPort">>) => {
    const current = sessions.get(key);
    if (!current || current.kind !== "forward") return;
    current.rows = current.rows.map(row => (row.id === rowId ? { ...row, ...patch } : row));
    saveForwardRules(deviceId, current.rows);
    adopt(current);
  };

  const addForwardRow = () => {
    const current = sessions.get(key);
    if (!current || current.kind !== "forward") return;
    const usedTargets = new Set(current.rows.map(row => row.target));
    const defaultTarget = current.options.find(opt => !usedTargets.has(opt)) ?? current.options[0] ?? "";
    current.rows = [
      ...current.rows,
      {
        id: nextRowId(),
        target: defaultTarget,
        localPort: "",
        active: false,
        toggling: false,
      },
    ];
    saveForwardRules(deviceId, current.rows);
    adopt(current);
  };

  const removeForwardRow = (rowId: string) => {
    const current = sessions.get(key);
    if (!current || current.kind !== "forward") return;
    const targetRow = current.rows.find(row => row.id === rowId);
    if (!targetRow) return;
    void (async () => {
      setError("");
      if (targetRow.active && targetRow.forwardId) {
        await stopForwardHandle(targetRow.forwardId).catch(e => {
          if (live.current) setError(localizeError(e));
        });
      }
      const latest = sessions.get(key);
      if (!latest || latest.kind !== "forward") return;
      latest.rows = latest.rows.filter(row => row.id !== rowId);
      saveForwardRules(deviceId, latest.rows);
      adopt(latest);
    })();
  };

  const toggleForwardRow = (rowId: string) => {
    const current = sessions.get(key);
    if (!current || current.kind !== "forward" || current.stopping) return;
    const idx = current.rows.findIndex(row => row.id === rowId);
    if (idx < 0 || current.rows[idx].toggling) return;
    const row = current.rows[idx];
    setError("");
    setNotice("");
    current.rows[idx] = { ...row, toggling: true };
    adopt(current);

    void (async () => {
      try {
        if (row.active && row.forwardId) {
          await stopForwardHandle(row.forwardId);
          const latest = sessions.get(key);
          if (latest && latest.kind === "forward") {
            latest.rows = latest.rows.map(item =>
              item.id === rowId
                ? { ...item, active: false, toggling: false, forwardId: undefined, boundPort: undefined }
                : item,
            );
            adopt(latest);
          }
        } else {
          const started = await startForwardRow(current, row);
          const latest = sessions.get(key);
          if (latest && latest.kind === "forward" && !latest.stopping) {
            latest.rows = latest.rows.map(item => (item.id === rowId ? started : item));
            adopt(latest);
          }
        }
      } catch (e) {
        const latest = sessions.get(key);
        if (latest && latest.kind === "forward") {
          latest.rows = latest.rows.map(item =>
            item.id === rowId ? { ...item, toggling: false } : item,
          );
          adopt(latest);
        }
        if (live.current && !current.stopping) setError(localizeError(e));
      }
    })();
  };

  const toggleUsbRow = (busid: string, mode?: ConnectAuthMode, code?: string) => {
    const current = sessions.get(key);
    if (!current || current.kind !== "usb" || current.stopping) return;
    const idx = current.rows.findIndex(row => row.busid === busid);
    if (idx < 0 || current.rows[idx].toggling) return;
    const row = current.rows[idx];
    setError("");
    setUsbErrorNotice(null);
    setNotice("");
    setCredential("");
    if (!row.active && (current.primaryUsed || !current.primaryCtunId) && !mode) {
      setUsbAuthorizationRow(busid);
      return;
    }
    current.rows[idx] = { ...row, toggling: true };
    adopt(current);

    void (async () => {
      try {
        if (row.active && row.importId) {
          await stopUsbHandle(row.importId);
          const staleCtun = row.ctunId;
          if (staleCtun) {
            if (staleCtun === current.primaryCtunId) {
              current.primaryCtunId = "";
            }
            await invoke("close_remote_ctun_session", { ctunId: staleCtun }).catch(() => {});
          }
          const latest = sessions.get(key);
          if (latest && latest.kind === "usb") {
            latest.rows = latest.rows.map(item =>
              item.busid === busid
                ? { ...item, active: false, toggling: false, importId: undefined, ctunId: undefined, port: undefined }
                : item,
            );
            adopt(latest);
          }
        } else {
          const needsExtraAuth = current.primaryUsed || !current.primaryCtunId;
          const rowAttempt = needsExtraAuth ? { attemptId: createAttemptId(), cancelled: false } : null;
          let unsubscribeRow = () => {};
          if (rowAttempt) {
            usbRowAttempts.current[busid] = rowAttempt;
            setUsbRowProgress({ busid, stage: "authenticating", authKind: mode ?? null, transport: null });
            unsubscribeRow = subscribeConnectProgress(event => {
              if (!live.current || rowAttempt.cancelled || event.device_id !== deviceId) return;
              if (event.attempt_id && event.attempt_id !== rowAttempt.attemptId) return;
              setUsbRowProgress({
                busid,
                stage: event.stage,
                authKind: event.auth_kind ?? mode ?? null,
                transport: event.transport ?? null,
              });
            });
          }
          try {
            const started = await startUsbRow(deviceId, current, row, mode, code, rowAttempt ? {
              attemptId: rowAttempt.attemptId,
              isCancelled: () => rowAttempt.cancelled,
              onStage: stage => {
                if (live.current && !rowAttempt.cancelled) {
                  setUsbRowProgress({ busid, stage, authKind: mode ?? null, transport: null });
                }
              },
            } : undefined);
            if (rowAttempt?.cancelled) return;
            if (live.current) {
              setUsbAuthorizationRow(value => value === busid ? null : value);
              if (mode === "auto" && !saved) {
                void invoke<boolean>("device_security_code_saved", { deviceId })
                  .then(remembered => { if (live.current) setSaved(remembered); }).catch(() => {});
              }
            }
            const latest = sessions.get(key);
            if (latest && latest.kind === "usb" && !latest.stopping) {
              latest.rows = latest.rows.map(item => (item.busid === busid ? started : item));
              adopt(latest);
            }
          } finally {
            unsubscribeRow();
            if (rowAttempt && usbRowAttempts.current[busid] === rowAttempt) {
              delete usbRowAttempts.current[busid];
            }
            setUsbRowProgress(cur => (cur?.busid === busid ? null : cur));
          }
        }
      } catch (e) {
        const latest = sessions.get(key);
        if (latest && latest.kind === "usb") {
          latest.rows = latest.rows.map(item =>
            item.busid === busid ? { ...item, toggling: false } : item,
          );
          adopt(latest);
        }
        if (live.current && !current.stopping) {
          if (mode === "same_account" && isSameAccountDeniedError(e)) setIsOwned(false);
          if ((mode === "same_account" || mode === "security_code") && isCredentialAuthFailure(e)) setSaved(false);
          const parsed = parseUsbErrorNotice(e);
          if (parsed) {
            setUsbErrorNotice({ ...parsed, busid: parsed.busid ?? busid });
            setError("");
          } else {
            setUsbErrorNotice(null);
            setError(localizeError(e));
          }
        }
      }
    })();
  };

  const copyAddress = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address);
      if (live.current) setNotice(tr(`已复制 ${address}`, `Copied ${address}`));
    } catch (e) {
      if (live.current) setError(localizeError(e));
    }
  };

  const stopAll = () => {
    setUsbAuthorizationRow(null);
    setCredential("");
    manualDisconnect.current = true;
    setManualStopped(true);
    void release(key)
      .then(() => {
        if (live.current) {
          setSession(null);
          setUsbErrorNotice(null);
          setNotice("");
        }
      })
      .catch(e => {
        if (live.current) setError(localizeError(e));
      });
  };

  const stageView = describeConnectionStage(progressState.stage, {
    deviceLabel: deviceId,
    toolZh: kind === "forward" ? "端口转发" : "远程 USB",
    toolEn: kind === "forward" ? "port forwarding" : "remote USB",
    authKind: progressState.authKind,
    transport: progressState.transport,
  });

  const checking = !authReady;
  const waitingForUsbReadiness = kind === "usb" && !readiness?.ready;
  const willAutoConnect =
    authReady &&
    setupRequested &&
    !manualStopped &&
    !autoTried &&
    !waitingForUsbReadiness;
  const showConnectingProgress = connecting || willAutoConnect;

  const content = (
    <section className="remote-proxy" aria-busy={busy}>
      <p className="hint">
        {tr(
          "授权有效期间，每个映射可独立开启或关闭。",
          "While authorized, you can turn each mapping on or off independently.",
        )}
      </p>
      {disabled ? (
        <p>{tr("请从另一台设备连接本机。", "Connect from another device.")}</p>
      ) : (
        <>
          {kind === "usb" && !readiness?.ready && (
            <>
              <p role="status">{readiness?.detail ?? tr("正在检测 USB 接收环境…", "Checking USB receiver…")}</p>
              {inventory?.remote_usb.install_action && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      const updated = await invoke<SystemDeviceInventory>("system_devices_action", {
                        request: { action: inventory.remote_usb.install_action },
                      });
                      if (live.current) setInventory(updated);
                      await refresh();
                    })
                  }
                >
                  {tr("安装或修复 USB 驱动", "Install or repair USB driver")}
                </button>
              )}
              <button type="button" disabled={busy} onClick={() => void run(refresh)}>
                {tr("重新检测", "Check again")}
              </button>
            </>
          )}

          {!session ? (
            showConnectingProgress ? (
              <div className="remote-proxy-progress" data-approval={waitingForApproval(progressState.stage)} role="status" aria-live="polite">
                <LoaderCircle size={16} className="spin" aria-hidden="true" />
                <div>
                  <strong>{stageView.title}</strong>
                  <small>{stageView.detail}</small>
                </div>
                {connecting && (
                  <button type="button" className="outline" onClick={cancelConnect}>
                    {tr("取消连接", "Cancel")}
                  </button>
                )}
              </div>
            ) : checking ? (
              kind === "usb" ? null : (
                <div className="remote-proxy-progress" role="status" aria-live="polite">
                  <LoaderCircle size={16} className="spin" aria-hidden="true" />
                  <div>
                    <strong>{tr("正在检查连接信息…", "Checking connection details…")}</strong>
                  </div>
                </div>
              )
            ) : !needsAuthorization ? (
              <button className="primary" disabled={busy || waitingForUsbReadiness} onClick={() => connect("reconnect")}>{tr("重新连接", "Reconnect")}</button>
            ) : (
              <ToolAuthorization credential={credential} onCredential={setCredential} sameAccount={isOwned}
                saved={saved} busy={busy} disabled={waitingForUsbReadiness} connect={connect} />
            )
          ) : session.kind === "forward" ? (
            <div className="mapping-card">
              <div className="mapping-toolbar">
                <strong>
                  {tr(
                    `端口映射 (${session.rows.filter(r => r.active).length}/${session.rows.length} 运行中)`,
                    `Port mappings (${session.rows.filter(r => r.active).length}/${session.rows.length} active)`,
                  )}
                </strong>
                <div className="mapping-toolbar-actions">
                  <button
                    type="button"
                    className="outline"
                    disabled={busy || session.options.length === 0}
                    onClick={addForwardRow}
                  >
                    <Plus size={14} aria-hidden="true" />
                    {tr("添加端口映射", "Add port mapping")}
                  </button>
                  <button type="button" className="outline" onClick={stopAll}>
                    {tr("停止并断开", "Stop and disconnect")}
                  </button>
                </div>
              </div>

              {!session.options.length && (
                <p className="hint">
                  {tr(
                    "对方尚未开启或配置可转发的端口目的地，请在对方设备开启后重试。",
                    "No enabled port-forward destination on the target device. Enable one on the target and reconnect.",
                  )}
                </p>
              )}

              <div className="mapping-list" role="list" aria-label={tr("端口映射列表", "Port mappings")}>
                {session.rows.map(row => {
                  const targetAvailable = session.options.includes(row.target);
                  const targetChoices = targetAvailable
                    ? session.options
                    : row.target
                      ? [row.target, ...session.options]
                      : session.options;
                  const listenAddress = row.boundPort ? `127.0.0.1:${row.boundPort}` : "";
                  return (
                    <div
                      key={row.id}
                      role="listitem"
                      className={`mapping-row ${row.active ? "is-active" : ""}`}
                    >
                      <div className="mapping-row-main">
                        <div className="mapping-endpoint-group">
                          {row.active && row.boundPort ? (
                            <>
                              <code>{listenAddress}</code>
                              <button
                                type="button"
                                className="icon-button mapping-icon-btn"
                                aria-label={tr(`复制 ${listenAddress}`, `Copy ${listenAddress}`)}
                                onClick={() => void copyAddress(listenAddress)}
                              >
                                <Copy size={13} aria-hidden="true" />
                              </button>
                            </>
                          ) : (
                            <>
                              <span className="mapping-host-prefix">127.0.0.1:</span>
                              <input
                                type="text"
                                inputMode="numeric"
                                className="mapping-port-input"
                                value={row.localPort}
                                disabled={row.active || row.toggling}
                                aria-label={tr("本地监听端口", "Local bind port")}
                                placeholder={tr("自动", "Auto")}
                                onChange={e => updateForwardRowField(row.id, { localPort: e.target.value })}
                              />
                            </>
                          )}
                        </div>
                        <span className="mapping-arrow" aria-hidden="true">→</span>
                        <select
                          className="mapping-target-select"
                          value={row.target}
                          disabled={row.active || row.toggling || targetChoices.length === 0}
                          aria-label={tr("目标服务", "Destination service")}
                          onChange={e => updateForwardRowField(row.id, { target: e.target.value })}
                        >
                          {targetChoices.map(option => (
                            <option key={option} value={option}>
                              {option}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div className="mapping-row-controls">
                        <MappingStatusBadge
                          active={row.active}
                          busy={row.toggling}
                          disabled={!row.active && !targetAvailable}
                          activeLabel={tr("运行中", "Active")}
                          offLabel={tr("已关闭", "Off")}
                          ariaLabel={
                            row.active
                              ? tr(`关闭 ${row.target} 端口转发`, `Turn off port forward ${row.target}`)
                              : tr(`开启 ${row.target} 端口转发`, `Turn on port forward ${row.target}`)
                          }
                          onClick={() => toggleForwardRow(row.id)}
                        />
                        <button
                          type="button"
                          className="icon-button mapping-icon-btn"
                          disabled={row.toggling}
                          aria-label={tr("删除端口映射行", "Remove port mapping row")}
                          onClick={() => removeForwardRow(row.id)}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="mapping-card">
              <div className="mapping-toolbar">
                <strong>
                  {tr(
                    `USB 映射 (${session.rows.filter(r => r.active).length}/${session.rows.length} 已映射)`,
                    `USB mappings (${session.rows.filter(r => r.active).length}/${session.rows.length} active)`,
                  )}
                </strong>
                <div className="mapping-toolbar-actions">
                  <button type="button" className="outline" onClick={stopAll}>
                    {tr("停止并断开", "Stop and disconnect")}
                  </button>
                </div>
              </div>

              {!session.options.length && (
                <p className="hint">
                  {tr(
                    "对方尚未共享可用 USB 设备，请对方在 USB 映射中开启设备后重新连接。",
                    "No shared USB device is configured. Ask the owner to enable one, then reconnect.",
                  )}
                </p>
              )}

              <div className="mapping-list" role="list" aria-label={tr("USB 映射列表", "USB mappings")}>
                {session.rows.map(row => {
                  const available = session.options.some(item => item.busid === row.busid);
                  const vidPid = formatUsbCode(row);
                  return (
                    <div
                      key={row.busid}
                      role="listitem"
                      className={`mapping-row ${row.active ? "is-active" : ""}`}
                    >
                      <div className="mapping-row-main">
                        <div className="mapping-row-meta">
                          <strong>
                            {tr("USB 设备", "USB device")} <code>{row.busid}</code>
                          </strong>
                          <small>
                            {vidPid ? `VID:PID ${vidPid}` : tr("远端物理设备", "Remote physical device")}
                            {row.active && row.port !== undefined
                              ? ` · ${tr(`虚拟端口 ${row.port}`, `Virtual port ${row.port}`)}`
                              : !available
                                ? ` · ${tr("当前未共享", "Currently unshared")}`
                                : ""}
                          </small>
                        </div>
                      </div>
                      <div className="mapping-row-controls">
                        <MappingStatusBadge
                          active={row.active}
                          busy={row.toggling}
                          disabled={!row.active && !available}
                          activeLabel={tr("已映射", "Mapped")}
                          offLabel={tr("已关闭", "Off")}
                          ariaLabel={
                            row.active
                              ? tr(`关闭 USB ${row.busid} 映射`, `Turn off USB mapping ${row.busid}`)
                              : tr(`开启 USB ${row.busid} 映射`, `Turn on USB mapping ${row.busid}`)
                          }
                          onClick={() => toggleUsbRow(row.busid)}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}
      {session?.kind === "usb" && usbAuthorizationRow && session.rows.some(row => row.busid === usbAuthorizationRow && !row.active) && (() => {
        const rowToggling = session.rows.some(row => row.busid === usbAuthorizationRow && row.toggling);
        const rowStage = usbRowProgress?.busid === usbAuthorizationRow
          ? describeConnectionStage(usbRowProgress.stage, {
              deviceLabel: deviceId,
              toolZh: "远程 USB",
              toolEn: "remote USB",
              authKind: usbRowProgress.authKind,
              transport: usbRowProgress.transport,
            })
          : null;
        return (
          <section className="mapping-card">
            <strong>{tr(`授权 USB 映射 ${usbAuthorizationRow}`, `Authorize USB mapping ${usbAuthorizationRow}`)}</strong>
            {rowToggling && rowStage ? (
              <div className="remote-proxy-progress" role="status" aria-live="polite">
                <LoaderCircle size={16} className="spin" aria-hidden="true" />
                <div>
                  <strong>{rowStage.title}</strong>
                  <small>{rowStage.detail}</small>
                </div>
                <button type="button" className="outline" onClick={() => cancelUsbRowAuth(usbAuthorizationRow)}>
                  {tr("取消连接", "Cancel")}
                </button>
              </div>
            ) : (
              <ToolAuthorization credential={credential} onCredential={setCredential} sameAccount={isOwned} saved={saved}
                busy={busy || rowToggling}
                connect={(mode, code) => toggleUsbRow(usbAuthorizationRow, mode, code)} />
            )}
            <button type="button" className="outline" onClick={() => {
              if (rowToggling) cancelUsbRowAuth(usbAuthorizationRow);
              setUsbAuthorizationRow(null);
              setCredential("");
            }}>
              {tr("关闭连接选项", "Close connection options")}
            </button>
          </section>
        );
      })()}
      {notice && (
        <p className="mapping-toast" role="status">
          {notice}
        </p>
      )}
      {usbErrorNotice && (() => {
        const summary = formatUsbErrorSummary(usbErrorNotice, tr);
        const targetBusid = usbErrorNotice.busid ?? undefined;
        return (
          <section className="usb-error-card" role="alert" aria-live="polite">
            <div className="usb-error-card-head">
              <span className="usb-error-card-title">
                <AlertTriangle size={15} aria-hidden="true" />
                <strong>{summary.title}</strong>
              </span>
              <button
                type="button"
                className="icon-button usb-error-card-close"
                aria-label={tr("关闭提示", "Dismiss notice")}
                onClick={() => setUsbErrorNotice(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
            <p className="usb-error-card-detail">{summary.detail}</p>
            {summary.hint && <p className="usb-error-card-hint">{summary.hint}</p>}
            {targetBusid && session?.kind === "usb" && (
              <div className="usb-error-card-actions">
                <button
                  type="button"
                  className="outline usb-error-retry-btn"
                  disabled={busy}
                  onClick={() => toggleUsbRow(targetBusid)}
                >
                  <RefreshCw size={13} aria-hidden="true" />
                  {tr("重试映射", "Retry mapping")}
                </button>
              </div>
            )}
          </section>
        );
      })()}
      {error && (
        <p role="alert" className="connection-error">
          {error}
        </p>
      )}
    </section>
  );

  return !session && renderSetup ? renderSetup(content) : content;
}
