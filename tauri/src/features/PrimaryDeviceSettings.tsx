import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { HelpTip, ModalShell } from "../components/ui";
import { ChevronLeft, ChevronRight, RefreshCw, ShieldCheck } from "lucide-react";
import { useI18n } from "../i18n";
import "./PrimaryDeviceSettings.css";

type Device = { device_id: string; display_name: string; platform?: string | null };
type DeviceRequest = {
  id: string;
  source_device_id: string;
  source_display_name: string;
  target_device_id: string;
  target_display_name: string;
  state: "pending" | "approved" | "denied" | "revoked";
  one_time?: boolean;
  expires_at?: string | null;
  scope?: { capability: string; requested_tool: string | null };
};
type PrimaryDeviceStatus = {
  primary_device_id: string | null;
  primary_device_name: string | null;
  is_primary: boolean;
  eligible: boolean;
  password_configured?: boolean;
  totp_enabled?: boolean;
  devices: Device[];
  requests: DeviceRequest[];
};
type Verification = { password: string | null; totpCode: string | null };
const noVerification: Verification = { password: null, totpCode: null };
type Decision = "approve_always" | "approve_once" | "deny" | "revoke";
type Action = Decision | "set" | "switch" | "send-code";
type Failure = "invalid-code" | "send-failed" | "failed" | "expired" | "recent-signin" | "verification";
type ActionResult = Action | Failure;
type Session = { read: AbortController | null; writing: boolean };
type SwitchConfirmation = { from: string; to: string };

const refreshInterval = 15_000;

function subscribeOnline(notify: () => void) {
  window.addEventListener("online", notify);
  window.addEventListener("offline", notify);
  return () => {
    window.removeEventListener("online", notify);
    window.removeEventListener("offline", notify);
  };
}

const browserOnline = () => navigator.onLine !== false;
const serverOnline = () => false;

type PrimaryDeviceSettingsProps = { deviceId: string; accountHasPassword: boolean; prompt?: boolean; onPageChange?: (open: boolean) => void };

export function PrimaryDeviceSettings(props: PrimaryDeviceSettingsProps) {
  const online = useSyncExternalStore(subscribeOnline, browserOnline, serverOnline);
  return online ? <PrimaryDeviceCard {...props} /> : null;
}

function expirationTime(request: DeviceRequest) {
  return request.expires_at ? Date.parse(request.expires_at) : NaN;
}

function actionFailure(error: unknown, passwordConfigured: boolean): Failure {
  const message = error instanceof Error ? error.message : error;
  switch (message) {
    case "primary_recovery_invalid": return "invalid-code";
    case "primary_approval_expired":
    case "Primary device approval is required. Request approval again and retry after it is granted.":
      return "expired";
    case "recent_signin_required":
    case "Sign in again with an email code, then retry.":
      return "recent-signin";
    case "step_up_required":
    case "The password or authenticator code is incorrect. Check your details and retry.":
      return "verification";
    case "primary_verification_required":
    case "Verify your account before changing the primary device or approving access. Sign in again if you use email codes.":
      return passwordConfigured ? "verification" : "recent-signin";
    default:
      return "failed";
  }
}

function PrimaryDeviceCard({ deviceId, accountHasPassword, prompt, onPageChange }: PrimaryDeviceSettingsProps) {
  const { tr } = useI18n();
  const id = useId();
  const sessionRef = useRef<Session | null>(null);
  const selectRef = useRef<HTMLSelectElement>(null);
  const [status, setStatus] = useState<PrimaryDeviceStatus | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<ActionResult | null>(null);
  const [editing, setEditing] = useState(false);
  const [dismissed, setDismissed] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [targetId, setTargetId] = useState("");
  const [confirmation, setConfirmation] = useState<SwitchConfirmation | null>(null);

  const [recoveryCode, setRecoveryCode] = useState("");
  const [sentFor, setSentFor] = useState<string | null>(null);

  const entryRef = useRef<HTMLButtonElement>(null);
  const backRef = useRef<HTMLButtonElement>(null);
  const previousScroll = useRef<number | null>(null);
  useLayoutEffect(() => {
    if (editing) onPageChange?.(true);
    return () => { if (editing) onPageChange?.(false); };
  }, [editing, onPageChange]);

  useLayoutEffect(() => {
    if (previousScroll.current === null) return;
    const frame = requestAnimationFrame(() => {
      const button = editing ? backRef.current : entryRef.current;
      const content = button?.closest(".content");
      if (content) content.scrollTop = editing ? 0 : previousScroll.current ?? 0;
      button?.focus({ preventScroll: true });
      if (!editing) previousScroll.current = null;
    });
    return () => cancelAnimationFrame(frame);
  }, [editing]);

  const closeEditor = () => {
    if (saving) return;
    setEditing(false);
    setRecoveryCode("");
    setSentFor(null);
    setSearch("");
    setTargetId("");
    setConfirmation(null);
    setResult(null);
  };

  const readStatus = useCallback(async (session: Session) => {
    const read = new AbortController();
    session.read = read;
    try {
      const next = await invoke<PrimaryDeviceStatus>("primary_device_status", { pendingOnly: Boolean(prompt) });
      if (read.signal.aborted) return;
      setStatus(next);
      if (prompt) setDismissed(ids => ids.filter(id => next.requests.some(r => r.id === id && r.state === "pending")));
      setLoadFailed(false);
      setConfirmation((current) => current && next.is_primary && next.primary_device_id === current.from
        && next.devices.some((device) => device.device_id === current.to) ? current : null);
    } catch {
      if (read.signal.aborted) return;
      // Keep an open form intact during transient failures; writes remain disabled.
      setLoadFailed(true);
    } finally {
      if (!read.signal.aborted) {
        session.read = null;
        setRefreshing(false);
      }
    }
  }, [prompt]);

  const refresh = useCallback((manual = false) => {
    const session = sessionRef.current;
    if (!session || session.writing || (!prompt && document.visibilityState === "hidden") || !browserOnline()) return;
    if (manual) {
      setRefreshing(true);
      setResult(null);
    }
    if (!session.read) void readStatus(session);
  }, [readStatus, prompt]);

  useEffect(() => {
    const session: Session = { read: null, writing: false };
    sessionRef.current = session;
    let timer: number | undefined;
    const onVisibility = () => {
      window.clearInterval(timer);
      if (!prompt && document.visibilityState === "hidden") return;
      refresh();
      timer = window.setInterval(refresh, prompt ? 3000 : refreshInterval);
    };
    const onDecision = () => refresh();
    window.addEventListener("primary-request-changed", onDecision);
    onVisibility();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("primary-request-changed", onDecision);
      document.removeEventListener("visibilitychange", onVisibility);
      session.read?.abort();
      sessionRef.current = null;
    };
  }, [refresh, prompt]);

  const primaryId = status?.primary_device_id;
  const isPrimary = Boolean(primaryId && status?.is_primary);
  const canDecide = (request: DeviceRequest) => isPrimary || (
    !request.one_time && request.target_device_id === deviceId && request.source_device_id !== deviceId
  );
  const requests = (status?.requests ?? []).filter(request => canDecide(request) || request.source_device_id === deviceId);
  const otherDevices = isPrimary && status ? status.devices.filter((device) => device.device_id !== deviceId && device.device_id !== primaryId) : [];
  const verification = {
    passwordConfigured: status?.password_configured ?? accountHasPassword,
    totpEnabled: status?.totp_enabled === true,
  };
  const query = search.trim().toLowerCase();
  const matchingDevices = otherDevices.filter((device) => device.device_id.toLowerCase().includes(query) || device.display_name.toLowerCase().includes(query));
  const target = matchingDevices.find((device) => device.device_id === targetId);
  const confirmSwitch = Boolean(target && confirmation && confirmation.from === primaryId && confirmation.to === target.device_id);
  const busy = saving || refreshing;
  const actionDisabled = busy || loadFailed;

  const perform = async (action: Action, work: () => Promise<unknown>) => {
    const session = sessionRef.current;
    if (!session || session.writing || actionDisabled || !browserOnline()) return;
    session.writing = true;
    // Tauri reads cannot be cancelled; ignore a poll that started before the write.
    session.read?.abort();
    session.read = null;
    setSaving(true);
    setResult(null);
    try {
      await work();
      if (sessionRef.current !== session) return;
      setResult(action);
      if (action === "send-code") {
        setRecoveryCode("");
        setSentFor(primaryId ?? null);
      }
      window.dispatchEvent(new Event("primary-request-changed"));
      setConfirmation(null);
      if (action === "switch") {
        setRecoveryCode("");
        setSentFor(null);
        setEditing(false);
        setSearch("");
        setTargetId("");
      }
    } catch (error) {
      if (sessionRef.current !== session) return;
      setResult(action === "send-code" ? "send-failed" : actionFailure(error, verification.passwordConfigured));
    }
    // Reconcile after success or failure; don't enable actions against stale status.
    await readStatus(session);
    if (sessionRef.current === session) {
      session.writing = false;
      setSaving(false);
    }
  };

  const decide = (request: DeviceRequest, decision: Decision) => {
    if (request.state === "pending" && expirationTime(request) <= Date.now()) {
      setResult("expired");
      refresh();
      return;
    }
    void perform(decision, () => invoke("decide_primary_device_request", { requestId: request.id, decision, ...noVerification }));
  };

  const successMessages = {
    "send-code": tr("验证码已发送至账号邮箱，10 分钟内有效。", "A code was sent to your account email. It expires in 10 minutes."),
    set: tr("已将本机设为主设备。", "This device is now the primary device."),
    switch: tr("已更换主设备，旧授权已失效。", "Primary device changed. Previous authorizations are no longer valid."),
    approve_always: tr("已允许此设备后续使用这项功能。", "This device can now use this tool without asking again."),
    approve_once: tr("已允许本次连接。", "Allowed this connection only."),
    deny: tr("已拒绝请求。", "Request denied."),
    revoke: tr("已撤销授权。", "Authorization revoked."),
  };
  const failureMessages = {
    "invalid-code": tr("验证码错误或已过期，请检查或重新发送。", "Incorrect or expired code. Check it or request another."),
    "send-failed": tr("验证码发送失败，请稍后再试。", "Could not send a code. Try again later."),
    failed: tr("无法确认操作结果。请刷新核对最新状态后再试。", "Could not confirm the action. Refresh and check the latest status before retrying."),
    expired: tr("请求已过期。请让来源设备发起新请求。", "This request expired. Ask the source device to send a new request."),
    "recent-signin": tr("请重新使用邮箱验证码登录，返回此页后再试。", "Sign in again with an email code, then return here and retry."),
    verification: tr("账号验证未通过。请检查账号密码或使用验证器中的最新代码后重试。", "Account verification failed. Check your password or use the latest authenticator code, then retry."),
  };
  const actionError = result && result in failureMessages ? failureMessages[result as Failure] : "";
  const progress = saving
    ? tr("正在处理…", "Applying changes…")
    : refreshing || (!status && !loadFailed)
      ? tr("正在加载主设备状态…", "Loading primary device status…")
      : result && result in successMessages ? successMessages[result as Action] : "";

  const pending = prompt ? requests.filter(request => canDecide(request) &&
    request.state === "pending" && !dismissed.includes(request.id) && !(expirationTime(request) <= Date.now())
  ) : [];
  const incoming = pending[0];
  useEffect(() => {
    if (incoming) {
      setResult(null);
      void invoke("present_main_prompt").catch(() => {});
    }
  }, [incoming?.id]);

  if (prompt) {
    if (!incoming) return null;
    return <ModalShell title={tr("允许远程连接？", "Allow remote access?")} icon={<ShieldCheck size={18} />}
      className="primary-device-prompt" closeDisabled={saving}
      close={() => { if (!saving) { setDismissed(ids => [...ids, incoming.id]); } }}>
      <div className="primary-device-card">
        <p>{incoming.one_time
          ? tr("仅限本次连接。以你或被控端先做出的决定为准。", "One connection only. The first response from you or the target decides.")
          : tr("接受后，来源设备再次访问目标设备的这项功能时无需确认。你可以在主设备设置中撤销授权。", "This source device can use this tool on the target device without asking again. You can revoke access in primary device settings.")}</p>
        <ul className="primary-device-requests">
          <RequestRow key={incoming.id} request={incoming} canDecide busy={actionDisabled}
            onDecide={decide} />
        </ul>
        {(actionError || loadFailed) && <p role="alert" className="primary-device-error">{actionError || tr("正在重新获取请求…", "Refreshing request…")}</p>}
      </div>
    </ModalShell>;
  }

  const pageTitle = primaryId ? tr("更换主设备", "Change primary device") : tr("设置主设备", "Set primary device");
  const sendCode = () => void perform("send-code", () => invoke("request_primary_recovery_code"));
  if (!editing) return (
    <section className="settings-group primary-device-settings" aria-labelledby={`${id}-heading`}>
      <h2 id={`${id}-heading`} className="settings-group-label"><ShieldCheck size={14} aria-hidden="true" />{tr("主设备", "Primary device")}</h2>
      <div className="settings-card primary-device-card">
        <div className="primary-device-block">
          <div className="primary-device-toolbar">
            <div className="primary-device-identity">
              <strong>{primaryId ? status?.primary_device_name || primaryId : status ? tr("尚未设置主设备", "No primary device set") : loadFailed ? tr("无法读取主设备", "Primary device unavailable") : tr("加载中…", "Loading…")}
                {isPrimary && <span className="primary-device-badge">{tr("本机", "This device")}</span>}
              </strong>
              {primaryId && status?.primary_device_name && <code>{primaryId}</code>}
            </div>
            <button ref={entryRef} type="button" className="text-button primary-device-entry" onClick={event => {
              previousScroll.current = event.currentTarget.closest(".content")?.scrollTop ?? 0;
              setEditing(true);
              refresh();
            }}>
              {pageTitle}<ChevronRight size={16} aria-hidden="true" />
            </button>
          </div>
          {result === "switch" && <p role="status">{progress}</p>}
        </div>
      </div>
    </section>
  );

  return (
    <section className="primary-device-page" aria-labelledby={`${id}-title`}
      onKeyDown={event => { if (event.key === "Escape") { event.stopPropagation(); closeEditor(); } }}>
      <header className="primary-device-nav">
        <button ref={backRef} type="button" className="text-button" disabled={saving} onClick={closeEditor}>
          <ChevronLeft size={19} aria-hidden="true" />{tr("返回", "Back")}
        </button>
        <h2 id={`${id}-title`}>{pageTitle}</h2>
        <button type="button" className="icon-button" disabled={busy} onClick={() => refresh(true)}
          aria-label={tr("刷新", "Refresh")} title={tr("刷新", "Refresh")}>
          <RefreshCw size={16} aria-hidden="true" />
        </button>
      </header>
      <div className="primary-device-card">
        <div className="primary-device-block">
          <div className="primary-device-toolbar">
            <div className="primary-device-identity" aria-live="polite">
              <div className="primary-device-label">
                <h3>{tr("当前主设备", "Current primary device")}</h3>
                <HelpTip text={tr("首台支持审批的设备默认成为主设备。主设备和被控设备都能确认同账号的连接请求，单次确认只对本次连接有效。", "The first eligible device becomes primary. Either the primary or target device can approve a same-account request for one connection.")} />
              </div>
              {primaryId ? (
                <>
                  <strong>{status?.primary_device_name || tr("设备名称未知", "Unknown device name")}{isPrimary && <span className="primary-device-badge">{tr("本机", "This device")}</span>}</strong>
                  <code>{primaryId}</code>
                </>
              ) : status && <span>{tr("尚未设置主设备", "No primary device set")}</span>}
            </div>
          </div>
          <div role="status" aria-live="polite" aria-atomic="true">{progress && result !== "send-code" && <p>{progress}</p>}</div>
          <div role="alert" aria-atomic="true">
            {loadFailed && <p className="primary-device-error">{tr("无法读取主设备状态。请检查网络和登录状态，然后刷新重试。", "Could not load primary device status. Check your connection and sign-in, then refresh to retry.")}</p>}
            {actionError && <p className="primary-device-error">{actionError}</p>}
          </div>
          {status && !primaryId && (
            <>
              {status.eligible ? (
                <>
                  <p>{tr("如果账号尚未自动选出主设备，可手动将本机设为主设备。", "If no primary device has been selected automatically, you can set this device manually.")}</p>
                  <VerificationForm {...verification} busy={actionDisabled}
                    submitLabel={tr("将本机设为主设备", "Set this device as primary")}
                    onSubmit={(credentials) => void perform("set", () => invoke("set_primary_device", { targetDeviceId: deviceId, ...credentials }))}
                  />
                </>
              ) : <p>{tr("本机暂不能设为主设备。请用支持审批界面的设备登录并同步到此账号，再刷新查看。", "This device cannot be set as primary yet. Sign in and sync a device with an approval interface, then refresh.")}</p>}
            </>
          )}
          {status && primaryId && !isPrimary && (status.eligible ? (
            <div className="primary-device-recovery">
              <div>
                <div className="primary-device-label">
                  <h3>{tr("将本机设为主设备", "Make this device primary")}</h3>
                  <HelpTip text={tr("重装后或原设备离线时，可用账号邮箱验证。验证码只适用于本机，10 分钟内有效。", "After a reinstall or when the old device is offline, verify your account email. The code works only on this device for 10 minutes.")} />
                </div>
                <code>{deviceId}</code>
              </div>
              <p className="primary-device-note">{tr("更换后，旧授权将失效。", "Changing the primary device invalidates previous authorizations.")}</p>
              {sentFor !== primaryId ? (
                <button type="button" className="primary" disabled={actionDisabled} onClick={sendCode}>
                  {tr("发送邮箱验证码", "Send email code")}
                </button>
              ) : <>
                <div className="primary-device-field">
                  <div className="primary-device-label">
                    <label htmlFor={`${id}-email-code`}>{tr("邮箱验证码", "Email code")}</label>
                    <button type="button" className="text-button" disabled={actionDisabled} onClick={sendCode}>
                      {tr("重新发送", "Resend code")}
                    </button>
                  </div>
                  <input id={`${id}-email-code`} placeholder={tr("输入 6 位验证码", "Enter 6-digit code")} inputMode="numeric"
                    autoComplete="one-time-code" maxLength={6} value={recoveryCode} disabled={saving}
                    onChange={event => setRecoveryCode(event.target.value.replace(/[^0-9]/g, ""))} />
                  {result === "send-code" && <small role="status">{progress}</small>}
                </div>
                <button type="button" className="primary" disabled={actionDisabled || recoveryCode.length !== 6}
                  onClick={() => void perform("switch", () => invoke("set_primary_device", { targetDeviceId: deviceId, recoveryCode, ...noVerification }))}>
                  {tr("确认将本机设为主设备", "Confirm this device as primary")}
                </button>
              </>}
            </div>
          ) : <p>{tr("本机不支持主设备审批。", "This device cannot approve requests.")}</p>)}
        </div>

        {isPrimary && (
          <div className="primary-device-block">
            <div className="primary-device-label">
              <h3>{tr("选择新主设备", "Choose a new primary device")}</h3>
              <HelpTip text={tr("仅列出已登录此账号且支持审批的其他设备。建议选择随身携带的手机。", "Only other eligible devices on this account are listed. Choose a phone you keep with you.")} />
            </div>
            {otherDevices.length ? (
              <>
                <label className="primary-device-field">
                  {tr("搜索设备名称或粘贴设备 ID", "Search by device name or paste a device ID")}
                  <input type="search" value={search} disabled={busy} placeholder={tr("输入设备名称或 12 位设备 ID", "Enter device name or 12-digit device ID")} onChange={(event) => { setSearch(event.target.value); setTargetId(""); setConfirmation(null); }} />
                </label>
                <label className="primary-device-field">
                  {tr("新的主设备", "New primary device")}
                  <select ref={selectRef} value={target?.device_id ?? ""} disabled={busy || !matchingDevices.length} onChange={(event) => { setTargetId(event.target.value); setConfirmation(null); }}>
                    <option value="">{tr("选择设备", "Choose a device")}</option>
                    {matchingDevices.map((device) => <option key={device.device_id} value={device.device_id}>{device.display_name || device.device_id} · {device.device_id}</option>)}
                  </select>
                </label>
                {!matchingDevices.length && <p role="status">{tr("没有匹配的设备，请更改或清除搜索。", "No matching devices. Change or clear your search.")}</p>}
                {confirmSwitch && target ? (
                  <div className="primary-device-confirm">
                    <p id={`${id}-switch-warning`}>
                      {tr(`确定将 ${target.display_name || target.device_id} 设为主设备？已有授权将失效。`, `Set ${target.display_name || target.device_id} as primary? Existing authorizations will become invalid.`)}
                      <code>{target.device_id}</code>
                    </p>
                    <VerificationForm {...verification} busy={actionDisabled} focusOnOpen danger describedBy={`${id}-switch-warning`}
                      submitLabel={tr("确认更换主设备", "Confirm primary device switch")}
                      onCancel={() => { setConfirmation(null); selectRef.current?.focus(); }}
                      onSubmit={(credentials) => void perform("switch", () => invoke("set_primary_device", { targetDeviceId: target.device_id, ...credentials }))}
                    />
                  </div>
                ) : (
                  <div className="primary-device-actions">
                    <button type="button" className="outline" disabled={actionDisabled || !target} onClick={() => {
                      if (primaryId && target) {
                        setConfirmation({ from: primaryId, to: target.device_id });
                      }
                    }}>{tr("检查更换", "Review switch")}</button>
                  </div>
                )}
              </>
            ) : <p>{tr("暂无其他可用设备。请在另一台设备上登录并同步到此账号后刷新。", "No other devices are available. Sign in and sync another device to this account, then refresh.")}</p>}
          </div>
        )}

        {status && requests.length > 0 && (
          <div className="primary-device-block">
            <h3>{isPrimary ? tr("审批请求", "Approval requests") : tr("本机的请求与授权", "Requests and access for this device")}</h3>
            <ul className="primary-device-requests">
              {requests.map((request) => (
                <RequestRow key={request.id} request={request} canDecide={canDecide(request)} busy={actionDisabled}
                  onDecide={decide}
                />
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}

function VerificationForm({ passwordConfigured, totpEnabled, busy, focusOnOpen, danger, describedBy, submitLabel, onCancel, onSubmit }: {
  passwordConfigured: boolean;
  totpEnabled: boolean;
  busy: boolean;
  focusOnOpen?: boolean;
  danger?: boolean;
  describedBy?: string;
  submitLabel: string;
  onCancel?: () => void;
  onSubmit: (credentials: Verification) => void;
}) {
  const { tr } = useI18n();
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);
  const hintRef = useRef<HTMLParagraphElement>(null);
  const hintId = useId();
  const description = [describedBy, !passwordConfigured && hintId].filter(Boolean).join(" ") || undefined;
  useEffect(() => {
    if (focusOnOpen) (passwordRef.current ?? totpRef.current ?? hintRef.current)?.focus();
  }, [focusOnOpen, passwordConfigured, totpEnabled]);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    const password = passwordConfigured ? String(data.get("password") ?? "") : null;
    const totpCode = totpEnabled ? String(data.get("totpCode") ?? "").trim() : null;
    if ((passwordConfigured && !password) || (totpEnabled && !totpCode)) return;
    event.currentTarget.reset();
    onSubmit({ password, totpCode });
  };

  return (
    <form className="primary-device-verification" onSubmit={submit}>
      {passwordConfigured ? (
        <label className="primary-device-field">
          {tr("账号密码", "Account password")}
          <input ref={passwordRef} name="password" type="password" autoComplete="current-password" placeholder={tr("输入账号密码", "Enter account password")} readOnly={busy} required aria-describedby={describedBy} />
        </label>
      ) : (
        <p id={hintId} ref={hintRef} tabIndex={-1}>{tr("仅使用邮箱验证码登录的账号可以继续操作。如系统要求验证，请重新使用邮箱验证码登录后再试。", "You can continue if you sign in with email codes. If asked to verify, sign in again with an email code and retry.")}</p>
      )}
      {totpEnabled && (
        <label className="primary-device-field">
          {tr("验证器代码", "Authenticator code")}
          <input ref={totpRef} name="totpCode" type="text" autoComplete="one-time-code" inputMode="numeric" placeholder={tr("输入 6 位验证器代码", "Enter 6-digit authenticator code")} readOnly={busy} required aria-describedby={description} />
        </label>
      )}
      <div className="primary-device-actions">
        {onCancel && <button type="button" className="outline" onClick={onCancel}>{tr("取消", "Cancel")}</button>}
        <button type="submit" className={danger ? "danger-button" : "primary"} disabled={busy} aria-describedby={description}>{submitLabel}</button>
      </div>
    </form>
  );
}

function RequestRow({ request, canDecide, busy, onDecide }: {
  request: DeviceRequest;
  canDecide: boolean;
  busy: boolean;
  onDecide: (request: DeviceRequest, decision: Decision) => void;
}) {
  const { tr, effectiveLanguage } = useI18n();
  const detailsId = useId();
  const expiresAt = expirationTime(request);
  const [, updateClock] = useState(0);
  useEffect(() => {
    if (request.state !== "pending" || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) return;
    let timer: number;
    const tick = () => {
      const remaining = expiresAt - Date.now();
      if (remaining <= 0) updateClock((value) => value + 1);
      else timer = window.setTimeout(tick, Math.min(remaining, 2_147_483_647));
    };
    tick();
    return () => window.clearTimeout(timer);
  }, [expiresAt, request.state]);

  const expired = request.state === "pending" && expiresAt <= Date.now();
  const stateLabel = expired ? tr("已过期", "Expired") : {
    pending: tr("待审批", "Pending"),
    approved: tr("已批准", "Approved"),
    denied: tr("已拒绝", "Denied"),
    revoked: tr("已撤销", "Revoked"),
  }[request.state];
  const unknownName = tr("设备名称未知", "Unknown device name");
  return (
    <li className="primary-device-request">
      {request.one_time && <strong>{tr("仅本次连接", "This connection only")}</strong>}
      <dl className="primary-device-endpoints" id={detailsId}>
        <div><dt>{tr("来源设备", "Source device")}</dt><dd><strong>{request.source_display_name || unknownName}</strong><code>{request.source_device_id}</code></dd></div>
        <div><dt>{tr("目标设备", "Target device")}</dt><dd><strong>{request.target_display_name || unknownName}</strong><code>{request.target_device_id}</code></dd></div>
        {request.scope?.capability && <div><dt>{tr("请求的能力", "Requested capability")}</dt><dd><code>{request.scope.capability}</code></dd></div>}
        {request.scope?.requested_tool && <div><dt>{tr("请求的工具", "Requested tool")}</dt><dd><code>{request.scope.requested_tool}</code></dd></div>}
      </dl>
      <div className="primary-device-request-meta" aria-live="polite">
        <span className="primary-device-badge">{stateLabel}</span>
        {expired ? <span>{tr("请从来源设备发起新请求。", "Send a new request from the source device.")}</span>
          : request.state === "pending" && Number.isFinite(expiresAt) && <span>{tr("到期时间：", "Expires: ")}<time dateTime={request.expires_at ?? undefined}>{new Intl.DateTimeFormat(effectiveLanguage, { dateStyle: "medium", timeStyle: "short" }).format(expiresAt)}</time></span>}
      </div>
      {canDecide && !expired && request.state === "pending" && (
        <>
          {!request.scope?.capability && <p>{tr("审批范围不可用。请刷新后再批准。", "The approval scope is unavailable. Refresh before approving.")}</p>}
          <div className="primary-device-actions primary-device-decisions">
            <button type="button" className="primary" disabled={busy || !request.scope?.capability} aria-describedby={detailsId} onClick={() => onDecide(request, request.one_time ? "approve_once" : "approve_always")}>
              {request.one_time ? tr("允许一次", "Allow once") : tr("始终允许", "Always allow")}
            </button>
            <button type="button" className="text-button" disabled={busy} aria-describedby={detailsId} onClick={() => onDecide(request, "deny")}>
              {tr("取消", "Cancel")}
            </button>
          </div>
        </>
      )}
      {canDecide && request.state === "approved" && (
        <div className="primary-device-actions">
          <button type="button" className="danger-button" disabled={busy} aria-describedby={detailsId} onClick={() => onDecide(request, "revoke")}>{tr("撤销授权", "Revoke authorization")}</button>
        </div>
      )}
    </li>
  );
}
