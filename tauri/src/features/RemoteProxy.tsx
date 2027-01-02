import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { LoaderCircle } from "lucide-react";
import type { RemoteNetworkProxy, SystemProxyStatus } from "../types";
import { tr, localizeError, useI18n } from "../i18n";
import "./RemoteProxy.css";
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

// Native listeners outlive panels. Keep their handles in memory so reopening
// the tool resumes management without consuming another approval.
type Session = { ctunId: string; proxy: RemoteNetworkProxy };
type PendingProxy = {
  promise: Promise<Session | null>;
  attemptId: string;
  mode: ConnectAuthMode;
  cancelled: boolean;
};
const sessions = new Map<string, Session>();
const pending = new Map<string, PendingProxy>();

async function openTunnel(
  deviceId: string,
  credential: string,
  mode: ConnectAuthMode,
  attemptId: string,
  isCancelled: () => boolean,
  onStage: (stage: ConnectionStage, authKind?: string | null, transport?: string | null) => void,
): Promise<Session | null> {
  const existing = sessions.get(deviceId);
  if (existing && await invoke<boolean>("remote_network_proxy_active", { request: { proxyId: existing.proxy.id } })) return existing;
  if (existing) {
    await invoke("cancel_remote_network_proxy", { request: { proxyId: existing.proxy.id } });
    await invoke("close_remote_ctun_session", { ctunId: existing.ctunId });
    sessions.delete(deviceId);
  }
  const session = await authorizeTool(deviceId, "proxy", credential, mode === "security_code", {
    mode,
    attemptId,
    onStage: stage => onStage(stage, mode, null),
  });
  // 若用户在等待主设备/被控端审批期间点击了取消，迟到的会话必须立刻关闭，禁止启动本地代理。
  if (isCancelled()) {
    await invoke("close_remote_ctun_session", { ctunId: session.id }).catch(() => {});
    return null;
  }
  try {
    onStage("starting_service", mode, session.state);
    const proxy = await invoke<RemoteNetworkProxy>("start_remote_network_proxy", { request: { ctunId: session.id, shareOnLan: false } });
    if (isCancelled()) {
      await invoke("cancel_remote_network_proxy", { request: { proxyId: proxy.id } }).catch(() => {});
      await invoke("close_remote_ctun_session", { ctunId: session.id }).catch(() => {});
      return null;
    }
    const result = { ctunId: session.id, proxy };
    sessions.set(deviceId, result);
    return result;
  } catch (error) {
    await invoke("close_remote_ctun_session", { ctunId: session.id });
    throw error;
  }
}

type Props = {
  deviceId: string;
  disabled: boolean;
  sameAccount?: boolean;
  renderSetup?: (content: ReactNode) => ReactNode;
  onReady?: () => void;
  setupRequested?: boolean;
};

export function RemoteProxy(props: Props) {
  return <ProxySession key={`${props.deviceId}:${props.disabled}`} {...props} />;
}

function ProxySession({ deviceId, disabled, sameAccount, renderSetup, onReady, setupRequested = true }: Props) {
  useI18n();
  const [proxy, setProxy] = useState<RemoteNetworkProxy | null>(null);
  const [system, setSystem] = useState<SystemProxyStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [needsAuthorization, setNeedsAuthorization] = useState(false);
  const [autoTried, setAutoTried] = useState(false);
  const [manualStopped, setManualStopped] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [credential, setCredential] = useState("");
  const [saved, setSaved] = useState(false);
  const [isOwned, setIsOwned] = useState(sameAccount);
  const [authReady, setAuthReady] = useState(false);
  const [reveal, setReveal] = useState(false);
  const [progressState, setProgressState] = useState<{
    stage: ConnectionStage;
    authKind?: string | null;
    transport?: string | null;
  }>({ stage: "authenticating" });

  const live = useRef(true);
  const working = useRef(false);
  const attemptGen = useRef(0);
  const activeAttemptId = useRef<string | undefined>(undefined);
  const listener = useRef<string | null>(null);
  const autoAttempted = useRef(false);
  const manualDisconnect = useRef(false);

  const close = async () => {
    manualDisconnect.current = true;
    setManualStopped(true);
    const session = sessions.get(deviceId);
    if (session) {
      await invoke("cancel_remote_network_proxy", { request: { proxyId: session.proxy.id } });
      await invoke("close_remote_ctun_session", { ctunId: session.ctunId });
      sessions.delete(deviceId);
    }
    listener.current = null;
    if (live.current) {
      setProxy(null);
      setReveal(false);
      setSystem(await invoke<SystemProxyStatus>("system_proxy_status"));
    }
  };

  const run = async (work: () => Promise<void>) => {
    if (working.current || !live.current) return;
    const gen = attemptGen.current;
    working.current = true;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await work();
    } catch (e) {
      if (live.current && gen === attemptGen.current) setError(localizeError(e));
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

  /** 显式取消正在等待审批/建链的网络代理连接，释放模块级 pending 锁并通知原生侧中止等待。 */
  const cancelConnect = () => {
    const entry = pending.get(deviceId);
    const attemptId = entry?.attemptId ?? activeAttemptId.current;
    if (entry) {
      entry.cancelled = true;
      pending.delete(deviceId);
    }
    activeAttemptId.current = undefined;
    attemptGen.current += 1;
    working.current = false;
    manualDisconnect.current = true;
    setManualStopped(true);
    setBusy(false);
    setConnecting(false);
    setError("");
    cancelApprovalWait(attemptId);
  };

  const adopt = (session: Session) => {
    if (live.current) {
      listener.current = session.proxy.id;
      setProxy(session.proxy);
    }
  };

  const connect = (mode: ConnectAuthMode, code = "") =>
    run(async () => {
      if (disabled) return;
      const gen = attemptGen.current;
      autoAttempted.current = true;
      setAutoTried(true);
      setConnecting(true);
      setCredential("");
      let entry = pending.get(deviceId);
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
          const nextEntry: PendingProxy = {
            attemptId,
            mode,
            cancelled: false,
            promise: Promise.resolve(null),
          };
          nextEntry.promise = openTunnel(
            deviceId,
            code,
            mode,
            attemptId,
            () => nextEntry.cancelled,
            (stage, authKind, transport) => {
              if (live.current && gen === attemptGen.current && !nextEntry.cancelled) {
                setProgressState({ stage, authKind: authKind ?? mode, transport: transport ?? null });
              }
            },
          ).finally(() => {
            if (pending.get(deviceId) === nextEntry) pending.delete(deviceId);
          });
          pending.set(deviceId, nextEntry);
          entry = nextEntry;
        }
        const session = await entry.promise;
        if (session && !entry.cancelled && gen === attemptGen.current) {
          adopt(session);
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
        // 仅当直接连接因安全码过期/无效被拒绝时清除本地记住标记，允许回退到授权框重新输入。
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
        const entry = pending.get(deviceId);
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
              adopt(resolved);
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
          const existing = sessions.get(deviceId);
          if (existing) {
            if (await invoke<boolean>("remote_network_proxy_active", { request: { proxyId: existing.proxy.id } })) adopt(existing);
            else await close();
          }
        }
        const [rememberedRes, ownedRes, statusRes] = await Promise.allSettled([
          invoke<boolean>("device_security_code_saved", { deviceId }),
          sameAccount !== undefined
            ? Promise.resolve(sameAccount)
            : invoke<boolean | null>("device_is_owned", { deviceId }).catch(() => null),
          invoke<SystemProxyStatus>("system_proxy_status"),
        ]);
        if (!live.current) return;
        if (rememberedRes.status === "fulfilled") setSaved(rememberedRes.value);
        if (ownedRes.status === "fulfilled") setIsOwned(ownedRes.value ?? undefined);
        if (statusRes.status === "fulfilled") setSystem(statusRes.value);
        else throw statusRes.reason;
        setAuthReady(true);
      });
    } else {
      setAuthReady(true);
    }
    return () => {
      live.current = false;
    };
  }, []);

  useEffect(() => {
    if (sameAccount !== undefined) setIsOwned(sameAccount);
  }, [sameAccount]);

  // Try existing credentials or a scoped approval before showing any form.
  useEffect(() => {
    if (!authReady || disabled || !setupRequested || proxy || working.current || pending.get(deviceId)) return;
    if (manualDisconnect.current || autoAttempted.current) return;
    void connect(isOwned === false && saved ? "security_code" : "reconnect");
  }, [authReady, disabled, setupRequested, proxy, isOwned, saved]);

  useEffect(() => {
    if (!proxy) return;
    let polling = false;
    let stopped = false;
    const poll = async () => {
      if (polling || stopped) return;
      polling = true;
      try {
        const active = await invoke<boolean>("remote_network_proxy_active", { request: { proxyId: proxy.id } });
        if (!stopped && live.current && !active) {
          await close();
          if (live.current) setNotice(tr("代理会话已结束", "Proxy session ended"));
        }
      } catch (e) {
        if (!stopped && live.current) setError(localizeError(e));
      } finally {
        polling = false;
      }
    };
    const timer = window.setInterval(() => void poll(), 1000);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [proxy?.id]);

  useEffect(() => {
    if (proxy && setupRequested) onReady?.();
  }, [Boolean(proxy), setupRequested]);

  const stageView = describeConnectionStage(progressState.stage, {
    deviceLabel: deviceId,
    toolZh: "网络代理",
    toolEn: "network proxy",
    authKind: progressState.authKind,
    transport: progressState.transport,
  });

  const checking = !authReady;
  const willAutoConnect = authReady && setupRequested && !manualStopped && !autoTried;
  const showConnectingProgress = connecting || willAutoConnect;

  const content = <div className="remote-proxy" aria-busy={busy}>
    <p className="hint">{tr("授权后将建立网络代理隧道。", "Authorizing the connection opens a network proxy tunnel.")}</p>
    {disabled ? <p role="status">{tr("请从另一台设备连接本机。", "Connect from another device.")}</p> : !proxy ? (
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
        <div className="remote-proxy-progress" role="status" aria-live="polite">
          <LoaderCircle size={16} className="spin" aria-hidden="true" />
          <div>
            <strong>{tr("正在检查连接信息…", "Checking connection details…")}</strong>
          </div>
        </div>
      ) : !needsAuthorization ? (
        <button className="primary" disabled={busy} onClick={() => void connect("reconnect")}>{tr("重新连接", "Reconnect")}</button>
      ) : <ToolAuthorization credential={credential} onCredential={setCredential} sameAccount={isOwned}
        saved={saved} busy={busy} connect={(mode, code) => void connect(mode, code)} />
    ) : <>
      <p role="status">SOCKS5 · <code>{proxy.mode === "lan" ? "0.0.0.0" : "127.0.0.1"}:{proxy.local_port}</code></p>
      {proxy.mode === "lan" && <><p className="hint">{tr("局域网客户端请使用本机的局域网 IP。", "LAN clients should use this computer’s LAN IP.")}</p><button type="button" className="outline" aria-expanded={reveal} onClick={() => setReveal(!reveal)}>{reveal ? tr("隐藏凭据", "Hide credentials") : tr("显示临时凭据", "Show temporary credentials")}</button>{reveal && <dl><dt>{tr("用户名", "Username")}</dt><dd><code>{proxy.username}</code></dd><dt>{tr("密码", "Password")}</dt><dd><code>{proxy.password}</code></dd></dl>}</>}
      {system?.supported && <label className="remote-proxy-check"><input type="checkbox" checked={system.enabled} disabled={busy} onChange={e => { const enabled = e.target.checked; void run(async () => { const value = await invoke<SystemProxyStatus>("set_remote_system_proxy", { request: { proxyId: proxy.id, enabled } }); if (live.current && listener.current === proxy.id) setSystem(value);
        else if (enabled && sessions.get(deviceId)?.proxy.id !== proxy.id) await invoke("set_remote_system_proxy", { request: { proxyId: proxy.id, enabled: false } }).catch(() => {}); }); }} />{tr("设为系统 SOCKS 代理", "Use system SOCKS proxy")}</label>}
      <button type="button" className="outline" disabled={busy} onClick={() => void run(close)}>{tr("停止并断开", "Stop and disconnect")}</button>
    </>}
    {system?.detail && <p className="hint">{system.detail}</p>}
    {system?.enabled && !proxy && <button type="button" disabled={busy} onClick={() => void run(async () => { setSystem(await invoke<SystemProxyStatus>("restore_system_proxy")); })}>{tr("恢复系统代理", "Restore system proxy")}</button>}
    <p className="hint">{tr("仅支持 TCP。关闭面板不会停止代理；授权到期或任一方断开时，代理会停止。系统代理仅影响遵循该设置的应用。", "TCP only. Closing this panel does not stop the proxy. It stops when authorization expires or either side disconnects. System proxy applies to apps that honor these settings.")}</p>
    {notice && <p role="status">{notice}</p>}{error && <p role="alert" className="connection-error">{error}</p>}
  </div>;
  return !proxy && renderSetup ? renderSetup(content) : content;
}
