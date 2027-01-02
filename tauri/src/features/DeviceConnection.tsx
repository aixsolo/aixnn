import { shouldReplaceDesktopSession } from "./desktopRecovery";
import { LinuxVideoNotice } from "./LinuxVideoHealth";
import { startDesktopStream } from "./desktopStream";
import { remoteIdleMinutes } from "./remoteIdle";
import { LocalSessionSettings } from "./LocalSessionSettings";
import { DeviceAiZone } from "./DeviceAiZone";
import { DevicePowerDialog, DevicePowerMenu, type PowerAction } from "./DevicePower";
import { DeviceAixControl } from "./AixControlComponent";
import { RemoteUsb } from "./RemoteUsb";
import { RemoteCollaboration } from "./RemoteCollaboration";
import { RemoteVoice } from "./RemoteVoice";
import { RemoteCamera } from "./RemoteCamera";
import { RemoteMirror } from "./RemoteMirror";
import { RemoteAudio } from "./RemoteAudio";
import { RemoteFiles } from "./RemoteFiles";
import { useDesktopFileDrop } from "./DesktopDropTransfer";
import { RemoteProxy } from "./RemoteProxy";
import { RemoteForward } from "./RemoteForward";
import { isMobilePlatform } from "./platform";
import { MobileDesktop } from "./MobileDesktop";
import type { MobileInput } from "./MobileDesktopInput";
import { RemoteDesktopCanvas, renderDesktopFrame as renderFrame } from "./RemoteDesktopCanvas";
import { deviceLink } from "./deviceLinks";
import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { ModalShell } from "../components/ui";
import { DeviceOsIcon, deviceOsLabel, FtpIcon, RemoteControlIcon, SshIcon, ToolGlyph } from "../components/DeviceIcons";
import { SpiderLogo } from "../components/SpiderLogo";
import { invoke as invokeTauri } from "@tauri-apps/api/core";
import { UserCheck, Bot, Usb, Cable, Camera, ChevronRight, Eye, EyeOff, Info, ScreenShare, ArrowLeft, Clipboard, Command, Copy, Folder, HardDrive, KeyRound, Link2, LoaderCircle, Lock, Maximize2, Minimize2, Minus, Monitor, Pencil, Power, RefreshCw, ShieldAlert, ShieldCheck, SlidersHorizontal, Sparkles, Users, Volume2, VolumeX, X, Zap } from "lucide-react";
import { rememberDevicePlatform, useDevicePlatforms } from "./devicePlatforms";
import type { DeviceConnectionInfo, RemoteCtunSession, RemoteCtunWorkspace, RemoteDesktopFrame, RemoteDisplayDescriptor, Grant } from "../types";
import { emptyRemoteCtunWorkspace, isHeadlessFormFactor } from "../types";
import { tr, useI18n, localizeError } from "../i18n";
import { controlPlaneHost, magicDnsHost } from "./sshEndpoint";
import { DeviceAccessSettings } from "./DeviceAccessSettings";
import { DraggableSessionDock } from "./DraggableSessionDock";
import {
  RemotePrivacyPanel,
  type HostControlState,
  type HostPeripheralDetails,
  type RemotePrivacyController,
} from "./RemotePrivacyPanel";
import { connectionCredential, ToolAuthorization, type ConnectAuthMode } from "./ToolAuthorization";
import {
  createAttemptId,
  describeConnectionStage,
  requiresToolAuthorization,
  waitingForApproval,
  isCredentialAuthFailure,
  isSameAccountDeniedError,
  cancelApprovalWait,
  subscribeConnectProgress,
  type ConnectionStage,
} from "./connectionProgress";
import "./RemoteSessionWindow.css";
import "./DevicePanel.css";

const RemoteTerminal = lazy(() => import("./RemoteTerminal").then(module => ({ default: module.RemoteTerminal })));

export type DeviceTool = "usb" | "extended" | "voice" | "proxy" | "desktop" | "terminal" | "files" | "info" | "forward" | "view" | "camera" | "mirror" | "microphone" | "ai" | "control_mcp";
type Tab = DeviceTool;
type Props = {
  targetDeviceId: string; targetDeviceName: string; targetFormFactor?: string | null; targetOwned?: boolean; deviceId: string; refreshKey: number;
  onSignIn: () => void; onManageDevices: () => void;
  onMobileSessionEnd?: (reason: "exit" | "disconnected" | "timeout" | "idle") => void;
  standalone?: boolean; initialTool?: DeviceTool; initialCredential?: string; autoConnect?: boolean; onOpenRemote?: (session: RemoteCtunSession, tool: DeviceTool) => Promise<void>; onFocusRemote?: (deviceId: string, tool: DeviceTool) => Promise<boolean>; onOpenCompanionWindow?: (tool: DeviceTool) => Promise<string>; requestKey?: number; activeWorkspace?: boolean; suspended?: boolean; onWorkspace?: () => void;
  remoteCtunWorkspace: RemoteCtunWorkspace; onRemoteCtunWorkspaceChange: (workspace: RemoteCtunWorkspace) => void;
  onFirstPicture?: (ctunId: string) => void;
  onConnectionEstablished?: () => void;
  onConnectingChange?: (connecting: boolean, tool?: DeviceTool | null) => void;
  onActiveToolChange?: (tool: DeviceTool | null) => void;
  activeGrantCount?: number; debugGrants?: Grant[]; onDebug?: () => void;
  onOpenAiNetwork?: () => void;
  onAudioStateChange?: (state: { permitted: boolean; phase: "off" | "starting" | "running"; toggle: () => void }) => void;
  onPrivacyControllerChange?: (controller: RemotePrivacyController | null) => void;
  onDeviceInfoChange?: (info: DeviceConnectionInfo | null) => void;
  onConnectionLost?: (reason?: "idle" | "lost", idleMinutes?: number, failure?: string) => void;
  rttMs?: number | null;
  transportLabel?: string;
  deviceRemark?: string;
  onEditRemark?: () => void;
  onMinimizeWindow?: () => void;
};
type ResolutionPreset = "auto" | "2560x1440" | "1920x1080" | "1600x900" | "1366x768" | "1280x720";
type DisplayModeOption = { width: number; height: number; refresh_hz?: number | null; current: boolean };
type DisplayModesPayload = { display_index: number; current?: DisplayModeOption | null; modes: DisplayModeOption[] };
type HostSystemAction = "lock_screen" | "task_manager" | "ctrl_alt_del" | "sign_out" | PowerAction | "open_display_settings" | "open_sound_settings";
function parseResolutionCap(preset: ResolutionPreset): { maxWidth: number | null; maxHeight: number | null } {
  if (preset === "auto") return { maxWidth: null, maxHeight: null };
  const [w, h] = preset.split("x").map(Number);
  return Number.isFinite(w) && Number.isFinite(h) ? { maxWidth: w, maxHeight: h } : { maxWidth: null, maxHeight: null };
}
function resolutionTagLabel(preset: ResolutionPreset): string {
  switch (preset) {
    case "2560x1440": return "2K";
    case "1920x1080": return "1080p";
    case "1600x900": return "900p";
    case "1366x768": return "768p";
    case "1280x720": return "720p";
    default: return tr("自适应", "Auto");
  }
}
// 远程连接中的扩展屏默认通过会话设置内的「扩展屏管理」(LocalSessionSettings) 管理，不再作为独立设备工具入口暴露。
const connectionTool = (tool?: DeviceTool): DeviceTool | undefined => tool === "info" || tool === "extended" ? undefined : tool && ["camera", "microphone", "voice"].includes(tool) ? "desktop" : tool;
const opensRemoteWindow = (tool: DeviceTool) => ["desktop", "view", "files", "camera", "mirror"].includes(tool);
// CLI / headless devices have no windowing environment, so GUI-only tools are excluded.
const HEADLESS_EXCLUDED_TOOLS: ReadonlySet<DeviceTool> = new Set(["desktop", "view", "mirror", "extended", "camera", "microphone", "voice"]);
const tabs = [
  ["desktop", RemoteControlIcon, "远程控制", "Remote control"],
  ["files", FtpIcon, "文件传输", "Files"],
  ["terminal", SshIcon, "SSH", "SSH"],
  ["view", Eye, "观看模式", "View only"],
  ["mirror", ScreenShare, "无线投屏", "Wireless cast"],
  ["forward", Cable, "端口转发", "Port forward"],
  ["proxy", Link2, "网络代理", "Network proxy"],
  ["usb", Usb, "远程 USB", "Remote USB"],
  ["ai", Sparkles, "AI 工具分享", "AI Tool Sharing"],
  ["control_mcp", Bot, "智能体控制 (MCP)", "Agent Control (MCP)"],
] as const;
const portal = (content: ReactNode) => typeof document === "undefined" ? content : createPortal(content, document.body);
const connectionTips = [
  ["设备连接建立后，被控端仍可在连接控制栏实时调整允许的操作权限。", "After connecting, the target device can still adjust allowed permissions in connection controls."],
  ["文件传输和远程桌面可以分开打开，不必先断开当前会话。", "Files and remote desktop can be opened separately without dropping the session."],
  ["关闭这个窗口会结束这次连接，不会残留未关闭的控制会话。", "Closing this window ends this connection without leaving an active control session behind."],
] as const;
type LinkProgress = { stage: ConnectionStage | null; authKind?: string | null; transport?: string | null; tool: Tab | null };
function ConnectionTransition({ waitingForPicture, stage, authKind, transport, deviceLabel, toolZh, toolEn, secured, onCancel }: { waitingForPicture?: boolean; stage: ConnectionStage | null; authKind?: string | null; transport?: string | null; deviceLabel: string; toolZh: string; toolEn: string; secured: boolean; onCancel: () => void }) {
  const [progress, setProgress] = useState(8);
  const [tip, setTip] = useState(0);
  const effectiveStage: ConnectionStage | null = secured ? "opening_workspace" : stage;
  const stageView = describeConnectionStage(effectiveStage, { deviceLabel, toolZh, toolEn, authKind, transport });
  const waitingForHuman = waitingForApproval(effectiveStage);
  // 未收到阶段事件前保持初始基准 8%，收到真实后端阶段事件后按实际阶段下限平滑推进进度条。
  const stageFloor = effectiveStage ? stageView.floorPercent : 8;
  useEffect(() => {
    if (stage && !secured) {
      // 等待主设备或被控端人工确认时将进度回落/锚定在当前阶段基准，避免虚高到 84%。
      setProgress(current => waitingForHuman ? stageView.floorPercent : Math.max(current, stageView.floorPercent));
    }
  }, [stage, secured, waitingForHuman, stageView.floorPercent]);
  useEffect(() => {
    const reduce = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (waitingForHuman) {
      setProgress(stageFloor);
      return;
    }
    if (reduce) { setProgress(secured ? 100 : Math.max(78, stageFloor)); return; }
    const started = performance.now();
    const id = window.setInterval(() => {
      const elapsed = performance.now() - started;
      setProgress(current => secured
        ? Math.min(100, current + Math.max(0.7, (100 - current) * 0.14))
        : Math.max(current, Math.min(88, Math.max(stageFloor, 8 + (1 - Math.exp(-elapsed / 5200)) * 76))));
    }, 80);
    return () => window.clearInterval(id);
  }, [secured, stageFloor, waitingForHuman]);
  useEffect(() => {
    if (waitingForHuman) return;
    const id = window.setInterval(() => setTip(index => (index + 1) % connectionTips.length), 4500);
    return () => window.clearInterval(id);
  }, [waitingForHuman]);
  const shown = Math.min(waitingForPicture ? 96 : 100, Math.round(progress));
  const title = waitingForPicture ? tr("正在等待远端画面…", "Waiting for the remote desktop…") : authKind === "checking" ? tr("正在检查连接信息…", "Checking connection details…") : stageView.title;
  const pending = stageView.detail;
  return portal(<div className={`connection-transition${secured ? " is-ready" : waitingForHuman ? " is-approval" : ""}`} role="status" aria-live="polite">
    <div className="connection-transition-field" aria-hidden="true" />
    <svg className="connection-transition-waves" viewBox="0 0 1200 160" preserveAspectRatio="none" aria-hidden="true">
      <path d="M0 90 C 160 40, 300 130, 500 86 S 860 30, 1200 84" />
      <path d="M0 112 C 200 62, 380 148, 620 100 S 960 52, 1200 108" />
      <path d="M0 132 C 240 92, 460 158, 720 124 S 1020 78, 1200 128" />
    </svg>
    {/* 连接遮罩中心改用毛绒蜘蛛图标，呼应桌面端与官网暖心卡通品牌识别 */}
    <div className="connection-mark" aria-hidden="true">{waitingForHuman ? <UserCheck size={38} /> : <SpiderLogo size={56} className="connection-spider-logo" />}</div>
    {waitingForHuman && <strong className="approval-headline">{tr("正在等待同意", "Waiting for approval")}</strong>}
    <p className="connection-transition-status">{waitingForHuman ? deviceLabel : title}<span>{shown}%</span></p>
    <div className={`connection-meter${secured ? "" : " is-waiting"}`} role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={shown} aria-label={title}>
      <span className="connection-meter-fill" style={{ width: `${shown}%` }}><i /></span>
    </div>
    <ol className="connection-steps" aria-label={tr("连接阶段", "Connection stages")}>
      {stageView.steps.map(item => (
        <li key={item.id} className={`connection-step is-${item.state}`}>
          <span className="connection-step-dot" aria-hidden="true" />
          <span>{item.label}</span>
        </li>
      ))}
    </ol>
    <p className={`connection-secure${secured ? " is-ready" : ""}`}>{secured ? <ShieldCheck size={16} aria-hidden="true" /> : !waitingForHuman && <LoaderCircle size={16} className="spin" aria-hidden="true" />}{waitingForPicture ? tr("画面就绪后将自动打开", "The desktop will open when the first frame is ready") : secured ? tr("加密通道已经建立，可以继续", "Encrypted channel is ready") : pending}</p>
    <button type="button" className="primary connection-transition-cancel" onClick={onCancel}>{tr("取消", "Cancel")}</button>
    {!waitingForHuman && <footer className="connection-tip"><strong>{tr("连接提示", "Connection notes")}</strong><p key={tip}>{tr(connectionTips[tip][0], connectionTips[tip][1])}</p></footer>}
  </div>);
}
type Step = "chooser" | "params" | "workspace" | "closed";
export function DeviceConnection(props: Props) {
  useI18n();
  const initialSelection = (() => {
    const initial = connectionTool(props.initialTool);
    const knownHeadless = props.targetDeviceId !== props.deviceId && isHeadlessFormFactor(props.targetFormFactor);
    return !props.standalone && knownHeadless && initial && HEADLESS_EXCLUDED_TOOLS.has(initial)
      ? null
      : initial ?? null;
  })();
  const [selection, setSelection] = useState<{ target: string; tab: Tab | null }>({ target: props.targetDeviceId, tab: initialSelection });
  const tab = selection.target === props.targetDeviceId ? selection.tab : null;
  const [step, setStep] = useState<Step>(props.standalone && initialSelection ? "workspace" : initialSelection ? "params" : "chooser");
  const [handoff, setHandoff] = useState<{ session: RemoteCtunSession; tool: Tab; busy: boolean; error: string } | null>(null);
  const [link, setLink] = useState<LinkProgress | null>(null);
  const cancelLink = useRef<() => void>(() => {});
  const handoffRef = useRef(handoff);
  handoffRef.current = handoff;
  const mounted = useRef(true);
  const opening = useRef(false);
  const handoffToken = useRef(0);
  const workspaceTabRef = useRef<Tab | null>(null);
  useEffect(() => { workspaceTabRef.current = null; }, [props.targetDeviceId]);
  useEffect(() => { mounted.current = true; return () => {
    mounted.current = false;
    const pending = handoffRef.current;
    if (pending) void invokeTauri("cancel_remote_session_handoff", { ctunId: pending.session.id }).catch(() => {});
  }; }, []);
  const [transitionNotice, setTransitionNotice] = useState<{ target: string; text: string } | null>(null);
  useEffect(() => {
    setTransitionNotice(null);
    setSelection({ target: props.targetDeviceId, tab: initialSelection });
    setStep(props.standalone && initialSelection ? "workspace" : initialSelection ? "params" : "chooser");
  }, [props.targetDeviceId, props.requestKey, props.targetFormFactor, props.standalone]);
  const sessionId = props.remoteCtunWorkspace.source_device_id === props.targetDeviceId
    ? props.remoteCtunWorkspace.direct_ctun?.id ?? "" : "";
  const openWorkspace = () => { setStep("workspace"); props.onWorkspace?.(); };
  const openRemote = async (session: RemoteCtunSession, tool: Tab) => {
    if (!props.onOpenRemote || opening.current) return;
    opening.current = true;
    const token = handoffToken.current;
    const preserveMain = Boolean(
      props.remoteCtunWorkspace.source_device_id === props.targetDeviceId &&
      props.remoteCtunWorkspace.direct_ctun &&
      props.remoteCtunWorkspace.direct_ctun.id !== session.id
    );
    handoffRef.current = { session, tool, busy: true, error: "" };
    setHandoff(handoffRef.current);
    if (!preserveMain) {
      props.onRemoteCtunWorkspaceChange({ ...emptyRemoteCtunWorkspace(), source_device_id: props.targetDeviceId, capability: "device.connect", direct_ctun: session });
    }
    try {
      try {
        await props.onOpenRemote(session, tool);
      } catch (reason) {
        // Native timeout returns the still-authorized session to this window.
        // Reopen it once without issuing another connect or approval request.
        if ((tool !== "desktop" && tool !== "view") ||
            String(reason).replace(/^Error: /, "") !== "Remote desktop first picture timed out" ||
            !mounted.current || token !== handoffToken.current) throw reason;
        await props.onOpenRemote(session, tool);
      }
      if (!mounted.current || token !== handoffToken.current) {
        if (!mounted.current) await invokeTauri("cancel_remote_session_handoff", { ctunId: session.id }).catch(() => {});
        return;
      }
      handoffRef.current = null;
      setHandoff(null);
      if (preserveMain) {
        if (props.activeWorkspace && workspaceTabRef.current) {
          setSelection({ target: props.targetDeviceId, tab: workspaceTabRef.current });
          setStep("workspace");
        } else {
          setStep("closed");
        }
      } else {
        setStep("closed");
        props.onRemoteCtunWorkspaceChange(emptyRemoteCtunWorkspace());
        // 独立窗口成功接管会话后，主窗口退出空白工具面板回到设备列表，避免主窗口残留空视图。
        if (props.activeWorkspace) props.onManageDevices();
      }
    } catch (reason) {
      if (!mounted.current) await invokeTauri("cancel_remote_session_handoff", { ctunId: session.id }).catch(() => {});
      else if (token === handoffToken.current) setHandoff({ session, tool, busy: false, error: localizeError(reason) });
    } finally { opening.current = false; }
  };
  const cancelHandoff = async () => {
    if (!handoff) return;
    handoffToken.current += 1;
    const clearMain = !props.remoteCtunWorkspace.direct_ctun || props.remoteCtunWorkspace.direct_ctun.id === handoff.session.id;
    setHandoff({ ...handoff, busy: true, error: "" });
    try {
      await invokeTauri("cancel_remote_session_handoff", { ctunId: handoff.session.id });
      handoffRef.current = null;
      if (clearMain) props.onRemoteCtunWorkspaceChange(emptyRemoteCtunWorkspace());
      setHandoff(null); setStep("chooser");
    } catch (reason) {
      if (/unknown or closed ctun|expired|no longer active/i.test(String(reason))) {
        handoffRef.current = null;
        if (clearMain) props.onRemoteCtunWorkspaceChange(emptyRemoteCtunWorkspace());
        setHandoff(null); setStep("chooser");
      } else setHandoff({ ...handoff, busy: false, error: localizeError(reason) });
    }
  };
  const phaseTool = tabs.find(item => item[0] === (handoff?.tool ?? link?.tool ?? tab));
  const toolZh = phaseTool?.[2] ?? "远程会话";
  const toolEn = (phaseTool?.[3] ?? "the remote session").toLowerCase();
  const deviceLabel = props.targetDeviceName || props.targetDeviceId;
  const secured = Boolean(handoff?.busy);
  const transition = (link || secured) ? <ConnectionTransition waitingForPicture={secured && (handoff?.tool === "desktop" || handoff?.tool === "view")} secured={secured} stage={link?.stage ?? null} authKind={link?.authKind ?? null} transport={link?.transport ?? null} deviceLabel={deviceLabel} toolZh={toolZh} toolEn={toolEn} onCancel={() => { if (secured) void cancelHandoff(); else cancelLink.current(); }} /> : null;
  if (handoff?.busy) return <>{transition}</>;
  if (handoff) return portal(<ModalShell closeDisabled={handoff.busy} title={tr("打开远程窗口", "Open remote window")} icon={<ToolGlyph tool={handoff.tool} size={18} />} close={() => { if (!handoff.busy) void cancelHandoff(); }}>
    <p>{props.targetDeviceName || props.targetDeviceId}</p>
    <p role="status">{handoff.busy ? tr("连接已成功，正在打开远程窗口…", "Connected. Opening the remote window…") : tr("连接已保留，可以重试打开窗口或结束连接。", "The connection is kept here. Retry opening the window or end the connection.")}</p>
    {handoff.error && <p className="connection-error" role="alert">{handoff.error}</p>}
    <div className="modal-actions"><button className="outline" disabled={handoff.busy} onClick={() => void cancelHandoff()}>{tr("结束连接", "End connection")}</button><button className="primary" disabled={handoff.busy} onClick={() => void openRemote(handoff.session, handoff.tool)}>{tr("重试打开窗口", "Retry opening window")}</button></div>
  </ModalShell>);
  return <>{transition}<DeviceConnectionSession key={JSON.stringify([props.deviceId, props.targetDeviceId, sessionId])} {...props} onRemoteConnected={props.onOpenRemote && !props.standalone ? openRemote : undefined} onLinkPhase={setLink} cancelLink={cancelLink} workspaceTabRef={workspaceTabRef} tab={tab} setTab={tab => { setSelection({ target: props.targetDeviceId, tab }); setStep(tab ? "params" : "chooser"); }} step={step} setStep={setStep} openWorkspace={openWorkspace} sessionNotice={transitionNotice?.target === props.targetDeviceId ? transitionNotice.text : ""} onSessionNotice={text => setTransitionNotice({ target: props.targetDeviceId, text })} /></>;
}
function DeviceConnectionSession({ standalone = false, onFirstPicture, onRemoteConnected, onFocusRemote, onOpenCompanionWindow, onOpenAiNetwork, onAudioStateChange, onPrivacyControllerChange, onDeviceInfoChange, onConnectionLost, onActiveToolChange, rttMs, transportLabel, deviceRemark, onEditRemark, onMinimizeWindow, tab, setTab, step, setStep, openWorkspace, workspaceTabRef, activeWorkspace = true, suspended = false, sessionNotice, onSessionNotice, onConnectionEstablished, onConnectingChange, onLinkPhase, cancelLink, initialCredential, autoConnect = false, requestKey = 0, targetDeviceId, targetDeviceName, targetFormFactor, targetOwned, deviceId, refreshKey, onSignIn, onManageDevices, onMobileSessionEnd, remoteCtunWorkspace: workspace, onRemoteCtunWorkspaceChange: update }: Props & { onRemoteConnected?: (session: RemoteCtunSession, tool: Tab) => Promise<void>; onLinkPhase?: (phase: LinkProgress | null) => void; cancelLink?: { current: () => void }; workspaceTabRef: { current: Tab | null }; tab: Tab | null; setTab: (tab: Tab | null) => void; step: Step; setStep: (step: Step) => void; openWorkspace: () => void; sessionNotice: string; onSessionNotice: (notice: string) => void }) {
  useI18n();
  const { resolveOs } = useDevicePlatforms();
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  const infoPanelRef = useRef<HTMLElement>(null);
  useEffect(() => { setInfoOpen(false); }, [targetDeviceId, step]);
  const [settingsTarget, setSettingsTarget] = useState<HTMLDivElement | null>(null);
  const [collabTarget, setCollabTarget] = useState<HTMLDivElement | null>(null);
  const settingsPanel = useRef<HTMLElement>(null);
  useEffect(() => { if (settingsOpen) settingsPanel.current?.focus(); }, [settingsOpen]);
  const [fullscreen, setFullscreen] = useState(false);
  // Mirror standalone fullscreen state onto <html> so CSS can strip outer frames edge-to-edge.
  useEffect(() => {
    const root = typeof document !== "undefined" ? document.documentElement : null;
    if (!root?.classList) return;
    root.classList.toggle("remote-session-fullscreen", Boolean(standalone && fullscreen));
    return () => { root.classList.remove("remote-session-fullscreen"); };
  }, [standalone, fullscreen]);
  const [credential, setCredential] = useState("");
  const [saved, setSaved] = useState(false);
  const [sameAccount, setSameAccount] = useState<boolean | undefined>(targetOwned === true ? true : undefined);
  const [connectStage, setConnectStage] = useState<{ stage: ConnectionStage | null; authKind?: string | null; transport?: string | null } | null>(null);
  const [serverHost, setServerHost] = useState<string | null>(null);
  const [accessReady, setAccessReady] = useState(false);
  const autoAttempted = useRef(false);
  // 配合 autoAttempted ref 同步记录自动连接是否已触发，用于渲染阶段精确判断“即将自动建链”状态并隐藏凭据输入框。
  const [autoTried, setAutoTried] = useState(false);
  const [needsAuthorization, setNeedsAuthorization] = useState(false);
  const autoConnectFired = useRef<number | null>(null);
  const lastActivityRef = useRef<number>(Date.now());
  const focusCheckPendingKey = useRef("");
  // 记录当前渲染期仍有效的探测 key：accessReady 等无关依赖变化时保留同一 key 的在途探测，仅在退出参数页或切换目标/工具时失效丢弃。
  const focusCheckExpectedKey = useRef("");
  // 用 React state 记录已完成重聚焦探测的 key：仅靠 ref 在 accessReady 已就绪时不会触发 effect 重跑，
  // 从而导致从功能选择器发起无线投屏（或关闭后第二次发起）毫无响应。
  const [focusCheckResolvedKey, setFocusCheckResolvedKey] = useState("");
  const connectWorking = useRef(false);
  const attemptGeneration = useRef(0);
  const currentAttempt = useRef<string>();
  const abandonAttempt = () => {
    cancelApprovalWait(currentAttempt.current);
    currentAttempt.current = undefined;
    attemptGeneration.current += 1;
  };
  const [connecting, setConnecting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  // 统一根据当前设备 ID 与控制面域名派生 MagicDNS，供详情弹窗一键复制。
  const deviceMagicDns = magicDnsHost(targetDeviceId, serverHost);
  const [error, setError] = useState("");
  const [info, setInfo] = useState<DeviceConnectionInfo | null>(null);
  const [alias, setAlias] = useState("");
  const [notice, setNotice] = useState("");
  const [frame, setFrame] = useState<RemoteDesktopFrame | null>(null);
  const [painted, setPainted] = useState(false);
  const pictureReported = useRef(false);
  const [frameError, setFrameError] = useState("");
  const [displays, setDisplays] = useState<RemoteDisplayDescriptor[]>([]);
  const [display, setDisplay] = useState(0);
  const [desktopRefreshNonce, setDesktopRefreshNonce] = useState(0);
  const [annotating, setAnnotating] = useState(false);
  const [desktopQuality, setDesktopQuality] = useState(85);
  const previewCanvas = useRef<HTMLCanvasElement | null>(null);
  const [previewRate, setPreviewRate] = useState("");
  const [desktopFps, setDesktopFps] = useState(60);
  const [desktopResolution, setDesktopResolution] = useState<ResolutionPreset>("auto");
  const [desktopFitMode, setDesktopFitMode] = useState<"fill" | "contain">("fill");
  const [inputLocked, setInputLocked] = useState(false);
  const [activeFlyout, setActiveFlyout] = useState<"display" | "control" | "devices" | "collab" | "privacy" | null>(null);
  const [flyoutTop, setFlyoutTop] = useState(112);
  const [hostControl, setHostControl] = useState<HostControlState | null>(null);
  const [loadingHostState, setLoadingHostState] = useState(false);
  const [peripherals, setPeripherals] = useState<HostPeripheralDetails | null>(null);
  const [loadingPeripherals, setLoadingPeripherals] = useState(false);
  // 隐私面板独立反馈与错误通道：防止桌面帧超时刷屏污染隐私状态，也避免隐私 RPC 错误被静默吞掉。
  const [privacyNotice, setPrivacyNotice] = useState("");
  const [privacyError, setPrivacyError] = useState("");
  const privacyNoticeTimerRef = useRef<number | null>(null);
  const [remoteDisplayModes, setRemoteDisplayModes] = useState<DisplayModesPayload | null>(null);
  const [loadingDisplayModes, setLoadingDisplayModes] = useState(false);
  const [pendingDangerAction, setPendingDangerAction] = useState<"sign_out" | "restart" | null>(null);
  const [powerAction, setPowerAction] = useState<PowerAction | null>(null);
  // Only release the temporary control connection, never the user's existing workspace.
  const [powerSessionId, setPowerSessionId] = useState("");
  useEffect(() => {
    if (powerSessionId) return () => {
      void invokeTauri("close_remote_ctun_session", { ctunId: powerSessionId }).catch(() => {});
    };
  }, [powerSessionId]);
  useEffect(() => {
    setPowerAction(null);
    setPowerSessionId("");
  }, [requestKey, step]);
  const shortcutSequenceRef = useRef(900_000);
  const [clipboard, setClipboard] = useState("");
  const [clipboardSync, setClipboardSync] = useState(false);
  const [systemAudioPhase, setSystemAudioPhase] = useState<"off" | "starting" | "running">("off");
  const systemAudioControlRef = useRef<{ toggle: () => void } | null>(null);
  const alive = useRef(true);
  // 记录当前工具页签，避免在 SSH 等静态配置页上因后台设备探测轮询超时显示干扰报错。
  const lastDeviceReply = useRef(0);
  const tabRef = useRef<Tab | null>(tab);
  tabRef.current = tab;
  const connectingCallback = useRef(onConnectingChange);
  connectingCallback.current = onConnectingChange;
  const linkPhase = useRef(onLinkPhase);
  linkPhase.current = onLinkPhase;
  const publishLink = (phase: LinkProgress | null) => {
    setConnectStage(phase ? { stage: phase.stage, authKind: phase.authKind, transport: phase.transport } : null);
    linkPhase.current?.(phase);
  };
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; abandonAttempt(); connectingCallback.current?.(false, null); linkPhase.current?.(null); };
  }, []);
  // Keyed session teardown invalidates both late results and queued native calls.
  const invoke = async <T,>(command: string, args?: Record<string, unknown>): Promise<T> => {
    if (!alive.current) throw new Error("Device session changed");
    const result = await invokeTauri<T>(command, args);
    if (!alive.current) throw new Error("Device session changed");
    return result;
  };
  const connected = Boolean(workspace.source_device_id === targetDeviceId && workspace.direct_ctun);
  const ctunId = connected ? workspace.direct_ctun!.id : "";
  const local = targetDeviceId === deviceId;
  const targetHeadless = !local && (isHeadlessFormFactor(targetFormFactor) || Boolean(info?.headless) || isHeadlessFormFactor(info?.form_factor));
  const visible = activeWorkspace && step === "workspace" && !suspended;
  const mobileDesktop = !standalone && isMobilePlatform() && (tab === "desktop" || tab === "view");
  const endingMobile = useRef(false);
  const finishMobile = (reason: "exit" | "disconnected" | "timeout" | "idle") => {
    setStep("closed");
    update(emptyRemoteCtunWorkspace());
    if (onMobileSessionEnd) onMobileSessionEnd(reason);
    else onManageDevices();
  };
  const exitMobile = async () => {
    if (endingMobile.current) return true;
    endingMobile.current = true;
    try {
      if (ctunId) await invoke("close_remote_ctun_session", { ctunId });
    } catch (reason) {
      if (!/unknown or closed CTUN|connection is closed/i.test(String(reason))) {
        endingMobile.current = false;
        return false;
      }
    }
    if (alive.current) finishMobile("exit");
    return true;
  };
  const special = tab === "usb" || tab === "forward" || tab === "proxy" || tab === "ai" || tab === "control_mcp";
  const needsConnection = Boolean(tab && !special && tab !== "info" && !local);
  const permits = (key: "collaboration" | "voice" | "desktop" | "screenshot" | "mouse" | "keyboard" | "clipboard" | "files" | "ssh" | "audio" | "camera" | "microphone" | "mirror") => Boolean(connected && info?.permissions?.[key]);
  const requiredPerm = tab === "terminal" ? "ssh" : tab === "view" ? "desktop" : tab === "desktop" || tab === "files" || tab === "camera" || tab === "mirror" || tab === "microphone" || tab === "voice" ? tab : null;
  const separateWindowConnect = Boolean(connected && needsConnection && onRemoteConnected && tab && opensRemoteWindow(tab) && info !== null && requiredPerm && !permits(requiredPerm));
  useEffect(() => {
    if (step === "workspace" && tab && (!requiredPerm || permits(requiredPerm))) workspaceTabRef.current = tab;
  }, [step, tab, requiredPerm, connected, info]);
  useEffect(() => {
    onActiveToolChange?.(tab);
  }, [tab]);
  useEffect(() => {
    if (standalone) { setAccessReady(true); setSignedIn(true); return; }
    let disposed = false;
    abandonAttempt(); connectWorking.current = false; setConnecting(false); onConnectingChange?.(false, null); publishLink(null);
    setSaved(false); setSameAccount(targetOwned === true ? true : undefined); setSignedIn(false); setAccessReady(false); autoAttempted.current = false; setAutoTried(false); setNeedsAuthorization(false);
    void invoke<{ authenticated: boolean; base_url?: string }>("control_plane_config").then(async config => {
      if (disposed) return; setSignedIn(config.authenticated); setServerHost(controlPlaneHost(config.base_url));
      if (config.authenticated) {
        const [remembered, owned] = await Promise.all([
          invoke<boolean>("device_security_code_saved", { deviceId: targetDeviceId }),
          targetOwned === true
            ? Promise.resolve(true)
            : invoke<boolean | null>("device_is_owned", { deviceId: targetDeviceId }).catch(() => null),
        ]);
        if (!disposed) {
          setSaved(remembered);
          setSameAccount(owned ?? undefined);
        }
      }
    }).catch(reason => { if (!disposed) setError(localizeError(reason)); }).finally(() => { if (!disposed) setAccessReady(true); });
    return () => { disposed = true; };
  }, [targetDeviceId, refreshKey, requestKey, standalone, targetOwned]);
  useEffect(() => {
    const keepPollingInStandalone = standalone && Boolean(ctunId);
    if ((!ctunId && !local) || (!keepPollingInStandalone && !visible && ((step !== "params" && step !== "chooser") || suspended))) { setInfo(null); setFrame(null); return; }
    let disposed = false, running = false;
    // 与桌面帧共享协议串行锁时，弱网中继下偶发或短时连续 device-info 超时并不代表 QUIC 断连；
    // 放宽至连续 10 次超时（约 2 分钟+）或硬断连错误才判定断开，最大程度避免存活会话被误踢。
    let timeoutStreak = 0;
    let hasLoadedInfo = false;
    lastDeviceReply.current = performance.now();
    const poll = async () => {
      if (running) return; running = true;
      try {
        const next = await invoke<DeviceConnectionInfo>(local ? "get_local_device_info" : "get_remote_device_info", local ? {} : { ctunId });
        if (!disposed) {
          if (timeoutStreak > 0) setError("");
          timeoutStreak = 0;
          hasLoadedInfo = true;
          lastDeviceReply.current = performance.now();
          setInfo(next);
        }
      }
      catch (reason) {
        if (!disposed) {
          // SSH 页展示的是基于设备 ID/MagicDNS 的连接指引，忽略后台信息轮询超时以免底部弹出报错。
          if (tabRef.current === "terminal") return;
          const raw = String(reason);
          // Quinn can close a single RPC stream while the desktop and the
          // connection are healthy. Allow the next heartbeat on that path.
          const streamEnded = /^(?:QUIC (?:read|write): |certificate setup: )?closed stream$/i.test(raw);
          const isHardLost = !streamEnded && /closed|expired|unavailable|connection lost|grant.*denied|revoked/i.test(raw);
          const isTimeout = streamEnded || (!isHardLost && /timed out/i.test(raw));
          if (isTimeout) {
            timeoutStreak += 1;
            if (timeoutStreak < 10) {
              if (!hasLoadedInfo || timeoutStreak >= 3) setError(localizeError(reason));
              return;
            }
          } else if (!isHardLost) {
            timeoutStreak = 0;
            setError(localizeError(reason));
            return;
          }
          if (mobileDesktop && !local) {
            if (endingMobile.current) return;
            endingMobile.current = true;
            void invokeTauri("close_remote_ctun_session", { ctunId }).catch(() => {});
            finishMobile(isTimeout ? "timeout" : "disconnected");
            return;
          }
          setError(localizeError(reason));
          onSessionNotice(tr("连接已结束，可以重新连接。", "Connection ended. You can connect again."));
          if (onConnectionLost) onConnectionLost("lost", undefined, streamEnded ? "Device information request timed out" : raw);
          else update(emptyRemoteCtunWorkspace());
        }
      }
      finally { running = false; }
    };
    void poll(); const timer = window.setInterval(() => void poll(), 1500);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [ctunId, local, targetDeviceId, visible, step, suspended, standalone, mobileDesktop]);
  useEffect(() => {
    if (!connected || local || !ctunId || (!standalone && !visible) || (tab !== "desktop" && tab !== "view")) return;
    // 每次检查时读取设置，其他窗口修改时无需重置空闲计时。
    lastActivityRef.current = Date.now();
    let lastMoveAt = 0;
    const touchActivity = () => {
      lastActivityRef.current = Date.now();
    };
    const touchMove = () => {
      const now = Date.now();
      if (now - lastMoveAt >= 2000) {
        lastMoveAt = now;
        lastActivityRef.current = now;
      }
    };
    const events: Array<[string, EventListener]> = [
      ["pointerdown", touchActivity],
      ["keydown", touchActivity],
      ["wheel", touchActivity],
      ["touchstart", touchActivity],
      ["pointermove", touchMove],
    ];
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      for (const [name, handler] of events) {
        window.addEventListener(name, handler, { passive: true });
      }
    }
    const idleTimer = window.setInterval(() => {
      const minutes = remoteIdleMinutes();
      if (Date.now() - lastActivityRef.current < minutes * 60_000) return;
      if (endingMobile.current) return;
      window.clearInterval(idleTimer);
      if (mobileDesktop) endingMobile.current = true;
      void invoke("close_remote_ctun_session", { ctunId }).catch(() => {});
      setFrame(null);
      if (mobileDesktop) finishMobile("idle");
      else if (onConnectionLost) onConnectionLost("idle", minutes);
      else update(emptyRemoteCtunWorkspace());
    }, 15000);
    return () => {
      window.clearInterval(idleTimer);
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        for (const [name, handler] of events) {
          window.removeEventListener(name, handler);
        }
      }
    };
  }, [connected, local, ctunId, standalone, visible, tab]);
  useEffect(() => {
    onDeviceInfoChange?.(info);
    if (info?.os) rememberDevicePlatform(targetDeviceId, info.os);
  }, [info, targetDeviceId]);
  useEffect(() => {
    onAudioStateChange?.({
      permitted: Boolean(connected && info?.permissions?.audio),
      phase: systemAudioPhase,
      toggle: () => systemAudioControlRef.current?.toggle(),
    });
  }, [connected, info?.permissions?.audio, systemAudioPhase]);
  useEffect(() => { setAlias(info?.alias ?? ""); }, [info?.alias, targetDeviceId]);
  const action = async (work: () => Promise<void>) => { if (!alive.current) return; setBusy(true); setError(""); try { await work(); } catch (reason) { if (alive.current) setError(localizeError(reason)); } finally { if (alive.current) setBusy(false); } };
  const connect = async (mode: ConnectAuthMode, provided?: string, purpose: "tool" | "power" = "tool") => {
    if (connectWorking.current || !accessReady) return;
    if (!signedIn) { onSignIn(); return; }
    const generation = ++attemptGeneration.current;
    const attemptId = createAttemptId();
    currentAttempt.current = attemptId;
    connectWorking.current = true;
    autoAttempted.current = true;
    setAutoTried(true);
    const requestedTool = purpose === "power" ? "desktop" : tab;
    publishLink({ stage: null, authKind: mode, transport: null, tool: requestedTool });
    setConnecting(true);
    onConnectingChange?.(true, requestedTool);
    setError("");
    onSessionNotice("");
    const unsubscribe = subscribeConnectProgress(event => {
      if (!alive.current || generation !== attemptGeneration.current) return;
      if (event.device_id !== targetDeviceId) return;
      if (event.attempt_id && event.attempt_id !== attemptId) return;
      publishLink({
        stage: event.stage,
        authKind: event.auth_kind ?? mode,
        transport: event.transport ?? null,
        tool: requestedTool,
      });
    });
    // Clear every temporary credential as soon as this attempt starts.
    setCredential("");
    try {
      const result = await invokeTauri<{ session: RemoteCtunSession; security_code_saved: boolean }>("connect_device", {
        deviceId: targetDeviceId,
        displayName: targetDeviceName,
        mode,
        credential: connectionCredential(mode, provided),
        requestedTool,
        attemptId,
      });
      if (!alive.current || generation !== attemptGeneration.current) { await invokeTauri("close_remote_ctun_session", { ctunId: result.session.id }); return; }
      setSaved(result.security_code_saved || (mode === "security_code" && saved));
      if (purpose === "power") {
        // Authorize a single command without opening a desktop or replacing another tool's session.
        const id = result.session.id;
        let keep = false;
        try {
          const remote = await invoke<DeviceConnectionInfo>("get_remote_device_info", { ctunId: id });
          if (generation !== attemptGeneration.current) return;
          if (!remote.permissions?.desktop || !remote.permissions.keyboard) {
            setNeedsAuthorization(true);
            setError(tr("对方尚未授权远程桌面和键盘控制。", "The device has not granted desktop and keyboard control."));
            return;
          }
          setPowerSessionId(id);
          keep = true;
        } finally {
          if (!keep) await invokeTauri("close_remote_ctun_session", { ctunId: id });
        }
        return;
      }
      onConnectionEstablished?.();
      if (result.security_code_saved) onSessionNotice(tr("已保存安全码，下次可直接使用。", "Security code saved. You can use it for your next connection."));
      else if (mode === "security_code") onSessionNotice(tr("已连接，但安全码未能记住；下次请重新输入。", "Connected. The code could not be remembered; enter it again next time."));
      else if (mode === "reconnect") onSessionNotice(tr("已使用现有授权连接。", "Connected using existing access."));
      else if (mode === "same_account") onSessionNotice(tr("已通过同账号授权连接。", "Connected using same-account authorization."));
      else onSessionNotice(tr("临时密码和目标设备授权不会保存，下次连接时需重新授权。", "Temporary passwords and target-device approvals are not saved. Authorize again for the next connection."));
      if (onRemoteConnected && tab && opensRemoteWindow(tab)) { await onRemoteConnected(result.session, tab); return; }
      update({ ...emptyRemoteCtunWorkspace(), source_device_id: targetDeviceId, capability: "device.connect", direct_ctun: result.session });
      openWorkspace();
    } catch (reason) {
      if (alive.current && generation === attemptGeneration.current) {
        const authorizationRequired = requiresToolAuthorization(reason);
        setNeedsAuthorization(authorizationRequired || needsAuthorization);
        if (mode === "reconnect" && authorizationRequired) setSaved(false);
        if (String(reason instanceof Error ? reason.message : reason) === "reconnect_authorization_required") return;
        if (isSameAccountDeniedError(reason)) {
          setSameAccount(false);
        }
        if ((mode === "security_code" || mode === "same_account") && isCredentialAuthFailure(reason)) {
          setSaved(false);
        }
        setError(localizeError(reason));
      }
    } finally {
      unsubscribe();
      if (currentAttempt.current === attemptId) currentAttempt.current = undefined;
      if (alive.current && generation === attemptGeneration.current) {
        connectWorking.current = false;
        setConnecting(false);
        onConnectingChange?.(false, null);
        publishLink(null);
      }
    }
  };
  // Only acquire a session here. Power commands still require explicit confirmation.
  useEffect(() => {
    if (!powerAction || step !== "chooser" || suspended || local || !accessReady || !signedIn
      || autoAttempted.current || powerSessionId || (connected && !info)
      || (permits("desktop") && permits("keyboard"))) return;
    void connect("reconnect", undefined, "power");
  }, [powerAction, step, suspended, local, accessReady, signedIn, powerSessionId, connected, info]);
  // 仅在尚未建链或需要另起独立权限窗口（separateWindowConnect）时探测是否可复用已有独立窗口；
  // 刚由 connect_device 建链并进入 openRemote 交接（connected && !separateWindowConnect）时不重复触发 onFocusRemote。
  const expectedFocusCheckKey =
    step === "params" && tab && !suspended && !standalone && onFocusRemote && opensRemoteWindow(tab) && !local && (!connected || separateWindowConnect)
      ? `${targetDeviceId}:${tab}:${requestKey}`
      : "";
  focusCheckExpectedKey.current = expectedFocusCheckKey;
  useEffect(() => {
    if (step !== "params") {
      focusCheckPendingKey.current = "";
      if (focusCheckResolvedKey !== "") setFocusCheckResolvedKey("");
    }
  }, [step]);
  useEffect(() => {
    if (step !== "params" || !tab || suspended) return;
    if (expectedFocusCheckKey) {
      const checkKey = expectedFocusCheckKey;
      if (focusCheckResolvedKey !== checkKey) {
        if (focusCheckPendingKey.current === checkKey) return;
        focusCheckPendingKey.current = checkKey;
        // 点击远程控制/文件管理/无线投屏前先探测对应独立窗口是否已存在；
        // 若不存在则写入 focusCheckResolvedKey 驱动 effect 重新执行并继续建链。
        // 仅校验 alive 与 focusCheckExpectedKey，避免 accessReady 等无关依赖刷新时误取消并重发重复探测。
        void onFocusRemote!(targetDeviceId, tab).then(focused => {
          if (focusCheckPendingKey.current === checkKey) focusCheckPendingKey.current = "";
          if (!alive.current || focusCheckExpectedKey.current !== checkKey) return;
          if (focused) {
            abandonAttempt();
            connectWorking.current = false;
            setConnecting(false);
            onConnectingChange?.(false, null);
            publishLink(null);
            setTab(null);
            setStep("closed");
            if (activeWorkspace) onManageDevices();
          } else {
            setFocusCheckResolvedKey(checkKey);
          }
        }).catch(() => {
          if (focusCheckPendingKey.current === checkKey) focusCheckPendingKey.current = "";
          if (!alive.current || focusCheckExpectedKey.current !== checkKey) return;
          setFocusCheckResolvedKey(checkKey);
        });
        return;
      }
    }
    if (connected && needsConnection && !info && ((onRemoteConnected && opensRemoteWindow(tab)) || (autoConnect && autoConnectFired.current !== requestKey))) return;
    if (connected && needsConnection && onRemoteConnected && tab && opensRemoteWindow(tab) && workspace.direct_ctun && (!requiredPerm || permits(requiredPerm))) { void onRemoteConnected(workspace.direct_ctun, tab); return; }
    if (connected && needsConnection && autoConnect && autoConnectFired.current !== requestKey && requiredPerm && !permits(requiredPerm) && !(onRemoteConnected && opensRemoteWindow(tab))) {
      autoConnectFired.current = requestKey;
      void action(async () => { if (ctunId) await invoke("close_remote_ctun_session", { ctunId }); update(emptyRemoteCtunWorkspace()); setInfo(null); });
      return;
    }
    if (!needsConnection || (connected && !separateWindowConnect)) {
      // 桌面端存在独立窗口接管器时，绝不将远程控制/文件管理等独立窗口工具降级嵌入主窗口。
      if (onRemoteConnected && opensRemoteWindow(tab) && !local) return;
      // AI and MCP use the same silent admission as desktop and file tools.
      if ((tab === "ai" || tab === "control_mcp") && !local && !connected && accessReady && signedIn && !connectWorking.current && !autoAttempted.current) {
        void connect(sameAccount === false && saved ? "security_code" : "reconnect");
        return;
      }
      if (!special && !(local && tab !== "info")) openWorkspace();
      return;
    }
    if (!accessReady || connectWorking.current) return;
    if (autoAttempted.current) return;
    if (!signedIn) {
      if (autoConnect && autoConnectFired.current !== requestKey) { autoConnectFired.current = requestKey; onSignIn(); }
      return;
    }
    const initial = autoConnect && autoConnectFired.current !== requestKey;
    if (initial) autoConnectFired.current = requestKey;
    const code = initial ? initialCredential?.trim() : "";
    if (code) void connect("auto", code);
    else void connect(sameAccount === false && saved ? "security_code" : "reconnect");
  }, [step, tab, connected, info, separateWindowConnect, accessReady, signedIn, saved, sameAccount, suspended, autoConnect, initialCredential, requestKey, focusCheckResolvedKey]);
  const close = () => action(async () => { if (ctunId) await invoke("close_remote_ctun_session", { ctunId }); update(emptyRemoteCtunWorkspace()); setInfo(null); });
  const lastLinuxHealth = useRef<{ id: string; status: string } | null>(null);
  useEffect(() => {
    const status = info?.linux_video?.status;
    if (!ctunId || !status) { lastLinuxHealth.current = null; return; }
    const prev = lastLinuxHealth.current;
    if (prev?.id === ctunId && prev.status !== "detected" && prev.status !== "checking" &&
        status === "detected" && !previewRate.startsWith("H.264")) {
      setDesktopRefreshNonce(n => n + 1);
    }
    lastLinuxHealth.current = {id: ctunId, status};
  }, [ctunId, info?.linux_video?.status, desktopFps, previewRate]);
  const desktopAllowed = permits("desktop") && info?.screen_capture_available !== false;
  // Preserve only an authorized, already drawn canvas in inactive desktop tabs.
  // The stream effect still stops capture and all input when the tab is hidden.
  const retainCanvas = standalone && desktopAllowed && painted && (tab === "desktop" || tab === "view");
  // A packet header only describes the frame. Wait for a successful canvas
  // write and the React commit that removes the waiting surface.
  useEffect(() => {
    if (!painted || !ctunId || !desktopAllowed || pictureReported.current || !onFirstPicture) return;
    pictureReported.current = true;
    onFirstPicture(ctunId);
  }, [painted, ctunId, desktopAllowed, onFirstPicture]);
  // 刷新远端显示器拓扑，并在当前选中的扩展屏/虚拟屏掉线或索引失效时自动回退至主屏。
  const refreshDisplays = async (targetCtunId = ctunId): Promise<RemoteDisplayDescriptor[]> => {
    if (!targetCtunId) return [];
    const result = await invoke<RemoteDisplayDescriptor[]>("list_remote_ctun_displays", { ctunId: targetCtunId });
    if (!alive.current) return result;
    setDisplays(result);
    if (result.length > 0 && !result.some(item => item.index === display)) {
      const fallback = result.find(item => item.primary)?.index ?? result[0].index;
      setDisplay(fallback);
    }
    return result;
  };
  useEffect(() => {
    if (!ctunId || !desktopAllowed || (tab !== "desktop" && tab !== "view")) { setFrame(null); setPainted(false); setFrameError(""); return; }
    // 在多标签切换至后台时暂停拉帧以节省带宽和 CPU，同时保留最后一帧画面避免切回黑屏闪烁。
    if (!visible) { if (!standalone) setFrame(null); return; }
    // A newly created native window is hidden until its first real frame.
    // After handoff, normal background suspension applies again.
    const suspendedVideo = () => document.visibilityState === "hidden" && (!onFirstPicture || pictureReported.current);
    let disposed = false, running = false, timer: number | undefined;
    const interval = 1000 / Math.min(30, desktopFps);
    let delay = interval;
    let failures = 0;
    // 弱网/高丢包中继出现持续高耗时帧（>1.4s）或超时后自动降档至 45（720p）/ 35，
    // 防止 240KB 1080p 帧长期独占协议锁与中继队列并饿死 device-info 心跳；连续低延迟成功再恢复目标画质。
    let activeQuality = desktopQuality;
    let fastStreak = 0;
    let slowStreak = 0;
    const syncDisplays = () => refreshDisplays(ctunId).catch(reason => { if (!disposed) setError(localizeError(reason)); });
    void syncDisplays();
    const { maxWidth, maxHeight } = parseResolutionCap(desktopResolution);
    let polling = false, streamPainted = false;
    let rescue: number | undefined;
    const opening = () => Boolean(onFirstPicture && !pictureReported.current && !streamPainted);
    const poll = async (firstOnly = false) => {
      if (running || disposed || (firstOnly ? !opening() : !polling)) return;
      if (suspendedVideo()) { timer = window.setTimeout(() => void poll(), 500); return; }
      running = true;
      const started = performance.now();
      const bootstrap = opening();
      try {
        // A full-resolution snapshot can cost more than the first keyframe.
        // Use one small independent picture while the direct lane warms up.
        const result = await invoke<RemoteDesktopFrame>("run_remote_ctun_desktop_frame", { request: {
          ctun_id: ctunId, display_index: display, screenshot: false,
          quality: bootstrap ? 35 : activeQuality,
          max_width: bootstrap ? 640 : maxWidth, max_height: bootstrap ? 360 : maxHeight,
        } });
        if (disposed || streamPainted || (!polling && !(bootstrap && opening()))) return;
        const elapsed = performance.now() - started;
        if (bootstrap) {
          if (elapsed > 450) activeQuality = Math.min(activeQuality, 45);
        } else if (elapsed > 1400 && activeQuality > 45) {
          fastStreak = 0;
          slowStreak += 1;
          if (slowStreak >= 2) {
            activeQuality = 45;
            slowStreak = 0;
          }
        } else if (elapsed > 2200 && activeQuality > 35) {
          fastStreak = 0;
          slowStreak += 1;
          if (slowStreak >= 3) {
            activeQuality = 35;
            slowStreak = 0;
          }
        } else {
          slowStreak = 0;
          if (elapsed < 450 && activeQuality < desktopQuality) {
            fastStreak += 1;
            if (fastStreak >= 6) {
              activeQuality = activeQuality < 45 ? 45 : desktopQuality;
              fastStreak = 0;
            }
          } else {
            fastStreak = 0;
          }
        }
        setFrame(result); setFrameError(""); setError(""); failures = 0;
        if (!bootstrap) markPicture();
        delay = Math.max(interval, elapsed * 1.2);
      } catch (reason) {
        fastStreak = 0;
        slowStreak = 0;
        activeQuality = activeQuality > 45 ? 45 : 35;
        if (!disposed && polling && !streamPainted) {
          failures += 1;
          const message = localizeError(reason);
          setFrameError(message);
          setError(message);
          // 显示器不可用、超时或刚重建时自动重新枚举远端显示器，触发失效扩展屏回退。
          if (/display|unavailable|timed out|valid screen frame|显示器|超时|画面帧/i.test(`${String(reason)} ${message}`) || failures % 3 === 1) {
            void syncDisplays();
          }
        }
        delay = Math.min(2000, Math.max(250, delay * 2));
      }
      finally { running = false; if (!disposed && polling) timer = window.setTimeout(() => void poll(), Math.max(20, delay - (performance.now() - started))); }
    };
    let stopStream: (() => void) | undefined;
    let retry: number | undefined;
    let attempts = 0, slowRetryMs = 5000;
    let lastPicture = 0, emptySubscriptions = 0;
    const markPicture = () => {
      lastPicture = performance.now();
      emptySubscriptions = 0;
    };
    const resume = () => {
      if (retry !== undefined) window.clearTimeout(retry);
      stopStream?.();
      if (timer !== undefined) window.clearTimeout(timer);
      setPreviewRate("");
      polling = false;
      if (suspendedVideo() || disposed) return;
      const subscribed = performance.now();
      let receivedPicture = false;
      stopStream = startDesktopStream(ctunId, {
        display, fps: desktopFps, quality: desktopQuality,
        width: maxWidth ?? (desktopQuality <= 45 ? 1280 : desktopQuality >= 85 ? 2560 : 1920),
        height: maxHeight ?? (desktopQuality <= 45 ? 720 : desktopQuality >= 85 ? 1440 : 1080),
      }, previewCanvas, next => {
        setFrame(next); setFrameError(""); setError("");
      }, setPreviewRate, retryable => {
        if (disposed || suspendedVideo()) return;
        const now = performance.now();
        const lifetime = now - subscribed;
        streamPainted = false;
        if (retryable && standalone && onConnectionLost && !receivedPicture &&
            shouldReplaceDesktopSession(++emptySubscriptions, lastPicture, lastDeviceReply.current, now)) {
          disposed = true;
          onConnectionLost("lost", undefined, "Desktop transport timed out");
          return;
        }
        if (lifetime >= 9500) attempts = 0;
        if (lifetime >= slowRetryMs - 500) {
          slowRetryMs = lifetime > slowRetryMs + 15000 ? 5000 : Math.min(20000, slowRetryMs * 2);
        }
        // During initial handoff, try a real snapshot before the native
        // timeout. Keep retrying the stream and switch back on recovery.
        if (retryable) {
          const waiting = opening();
          const delayMs = Math.min(30000, 350 * 2 ** Math.min(attempts++, 7));
          retry = window.setTimeout(resume, waiting ? Math.max(2000, delayMs) : delayMs);
          if (!waiting && attempts <= 2) {
            setPreviewRate(tr("正在恢复视频流", "Restoring video"));
            return;
          }
        }
        polling = true;
        setPreviewRate(tr("兼容模式 ≤30 FPS", "Compatibility ≤30 FPS"));
        void poll();
      }, slowRetryMs, () => {
        if (disposed) return;
        if (!receivedPicture) setPainted(true);
        streamPainted = true;
        if (rescue !== undefined) window.clearTimeout(rescue);
        receivedPicture = true;
        markPicture();
      });
    };
    resume();
    if (opening()) rescue = window.setTimeout(() => void poll(true), 1800);
    let warming = Boolean(onFirstPicture && !pictureReported.current && document.visibilityState === "hidden");
    const visibilityChanged = () => {
      if (warming && document.visibilityState === "visible") {
        warming = false;
        return; // Keep the decoder, its keyframe and the live subscription.
      }
      resume();
    };
    document.addEventListener("visibilitychange", visibilityChanged);
    return () => {
      disposed = true;
      stopStream?.();
      if (rescue !== undefined) window.clearTimeout(rescue);
      if (retry !== undefined) window.clearTimeout(retry);
      document.removeEventListener("visibilitychange", visibilityChanged);
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [visible, standalone, ctunId, desktopAllowed, tab, display, desktopQuality, desktopFps, desktopResolution, desktopRefreshNonce]);
  useEffect(() => {
    if (!visible || tab !== "desktop" || !clipboardSync || !ctunId || !permits("clipboard")) { setClipboardSync(false); return; }
    let disposed = false, running = false;
    let previous: { local: string; remote: string } | null = null;
    const poll = async () => {
      if (disposed || running) return; running = true;
      try { const next = await invoke<{ local: string; remote: string }>("sync_remote_ctun_clipboard", { ctunId, previous }); if (!disposed) previous = next; }
      catch (reason) { if (!disposed) { if (/closed|expired|disabled this tool|not granted/i.test(String(reason))) setClipboardSync(false); setError(localizeError(reason)); } }
      finally { running = false; }
    };
    void poll(); const timer = window.setInterval(() => void poll(), 1000);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [visible, tab, clipboardSync, ctunId, info?.permissions?.clipboard]);

  // 会话切换或断开时重置远端主机状态快照、外设列表、独立提示与未确认的高危操作提示，避免串用旧会话状态。
  useEffect(() => {
    setHostControl(null);
    setPeripherals(null);
    setPrivacyNotice("");
    setPrivacyError("");
    setRemoteDisplayModes(null);
    setPendingDangerAction(null);
  }, [ctunId]);

  useEffect(() => () => {
    if (privacyNoticeTimerRef.current !== null) window.clearTimeout(privacyNoticeTimerRef.current);
    onPrivacyControllerChange?.(null);
  }, []);

  const showPrivacyNotice = (text: string) => {
    setPrivacyNotice(text);
    setPrivacyError("");
    if (privacyNoticeTimerRef.current !== null) window.clearTimeout(privacyNoticeTimerRef.current);
    privacyNoticeTimerRef.current = window.setTimeout(() => {
      privacyNoticeTimerRef.current = null;
      if (alive.current) setPrivacyNotice("");
    }, 4000);
  };

  const privacyAction = async (work: () => Promise<void>) => {
    if (!alive.current) return;
    setBusy(true);
    setPrivacyError("");
    try {
      await work();
    } catch (reason) {
      if (alive.current) {
        const message = localizeError(reason);
        setPrivacyError(message);
        setError(message);
      }
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  const refreshHostStateOnly = async (targetCtunId = ctunId, silent = false) => {
    if (!targetCtunId) return;
    if (!silent) setLoadingHostState(true);
    try {
      const stateRes = await invoke<HostControlState>("remote_ctun_host_control_state", { ctunId: targetCtunId });
      if (alive.current) {
        setHostControl(stateRes);
        if (!silent) setPrivacyError("");
      }
    } catch (reason) {
      if (alive.current && !silent) setPrivacyError(localizeError(reason));
    } finally {
      if (alive.current && !silent) setLoadingHostState(false);
    }
  };

  const refreshPeripherals = async (targetCtunId = ctunId) => {
    if (!targetCtunId) return;
    setLoadingPeripherals(true);
    try {
      const details = await invoke<HostPeripheralDetails>("remote_ctun_host_peripherals", { ctunId: targetCtunId });
      if (alive.current) {
        setPeripherals(details);
        setPrivacyError("");
      }
    } catch (reason) {
      if (alive.current) setPrivacyError(localizeError(reason));
    } finally {
      if (alive.current) setLoadingPeripherals(false);
    }
  };

  const refreshHostControlsAndModes = async (targetCtunId = ctunId, targetDisplay = display) => {
    if (!targetCtunId) return;
    setLoadingDisplayModes(true);
    setLoadingHostState(true);
    try {
      const [stateRes, modesRes] = await Promise.allSettled([
        invoke<HostControlState>("remote_ctun_host_control_state", { ctunId: targetCtunId }),
        invoke<DisplayModesPayload>("list_remote_ctun_display_modes", { ctunId: targetCtunId, displayIndex: targetDisplay }),
      ]);
      if (!alive.current) return;
      if (stateRes.status === "fulfilled") {
        setHostControl(stateRes.value);
        setPrivacyError("");
      } else {
        setPrivacyError(localizeError(stateRes.reason));
      }
      if (modesRes.status === "fulfilled") setRemoteDisplayModes(modesRes.value);
    } finally {
      if (alive.current) {
        setLoadingDisplayModes(false);
        setLoadingHostState(false);
      }
    }
  };

  // 会话建立后立即拉取并低频同步隐私状态（8s 轮询 + 窗口获焦），确保被控端本机退出隐私屏/取消静音后主控端盾牌即时更新。
  useEffect(() => {
    if (!connected || !ctunId || (tab !== "desktop" && tab !== "view")) return;
    void refreshHostStateOnly(ctunId);
    const onFocus = () => { void refreshHostStateOnly(ctunId, true); };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("focus", onFocus);
    }
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void refreshHostStateOnly(ctunId, true);
    }, 8000);
    return () => {
      window.clearInterval(timer);
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("focus", onFocus);
      }
    };
  }, [connected, ctunId, tab]);

  useEffect(() => {
    if (!settingsOpen) {
      // 工具栏收起时重置二级菜单激活态，确保下次悬停打开先呈现整洁的一级窄菜单。
      setActiveFlyout(null);
      setPendingDangerAction(null);
      return;
    }
    if (!connected || !ctunId || (tab !== "desktop" && tab !== "view")) return;
    void refreshHostControlsAndModes(ctunId, display);
  }, [settingsOpen, connected, ctunId, tab, display]);

  const openFlyout = (key: "display" | "control" | "devices" | "collab" | "privacy", target?: HTMLElement | null) => {
    setActiveFlyout(key);
    if (key === "privacy" && connected && ctunId) {
      void refreshHostStateOnly(ctunId);
      void refreshPeripherals(ctunId);
    }
    if (target && typeof target.offsetTop === "number") {
      setFlyoutTop(Math.max(40, Math.min(target.offsetTop - 8, 220)));
    }
  };

  /** 在被控端物理切换系统分辨率，并同步刷新画面流与显示器几何信息以保持鼠标映射 1:1 精确。 */
  const applyTargetOsResolution = (modeValue: string) => action(async () => {
    if (!ctunId) return;
    const [size, hz] = modeValue.split("@");
    const [wStr, hStr] = size.split("x");
    const width = Number(wStr), height = Number(hStr);
    if (!Number.isFinite(width) || !Number.isFinite(height)) return;
    const matched = remoteDisplayModes?.modes.find(item => item.width === width && item.height === height && String(item.refresh_hz ?? "") === hz);
    if (!matched) return;
    await invoke<DisplayModeOption>("set_remote_ctun_display_resolution", {
      ctunId,
      displayIndex: display,
      width,
      height,
      refreshHz: matched?.refresh_hz ?? null,
    });
    await Promise.all([refreshDisplays(ctunId), refreshHostControlsAndModes(ctunId, display)]);
    if (alive.current) {
      setDesktopRefreshNonce(n => n + 1);
      setNotice(tr(`已切换远端系统分辨率为 ${width} × ${height}`, `Remote OS resolution set to ${width} × ${height}`));
    }
  });

  /** 切换被控端本机物理扬声器静音（会话结束或撤销时后端会自动恢复原始外放状态）。 */
  const toggleHostSpeakerMute = () => privacyAction(async () => {
    if (!ctunId) return;
    const nextMuted = !(hostControl?.host_speaker_muted ?? false);
    const nextState = await invoke<HostControlState>("set_remote_ctun_host_speaker_mute", { ctunId, muted: nextMuted });
    if (alive.current) {
      setHostControl(nextState);
      showPrivacyNotice(nextState.host_speaker_muted ? tr("已静音被控端本地外放", "Target host speakers muted") : tr("已开启被控端本地外放", "Target host speakers unmuted"));
    }
  });

  /** 开关被控端防录屏隐私屏（屏蔽物理屏幕但保持远程控制画面传输，断开时自动关闭）。 */
  const togglePrivacyScreen = () => privacyAction(async () => {
    if (!ctunId) return;
    const nextEnabled = !(hostControl?.privacy_screen_active ?? false);
    const nextState = await invoke<HostControlState>("set_remote_ctun_privacy_screen", { ctunId, enabled: nextEnabled });
    if (alive.current) {
      setHostControl(nextState);
      showPrivacyNotice(nextState.privacy_screen_active ? tr("已开启被控端隐私屏", "Privacy screen enabled on target") : tr("已关闭被控端隐私屏", "Privacy screen disabled"));
    }
  });

  /** 屏蔽被控端物理键鼠（Windows 需被控端管理员权限运行，断开时后端自动解除）。 */
  const toggleHostInputBlock = (blocked: boolean) => action(async () => {
    if (!ctunId) return;
    const nextState = await invoke<HostControlState>("set_remote_ctun_host_input_blocked", { ctunId, blocked });
    if (alive.current) {
      setHostControl(nextState);
      setNotice(nextState.host_input_blocked ? tr("已禁用被控端物理键鼠", "Target physical keyboard & mouse disabled") : tr("已恢复被控端物理键鼠", "Target physical keyboard & mouse restored"));
    }
  });

  /** 开关被控端物理显示器电源（结束远控或关闭开关时自动唤醒）。 */
  const toggleMonitorOff = (off: boolean) => privacyAction(async () => {
    if (!ctunId) return;
    const nextState = await invoke<HostControlState>("set_remote_ctun_monitor_off", { ctunId, off });
    if (alive.current) {
      setHostControl(nextState);
      showPrivacyNotice(nextState.monitor_off ? tr("已关闭被控端物理显示器", "Remote monitor turned off") : tr("已唤醒被控端物理显示器", "Remote monitor woken"));
    }
  });

  /** 配置被控端真实虚拟屏（1–2 块）并自动同步显示器拓扑及切换观看屏幕。 */
  const setVirtualDisplays = (enabled: boolean, count: number) => privacyAction(async () => {
    if (!ctunId) return;
    const nextState = await invoke<HostControlState>("set_remote_ctun_virtual_displays", { ctunId, enabled, count });
    const latestDisplays = await refreshDisplays(ctunId);
    if (!alive.current) return;
    setHostControl(nextState);
    if (enabled) {
      const targetVirtual = nextState.virtual_displays?.find(slot => slot.active && slot.display_index !== null && slot.display_index !== undefined);
      if (targetVirtual && targetVirtual.display_index !== null && targetVirtual.display_index !== undefined) {
        setDisplay(targetVirtual.display_index);
      }
      showPrivacyNotice(tr(`已启用 ${nextState.virtual_display_count || count} 块虚拟屏`, `Enabled ${nextState.virtual_display_count || count} virtual display(s)`));
    } else {
      const primary = latestDisplays.find(item => item.primary)?.index ?? 0;
      setDisplay(primary);
      showPrivacyNotice(tr("已关闭虚拟屏", "Virtual displays disabled"));
    }
    setDesktopRefreshNonce(n => n + 1);
  });

  /** 配置会话结束（全部连接断开或撤销）后是否自动锁定被控端屏幕。 */
  const toggleAutoLockOnDisconnect = (enabled: boolean) => privacyAction(async () => {
    if (!ctunId) return;
    const nextState = await invoke<HostControlState>("set_remote_ctun_auto_lock_on_disconnect", { ctunId, enabled });
    if (alive.current) {
      setHostControl(nextState);
      showPrivacyNotice(enabled ? tr("已开启远控结束自动锁屏", "Auto-lock on disconnect enabled") : tr("已关闭远控结束自动锁屏", "Auto-lock on disconnect disabled"));
    }
  });

  /** 一键提升隐私防护等级（隐私屏/息屏 + 静音 + 自动锁屏）。 */
  const enhancePrivacy = () => privacyAction(async () => {
    if (!ctunId) return;
    const resp = await invoke<{ state: HostControlState; message?: string | null }>("enhance_remote_ctun_privacy", { ctunId });
    if (!alive.current) return;
    setHostControl(resp.state);
    showPrivacyNotice(resp.message ? tr(`已部分提升隐私保护：${resp.message}`, `Privacy partially enhanced: ${resp.message}`) : tr("已一键提升隐私保护", "Privacy protection enhanced"));
  });

  const privacyController: RemotePrivacyController | null =
    connected && ctunId && (tab === "desktop" || tab === "view")
      ? {
          hostControl,
          peripherals,
          displays,
          activeDisplay: display,
          busy,
          loadingState: loadingHostState,
          loadingPeripherals,
          canControlDesktop: permits("desktop"),
          canToggleSpeaker: permits("desktop") || permits("audio"),
          notice: privacyNotice,
          error: privacyError,
          refreshState: () => { void refreshHostStateOnly(ctunId); },
          refreshPeripherals: () => { void refreshPeripherals(ctunId); },
          togglePrivacyScreen: () => { void togglePrivacyScreen(); },
          toggleSpeakerMute: () => { void toggleHostSpeakerMute(); },
          toggleMonitorOff: off => { void toggleMonitorOff(off); },
          setVirtualDisplays: (enabled, count) => { void setVirtualDisplays(enabled, count); },
          toggleAutoLockOnDisconnect: enabled => { void toggleAutoLockOnDisconnect(enabled); },
          enhancePrivacy: () => { void enhancePrivacy(); },
          selectDisplay: idx => { setDisplay(idx); setDesktopRefreshNonce(n => n + 1); },
          openTargetDisplaySettings: () => {
            void triggerRemoteSystemAction("open_display_settings", tr("已在被控端打开显示设置", "Opened display settings on target"));
          },
        }
      : null;

  useEffect(() => {
    onPrivacyControllerChange?.(privacyController);
  }, [
    connected,
    ctunId,
    tab,
    hostControl,
    peripherals,
    displays,
    display,
    busy,
    loadingHostState,
    loadingPeripherals,
    privacyNotice,
    privacyError,
    info?.permissions?.desktop,
    info?.permissions?.audio,
  ]);

  /** 执行远端系统控制指令；Ctrl+Alt+Del 若未部署 Windows SYSTEM 服务自动回退为组合键发送。 */
  const triggerRemoteSystemAction = (sysAction: HostSystemAction, feedbackLabel: string) => action(async () => {
    if (!ctunId) return;
    try {
      await invoke<string>("run_remote_ctun_system_action", { ctunId, action: sysAction });
      if (alive.current) {
        setPendingDangerAction(null);
        setNotice(feedbackLabel);
      }
    } catch (reason) {
      if (sysAction === "ctrl_alt_del" && /service|unsupported/i.test(String(reason))) {
        await sendRemoteShortcut([0xe0, 0xe2, 0x4c], "Ctrl+Alt+Del");
        return;
      }
      throw reason;
    }
  });
  const takeScreenshot = () => action(async () => {
    const captured = await invoke<RemoteDesktopFrame>("run_remote_ctun_desktop_frame", { request: { ctun_id: ctunId, display_index: display, screenshot: true, quality: 85, max_width: null, max_height: null } });
    if (!alive.current) return;
    const image = document.createElement("canvas"); renderFrame(image, captured);
    const blob = await new Promise<Blob>((resolve, reject) => image.toBlob(value => value ? resolve(value) : reject(new Error("Unable to encode screenshot")), "image/png"));
    if (!alive.current) return;
    const url = URL.createObjectURL(blob); const link = document.createElement("a"); link.href = url; link.download = `${targetDeviceId}-${Date.now()}.png`; link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  /**
   * 通过现有受控桌面键盘输入通道发送远程系统组合键（如 Ctrl+Alt+Del、Alt+Tab、锁屏等）：
   * 按序按下修饰键与主键后逆序释放，避免在远程主机残留粘滞按键状态。
   */
  const sendRemoteShortcut = (usages: readonly number[], feedbackLabel: string) => action(async () => {
    if (!ctunId || tab !== "desktop" || !permits("keyboard")) return;
    for (const usage of usages) {
      await invoke("send_remote_ctun_desktop_input", {
        request: { ctun_id: ctunId, event: { key: { sequence: ++shortcutSequenceRef.current, key_code: usage, down: true } }, locally_confirmed: true },
      });
    }
    await new Promise(resolve => window.setTimeout(resolve, 24));
    for (const usage of [...usages].reverse()) {
      await invoke("send_remote_ctun_desktop_input", {
        request: { ctun_id: ctunId, event: { key: { sequence: ++shortcutSequenceRef.current, key_code: usage, down: false } }, locally_confirmed: true },
      });
    }
    if (alive.current) setNotice(tr(`已发送快捷键：${feedbackLabel}`, `Shortcut sent: ${feedbackLabel}`));
  });
  const blocked = connected && tab !== null && tab !== "info" && tab !== "forward" && tab !== "proxy" && tab !== "extended" && tab !== "usb" && tab !== "ai" && tab !== "control_mcp" && !permits(tab === "terminal" ? "ssh" : tab === "view" ? "desktop" : tab);
  const cancelConnect = () => {
    if (!connecting) return;
    if (powerAction) setPowerAction(null);
    abandonAttempt(); connectWorking.current = false; setConnecting(false); onConnectingChange?.(false, null); publishLink(null);
  };
  if (cancelLink) cancelLink.current = cancelConnect;
  const closeDialog = () => {
    abandonAttempt(); connectWorking.current = false; setConnecting(false); onConnectingChange?.(false, null); publishLink(null); setCredential("");
    if ((step === "params" && (!connected || special)) || !activeWorkspace) {
      setTab(null); setStep("closed"); onManageDevices();
    } else if (step === "params" && separateWindowConnect && workspaceTabRef.current) {
      setTab(workspaceTabRef.current); setStep("workspace");
    } else setStep(tab ? "workspace" : "closed");
  };
  const targetOs = resolveOs(targetDeviceId, {
    platform: info?.os,
    formFactor: info?.form_factor ?? targetFormFactor,
    displayName: info?.name || targetDeviceName,
  });
  const primaryIp = info?.public_ips?.[0] ?? info?.addresses?.[0]?.ip;
  const deviceSummaryChip = info?.os || primaryIp || "";
  /* 底部/上下文设备信息收拢为紧凑胶囊 + 悬停/聚焦 Tooltip，点击再弹出完整详情，避免占据大块空间。 */
  const deviceInformation = <aside ref={infoPanelRef} className="device-information-panel" aria-label={tr("设备信息", "Device info")} onKeyDown={event => { if (event.key === "Escape" && infoOpen) { event.stopPropagation(); setInfoOpen(false); } }}>
    <button type="button" className="device-information-trigger" aria-expanded={infoOpen} aria-controls="device-information-popover" onClick={() => setInfoOpen(open => !open)}>
      <Info size={14} aria-hidden="true" />
      <span className="device-information-label">{tr("设备信息", "Device info")}</span>
      {targetOs !== "unknown"
        ? <span className="device-information-chip device-os-inline"><DeviceOsIcon os={targetOs} size={12} />{info?.os || deviceOsLabel(targetOs)}</span>
        : deviceSummaryChip && <span className="device-information-chip">{deviceSummaryChip}</span>}
    </button>
    <span role="tooltip" className="device-information-tooltip">
      <strong>{info?.alias || info?.name || targetDeviceName}</strong>
      <span>{tr("设备 ID", "Device ID")}: {targetDeviceId}</span>
      {info?.os && <span>{tr("系统", "OS")}: {info.os}{info.architecture ? ` · ${info.architecture}` : ""}</span>}
      {primaryIp && <span>IP: {primaryIp}</span>}
      <small>{tr("点击查看全部信息与复制", "Click for full details & copy")}</small>
    </span>
    {/* 设备完整详情改由独立 ModalShell 弹窗呈现，避免摘要栏上方弹出局部遮挡浮层。 */}
    {infoOpen && portal(<ModalShell
      title={tr("设备信息", "Device info")}
      icon={<Info />}
      className="device-information-modal"
      closeLabel={tr("关闭设备信息", "Close device info")}
      close={() => setInfoOpen(false)}
      wide
    >
      <div id="device-information-popover" className="device-information-popover" role="region" aria-label={tr("全部设备信息", "All device info")}>
        <dl className="device-information">
          <div><dt>{tr("设备名", "Device name")}</dt><dd>{info?.name || targetDeviceName}</dd></div>
          {deviceRemark !== undefined && <div><dt>{tr("备注", "Remark")}</dt><dd>{deviceRemark || "—"}{onEditRemark && <button type="button" className="icon-button" aria-label={tr("编辑备注", "Edit remark")} onClick={onEditRemark}><Pencil size={14} /></button>}</dd></div>}
          <div><dt>{tr("别名", "Alias")}</dt><dd>{local ? <form className="device-alias-editor" onSubmit={event => { event.preventDefault(); void action(async () => { await invoke("set_local_device_alias", { alias }); setInfo(await invoke<DeviceConnectionInfo>("get_local_device_info")); setNotice(tr("别名已保存", "Alias saved")); }); }}><input aria-label={tr("设备别名", "Device alias")} value={alias} maxLength={80} placeholder={tr("设置别名", "Set an alias")} onChange={event => setAlias(event.target.value)} /><button className="outline" disabled={busy || alias === (info?.alias ?? "")}>{tr("保存", "Save")}</button></form> : info?.alias || "—"}</dd></div>
          <div><dt>{tr("设备 ID", "Device ID")}</dt><dd>{targetDeviceId}<button className="icon-button" aria-label={tr("复制设备 ID", "Copy device ID")} onClick={() => void navigator.clipboard.writeText(targetDeviceId).catch(reason => setError(localizeError(reason)))}><Copy size={14} /></button></dd></div>
          <div><dt>{tr("公网 IP", "Public IP")}</dt><dd className="device-addresses">{info?.public_ips?.length ? info.public_ips.map(ip => <span key={ip}>{ip}<button className="icon-button" aria-label={`${tr("复制", "Copy")} ${ip}`} onClick={() => void navigator.clipboard.writeText(ip).catch(reason => setError(localizeError(reason)))}><Copy size={14}/></button></span>) : tr("暂未获取", "Not detected")}</dd></div>
          <div><dt>{tr("内网及虚拟网卡 IP", "LAN and virtual adapter IPs")}</dt><dd className="device-addresses">{info?.addresses?.length ? info.addresses.map(address => <span key={`${address.interface}:${address.ip}`}><small>{address.interface}</small>{address.ip}<button className="icon-button" aria-label={`${tr("复制", "Copy")} ${address.ip}`} onClick={() => void navigator.clipboard.writeText(address.ip).catch(reason => setError(localizeError(reason)))}><Copy size={14}/></button></span>) : tr("连接后查看", "Available after connecting")}</dd></div>
          <div><dt>{tr("魔术链接", "Device link")}</dt><dd>{deviceLink(targetDeviceId) || "—"}{deviceLink(targetDeviceId) && <button className="icon-button" aria-label={tr("复制设备连接链接", "Copy device link")} onClick={() => void navigator.clipboard.writeText(deviceLink(targetDeviceId)).catch(reason => setError(localizeError(reason)))}><Copy size={14}/></button>}</dd></div>
          <div><dt>{tr("MagicDNS", "MagicDNS")}</dt><dd>{deviceMagicDns || "—"}{deviceMagicDns && <button type="button" className="icon-button" aria-label={tr("复制 MagicDNS", "Copy MagicDNS")} onClick={() => void navigator.clipboard.writeText(deviceMagicDns).then(() => setNotice(tr("已复制 MagicDNS", "MagicDNS copied"))).catch(reason => setError(localizeError(reason)))}><Copy size={14}/></button>}</dd></div>
          <div><dt>{tr("操作系统", "Operating system")}</dt><dd>{info?.os ? <span className="device-os-inline"><DeviceOsIcon os={targetOs} size={14} />{info.os}</span> : tr("连接后查看", "Available after connecting")}</dd></div>
          <div><dt>{tr("架构", "Architecture")}</dt><dd>{info?.architecture ?? "—"}</dd></div>
        </dl>
      </div>
    </ModalShell>)}
  </aside>;
  const toolTitle = tabs.find(item => item[0] === tab);
  const modal = (children: ReactNode, chooser = false) => suspended ? null : portal(<ModalShell wide title={chooser ? tr("选择设备功能", "Choose a device tool") : toolTitle ? tr(toolTitle[2], toolTitle[3]) : tr("连接设备", "Connect to device")} icon={chooser ? <DeviceOsIcon os={targetOs} size={18} /> : <ToolGlyph tool={tab ?? undefined} size={18} />} className="device-tools-dialog" close={closeDialog}>
    <div className="device-dialog-context"><div className="device-dialog-identity"><strong>{targetDeviceName || targetDeviceId}</strong><code>{targetDeviceId}</code></div>{deviceInformation}</div>
    {!chooser && <button type="button" className="text-button device-dialog-back" disabled={connecting} onClick={() => { setCredential(""); setStep("chooser"); }}><ArrowLeft size={15}/>{tr("选择其他功能", "Choose another tool")}</button>}
    <div className="device-connection-layout"><div className="device-connection-primary">{children}</div></div>
  </ModalShell>);
  const setup = (children: ReactNode) => {
    if (step === "workspace") return <button className="primary" onClick={() => setStep("params")}>{tr("连接", "Connect")}</button>;
    if (step !== "params") return null;
    if ((tab === "ai" || tab === "control_mcp") && !connected && !local) {
      if (connecting || willAutoConnect || !accessReady) return null;
      if (!needsAuthorization) return modal(<>{error && <p role="alert" className="connection-error">{error}</p>}{retryConnection}</>);
    }
    return modal(children);
  };
  // 扩展屏管理已收敛到远程会话设置中的 LocalSessionSettings（「扩展屏管理」），设备功能选择器不再展示独立入口。
  const grid = <div className="device-tool-tabs device-function-grid" aria-label={tr("设备功能", "Device tools")}>
    {tabs.filter(([key]) => (!standalone || !["usb", "forward", "proxy", "ai", "control_mcp"].includes(key)) && !(targetHeadless && HEADLESS_EXCLUDED_TOOLS.has(key))).map(([key, Icon, zh, en]) => <button key={key} id={`tool-${key}`} type="button" onClick={() => { autoAttempted.current = false; setAutoTried(false); setNeedsAuthorization(false); setError(""); setTab(key); }}><span className="device-function-icon" data-tool={key}><Icon size={29} strokeWidth={1.8} /></span><span>{tr(zh, en)}</span></button>)}
    {!standalone && !targetHeadless && targetOs !== "ios" && targetOs !== "android" && !(local && isMobilePlatform()) &&
      <DevicePowerMenu select={choice => { autoAttempted.current = false; setAutoTried(false); setNeedsAuthorization(false); setError(""); setCredential(""); setPowerAction(choice); }} />}
  </div>;
  const screenshotControl = permits("screenshot") && <button className="outline" disabled={busy || info?.screen_capture_available === false} onClick={() => void takeScreenshot()}><Camera size={16} />{tr("截图", "Screenshot")}</button>;
  const clipboardControls = tab === "desktop" && permits("clipboard") && <div className="desktop-clipboard"><Clipboard size={17} /><button className="outline" aria-pressed={clipboardSync} onClick={() => setClipboardSync(!clipboardSync)}>{clipboardSync ? tr("停止同步", "Stop sync") : tr("同步剪贴板文本", "Sync clipboard text")}</button><input value={clipboard} onChange={event => setClipboard(event.target.value)} aria-label={tr("剪贴板文本", "Clipboard text")} placeholder={tr("剪贴板文本", "Clipboard text")} /><button className="outline" disabled={busy} onClick={() => void action(async () => setClipboard(await invoke<string>("read_remote_ctun_clipboard", { ctunId })))}>{tr("获取", "Get")}</button><button className="outline" disabled={busy} onClick={() => void action(() => invoke("write_remote_ctun_clipboard", { request: { ctun_id: ctunId, text: clipboard, locally_confirmed: true } }))}>{tr("发送", "Send")}</button></div>;
  const desktopControls = (
    <div className="desktop-toolbar">
      <span>{tr("远程桌面", "Remote desktop")}</span>
      <label>{tr("传输分辨率", "Remote resolution")}
        <select aria-label={tr("远程分辨率", "Remote resolution")} value={desktopResolution} onChange={e => setDesktopResolution(e.target.value as ResolutionPreset)}>
          <option value="auto">{tr("自适应（最高 1080p）", "Auto (up to 1080p)")}</option>
          <option value="2560x1440">{tr("2560 × 1440 (2K)", "2560 × 1440 (2K)")}</option>
          <option value="1920x1080">{tr("1920 × 1080 (1080p)", "1920 × 1080 (1080p)")}</option>
          <option value="1600x900">{tr("1600 × 900 (900p)", "1600 × 900 (900p)")}</option>
          <option value="1366x768">{tr("1366 × 768 (768p)", "1366 × 768 (768p)")}</option>
          <option value="1280x720">{tr("1280 × 720 (720p)", "1280 × 720 (720p)")}</option>
        </select>
      </label>
      {remoteDisplayModes && remoteDisplayModes.modes.length > 0 && (
        <label>{tr("被控系统分辨率", "Target OS resolution")}
          <select
            aria-label={tr("被控系统分辨率", "Target OS resolution")}
            disabled={busy || loadingDisplayModes || !permits("desktop")}
            value={remoteDisplayModes.current ? `${remoteDisplayModes.current.width}x${remoteDisplayModes.current.height}@${remoteDisplayModes.current.refresh_hz ?? ""}` : ""}
            onChange={event => void applyTargetOsResolution(event.target.value)}
          >
            {remoteDisplayModes.modes.map(mode => (
              <option key={`${mode.width}x${mode.height}@${mode.refresh_hz ?? ""}`} value={`${mode.width}x${mode.height}@${mode.refresh_hz ?? ""}`}>
                {mode.width} × {mode.height}{mode.refresh_hz ? ` · ${mode.refresh_hz}Hz` : ""}{mode.current ? tr("（当前）", " (Current)") : ""}
              </option>
            ))}
          </select>
        </label>
      )}
      <label>{tr("画质", "Quality")}<select value={desktopQuality} onChange={e => setDesktopQuality(Number(e.target.value))}><option value={45}>{tr("节省流量", "Low bandwidth")}</option><option value={70}>{tr("均衡", "Balanced")}</option><option value={85}>{tr("清晰", "Sharp")}</option></select></label>
      <label>{tr("刷新上限", "Max refresh")}<select value={desktopFps} onChange={e => setDesktopFps(Number(e.target.value))}>{[30, 60, 144].map(fps => <option key={fps} value={fps}>{fps} fps</option>)}</select></label>
      {previewRate && <span title={tr("接收帧率 · 绘制帧率", "Received · Drawn FPS")}>{previewRate}</span>}
      {displays.length > 1 && <select aria-label={tr("显示器", "Display")} value={display} onChange={event => setDisplay(Number(event.target.value))}>{displays.map(item => <option key={item.index} value={item.index}>{tr(`显示器 ${item.index + 1}`, `Display ${item.index + 1}`)}</option>)}</select>}
      {ctunId && desktopAllowed && <button type="button" className="outline" onClick={() => { void refreshDisplays().catch(reason => setError(localizeError(reason))); setDesktopRefreshNonce(n => n + 1); }}><RefreshCw size={14} aria-hidden="true" />{tr("刷新显示器", "Refresh displays")}</button>}
    </div>
  );
  const aiStageLabel = connectStage ? describeConnectionStage(connectStage.stage, { deviceLabel: targetDeviceName || targetDeviceId, toolZh: "AI 工具分享", toolEn: "AI tool sharing", authKind: connectStage.authKind, transport: connectStage.transport }).detail : "";
  const controlMcpStageLabel = connectStage ? describeConnectionStage(connectStage.stage, { deviceLabel: targetDeviceName || targetDeviceId, toolZh: "智能体控制 (MCP)", toolEn: "Agent Control (MCP)", authKind: connectStage.authKind, transport: connectStage.transport }).detail : "";
  const willAutoConnect = accessReady && signedIn && !autoTried;
  const retryConnection = <button type="button" className="primary" onClick={() => void connect("reconnect")}>
    {tr("重新连接", "Reconnect")}
  </button>;
  const startAuthorization = (mode: ConnectAuthMode, code?: string) => void connect(mode, code);
  // 远程桌面/观看等非文件管理界面开启外部文件直接拖放传送，文件管理标签页仍走 RemoteFiles 原生拖放逻辑。
  const desktopDrop = useDesktopFileDrop({
    ctunId,
    deviceId: targetDeviceId,
    targetOs: info?.os,
    enabled: Boolean(visible && connected && !local && tab && tab !== "files"),
    filesPermitted: permits("files"),
    invoke: invokeTauri,
    onOpenFiles: standalone && onOpenCompanionWindow
      ? () => void onOpenCompanionWindow("files").catch(reason => setError(localizeError(reason)))
      : !standalone
        ? () => setTab("files")
        : undefined,
  });
  return <>
    {step === "params" && !suspended && !connecting && !local && (needsConnection || tab === "ai" || tab === "control_mcp")
      && (!connected || separateWindowConnect) && (!accessReady || willAutoConnect || (expectedFocusCheckKey && focusCheckResolvedKey !== expectedFocusCheckKey))
      && <ConnectionTransition stage={null} authKind="checking" deviceLabel={targetDeviceName || targetDeviceId}
        toolZh={toolTitle?.[2] ?? ""} toolEn={toolTitle?.[3] ?? ""} secured={false} onCancel={closeDialog} />}
    {step === "chooser" && !powerAction && modal(grid, true)}
    {step === "chooser" && powerAction && !suspended && !connecting && portal(<DevicePowerDialog
      action={powerAction} deviceId={targetDeviceId} deviceName={targetDeviceName} local={local}
      ctunId={powerSessionId || (permits("desktop") && permits("keyboard") ? ctunId : "")}
      onClose={() => { cancelConnect(); setPowerSessionId(""); setPowerAction(null); setCredential(""); setError(""); }}
      onFinished={() => setPowerSessionId(current => current === powerSessionId ? "" : current)}
      authorization={<section className="device-connect-panel">
        {!accessReady || willAutoConnect || (connected && !info && !error)
          ? <p role="status">{tr("正在检查连接信息…", "Checking connection details…")}</p>
          : !needsAuthorization ? <button type="button" className="primary" onClick={() => void connect("reconnect", undefined, "power")}>{tr("重新连接", "Reconnect")}</button>
          : <ToolAuthorization credential={credential} onCredential={setCredential} sameAccount={sameAccount}
              saved={saved} busy={connecting} connect={(mode, code) => void connect(mode, code, "power")} />}
        {error && <p className="connection-error" role="alert">{error}</p>}
      </section>}
    />)}
    {step === "params" && local && !special && tab !== "info" && modal(<DeviceAccessSettings deviceId={deviceId} />)}
    {step === "params" && needsConnection && (!connected || separateWindowConnect) && !connecting && !willAutoConnect && accessReady && (!expectedFocusCheckKey || focusCheckResolvedKey === expectedFocusCheckKey) && modal(<section className="device-connect-panel">
      {needsAuthorization ? <ToolAuthorization credential={credential} onCredential={setCredential} sameAccount={sameAccount}
        saved={saved} busy={connecting} connect={startAuthorization} /> : retryConnection}
      {tab === "files" && <p className="hint">{tr("连接后可右键打开、上传/下载、重命名或删除文件。远端文件会下载到本机后打开，操作结果可在文件面板日志查看。", "After connecting, right-click to open, transfer, rename or delete files. Remote files download locally before opening. Results appear in the file panel operation log.")}</p>}
      {saved && needsAuthorization && <button className="text-button" disabled={busy} onClick={() => void action(async () => { await invoke("forget_device_security_code", { deviceId: targetDeviceId }); setSaved(false); })}>{tr("忘记已保存的密码", "Forget saved password")}</button>}
      {error && <p className="connection-error" role="alert">{error}</p>}
    </section>)}
    <article className={`device-detail ${standalone ? "standalone-device-detail" : ""}`} data-fullscreen={standalone && fullscreen ? "true" : undefined} hidden={!visible} {...desktopDrop.dragHandlers}>
    {(!mobileDesktop || !connected) && <header className="device-detail-header"><div><button className="text-button device-back" onClick={onManageDevices}><ArrowLeft size={15} />{tr("设备", "Devices")}</button><h1 id="device-active-tool-title">{toolTitle ? tr(toolTitle[2], toolTitle[3]) : targetDeviceName}</h1><p>{info?.alias || info?.name || targetDeviceName} · <i className={`dot ${connected ? "success" : "warning"}`} />{connected ? tr("已连接", "Connected") : local ? tr("本机", "This device") : tr("未连接", "Not connected")}</p></div><div className="device-header-actions"><button className="outline" onClick={() => setStep("chooser")}>{tr("切换功能", "Change tool")}</button>{connected && <button className="outline" disabled={busy} onClick={() => void close()}><X size={15} />{tr("断开", "Disconnect")}</button>}</div></header>}
    {!standalone && !mobileDesktop && (tab === "desktop" || tab === "view") && connected && screenshotControl}
    {!standalone && !mobileDesktop && clipboardControls}
    {(activeWorkspace || standalone) && connected && (tab === "desktop" || tab === "view") && <>
      <RemoteAudio key={`${ctunId}-system`} ctunId={ctunId} autoPlayDevice={painted ? targetDeviceId : undefined} nativeOutput={!mobileDesktop} enabled={visible && permits("audio")} onPhaseChange={setSystemAudioPhase} controlRef={systemAudioControlRef} renderControls={controls => settingsTarget ? createPortal(controls, settingsTarget) : null} />
      <RemoteAudio key={`${ctunId}-microphone`} ctunId={ctunId} source="microphone" enabled={visible && permits("microphone")} renderControls={controls => settingsTarget ? createPortal(controls, settingsTarget) : null} />
      <RemoteCamera key={`${ctunId}-camera`} ctunId={ctunId} enabled={visible && permits("camera")} renderControls={controls => settingsTarget ? createPortal(controls, settingsTarget) : null} />
      <RemoteVoice key={`${ctunId}-voice`} ctunId={ctunId} enabled={visible && permits("voice")} renderControls={controls => settingsTarget ? createPortal(controls, settingsTarget) : null} />
    </>}
    <div className="device-workspace-layout">
    <section id="device-tool-panel" aria-label={toolTitle ? tr(toolTitle[2], toolTitle[3]) : undefined} hidden={!tab} className="device-tool-content">
      {!tab || (!activeWorkspace && step !== "params" && !retainCanvas) ? null : tab === "control_mcp" ? <DeviceAixControl key={targetDeviceId} deviceId={targetDeviceId} deviceName={targetDeviceName} local={local} info={info} ctunId={ctunId} connected={connected} permitted={Boolean(connected && info?.permissions?.aix_control)} accessReady={accessReady} sameAccount={sameAccount} saved={saved} connecting={connecting} connectStageLabel={controlMcpStageLabel} connectError={error} onConnect={startAuthorization} renderSetup={setup} onReady={openWorkspace} setupRequested={step === "params"} /> : tab === "ai" ? <DeviceAiZone key={targetDeviceId} deviceId={targetDeviceId} deviceName={targetDeviceName} local={local} serverHost={serverHost} info={info} ctunId={ctunId} connected={connected} aiPermitted={Boolean(connected && info?.permissions?.ai_share)} accessReady={accessReady} sameAccount={sameAccount} saved={saved} connecting={connecting} connectStageLabel={aiStageLabel} connectError={error} onConnectAi={startAuthorization} renderSetup={setup} onReady={openWorkspace} setupRequested={step === "params"} onOpenAiNetwork={onOpenAiNetwork} /> : tab === "usb" ? <RemoteUsb key={targetDeviceId} deviceId={targetDeviceId} disabled={local} local={local} sameAccount={sameAccount} renderSetup={setup} onReady={openWorkspace} setupRequested={step === "params"} /> : tab === "proxy" ? <RemoteProxy key={targetDeviceId} deviceId={targetDeviceId} disabled={local} sameAccount={sameAccount} renderSetup={setup} onReady={openWorkspace} setupRequested={step === "params"} /> : tab === "forward" ? <RemoteForward key={targetDeviceId} deviceId={targetDeviceId} disabled={local} local={local} sameAccount={sameAccount} renderSetup={setup} onReady={openWorkspace} setupRequested={step === "params"} /> : !visible && !retainCanvas ? null : local && tab !== "info" ? <><div className="tool-empty"><HardDrive size={30} /><h2>{tr("这是你的本机", "This is your device")}</h2><p>{tr("在其他设备上输入此 ID，或从设备列表选择本机即可连接。", "Connect from another device using this ID or its device list.")}</p></div><DeviceAccessSettings deviceId={deviceId} /></> : blocked ? <div className="tool-empty"><KeyRound size={30} /><h2>{tr("对方尚未允许此功能", "This tool hasn't been approved")}</h2><p>{tr("请对方在连接控制栏中开启权限，开启后这里会自动更新。", "Ask the device owner to enable it in the connection controls. This view updates automatically.")}</p>{!standalone && <button type="button" className="primary" disabled={connecting || busy} onClick={() => { autoAttempted.current = false; setAutoTried(false); setNeedsAuthorization(false); setError(""); if (onRemoteConnected && tab && opensRemoteWindow(tab)) { setStep("params"); } else { void action(async () => { if (ctunId) await invoke("close_remote_ctun_session", { ctunId }); update(emptyRemoteCtunWorkspace()); setInfo(null); setStep("params"); }); } }}>{tr("单独发起此功能连接", "Connect this tool separately")}</button>}</div> : !connected && tab !== "info" ? <div className="tool-empty"><ToolGlyph tool={tab ?? undefined} size={32} /><h2>{tr("连接后即可使用", "Ready after connecting")}</h2><p>{tr("请选择连接授权方式。", "Choose how to authorize the connection.")}</p><button className="primary" onClick={() => { autoAttempted.current = false; setAutoTried(false); setNeedsAuthorization(false); setStep("params"); }}>{tr("重新连接", "Reconnect")}</button></div> : <>

        {tab === "mirror" && <RemoteMirror ctunId={ctunId} enabled={permits("mirror")} standalone={standalone} />}
        {tab === "terminal" && <Suspense fallback={<p role="status">{tr("正在加载 SSH…", "Loading SSH…")}</p>}><RemoteTerminal key={ctunId} ctunId={ctunId} deviceId={targetDeviceId} serverHost={serverHost} enabled={permits("ssh")} info={info} canManageTokens={sameAccount} /></Suspense>}
        {tab === "files" && <RemoteFiles key={ctunId} deviceId={targetDeviceId} ctunId={ctunId} invoke={invokeTauri} enabled={permits("files")} onNotice={setNotice} />}
        {(tab === "desktop" || tab === "view") && (() => {
          // 区分 Android（支持 MediaProjection + 无障碍控制，但需在被控端开启权限）与 iOS（ReplayKit 前台应用共享）
          const isAndroidTarget = info?.os === "android";
          const isIosTarget = info?.os === "ios";
          const isMobileTarget = isAndroidTarget || isIosTarget;
          const renderDesktop = (mobileInput?: MobileInput) => <>
          {desktopAllowed && info?.linux_video && !previewRate.startsWith("H.264") &&
            <LinuxVideoNotice key={ctunId} report={info.linux_video} mode="remote"
              jpeg={previewRate.startsWith("JPEG") && typeof VideoDecoder !== "undefined"}
              retry={() => setDesktopRefreshNonce(n => n + 1)} />}
          {info?.screen_capture_available === false ? <div className="tool-empty"><Monitor size={28} /><h2>{isIosTarget ? tr("等待 iOS 设备共享当前应用", "Waiting for iOS app sharing") : isAndroidTarget ? tr("等待 Android 设备共享屏幕", "Waiting for Android screen sharing") : info?.os === "macos" ? tr("等待 Mac 开启屏幕录制", "Waiting for Mac screen recording access") : tr("请对方允许屏幕录制", "Ask the device owner to allow screen recording")}</h2><p>{isIosTarget ? tr("请在 iOS 本机连接选项中点「开始共享」。只可观看当前应用。", "Tap Start sharing in the iOS connection settings. Only the foreground app is visible, view only.") : isAndroidTarget ? tr("请在被控手机的连接提示中点「开启屏幕共享」，并确认系统录屏授权。也可在「本机连接选项」中开启。", "On the phone, tap Start screen sharing in the connection prompt and approve the system dialog. You can also start sharing in This device connection options.") : info?.os === "macos" ? tr("在 Mac 的权限提示中点击「去开启」，允许 aixnn 录制屏幕。授权生效后会自动显示画面。", "On the Mac, open settings from the permission list and allow screen recording for aixnn. The screen will appear automatically.") : tr("在对方系统设置中允许 aixnn 录制屏幕后即可使用远程桌面。", "Allow screen recording for aixnn in the target's system settings to use remote desktop.")}</p>{isMobileTarget && <div style={{ display: "flex", gap: "8px", justifyContent: "center", flexWrap: "wrap", marginTop: "8px" }}><button type="button" className="outline" onClick={() => setTab("terminal")}><SshIcon size={15} />{tr("打开 SSH", "Open SSH")}</button><button type="button" className="outline" onClick={() => setTab("files")}><FtpIcon size={15} />{tr("打开文件传输", "Open Files")}</button></div>}</div> : (
            <div className="remote-stage-fit-wrap" data-fit-mode={desktopFitMode} aria-busy={!painted && !frameError}>
              <RemoteCollaboration key={`${ctunId}:${display}`} ctunId={ctunId} displayIndex={display}
                enabled={visible && permits("collaboration")} mouseAllowed={visible && painted && permits("mouse") && !inputLocked}
                onAnnotationModeChange={setAnnotating}
                renderControls={standalone || mobileDesktop ? controls => collabTarget ? createPortal(controls, collabTarget) : null : undefined}>
                <RemoteDesktopCanvas onPaint={() => setPainted(true)} previewCanvas={previewCanvas}
                  mobileGestures={mobileDesktop} mobileInput={mobileInput} ctunId={ctunId} frame={frame}
                  descriptor={displays.find(item => item.index === display)}
                  enabled={visible && painted && tab === "desktop" && desktopAllowed && info?.desktop_input_available !== false}
                  keyboardAllowed={visible && tab === "desktop" && permits("keyboard") && !inputLocked}
                  mouseAllowed={visible && tab === "desktop" && permits("mouse") && !annotating && !inputLocked}
                  onError={reason => setError(localizeError(reason))} />
                {frameError && (!frame || !painted) && (
                  <div className="remote-desktop-stage-error" role="alert">
                    <p>{frameError}</p>
                    <button type="button" className="primary" onClick={() => {
                      setFrameError("");
                      void refreshDisplays().catch(() => {});
                      setDesktopRefreshNonce(n => n + 1);
                    }}>
                      <RefreshCw size={14} aria-hidden="true" />{tr("刷新显示器并重试", "Refresh displays & retry")}
                    </button>
                  </div>
                )}
              </RemoteCollaboration>
            </div>
          )}
          {tab === "desktop" && !isIosTarget && info?.screen_capture_available !== false && info?.desktop_input_available === false && <p className="hint">{isAndroidTarget ? tr("当前仅可观看。请在手机上点「开启远程触控」，并在无障碍设置中开启 Aixnn Remote Control。", "View only. On the phone, tap Enable remote input and turn on Aixnn Remote Control in Accessibility settings.") : info?.os === "macos" ? tr("当前仅可观看，在 Mac 上开启辅助功能即可控制。", "View only. Enable Accessibility on the Mac for control.") : tr("请对方在系统设置中允许辅助功能，以使用键盘和鼠标控制。", "Ask the device owner to allow accessibility in system settings for keyboard and mouse control.")}</p>}

        </>;
          if (!mobileDesktop) return <>{!standalone && desktopControls}{renderDesktop()}</>;
          const canInput = Boolean(frame && desktopAllowed && tab === "desktop" && !inputLocked && info?.desktop_input_available !== false);
          if (!visible) return null;
          return <MobileDesktop onExit={exitMobile} changeTool={() => setStep("chooser")} key={ctunId} name={info?.alias || info?.name || targetDeviceName} latency={rttMs}
            mouse={canInput && permits("mouse") && !annotating} keyboard={canInput && permits("keyboard")}
            error={error} render={renderDesktop} loadSettings={() => void refreshHostControlsAndModes(ctunId, display)}
            controls={<>
              {desktopAllowed && desktopControls}
              {desktopAllowed && screenshotControl}
              {tab === "desktop" && permits("clipboard") && <button type="button" className="outline"
                aria-pressed={clipboardSync} onClick={() => setClipboardSync(!clipboardSync)}>
                {clipboardSync ? tr("停止同步", "Stop sync") : tr("同步剪贴板文本", "Sync clipboard text")}
              </button>}
              <div ref={setCollabTarget} />
              <div ref={setSettingsTarget} />
            </>} />;
        })()}
      </>}
    </section>
    {/* Standalone remote windows omit the bottom device-info bar; summary identity stays in the floating settings header. */}
    {visible && !standalone && deviceInformation}</div>
    {!(standalone && (tab === "desktop" || tab === "view")) && <>
      {(notice || sessionNotice) && <p className="connection-feedback" role="status">{notice || sessionNotice}</p>}
      {error && tab !== "terminal" && <p className="connection-error" role="alert">{error}</p>}
    </>}

    {/* 独立无线投屏窗口保持无菜单纯净画面（随被控端投影分辨率等比缩放），隐藏浮动设置菜单。 */}
    {visible && connected && !mobileDesktop && !(standalone && tab === "mirror") && <DraggableSessionDock open={settingsOpen} onToggle={() => setSettingsOpen(prev => !prev)} onOpenChange={setSettingsOpen} connected={connected} label={tr("远程会话设置", "Remote session settings")}>
      {settingsOpen && <aside ref={settingsPanel} tabIndex={-1} id="remote-session-settings" className="remote-session-settings" aria-label={tr("远程会话设置", "Remote session settings")} onKeyDown={event => { if (event.key === "Escape") { setSettingsOpen(false); document.getElementById("remote-session-fab")?.focus(); } }}>
        <header>
          <div>
            <strong>{deviceRemark || info?.alias || info?.name || targetDeviceName}</strong>
            <small>{targetDeviceId} · {connected ? tr("已连接", "Connected") : tr("未连接", "Not connected")}{rttMs !== null && rttMs !== undefined ? ` · ${rttMs}ms` : ""}{transportLabel ? ` · ${transportLabel}` : ""}{previewRate && (tab === "desktop" || tab === "view") ? ` · ${previewRate}` : ""}</small>
          </div>
          {onEditRemark && <button type="button" className="icon-button" aria-label={tr("编辑备注", "Edit remark")} title={tr("编辑备注", "Edit remark")} onClick={onEditRemark}><Pencil size={15} /></button>}
          <button type="button" className="icon-button" aria-label={tr("收起设置", "Collapse settings")} onClick={() => setSettingsOpen(false)}><X size={16} /></button>
        </header>

        {/* 顶部 4 快捷图标条：切屏、远程系统声音、最小化与全屏切换。 */}
        <div className="remote-toolbar-icon-strip" role="group" aria-label={tr("快捷图标操作", "Quick icon actions")}>
          <button
            type="button"
            className="remote-toolbar-icon-btn"
            aria-label={tr(`显示器 ${display + 1}`, `Display ${display + 1}`)}
            title={displays.length > 1 ? tr("切换下一个远端显示器", "Switch to next remote display") : tr("显示与分辨率设置", "Display & resolution settings")}
            onClick={event => {
              if (displays.length > 1) {
                const currentIdx = displays.findIndex(item => item.index === display);
                const nextItem = displays[(currentIdx + 1) % displays.length];
                setDisplay(nextItem.index);
              } else {
                openFlyout("display", event.currentTarget);
              }
            }}
          >
            <Monitor size={15} aria-hidden="true" />
            <span className="remote-toolbar-badge">{display + 1}</span>
          </button>
          <button
            type="button"
            className={`remote-toolbar-icon-btn ${systemAudioPhase !== "off" ? "is-active" : ""}`}
            aria-pressed={systemAudioPhase !== "off"}
            disabled={!permits("audio") || (tab !== "desktop" && tab !== "view")}
            aria-label={tr("切换远程声音", "Toggle remote audio")}
            title={permits("audio") ? tr("开启或关闭远程系统声音", "Toggle remote system audio") : tr("对方未开启声音权限", "Audio permission not granted")}
            onClick={() => systemAudioControlRef.current?.toggle()}
          >
            {systemAudioPhase !== "off" ? <Volume2 size={15} aria-hidden="true" /> : <VolumeX size={15} aria-hidden="true" />}
          </button>
          {onMinimizeWindow && (
            <button
              type="button"
              className="remote-toolbar-icon-btn"
              aria-label={tr("最小化窗口", "Minimize window")}
              title={tr("最小化窗口", "Minimize window")}
              onClick={onMinimizeWindow}
            >
              <Minus size={15} aria-hidden="true" />
            </button>
          )}
          {standalone && (
            <button
              type="button"
              className={`remote-toolbar-icon-btn ${fullscreen ? "is-active" : ""}`}
              aria-pressed={fullscreen}
              aria-label={fullscreen ? tr("退出全屏", "Exit full screen") : tr("进入全屏", "Enter full screen")}
              title={fullscreen ? tr("退出全屏", "Exit full screen") : tr("进入全屏", "Enter full screen")}
              onClick={() => void action(async () => setFullscreen(await invoke<boolean>("toggle_remote_session_fullscreen")))}
            >
              {fullscreen ? <Minimize2 size={15} aria-hidden="true" /> : <Maximize2 size={15} aria-hidden="true" />}
            </button>
          )}
        </div>

        {/* 双核心主机开关瓷贴：被控本地外放静音与防录屏隐私屏。 */}
        <div className="remote-toolbar-tiles">
          <button
            type="button"
            className={`remote-toolbar-tile ${hostControl?.host_speaker_muted ? "is-active" : ""}`}
            aria-pressed={Boolean(hostControl?.host_speaker_muted)}
            disabled={busy || (!permits("desktop") && !permits("audio")) || (tab !== "desktop" && tab !== "view") || hostControl?.capabilities.host_audio_mute === false}
            onClick={() => void toggleHostSpeakerMute()}
          >
            {hostControl?.host_speaker_muted ? <VolumeX size={17} aria-hidden="true" /> : <Volume2 size={17} aria-hidden="true" />}
            <span>{tr("被控本地外放", "Host speakers")}</span>
            <small>{hostControl?.capabilities.host_audio_mute === false ? tr("不支持", "Unsupported") : hostControl?.host_speaker_muted ? tr("已静音", "Muted") : tr("外放开启", "Unmuted")}</small>
          </button>
          <button
            type="button"
            className={`remote-toolbar-tile ${hostControl?.privacy_screen_active ? "is-active" : ""}`}
            aria-pressed={Boolean(hostControl?.privacy_screen_active)}
            disabled={busy || !permits("desktop") || (tab !== "desktop" && tab !== "view") || hostControl?.capabilities.privacy_screen === false}
            onClick={() => void togglePrivacyScreen()}
          >
            <EyeOff size={17} aria-hidden="true" />
            <span>{tr("隐私屏", "Privacy screen")}</span>
            <small>{hostControl?.capabilities.privacy_screen === false ? tr("暂不支持", "Unsupported") : hostControl?.privacy_screen_active ? tr("遮罩开启", "Active") : tr("已关闭", "Off")}</small>
          </button>
        </div>

        {/* 一级垂直主菜单：参照 ToDesk 顺序（控制 / 显示 / 文件传输 / 外接设备 / 互动协作 + 信息复制与结束远控）。 */}
        <nav className="remote-toolbar-menu-list" aria-label={tr("菜单分类", "Menu categories")}>
          <button
            type="button"
            className={`remote-toolbar-menu-item ${activeFlyout === "control" ? "is-active" : ""}`}
            aria-expanded={activeFlyout === "control"}
            onMouseEnter={event => openFlyout("control", event.currentTarget)}
            onClick={event => openFlyout("control", event.currentTarget)}
          >
            <SlidersHorizontal size={14} aria-hidden="true" />
            <span>{tr("控制", "Control")}</span>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`remote-toolbar-menu-item ${activeFlyout === "display" ? "is-active" : ""}`}
            aria-expanded={activeFlyout === "display"}
            onMouseEnter={event => openFlyout("display", event.currentTarget)}
            onClick={event => openFlyout("display", event.currentTarget)}
          >
            <Monitor size={14} aria-hidden="true" />
            <span>{tr("显示", "Display")}</span>
            <em>{remoteDisplayModes?.current ? `${remoteDisplayModes.current.width}×${remoteDisplayModes.current.height}` : resolutionTagLabel(desktopResolution)}</em>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
          {standalone && onOpenCompanionWindow && !(targetHeadless && tab === "files") ? (
            <button
              type="button"
              className="remote-toolbar-menu-item"
              onMouseEnter={() => setActiveFlyout(null)}
              onClick={() => void action(async () => { await onOpenCompanionWindow(tab === "files" ? "desktop" : "files"); setSettingsOpen(false); })}
            >
              {tab === "files" ? <RemoteControlIcon size={14} /> : <FtpIcon size={14} />}
              {tab === "files" ? tr("新窗口打开远程控制", "Open Remote control in new window") : tr("新窗口打开文件管理", "Open Files in new window")}
            </button>
          ) : !standalone && (
            <button
              type="button"
              className="remote-toolbar-menu-item"
              onMouseEnter={() => setActiveFlyout(null)}
              onClick={() => { setTab("files"); setSettingsOpen(false); }}
            >
              <Folder size={14} aria-hidden="true" />
              <span>{tr("文件传输", "Files")}</span>
            </button>
          )}
          <button
            type="button"
            className={`remote-toolbar-menu-item ${activeFlyout === "devices" ? "is-active" : ""}`}
            aria-expanded={activeFlyout === "devices"}
            onMouseEnter={event => openFlyout("devices", event.currentTarget)}
            onClick={event => openFlyout("devices", event.currentTarget)}
          >
            <Usb size={14} aria-hidden="true" />
            <span>{tr("外接设备", "External devices")}</span>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`remote-toolbar-menu-item ${activeFlyout === "privacy" ? "is-active" : ""}`}
            aria-expanded={activeFlyout === "privacy"}
            onMouseEnter={event => openFlyout("privacy", event.currentTarget)}
            onClick={event => openFlyout("privacy", event.currentTarget)}
          >
            <ShieldCheck size={14} aria-hidden="true" />
            <span>{tr("隐私安全", "Privacy & security")}</span>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={`remote-toolbar-menu-item ${activeFlyout === "collab" ? "is-active" : ""}`}
            aria-expanded={activeFlyout === "collab"}
            onMouseEnter={event => openFlyout("collab", event.currentTarget)}
            onClick={event => openFlyout("collab", event.currentTarget)}
          >
            <Users size={14} aria-hidden="true" />
            <span>{tr("互动协作", "Collaboration")}</span>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
          <hr className="remote-toolbar-divider" />
          <button
            type="button"
            className="remote-toolbar-menu-item"
            disabled={busy}
            onMouseEnter={() => setActiveFlyout(null)}
            onClick={() => {
              const summary = [
                `${tr("设备", "Device")}: ${deviceRemark || info?.alias || info?.name || targetDeviceName}`,
                `${tr("设备代码", "Device code")}: ${targetDeviceId}`,
                info?.os ? `${tr("系统", "OS")}: ${info.os}` : "",
                primaryIp ? `IP: ${primaryIp}` : "",
              ].filter(Boolean).join(" | ");
              void navigator.clipboard.writeText(summary)
                .then(() => setNotice(tr("已复制被控设备信息", "Copied target device info")))
                .catch(reason => setError(localizeError(reason)));
            }}
          >
            <Copy size={14} aria-hidden="true" />
            <span>{tr("复制被控信息", "Copy device info")}</span>
          </button>
          {connected && (
            <button
              type="button"
              className="remote-toolbar-menu-item is-danger"
              disabled={busy}
              onMouseEnter={() => setActiveFlyout(null)}
              onClick={() => void close()}
            >
              <X size={14} aria-hidden="true" />
              {tr("结束远控", "Disconnect")}
            </button>
          )}
        </nav>

        {/* 二级浮动子菜单 cards（通过 hidden 常驻以保活 Portal 组件，悬停对应主条目时向右级联弹出）。 */}
        <div
          className="remote-submenu-card"
          hidden={activeFlyout !== "control"}
          style={{ "--flyout-top": `${flyoutTop}px` } as CSSProperties}
          role="region"
          aria-label={tr("控制子菜单", "Control submenu")}
        >
          <div className="remote-submenu-title">{tr("远程控制与系统动作", "Remote control & system actions")}</div>
          <div className="remote-submenu-list">
            <button type="button" className="remote-submenu-row" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => void triggerRemoteSystemAction("ctrl_alt_del", tr("已发送 Ctrl+Alt+Del", "Ctrl+Alt+Del sent"))}>
              <Command size={14} aria-hidden="true" /><span>{tr("Ctrl + Alt + Delete", "Ctrl+Alt+Del")}</span>
            </button>
            <button type="button" className="remote-submenu-row" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => void triggerRemoteSystemAction("task_manager", tr("已在远端打开任务管理器", "Opened Task Manager"))}>
              <Zap size={14} aria-hidden="true" /><span>{tr("任务管理器", "Task Manager")}</span>
            </button>
            <button type="button" className="remote-submenu-row" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => void sendRemoteShortcut([0xe2, 0x2b], "Alt+Tab")}>
              <RefreshCw size={14} aria-hidden="true" /><span>{tr("切换窗口", "Alt+Tab")}</span>
            </button>
          </div>
          <label className="remote-toolbar-switch-row">
            <span>{tr("禁用被控端物理键鼠", "Block target input")}{hostControl?.capabilities.host_input_block === false ? ` · ${tr("Windows 管理员", "Win Admin")}` : ""}</span>
            <input
              type="checkbox"
              checked={Boolean(hostControl?.host_input_blocked)}
              disabled={busy || tab !== "desktop" || !permits("desktop") || hostControl?.capabilities.host_input_block === false}
              onChange={event => void toggleHostInputBlock(event.target.checked)}
            />
          </label>
          <label className="remote-toolbar-switch-row">
            <span>{tr("防误触锁定", "Lock input")}</span>
            <input type="checkbox" checked={inputLocked} disabled={tab !== "desktop"} onChange={event => setInputLocked(event.target.checked)} />
          </label>
          {tab === "desktop" && clipboardControls}
          <hr className="remote-toolbar-divider" />
          <div className="remote-submenu-list">
            <button type="button" className="remote-submenu-row" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => void triggerRemoteSystemAction("lock_screen", tr("已锁定远端计算机", "Target screen locked"))}>
              <Lock size={14} aria-hidden="true" /><span>{tr("锁定计算机", "Lock screen")}</span>
            </button>
            <button type="button" className="remote-submenu-row" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => setPendingDangerAction("sign_out")}>
              <ShieldAlert size={14} aria-hidden="true" /><span>{tr("注销计算机", "Sign out")}</span>
            </button>
            <button type="button" className="remote-submenu-row is-danger" disabled={busy || tab !== "desktop" || !permits("keyboard")} onClick={() => setPendingDangerAction("restart")}>
              <Power size={14} aria-hidden="true" /><span>{tr("重启计算机", "Restart")}</span>
            </button>
          </div>
          {pendingDangerAction && (
            <div className="remote-danger-confirm" role="alert">
              <span>{pendingDangerAction === "restart" ? tr("确认立即重启远端计算机？", "Confirm restarting the remote device now?") : tr("确认注销远端系统当前登录用户？", "Confirm signing out the remote OS session?")}</span>
              <div>
                <button type="button" className="outline" disabled={busy} onClick={() => setPendingDangerAction(null)}>{tr("取消", "Cancel")}</button>
                <button
                  type="button"
                  className="primary danger-confirm-btn"
                  disabled={busy}
                  onClick={() => void triggerRemoteSystemAction(pendingDangerAction, pendingDangerAction === "restart" ? tr("已触发远端重启", "Restart initiated") : tr("已触发远端注销", "Sign-out initiated"))}
                >
                  {tr("确认执行", "Confirm")}
                </button>
              </div>
            </div>
          )}
        </div>

        <div
          className="remote-submenu-card"
          hidden={activeFlyout !== "display"}
          style={{ "--flyout-top": `${flyoutTop}px` } as CSSProperties}
          role="region"
          aria-label={tr("显示设置子菜单", "Display submenu")}
        >
          <div className="remote-submenu-title">{tr("分辨率、画质与工作模式", "Resolution, quality & mode")}</div>
          {(tab === "desktop" || tab === "view") && desktopControls}
          {(tab === "desktop" || tab === "view") && (
            <div className="remote-fit-toggle" role="group" aria-label={tr("画面比例", "Screen scaling")}>
              <span>{tr("画面比例", "Scaling")}</span>
              <div>
                <button type="button" aria-pressed={desktopFitMode === "fill"} onClick={() => setDesktopFitMode("fill")}>{tr("适应窗口", "Fit window")}</button>
                <button type="button" aria-pressed={desktopFitMode === "contain"} onClick={() => setDesktopFitMode("contain")}>{tr("原始比例", "Original ratio")}</button>
              </div>
            </div>
          )}
          <div className="remote-session-actions">
            <label>{tr("当前功能", "Current tool")}
              <select aria-label={tr("当前远程功能", "Current remote tool")} value={tab ?? "desktop"} onChange={event => setTab(event.target.value as Tab)}>
                {tabs.filter(([key]) => !["usb", "forward", "proxy", "info", "ai", "control_mcp"].includes(key) && !(targetHeadless && HEADLESS_EXCLUDED_TOOLS.has(key))).map(([key, , zh, en]) => <option key={key} value={key}>{tr(zh, en)}</option>)}
              </select>
            </label>
          </div>
          {standalone && (
            <button type="button" className="outline remote-menu-action-btn" onClick={() => void action(async () => setFullscreen(await invoke<boolean>("toggle_remote_session_fullscreen")))}>
              {fullscreen ? tr("退出全屏", "Exit full screen") : tr("进入全屏", "Enter full screen")}
            </button>
          )}
        </div>

        <div
          className="remote-submenu-card"
          hidden={activeFlyout !== "devices"}
          style={{ "--flyout-top": `${flyoutTop}px` } as CSSProperties}
          role="region"
          aria-label={tr("外接设备子菜单", "External devices submenu")}
        >
          <div className="remote-submenu-title">{tr("外接设备与音视频通道", "External peripherals & media")}</div>
          <div className="remote-external-usb-card">
            <div>
              <strong>{tr("远程 USB 外设映射", "Remote USB device sharing")}</strong>
              <small>{tr("将远端物理 USB 设备映射到本地访问使用", "Access shared USB peripherals over encrypted tunnel")}</small>
            </div>
            {standalone && onOpenCompanionWindow ? (
              <button type="button" className="outline" disabled={busy || local} onClick={() => void action(async () => { await onOpenCompanionWindow("usb"); setSettingsOpen(false); })}>
                <Usb size={13} aria-hidden="true" />{tr("新窗口打开远程 USB", "Open Remote USB")}
              </button>
            ) : (
              <button type="button" className="outline" disabled={busy || local} onClick={() => { setTab("usb"); setSettingsOpen(false); }}>
                <Usb size={13} aria-hidden="true" />{tr("切换至远程 USB", "Switch to Remote USB")}
              </button>
            )}
          </div>
          {(tab === "desktop" || tab === "view") && (
            <section className="remote-session-media-settings" aria-label={tr("摄像头与语音", "Camera and audio")}>
              <h3>{tr("摄像头与语音", "Camera and audio")}</h3>
              <p className="hint">{tr("在此开启摄像头、麦克风或双向语音；未获许可时，请对方在连接控制中允许。", "Enable camera, microphone or voice here. If permission is missing, ask the other device to allow it in connection controls.")}</p>
              <div id="remote-session-extra-controls" ref={setSettingsTarget} />
            </section>
          )}
          <details className="remote-local-settings">
            <summary>{tr("本机扩展屏、分辨率与声音", "Local displays, resolution and sound")}</summary>
            <LocalSessionSettings />
          </details>
        </div>

        <div
          className="remote-submenu-card remote-submenu-privacy"
          hidden={activeFlyout !== "privacy"}
          style={{ "--flyout-top": `${flyoutTop}px` } as CSSProperties}
          role="region"
          aria-label={tr("隐私安全子菜单", "Privacy & security submenu")}
        >
          {privacyController && <RemotePrivacyPanel controller={privacyController} embedded />}
        </div>

        <div
          className="remote-submenu-card"
          hidden={activeFlyout !== "collab"}
          style={{ "--flyout-top": `${flyoutTop}px` } as CSSProperties}
          role="region"
          aria-label={tr("互动协作子菜单", "Collaboration submenu")}
        >
          <div className="remote-submenu-title">{tr("互动标注与截屏", "Collaboration & capture")}</div>
          {(tab === "desktop" || tab === "view") && permits("screenshot") && (
            <button type="button" className="outline remote-menu-action-btn" disabled={busy || info?.screen_capture_available === false} onClick={() => void takeScreenshot()}>
              <Camera size={14} aria-hidden="true" />{tr("截图", "Screenshot")}
            </button>
          )}
          {(tab === "desktop" || tab === "view") ? (
            <section className="remote-session-collab-pane" aria-label={tr("互动与标注协作", "Interactive collaboration")}>
              <h3>{tr("共享指针与屏幕标注", "Shared pointer & annotations")}</h3>
              {!permits("collaboration") && (
                <p className="hint">{tr("对方尚未开启协同标注权限，可在被控端连接控制栏开启。", "Collaboration is not enabled on the target device yet.")}</p>
              )}
              <div id="remote-session-collab-controls" ref={setCollabTarget} />
            </section>
          ) : (
            <p className="hint">{tr("切换到「远程控制」或「观看模式」即可开启屏幕标注协作。", "Switch to Remote control or View only to use collaboration.")}</p>
          )}
        </div>
      </aside>}
    </DraggableSessionDock>}
  </article>
  {desktopDrop.overlay}
  </>;
}
