import { tr } from "../i18n";

export type ConnectionStage =
  | "authenticating"
  | "signaling"
  | "awaiting_primary"
  | "awaiting_approval"
  | "dialing_direct"
  | "negotiating_relay"
  | "negotiating_relay_wss"
  | "fallback_turn"
  | "tunnel_ready"
  | "verifying_permissions"
  | "starting_service"
  | "opening_workspace";

export type ConnectProgressEvent = {
  attempt_id: string;
  device_id: string;
  tool?: string | null;
  stage: ConnectionStage;
  auth_kind?: string | null;
  transport?: string | null;
};

export type ConnectionProgressStep = {
  id: "auth" | "approval" | "tunnel" | "ready";
  label: string;
  state: "done" | "active" | "pending";
};

export type ConnectionProgressView = {
  title: string;
  detail: string;
  floorPercent: number;
  steps: ConnectionProgressStep[];
  showApprovalStep: boolean;
};

/** 通过 __TAURI_INTERNALS__ 判断原生 Tauri 运行时，避免 Node 测试环境缺少 event 模块报错。 */
function hasTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** 通知原生侧取消指定 `attempt_id` 的连接/审批等待；走无竞态命令注册表，并暴露 Node 测试钩子。 */
export function cancelApprovalWait(attemptId?: string) {
  if (!attemptId) return;
  const testHook = (
    globalThis as {
      __aixnnCancelApprovalWait?: (id: string) => void;
    }
  ).__aixnnCancelApprovalWait;
  if (typeof testHook === "function") {
    testHook(attemptId);
  }
  if (!hasTauriRuntime()) return;
  void import("@tauri-apps/api/core")
    .then(({ invoke }) => invoke("cancel_connection_attempt", { attemptId }))
    .catch(() => {});
}

let attemptSeq = 0;

/** 生成单次连接尝试的唯一 attempt_id，用于隔离并发/取消后迟到的进度事件。 */
export function createAttemptId(): string {
  attemptSeq += 1;
  const random =
    typeof globalThis.crypto?.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${Date.now().toString(36)}-${attemptSeq}`;
  return `att-${random}`;
}

/**
 * 订阅原生 `aixnn-connect-progress` 实时连接进度事件；
 * 在 Node 测试环境中优先使用 `__aixnnConnectProgressSubscribe` 钩子以测试真实事件流。
 */
export function subscribeConnectProgress(
  listener: (event: ConnectProgressEvent) => void,
): () => void {
  const testHook = (
    globalThis as {
      __aixnnConnectProgressSubscribe?: (
        cb: (event: ConnectProgressEvent) => void,
      ) => (() => void) | void;
    }
  ).__aixnnConnectProgressSubscribe;
  if (typeof testHook === "function") {
    const cleanup = testHook(listener);
    return typeof cleanup === "function" ? cleanup : () => {};
  }
  if (!hasTauriRuntime()) {
    return () => {};
  }
  let disposed = false;
  let unlisten: (() => void) | undefined;
  void import("@tauri-apps/api/event")
    .then(({ listen }) =>
      listen<ConnectProgressEvent>("aixnn-connect-progress", ({ payload }) => {
        if (!disposed && payload) listener(payload);
      }),
    )
    .then(stop => {
      if (disposed) stop();
      else unlisten = stop;
    })
    .catch(() => {});
  return () => {
    disposed = true;
    unlisten?.();
  };
}

/** 将服务端返回的鉴权方式标识格式化为可读说明，仅用于连接进度副标题展示。 */
function authKindDescription(authKind?: string | null): string {
  switch (authKind) {
    case "same_account":
      return tr("同账号设备授权", "same-account device authorization");
    case "security_code":
      return tr("长效安全码验证", "security code verification");
    case "password":
    case "temporary_password":
      return tr("短期临时验证码验证", "temporary verification code check");
    case "auto":
      return tr("验证码验证（短期临时 / 长效安全码）", "verification code check (temporary or security code)");
    case "invitation":
      return tr("发起临时连接请求", "temporary connection request");
    default:
      return tr("设备身份鉴权", "device identity verification");
  }
}

/** 将底层的传输标识映射为可读隧道名称。 */
function transportDescription(transport?: string | null): string {
  switch (transport) {
    case "direct_pinned":
      return tr("P2P 直连加密隧道", "direct encrypted QUIC tunnel");
    case "opaque_quic_relay_udp":
      return tr("UDP 加密中继隧道", "UDP encrypted relay tunnel");
    case "opaque_quic_relay_wss":
    case "opaque_quic_relay":
      return tr("WSS 加密中继隧道", "WSS encrypted relay tunnel");
    case "turn_quic":
      return tr("TURN 备用加密隧道", "TURN fallback encrypted tunnel");
    default:
      return tr("端到端加密隧道", "end-to-end encrypted tunnel");
  }
}

/**
 * 根据真实的连接阶段、鉴权方式与传输路径生成精确的进度文案与步骤条，
 * 避免“同账号/安全码”连接时错误显示“等待对方同意”。
 */
export function describeConnectionStage(
  stage: ConnectionStage | null | undefined,
  opts: {
    deviceLabel: string;
    toolZh?: string;
    toolEn?: string;
    authKind?: string | null;
    transport?: string | null;
  },
): ConnectionProgressView {
  const effectiveStage: ConnectionStage = stage ?? "authenticating";
  const toolZh = opts.toolZh ?? "远程会话";
  const toolEn = opts.toolEn ?? "the remote session";
  const authLabel = authKindDescription(opts.authKind);
  const showApprovalStep = waitingForApproval(effectiveStage);

  let title = tr(`正在连接${opts.deviceLabel}…`, `Connecting to ${opts.deviceLabel}…`);
  let detail = tr("正在准备连接…", "Preparing connection…");
  let floorPercent = 8;
  let activeStep: ConnectionProgressStep["id"] = "auth";

  switch (effectiveStage) {
    case "authenticating":
      title = tr(`正在鉴权 ${opts.deviceLabel}…`, `Authenticating ${opts.deviceLabel}…`);
      detail = tr(`正在执行${authLabel}`, `Running ${authLabel}`);
      floorPercent = 22;
      activeStep = "auth";
      break;
    case "signaling":
      title = tr(`正在同步授权 ${opts.deviceLabel}…`, `Syncing authorization with ${opts.deviceLabel}…`);
      detail = tr("正在与对方节点协商会话凭证", "Exchanging session proof with the target node");
      floorPercent = 34;
      activeStep = "auth";
      break;
    case "awaiting_primary":
      title = tr("正在等待被控端或主设备确认…", "Waiting for the target or primary device…");
      detail = tr("被控端或主设备同意后将自动连接。", "The connection starts when the target or primary device approves.");
      floorPercent = 30;
      activeStep = "approval";
      break;
    case "awaiting_approval":
      title = opts.authKind === "invitation"
        ? tr(`正在等待连接确认 · ${opts.deviceLabel}`, `Waiting for approval · ${opts.deviceLabel}`)
        : tr(`正在等待${opts.deviceLabel}确认…`, `Waiting for ${opts.deviceLabel} to approve…`);
      detail = opts.authKind === "invitation"
        ? tr("被控端或主设备同意后将自动连接。", "The connection starts when the target or primary device approves.")
        : tr("被控端确认后将自动连接。", "Connection starts automatically after the target approves.");
      floorPercent = 36;
      activeStep = "approval";
      break;
    case "dialing_direct":
      title = tr(`正在建立加密隧道…`, `Establishing encrypted tunnel…`);
      detail = tr("正在尝试直连节点候选地址", "Probing direct peer endpoint candidates");
      floorPercent = 54;
      activeStep = "tunnel";
      break;
    case "negotiating_relay":
      title = tr(`正在建立加密隧道…`, `Establishing encrypted tunnel…`);
      detail = tr("正在并行协商直连与加密中继通道", "Negotiating direct and encrypted relay paths");
      floorPercent = 66;
      activeStep = "tunnel";
      break;
    case "negotiating_relay_wss":
      title = tr(`正在建立加密隧道…`, `Establishing encrypted tunnel…`);
      detail = tr("正在切换至 WSS 加密中继通道", "Switching to WSS encrypted relay channel");
      floorPercent = 72;
      activeStep = "tunnel";
      break;
    case "fallback_turn":
      title = tr(`正在建立备用加密隧道…`, `Opening fallback encrypted tunnel…`);
      detail = tr("直连与中继未接通，正在通过 TURN 建链", "Direct and relay paths failed; dialing via TURN");
      floorPercent = 78;
      activeStep = "tunnel";
      break;
    case "tunnel_ready":
      title = tr(`即将进入${toolZh}…`, `Opening ${toolEn}…`);
      detail = tr(
        `已建立${transportDescription(opts.transport)}`,
        `Connected via ${transportDescription(opts.transport)}`,
      );
      floorPercent = 90;
      activeStep = "ready";
      break;
    case "verifying_permissions":
      title = tr(`正在校验会话权限…`, `Verifying session permissions…`);
      detail = tr("正在确认当前功能的远端访问权限", "Confirming remote permissions for this tool");
      floorPercent = 92;
      activeStep = "ready";
      break;
    case "starting_service":
      title = tr(`正在启动${toolZh}…`, `Starting ${toolEn}…`);
      detail = tr("正在建立本地监听与数据通道", "Binding local endpoint and data stream");
      floorPercent = 95;
      activeStep = "ready";
      break;
    case "opening_workspace":
      title = tr(`即将进入${toolZh}…`, `Opening ${toolEn}…`);
      detail = tr("加密通道已经建立，可以继续", "Encrypted channel is ready");
      floorPercent = 100;
      activeStep = "ready";
      break;
  }

  const orderedIds: ConnectionProgressStep["id"][] = showApprovalStep
    ? ["auth", "approval", "tunnel", "ready"]
    : ["auth", "tunnel", "ready"];
  const activeIdx = orderedIds.indexOf(activeStep);
  const labelFor = (id: ConnectionProgressStep["id"]) => {
    switch (id) {
      case "auth":
        return tr("鉴权", "Auth");
      case "approval":
        return tr("等待确认", "Approval");
      case "tunnel":
        return tr("建立隧道", "Tunnel");
      case "ready":
        return tr("进入会话", "Ready");
    }
  };
  const steps: ConnectionProgressStep[] = orderedIds.map((id, idx) => ({
    id,
    label: labelFor(id),
    state: idx < activeIdx ? "done" : idx === activeIdx ? "active" : "pending",
  }));

  return {
    title,
    detail,
    floorPercent,
    steps,
    showApprovalStep,
  };
}

/**
 * 判断连接错误是否代表安全码/密码鉴权失败（而非设备离线、未开启接收或网络故障）。
 * 只有鉴权失败时，前端才会清理失效的安全码标记并回退弹出授权输入框。
 */
export function isCredentialAuthFailure(reason: unknown): boolean {
  const message = reason instanceof Error ? reason.message : String(reason);
  return /Saved security code is invalid or expired|Device security code or password is invalid or expired|Stored security key was revoked|Enter the device security code|Enter a security key or temporary password|Generate a new code on the target device|failed \(401\)|HTTP 401|credential_unauthorized|credential_reissue_required/i.test(
    message,
  );
}

/**
 * 判断错误是否由于“非同账号设备尝试使用同账号直连”被拒绝；
 * 命中后前端必须清除同账号状态，退回非同账号的“临时请求 / 验证码”授权框。
 */
export function isSameAccountDeniedError(reason: unknown): boolean {
  const message = reason instanceof Error ? reason.message : String(reason);
  return /Same-account connection is only allowed for devices owned by your account/i.test(message);
}

export function requiresToolAuthorization(reason: unknown): boolean {
  const message = reason instanceof Error ? reason.message : String(reason);
  return message === "reconnect_authorization_required" || isSameAccountDeniedError(reason)
    || /^(Primary device approval is required|Waiting for primary device approval|Your primary device declined|The primary device approval request expired|This tool has not been approved|对方尚未允许此功能)/i.test(message)
    || (isCredentialAuthFailure(reason) && !/HTTP 401|failed \(401\)/i.test(message));
}

export function waitingForApproval(stage?: ConnectionStage | null) {
  return stage === "awaiting_primary" || stage === "awaiting_approval";
}
