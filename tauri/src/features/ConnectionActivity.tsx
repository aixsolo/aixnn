import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, EyeOff, Folder, HardDrive, LoaderCircle, X } from "lucide-react";
import { useFloatingSurfaceDrag, type DockEdge } from "./useFloatingSurfaceDrag";
import { formatUsbLockResolutionMessage } from "./usbErrors";
import { tr } from "../i18n";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * 将纯 UUID 形式的远端账户 ID 脱敏并收敛为简洁可读身份标识，避免在窄幅浮窗中出现截断乱码；
 * 对已包含邮箱或昵称的真实账户名保持原样展示。
 */
export function formatRequesterDisplay(requester?: string | null): string {
  const trimmed = requester?.trim();
  if (!trimmed) return tr("未提供账户信息", "Account information unavailable");
  if (UUID_PATTERN.test(trimmed)) {
    const shortCode = trimmed.slice(0, 8);
    return tr(`远程用户 · ${shortCode}`, `Remote user · ${shortCode}`);
  }
  return trimmed;
}

export type TransferNotice = {
  id: string;
  name: string;
  direction: "receiving" | "sending";
  state: "running" | "completed" | "failed" | "cancelled";
  offset: number;
  total: number;
};

/** 远程 USB 锁盘确认提醒条目：与后端 `connection_activity::UsbLockAlert` 严格对齐。 */
export type UsbLockAlert = {
  id: string;
  session_id: string;
  requester?: string | null;
  busid: string;
  device_instance_id?: string | null;
  drive_letter?: string | null;
  blocker_process?: string | null;
  blocker_pid?: number | null;
  reboot_required: boolean;
  state: "pending" | "resolving" | "resolved" | "needs_manual" | string;
  result_message?: string | null;
  occurred_at_ms: number;
  active: boolean;
};

/** 敏感操作实时提醒条目：与后端 `connection_activity::SensitiveAlert` 严格对齐。 */
export type SensitiveAlert = {
  id: string;
  session_id: string;
  requester?: string | null;
  kind: string;
  severity: "high" | "medium" | string;
  target?: string | null;
  occurred_at_ms: number;
  active: boolean;
};

/** 将后端上报的敏感操作枚举转换为双语文案与上下文提示。 */
export function describeSensitiveAlert(alert: SensitiveAlert): { title: string; detail: string } {
  const actor = alert.requester?.trim() || tr("远程连接方", "Remote peer");
  const target = alert.target?.trim();
  const withTarget = (zh: string, en: string) => (target ? tr(`${zh}：${target}`, `${en}: ${target}`) : tr(zh, en));
  const title = (() => {
    switch (alert.kind) {
      case "file_delete": return tr("正在删除文件", "Deleting a file");
      case "file_rename": return tr("正在重命名或移动文件", "Renaming or moving a file");
      case "file_upload": return tr("正在上传写入文件", "Uploading a file");
      case "file_download": return tr("正在下载读取文件", "Downloading a file");
      case "file_mkdir": return tr("正在新建目录", "Creating a directory");
      case "ssh_session": return tr("正在开启 SSH 终端会话", "Opening SSH terminal session");
      case "ssh_command": return tr("正在执行终端命令", "Executing terminal command");
      case "desktop_control": return tr("正在远程操控键鼠", "Controlling mouse & keyboard");
      case "screen_screenshot": return tr("正在截取当前屏幕画面", "Capturing screen screenshot");
      case "clipboard_read": return tr("正在读取本机剪贴板", "Reading local clipboard");
      case "clipboard_write": return tr("正在写入本机剪贴板", "Writing to local clipboard");
      case "camera_access": return tr("正在开启本机摄像头", "Starting local camera");
      case "microphone_access": return tr("正在开启本机麦克风", "Starting local microphone");
      case "voice_access": return tr("正在开启语音通话", "Starting voice session");
      case "mirror_access": return tr("正在进行无线投屏", "Using wireless cast");
      case "usb_access": return tr("正在访问远程 USB 设备", "Accessing shared USB device");
      case "network_proxy": return tr("正在通过本机网络代理流量", "Routing traffic via local proxy");
      case "port_forward": return tr("正在使用本机端口转发", "Using local port forwarding");
      case "ai_share_access": return tr("正在调用共享 AI 工具", "Calling shared AI tool");
      case "display_resolution": return tr("正在切换本机显示器分辨率", "Changing local display resolution");
      case "host_audio_mute": return tr("正在调整本机扬声器静音", "Updating local speaker mute");
      case "host_input_block": return tr("正在屏蔽本机物理键鼠输入", "Blocking local keyboard and mouse");
      case "privacy_screen": return tr("正在开启防窥隐私屏遮罩", "Enabling privacy screen shield");
      case "display_power": return tr("正在关闭本机物理显示器", "Turning off local physical monitor");
      case "virtual_display": return tr("正在调整本机虚拟显示器", "Updating local virtual displays");
      case "auto_lock": return tr("已开启会话结束自动锁屏", "Auto-lock on disconnect enabled");
      case "privacy_boost": return tr("正在一键强化本机隐私防护", "Boosting local privacy protection");
      case "system_action": return tr("正在执行本机系统控制指令", "Running host system command");
      default: return tr("正在执行敏感远程操作", "Performing sensitive remote action");
    }
  })();
  const targetLine = target ? withTarget("涉及对象", "Target") : "";
  const detail = targetLine ? `${actor} · ${targetLine}` : actor;
  return { title, detail };
}

/**
 * 右下角贴边半球收起按钮：
 * 收起态仅保留一个紧贴边缘的蓝色半球按钮（避免遮挡工作区），保留完整的无障碍读屏信息与悬停提示。
 */
export function ConnectionSidebarTab({
  pending,
  requester,
  contentSummary,
  deviceId,
  dockEdge = "right",
  count,
  hasAlert = false,
  hasUsbLock = false,
  privacyActive = false,
  busy,
  onOpen,
  onMove,
  onError,
}: {
  onMove?: (edge: DockEdge) => void;
  onError?: (error: string) => void;
  pending: boolean;
  requester?: string | null;
  contentSummary?: string | null;
  deviceId?: string | null;
  dockEdge?: DockEdge;
  count: number;
  hasAlert?: boolean;
  hasUsbLock?: boolean;
  privacyActive?: boolean;
  busy: boolean;
  onOpen: () => void;
}) {
  const drag = useFloatingSurfaceDrag(onOpen, onMove ?? (() => {}), onError ?? (() => {}));
  const party = formatRequesterDisplay(requester);
  const content = contentSummary?.trim() || tr("远程连接中", "Remote access active");
  const privacySuffix = privacyActive ? tr(" · 隐私屏已开启", " · Privacy screen active") : "";
  const usbLockSuffix = hasUsbLock ? tr(" · USB 设备被锁定待确认", " · USB device locked") : "";
  const ariaLabel = pending
    ? tr(`展开连接面板，${party} 请求：${content}`, `Open connection panel, request from ${party}: ${content}`)
    : tr(`展开连接面板，连接用户：${party}，连接内容：${content}${privacySuffix}${usbLockSuffix}`, `Open connection panel, connected user: ${party}, content: ${content}${privacySuffix}${usbLockSuffix}`);
  const ExpandIcon = dockEdge === "left" ? ChevronRight : ChevronLeft;
  return (
    <button
      type="button"
      className="connection-sidebar-tab"
      data-dragging={drag.dragging}
      data-alert={hasAlert ? "true" : "false"}
      data-usb-lock={hasUsbLock ? "true" : "false"}
      data-privacy={privacyActive ? "true" : "false"}
      data-dock-edge={dockEdge}
      aria-expanded={false}
      disabled={busy}
      {...drag.handlers}
      title={`${party} · ${content}${privacySuffix}${usbLockSuffix}${deviceId ? ` (${deviceId})` : ""}`}
      aria-label={ariaLabel}
    >
      {privacyActive ? <EyeOff size={15} strokeWidth={2.2} aria-hidden="true" /> : <ExpandIcon size={16} strokeWidth={2.5} aria-hidden="true" />}
      {pending && <span className="connection-sidebar-tab-dot" aria-hidden="true" />}
      <span className="connection-sidebar-party">{party}</span>
      <span className="connection-sidebar-content-summary">{content}</span>
      <span className="connection-sidebar-sr-count">{count}</span>
    </button>
  );
}

/**
 * 敏感操作黄色轻量提示条：
 * 仅针对传文件/删改文件/SSH/剪贴板/音视频等敏感行为（不含正常鼠标操控）触发，几秒后自动退出。
 */
export function SensitiveAlertPopup({
  alert,
  extraCount = 0,
  compact = false,
  busy = false,
  onDismiss,
  onOpenControls: _onOpenControls,
  onDisconnect,
}: {
  alert: SensitiveAlert;
  extraCount?: number;
  compact?: boolean;
  busy?: boolean;
  onDismiss: () => void;
  onOpenControls?: () => void;
  onDisconnect?: () => void;
}) {
  const { title, detail } = describeSensitiveAlert(alert);
  return (
    <section
      role="alert"
      aria-live="polite"
      data-tone="warning"
      data-severity={alert.severity}
      className={`sensitive-alert-popup ${compact ? "sensitive-alert-popup-compact" : ""}`}
    >
      <div className="sensitive-alert-head">
        <span className="sensitive-alert-title-wrap">
          <AlertTriangle size={13} aria-hidden="true" />
          <strong>{title}</strong>
          {extraCount > 0 && <em className="sensitive-alert-extra">+{extraCount}</em>}
        </span>
        <div className="sensitive-alert-head-actions">
          {onDisconnect && (
            <button type="button" className="sensitive-alert-btn danger" disabled={busy} onClick={onDisconnect}>
              {tr("断开", "Disconnect")}
            </button>
          )}
          <button
            type="button"
            className="sensitive-alert-close"
            disabled={busy}
            onClick={onDismiss}
            aria-label={tr("关闭敏感操作提示", "Dismiss sensitive alert")}
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      </div>
      <small className="sensitive-alert-detail" title={detail}>{detail}</small>
    </section>
  );
}

/**
 * 右下角 USB 锁盘闪动确认卡片：
 * 仅在被控端用户显式点击“确认解除锁盘”后触发安全解锁尝试，避免后台静默关闭用户程序或篡改盘符。
 */
export function UsbLockAlertCard({
  alert,
  compact = false,
  busy = false,
  onResolve,
  onDismiss,
}: {
  alert: UsbLockAlert;
  compact?: boolean;
  busy?: boolean;
  onResolve: () => void;
  onDismiss: () => void;
}) {
  const actor = formatRequesterDisplay(alert.requester);
  const resolving = alert.state === "resolving";
  const resolved = alert.state === "resolved";
  const needsManual = alert.state === "needs_manual";
  const reasonParts: string[] = [
    tr(`设备 USB ${alert.busid}`, `USB ${alert.busid}`),
  ];
  if (alert.drive_letter) {
    reasonParts.push(tr(`盘符 ${alert.drive_letter}`, `Drive ${alert.drive_letter}`));
  }
  if (alert.blocker_process) {
    reasonParts.push(
      alert.blocker_pid
        ? tr(
            `占用程序 ${alert.blocker_process} (PID ${alert.blocker_pid})`,
            `Blocked by ${alert.blocker_process} (PID ${alert.blocker_pid})`,
          )
        : tr(`占用程序 ${alert.blocker_process}`, `Blocked by ${alert.blocker_process}`),
    );
  }
  if (alert.reboot_required) {
    reasonParts.push(tr("驱动切换待生效（建议重插或重启）", "Driver swap pending replug/reboot"));
  }
  const resultText = (resolved || needsManual)
    ? formatUsbLockResolutionMessage(alert.result_message, alert.blocker_process, tr)
    : "";

  return (
    <section
      role="alert"
      aria-live="assertive"
      data-state={alert.state}
      className={`usb-lock-alert-card ${compact ? "usb-lock-alert-card-compact" : ""}`}
    >
      <div className="usb-lock-alert-head">
        <span className="usb-lock-alert-title">
          {resolved ? (
            <CheckCircle2 size={14} aria-hidden="true" />
          ) : resolving ? (
            <LoaderCircle size={14} className="spin" aria-hidden="true" />
          ) : (
            <HardDrive size={14} aria-hidden="true" />
          )}
          <strong>
            {resolved
              ? tr("USB 锁盘已解除", "USB lock cleared")
              : resolving
                ? tr("正在尝试解除锁盘…", "Attempting to unlock USB…")
                : needsManual
                  ? tr("需要手动解除 USB 锁盘", "Manual unlock required")
                  : tr("远程 USB 映射受阻（设备被锁定）", "Remote USB blocked (device locked)")}
          </strong>
        </span>
        <button
          type="button"
          className="usb-lock-alert-close"
          disabled={busy || resolving}
          onClick={onDismiss}
          aria-label={tr("关闭 USB 锁盘提示", "Dismiss USB lock alert")}
        >
          <X size={13} aria-hidden="true" />
        </button>
      </div>
      <p className="usb-lock-alert-meta">
        {tr(`${actor} 请求远程映射`, `${actor} requested remote USB`)} · {reasonParts.join(" · ")}
      </p>
      {resultText ? (
        <p className="usb-lock-alert-result">{resultText}</p>
      ) : (
        <p className="usb-lock-alert-desc">
          {tr(
            "确认后将尝试关闭相关资源管理器窗口与非系统占用程序，并重新绑定共享。",
            "Confirm to safely close related Explorer windows and non-system blockers, then re-bind sharing.",
          )}
        </p>
      )}
      <div className="usb-lock-alert-actions">
        {(alert.state === "pending" || needsManual) && (
          <button
            type="button"
            className="usb-lock-btn primary"
            disabled={busy || resolving}
            onClick={onResolve}
          >
            {needsManual
              ? tr("重试解除", "Retry unlock")
              : tr("确认解除锁盘", "Confirm & Unlock")}
          </button>
        )}
        <button
          type="button"
          className="usb-lock-btn outline"
          disabled={busy || resolving}
          onClick={onDismiss}
        >
          {resolved ? tr("关闭", "Close") : tr("忽略", "Dismiss")}
        </button>
      </div>
    </section>
  );
}

export function ConnectionActivity({
  transfers,
  alerts = [],
  onClear,
}: {
  transfers: TransferNotice[];
  alerts?: SensitiveAlert[];
  onClear?: () => void;
}) {
  const labels = {
    running: tr("传输中", "Transferring"),
    completed: tr("已完成", "Completed"),
    failed: tr("传输失败", "Failed"),
    cancelled: tr("已取消", "Cancelled"),
  };
  const hasClearable = transfers.some(item => item.state !== "running") || alerts.some(item => !item.active);
  return (
    <section className="connection-activity" aria-label={tr("文件传输提示", "File transfer activity")}>
      {alerts.length > 0 && (
        <div className="connection-sensitive-list" aria-label={tr("近期敏感操作", "Recent sensitive operations")}>
          <header>
            <strong>{tr("敏感操作记录", "Sensitive operations")}</strong>
          </header>
          {alerts.slice(0, 8).map(item => {
            const { title, detail } = describeSensitiveAlert(item);
            return (
              <article key={item.id} className="connection-sensitive-item" data-severity={item.severity}>
                <AlertTriangle size={15} aria-hidden="true" />
                <div>
                  <strong>{title}</strong>
                  <small title={detail}>{detail}</small>
                </div>
              </article>
            );
          })}
        </div>
      )}
      <header>
        <strong>{tr("文件传输", "File transfers")}</strong>
        {onClear && hasClearable && (
          <button type="button" className="text-button" onClick={onClear}>{tr("清除已结束", "Clear finished")}</button>
        )}
      </header>
      {!transfers.length && <p className="hint">{tr("暂无文件传输通知。连接请求和权限确认会显示在此面板。", "No file transfer activity. Connection requests and approvals appear in this panel.")}</p>}
      {transfers.map(item => (
        <article key={item.id} className="connection-transfer">
          <Folder size={16} aria-hidden="true" />
          <div>
            <strong title={item.name}>{item.name}</strong>
            <small>{item.direction === "receiving" ? tr("接收", "Receiving") : tr("发送", "Sending")} · {labels[item.state]}</small>
            {item.state === "running" && <progress aria-label={`${item.name} ${labels.running}`} max={item.total || 1} value={item.offset} />}
          </div>
        </article>
      ))}
    </section>
  );
}
