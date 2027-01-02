/**
 * 结构化远程 USB 错误载荷解析与双语文案格式化工具。
 * 放在独立模块中，避免与 i18n 测试桩产生耦合，同时确保控制端 UI 与 localizeError 共享同一解析逻辑。
 */
export const USB_ERROR_PREFIX = "USB_ERROR_JSON:";

export type UsbErrorNotice = {
  code: string;
  message: string;
  busid?: string | null;
  blocker_process?: string | null;
  drive_letter?: string | null;
  host_notified?: boolean;
  reboot_required?: boolean;
};

/**
 * 从 Tauri invoke 错误对象或字符串中提取 `USB_ERROR_JSON:{...}` 载荷。
 * 允许前缀出现在错误字符串任意位置，以兼容外层错误包装（如 Error: USB_ERROR_JSON:...）。
 */
export function parseUsbErrorNotice(raw: unknown): UsbErrorNotice | null {
  const text = raw instanceof Error ? raw.message : typeof raw === "string" ? raw : "";
  const idx = text.indexOf(USB_ERROR_PREFIX);
  if (idx < 0) return null;
  const jsonPart = text.slice(idx + USB_ERROR_PREFIX.length).trim();
  if (!jsonPart) return null;
  try {
    const parsed = JSON.parse(jsonPart);
    if (!parsed || typeof parsed !== "object" || typeof parsed.code !== "string") {
      return null;
    }
    return {
      code: parsed.code,
      message: typeof parsed.message === "string" ? parsed.message : "",
      busid: typeof parsed.busid === "string" ? parsed.busid : undefined,
      blocker_process: typeof parsed.blocker_process === "string" ? parsed.blocker_process : undefined,
      drive_letter: typeof parsed.drive_letter === "string" ? parsed.drive_letter : undefined,
      host_notified: Boolean(parsed.host_notified),
      reboot_required: Boolean(parsed.reboot_required),
    };
  } catch {
    return null;
  }
}

/**
 * 将结构化 USB 错误转换为面向用户的标题、原因说明与下一步处理建议。
 */
export function formatUsbErrorSummary(
  notice: UsbErrorNotice,
  tr: (zh: string, en: string) => string,
): { title: string; detail: string; hint?: string } {
  const deviceLabel = notice.busid ? `USB ${notice.busid}` : tr("该 USB 设备", "this USB device");
  switch (notice.code) {
    case "device_locked": {
      const title = tr("USB 设备被被控端程序锁定", "USB device is locked on remote host");
      const parts: string[] = [];
      if (notice.drive_letter) {
        parts.push(tr(`盘符 ${notice.drive_letter}`, `drive ${notice.drive_letter}`));
      }
      if (notice.blocker_process) {
        parts.push(
          tr(
            `占用程序：${notice.blocker_process}`,
            `blocked by ${notice.blocker_process}`,
          ),
        );
      }
      const detail =
        parts.length > 0
          ? tr(
              `无法接管 ${deviceLabel}（${parts.join("，")}）。`,
              `Could not claim ${deviceLabel} (${parts.join(", ")}).`,
            )
          : tr(
              `无法接管 ${deviceLabel}，设备正被被控端资源管理器、安全软件或本地卷占用。`,
              `Could not claim ${deviceLabel} because it is held by local software or a mounted volume.`,
            );
      const hints: string[] = [];
      if (notice.host_notified) {
        hints.push(
          tr(
            "已在被控端右下角闪动提示确认解除锁盘，待对方处理后可点击重试。",
            "A flashing prompt has been shown in the bottom-right corner on the remote host to confirm unlocking.",
          ),
        );
      }
      if (notice.reboot_required) {
        hints.push(
          tr(
            "被控端驱动切换尚待生效，建议对方重新插拔该 USB 设备或重启电脑。",
            "The remote driver swap is pending; ask the host user to replug the USB device or reboot.",
          ),
        );
      }
      if (hints.length === 0) {
        hints.push(
          tr(
            "请在被控端关闭占用程序或暂停 U 盘防护后重试映射。",
            "Close the blocking app or pause USB protection on the remote host, then retry.",
          ),
        );
      }
      return { title, detail, hint: hints.join(" ") };
    }
    case "exporter_unavailable":
      return {
        title: tr("被控端 USB 共享服务未运行", "Remote USB sharing service unavailable"),
        detail: tr(
          "被控端 usbipd-win（端口 3240）未启动或不可访问。",
          "The remote usbipd-win exporter (port 3240) is not running or unreachable.",
        ),
        hint: tr(
          "请确认被控端已安装并启动 usbipd-win，且已绑定要共享的设备。",
          "Confirm usbipd-win is installed, running, and bound on the remote host.",
        ),
      };
    case "import_timeout":
      return {
        title: tr("等待被控端响应 USB 映射超时", "Remote USB mapping timed out"),
        detail: tr(
          `连接 ${deviceLabel} 超时，请检查被控端网络与 usbipd-win 状态。`,
          `Attaching ${deviceLabel} timed out. Check network connectivity and remote usbipd-win status.`,
        ),
      };
    case "policy_denied":
      return {
        title: tr("被控端未批准共享该 USB 设备", "Remote host denied USB sharing"),
        detail: tr(
          `被控端当前未将 ${deviceLabel} 加入允许共享列表。`,
          `The remote host has not approved ${deviceLabel} for sharing.`,
        ),
      };
    default:
      return {
        title: tr("远程 USB 映射失败", "Remote USB mapping failed"),
        detail: tr(
          `无法映射 ${deviceLabel}，请确认对方已批准共享且设备未被占用后重试。`,
          `Could not map ${deviceLabel}. Confirm sharing is enabled and the device is not busy.`,
        ),
      };
  }
}

/**
 * 将被控端解除锁盘返回的 `detail_code` 映射为清晰的双语文案，避免显示内部英文枚举值。
 */
export function formatUsbLockResolutionMessage(
  code: string | null | undefined,
  blockerProcess: string | null | undefined,
  tr: (zh: string, en: string) => string,
): string {
  switch (code) {
    case "unlocked":
      return tr(
        "已解除锁盘并重新绑定共享，现在可让控制端重试映射。",
        "Device lock cleared and re-shared. The controller can retry mapping now.",
      );
    case "protected_blocker":
      return blockerProcess
        ? tr(
            `占用程序 ${blockerProcess} 存在自我保护或权限限制，请在本机手动退出或暂停其 U 盘防护后重试。`,
            `${blockerProcess} refused to close due to self-protection or permissions. Close it or pause USB protection manually, then retry.`,
          )
        : tr(
            "占用程序存在自我保护或权限限制，请在本机手动关闭后重试。",
            "The blocking app refused to close. Close it manually and retry.",
          );
    case "needs_replug":
      return tr(
        "驱动切换仍需生效，请重新插拔该 USB 设备或重启本机。",
        "The driver swap is pending. Replug this USB device or restart this computer.",
      );
    case "needs_admin":
      return tr(
        "需要管理员权限才能执行 usbipd bind --force，请以管理员身份处理后重试。",
        "Administrator permission is required to run usbipd bind --force.",
      );
    default:
      return tr(
        "设备仍被本机程序或文件系统占用，请先关闭相关窗口或暂停安全软件 U 盘防护。",
        "The device is still locked locally. Close open windows or pause USB protection software.",
      );
  }
}
