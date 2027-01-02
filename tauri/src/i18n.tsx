import { createContext, useContext, useEffect, useMemo, useSyncExternalStore, type ReactNode } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { emit as emitTauriEvent } from "@tauri-apps/api/event";
import { nativeMessagePairs } from "./nativeMessages";
import { formatUsbErrorSummary, parseUsbErrorNotice } from "./features/usbErrors";

export type LanguagePreference = "system" | "zh" | "en";
export type EffectiveLanguage = "zh" | "en";
export type ThemePreference = "system" | "light" | "dark";
export type EffectiveTheme = "light" | "dark";

const LANGUAGE_KEY = "aixnn.language.preference";
const THEME_KEY = "aixnn.theme.preference";
const listeners = new Set<() => void>();
let revision = 0;

function storageValue(key: string): string | null {
  try { return globalThis.localStorage?.getItem(key) ?? null; } catch { return null; }
}
function storeValue(key: string, value: string): void {
  try { globalThis.localStorage?.setItem(key, value); } catch { /* Private mode still switches in memory. */ }
}
export function parseLanguagePreference(value: string | null | undefined): LanguagePreference {
  return value === "zh" || value === "en" ? value : "system";
}
export function parseThemePreference(value: string | null | undefined): ThemePreference {
  return value === "light" || value === "dark" ? value : "system";
}
export function detectSystemLanguage(languages: readonly string[] = typeof navigator === "undefined" ? [] : navigator.languages): EffectiveLanguage {
  return (languages[0] ?? "").toLowerCase().startsWith("zh") ? "zh" : "en";
}
export function resolveLanguage(preference: LanguagePreference, languages?: readonly string[]): EffectiveLanguage {
  return preference === "system" ? detectSystemLanguage(languages) : preference;
}
export function resolveTheme(preference: ThemePreference, systemDark: boolean): EffectiveTheme {
  return preference === "system" ? (systemDark ? "dark" : "light") : preference;
}

let languagePreference: LanguagePreference = parseLanguagePreference(storageValue(LANGUAGE_KEY));
let themePreference: ThemePreference = parseThemePreference(storageValue(THEME_KEY));
let systemLanguage: EffectiveLanguage = detectSystemLanguage();
let systemDark = typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches;

function emit(): void {
  revision += 1;
  for (const listener of listeners) listener();
}
function notifyNativeLanguage(): void {
  if (isTauri()) void emitTauriEvent("aixnn-ui-language", getEffectiveLanguage()).catch(() => {});
}
function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
function getSnapshot(): number { return revision; }
function getServerSnapshot(): number { return 0; }

export function getLanguagePreference(): LanguagePreference { return languagePreference; }
export function getThemePreference(): ThemePreference { return themePreference; }
export function getEffectiveLanguage(): EffectiveLanguage { return resolveLanguage(languagePreference, [systemLanguage]); }
export function getEffectiveTheme(): EffectiveTheme { return resolveTheme(themePreference, systemDark); }
export function setLanguagePreference(preference: LanguagePreference): void {
  const next = parseLanguagePreference(preference);
  if (next === languagePreference) return;
  languagePreference = next;
  storeValue(LANGUAGE_KEY, next);
  applyPreferences();
  emit();
  notifyNativeLanguage();
}
export function setThemePreference(preference: ThemePreference): void {
  const next = parseThemePreference(preference);
  if (next === themePreference) return;
  themePreference = next;
  storeValue(THEME_KEY, next);
  applyPreferences();
  emit();
}
function applyPreferences(): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.lang = getEffectiveLanguage() === "zh" ? "zh-CN" : "en";
  root.dataset.theme = getEffectiveTheme();
  root.style.colorScheme = getEffectiveTheme();
}
applyPreferences();
const knownMessages: ReadonlyArray<readonly [string, string]> = [
  ["暂无活动数据通道", "No active data path"],
  ["QUIC/TLS 1.3 CTUN 可用：控制、终端、SFTP、TCP 转发、批量传输；CTUN 尚无三层 VPN", "QUIC/TLS 1.3 CTUN available: control, terminal, sftp, tcp-forward, bulk; no L3/VPN"],
  ["已暂停接收", "Receiving paused"],
  ["已开启手动接收", "Manual receiving enabled"],
  ["已关闭无人值守授权", "Unattended access disabled"],
  ["已开启无人值守授权", "Unattended access enabled"],
  ["ID 已复制", "Device ID copied"],
  ["无法访问剪贴板", "Clipboard access is unavailable"],
  ["窗口控制仅在桌面应用中可用", "Window controls are available in the desktop app"],
  ["授权已撤销", "Grant revoked"],
  ["本地账户已创建", "Local account created"],
  ["已创建范围明确的访问授权", "Scoped access grant created"],
  ["本机与远程会话已关闭", "Local and remote sessions closed"],
  ["局域网发现完成；结果仅作为设备选择提示", "LAN discovery complete; results are metadata only"],
];
const exactMessages = new Map<string, readonly [string, string]>();
for (const pair of [...knownMessages, ...nativeMessagePairs]) {
  exactMessages.set(pair[0], pair);
  exactMessages.set(pair[1], pair);
  exactMessages.set(`${pair[0]} / ${pair[1]}`, pair);
}
export function tr(zh: string, en: string): string {
  const pair = [zh, en] as const;
  exactMessages.set(zh, pair);
  exactMessages.set(en, pair);
  return getEffectiveLanguage() === "zh" ? zh : en;
}
/** Translate only reviewed, exact native/status phrases. Unknown text, including user data, is preserved. */
export function localizeMessage(message: unknown): string {
  const value = String(message);
  const pair = exactMessages.get(value);
  return pair ? tr(pair[0], pair[1]) : value;
}

/** Native command details and errors only. Unknown diagnostics are replaced with a neutral,
 * stable reference code, so names, paths and server-provided text are never treated as UI copy. */
export function localizeError(error: unknown): string {
  const value = error instanceof Error ? error.message : String(error);
  const plain = value.startsWith("Error: ") ? value.slice(7) : value;
  if (plain === "Local device is linked to another account") {
    return tr("本机绑定的账号与当前登录账号不同。请登录原账号或办理设备转移。", "This device is linked to another account. Sign in with the original account or transfer the device.");
  }
  if (plain === "Legacy device requires its original account") {
    return tr("本机保留了旧版设备 ID。请登录原绑定账号。", "This device kept its legacy ID. Sign in with its original account.");
  }
  if (plain === "Remote desktop first picture timed out" || plain === "No picture received. Check screen sharing on the remote device and retry.") {
    return tr("等待远程画面超时，请重试。", "The remote desktop took too long to display. Please try again.");
  }
  const exact = exactMessages.get(plain);
  if (exact) return tr(exact[0], exact[1]);
  if (/^Control plane request failed \(429\)(?: retry_after=\d{1,7})?$/.test(plain)) {
    return tr("连接请求过于频繁，请稍后再试。", "Too many connection attempts. Please try again later.");
  }
  const http = /^Control plane request failed \((\d{3})\)$/.exec(plain);
  if (http) return tr(`控制平面请求失败（HTTP ${http[1]}）`, `Control plane request failed (HTTP ${http[1]})`);
  // 将底层 QUIC 空闲/握手超时错误翻译为可读提示，避免暴露未知诊断参考代码 D-C6FAB80F。
  if (/^QUIC transport: timed out$/.test(plain)) {
    return tr("连接已超时，请重试。", "Connection timed out. Please try again.");
  }
  // Match only reviewed operation prefixes. The suffix may contain network
  // URLs, paths or OS diagnostics, so retain a reference rather than echoing it.
  const connectionErrorLabels = [
    [/^direct and opaque relay paths failed and no TURN candidate is available: /, "鉴权已通过，但加密通道未能建立（直连与中继均未接通）。请确认双方网络后重试。", "Authorization succeeded, but the encrypted channel could not connect over direct or relay paths. Check both networks and retry."],
    [/^direct and opaque relay paths failed: .*; TURN path unavailable: /, "鉴权已通过，但直连与中继均未接通，且备用 TURN 暂不可用。请稍后重试。", "Authorization succeeded, but direct and relay paths failed and TURN fallback is unavailable. Please retry shortly."],
    [/^direct and opaque relay paths failed: .*; TURN path failed: /, "鉴权已通过，但直连、中继与 TURN 备用通道均未接通。请检查双方防火墙或网络后重试。", "Authorization succeeded, but direct, relay, and TURN fallback paths all failed. Check firewall or network settings and retry."],
    // 将对端主动关闭 CTUN 隧道（如旧版本未开启对应服务直接关闭连接）的 QUIC 错误翻译为可读提示。
    [/^QUIC transport: closed by peer(?:: |$)/, "对方已关闭连接，请确认对方已开启对应功能并重试。", "The remote peer closed the connection. Confirm the feature is enabled on the remote device and retry."],
  ] as const;
  const connectionLabel = connectionErrorLabels.find(([pattern]) => pattern.test(plain));
  if (connectionLabel) {
    const reference = diagnosticReference(plain);
    return tr(`${connectionLabel[1]}（参考代码：${reference}）`, `${connectionLabel[2]} (reference: ${reference})`);
  }
  const usbErrorLabels = [
    [/^Unable to download USB setup(?:: |\. Check your connection and retry: )/, "USB 驱动下载失败。请检查网络后重试。", "USB driver download failed. Check your connection and retry."],
    [/^USB installer download interrupted\. Retry: /, "USB 驱动下载中断。请检查网络后重试。", "USB driver download was interrupted. Check your connection and retry."],
    [/^Unable to verify USB installer: /, "无法校验 USB 驱动安装包。请重新下载。", "Could not verify the USB driver installer. Download it again."],
    [/^Unable to lock USB installer for verification: /, "无法锁定 USB 驱动安装包进行校验。请重试。", "Could not lock the USB driver installer for verification. Try again."],
    [/^Unable to (?:save|stage Windows) USB (?:installer|setup): /, "无法保存 USB 驱动安装包。请检查可用磁盘空间后重试。", "Could not save the USB driver installer. Check available disk space and retry."],
    [/^Unable to (?:start USB setup download|monitor USB setup|initialize Windows setup)[: (]/, "无法准备 USB 驱动安装。请重试。", "Could not prepare USB driver installation. Try again."],
    [/^Unable to open Windows USB setup \(\d+\)\. You can retry installation\.$/, "无法启动 USB 驱动安装程序。请重试并完成管理员授权。", "Could not open USB driver setup. Retry and complete the administrator prompt."],
    [/^Unable to determine native Windows architecture \(\d+\)\. No installer was selected\.$/, "无法检测 Windows 架构，未启动 USB 驱动安装。请重试。", "Could not detect the Windows architecture. USB driver setup did not start. Try again."],
    [/^Cannot (?:enable vhci_hcd|wait for vhci_hcd initialization): /, "无法启用 Linux USB 接收驱动。请管理员检查内核模块与系统策略后重试。", "Could not enable the Linux USB receiving driver. Ask an administrator to check kernel modules and system policy, then retry."],
    // 隐藏底层 usbip.exe 的本地路径/命令行输出，保留稳定的诊断参考代码。
    [/^Windows USB client failed: /, "本地 Windows USB 接收驱动挂载失败，请确认对方已绑定并共享该设备后重试。", "The local Windows USB receiving driver failed to attach the device. Confirm the remote device is shared and retry."],
    // Windows 下勾选未绑定 USB 设备（如鼠标/HID）自动调用 usbipd bind 但未完成 UAC 授权时给出明确指引。
    [/^Failed to bind USB device [0-9a-zA-Z._-]+ in usbipd-win; administrator approval \(UAC\) is required$/, "无法在 usbipd-win 中绑定该 USB 设备，请在弹出的管理员授权（UAC）窗口点击允许后重试。", "Could not bind the USB device in usbipd-win. Approve the administrator (UAC) prompt and retry."],
  ] as const;
  const usbLabel = usbErrorLabels.find(([pattern]) => pattern.test(plain));
  if (usbLabel) {
    const reference = diagnosticReference(plain);
    return tr(`${usbLabel[1]}（参考代码：${reference}）`, `${usbLabel[2]} (reference: ${reference})`);
  }
  const helperError = plain.startsWith("virtual LAN helper: ")
    ? plain.slice("virtual LAN helper: ".length)
    : plain;
  const windowsHelperError = [
    [/^Administrator authorization for the virtual adapter was denied or failed/, "Windows 虚拟网卡管理员授权已取消或失败", "Windows administrator approval for the virtual adapter was denied or failed"],
    [/^bundled Wintun DLL missing/, "安装包中缺少 Wintun 驱动组件", "The installer is missing its Wintun component"],
    [/^bundled Wintun DLL hash differs from the official 0\.14\.1 binary$/, "Wintun 驱动组件校验失败", "The Wintun component checksum did not match the reviewed 0.14.1 binary"],
    [/^virtual LAN route conflict/, "虚拟局域网路由与现有路由冲突", "The virtual LAN route conflicts with an existing route"],
    [/^elevated virtual LAN helper identity did not match this Windows user$/, "管理员辅助进程与当前 Windows 用户身份不匹配", "The elevated helper identity does not match the current Windows user"],
    [/^administrator authorization or adapter setup timed out$/, "管理员确认或虚拟网卡创建超时", "Administrator approval or virtual adapter setup timed out"],
  ] as const;
  const helperLabel = windowsHelperError.find(([pattern]) => pattern.test(helperError));
  if (helperLabel) {
    const reference = diagnosticReference(plain);
    return tr(`${helperLabel[1]}（参考代码：${reference}）`, `${helperLabel[2]} (reference: ${reference})`);
  }
  const template = /^virtual LAN (tunnel connection|authentication|heartbeat|administrator authorization) failed: /.exec(plain);
  if (template) {
    const labels: Record<string, readonly [string, string]> = {
      "tunnel connection": ["虚拟局域网隧道连接失败", "Virtual LAN tunnel connection failed"],
      authentication: ["虚拟局域网身份验证失败", "Virtual LAN authentication failed"],
      heartbeat: ["虚拟局域网心跳失败", "Virtual LAN heartbeat failed"],
      "administrator authorization": ["虚拟局域网管理员授权失败", "Virtual LAN administrator authorization failed"],
    };
    const label = labels[template[1]];
    const reference = diagnosticReference(plain);
    return tr(`${label[0]}（参考代码：${reference}）`, `${label[1]} (reference: ${reference})`);
  }
  const usbNotice = parseUsbErrorNotice(plain);
  if (usbNotice) {
    const summary = formatUsbErrorSummary(usbNotice, tr);
    return summary.hint ? `${summary.detail} ${summary.hint}` : summary.detail;
  }
  const reference = diagnosticReference(plain);
  return tr(`详细信息暂不可用（参考代码：${reference}）。`, `Details are temporarily unavailable (reference: ${reference}).`);
}

function diagnosticReference(value: string): string {
  // A stable non-reversible display hint, not the raw diagnostic or user-supplied value.
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index++) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193);
  }
  return `D-${(hash >>> 0).toString(16).padStart(8, "0").toUpperCase()}`;
}

type I18nContextValue = {
  languagePreference: LanguagePreference;
  effectiveLanguage: EffectiveLanguage;
  themePreference: ThemePreference;
  effectiveTheme: EffectiveTheme;
  setLanguagePreference: typeof setLanguagePreference;
  setThemePreference: typeof setThemePreference;
  tr: typeof tr;
  localizeMessage: typeof localizeMessage;
  localizeError: typeof localizeError;
};
const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const currentRevision = useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
  useEffect(() => {
    applyPreferences();
    notifyNativeLanguage();
    return installSystemPreferenceListeners();
  }, []);
  const value = useMemo<I18nContextValue>(() => ({
    languagePreference, effectiveLanguage: getEffectiveLanguage(),
    themePreference, effectiveTheme: getEffectiveTheme(),
    setLanguagePreference, setThemePreference, tr, localizeMessage, localizeError,
  }), [currentRevision]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function installSystemPreferenceListeners(): () => void {
  if (typeof window === "undefined") return () => {};
  const onLanguageChange = () => {
    const next = detectSystemLanguage();
    if (next !== systemLanguage) { systemLanguage = next; applyPreferences(); emit(); notifyNativeLanguage(); }
  };
  const color = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : null;
  const onColorChange = (event: MediaQueryListEvent) => {
    if (event.matches !== systemDark) { systemDark = event.matches; applyPreferences(); emit(); }
  };
  const onStorage = (event: StorageEvent) => {
    if (event.key !== THEME_KEY && event.key !== LANGUAGE_KEY && event.key !== null) return;
    themePreference = parseThemePreference(storageValue(THEME_KEY));
    languagePreference = parseLanguagePreference(storageValue(LANGUAGE_KEY));
    applyPreferences();
    emit();
  };
  window.addEventListener("storage", onStorage);
  window.addEventListener("languagechange", onLanguageChange);
  color?.addEventListener("change", onColorChange);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener("languagechange", onLanguageChange);
    color?.removeEventListener("change", onColorChange);
  };
}

export function useI18n(): I18nContextValue {
  const value = useContext(I18nContext);
  if (!value) throw new Error("useI18n requires I18nProvider");
  return value;
}
