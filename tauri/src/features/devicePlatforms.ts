import { useEffect, useState } from "react";

export type DeviceOs = "windows" | "macos" | "linux" | "android" | "ios" | "unknown";

const PLATFORMS_STORAGE_KEY = "aixnn.device.platforms";
const PLATFORMS_CHANGED_EVENT = "aixnn-device-platforms-changed";

let cachedPlatforms: Record<string, DeviceOs> = {};
let initialized = false;
const listeners = new Set<(next: Record<string, DeviceOs>) => void>();

/**
 * 将各种平台字符串归一化为五种目标操作系统枚举（windows/macos/linux/android/ios）。
 * 兼容控制面标准枚举与 `get_remote_device_info` 返回的带版本号系统字符串（如 "Windows 11 Pro"、"macOS 15.3"、"Ubuntu 24.04 LTS"）。
 * 识别顺序先判断 iOS / Android 再判断 macOS / Linux，避免含内核说明的字符串被误归类。
 */
export function normalizeDeviceOs(raw?: string | null): DeviceOs {
  const value = (raw ?? "").trim().toLowerCase();
  if (!value) return "unknown";
  if (/\b(ios|iphoneos|ipados|iphone|ipad)\b/.test(value)) return "ios";
  if (/\bandroid\b/.test(value)) return "android";
  if (/\b(windows|win32|win64|win)\b/.test(value) || value.startsWith("microsoft windows")) {
    return "windows";
  }
  if (/\b(macos|darwin|osx|mac)\b/.test(value) || value.startsWith("mac os")) {
    return "macos";
  }
  if (
    /\b(linux|ubuntu|debian|fedora|centos|arch|alpine|rocky|alma|opensuse|suse|nixos|manjaro|kali|raspbian|freebsd)\b/.test(value)
  ) {
    return "linux";
  }
  return "unknown";
}

/**
 * 综合后端下发的 platform、设备形态 formFactor 与设备名称推断设备操作系统，
 * 优先使用显式上报的 platform 字段；仅在缺失时用稳健的名称特征做兜底识别。
 */
export function inferDeviceOs({
  platform,
  formFactor,
  displayName,
}: {
  platform?: string | null;
  formFactor?: string | null;
  displayName?: string | null;
}): DeviceOs {
  const explicit = normalizeDeviceOs(platform);
  if (explicit !== "unknown") return explicit;

  const ff = (formFactor ?? "").trim().toLowerCase();
  if (ff === "android_wireless") return "android";
  if (ff === "linux_headless") return "linux";

  const name = (displayName ?? "").trim().toLowerCase();
  if (name) {
    if (/\b(iphone|ipad|ipod|ios)\b/.test(name)) return "ios";
    if (/\b(macbook|imac|mac\s?mini|mac\s?studio|mac\s?pro|macos|darwin)\b/.test(name)) return "macos";
    if (/\b(android|pixel|xiaomi|redmi|huawei|honor|oppo|vivo|oneplus|samsung|galaxy)\b/.test(name) || /\bsm-[a-z0-9]+\b/.test(name)) {
      return "android";
    }
    if (/\b(windows|win10|win11|win7|win8|surface)\b/.test(name) || /^win(?:x|7|8|10|11|\d{2,})/.test(name) || /^desktop-[a-z0-9]{5,}/.test(name)) {
      return "windows";
    }
    if (/\b(linux|ubuntu|debian|centos|fedora|alpine|rocky|alma|archlinux|manjaro|nixos|kali|raspberry)\b/.test(name)) {
      return "linux";
    }
  }

  if (ff === "headless_cli" || ff.includes("headless") || ff.includes("cli")) {
    return "linux";
  }
  return "unknown";
}

function readLocalPlatforms(): Record<string, DeviceOs> {
  if (typeof localStorage === "undefined") return {};
  try {
    const raw = localStorage.getItem(PLATFORMS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, DeviceOs> = {};
    for (const [key, value] of Object.entries(parsed)) {
      const normalized = typeof value === "string" ? normalizeDeviceOs(value) : "unknown";
      if (normalized !== "unknown") out[key] = normalized;
    }
    return out;
  } catch {
    return {};
  }
}

function writeLocalPlatforms(map: Record<string, DeviceOs>) {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(PLATFORMS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // 忽略无可用 localStorage 的沙箱环境。
  }
}

function publishPlatforms(next: Record<string, DeviceOs>) {
  cachedPlatforms = next;
  initialized = true;
  for (const listener of listeners) listener(next);
}

/** 仅在单元测试中清理模块级缓存，避免不同测试场景相互污染。 */
export function resetDevicePlatformsCache() {
  cachedPlatforms = {};
  initialized = false;
}

/**
 * 批量持久化多台设备的系统类型映射，合并为单次 localStorage 写入与单次事件广播，
 * 避免加载控制面/局域网设备列表时触发 N 次重复序列化与组件重渲染。
 */
export function rememberDevicePlatforms(entries: ReadonlyArray<readonly [string, string | null | undefined]>) {
  if (entries.length === 0) return;
  const current = initialized ? cachedPlatforms : readLocalPlatforms();
  let next: Record<string, DeviceOs> | null = null;
  for (const [deviceId, rawPlatform] of entries) {
    if (!deviceId) continue;
    const os = normalizeDeviceOs(rawPlatform);
    if (os === "unknown") continue;
    if ((next ?? current)[deviceId] === os) continue;
    next ??= { ...current };
    next[deviceId] = os;
  }
  if (!next) return;
  writeLocalPlatforms(next);
  publishPlatforms(next);
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new CustomEvent(PLATFORMS_CHANGED_EVENT, { detail: next }));
  }
}

/** 记住单个已知设备的系统类型，跨首页/设备页/标签页共享。 */
export function rememberDevicePlatform(deviceId: string, rawPlatform?: string | null) {
  rememberDevicePlatforms([[deviceId, rawPlatform]]);
}

/** 订阅已知设备操作系统映射并提供统一解析函数。 */
export function useDevicePlatforms() {
  const [platforms, setPlatforms] = useState<Record<string, DeviceOs>>(() =>
    initialized ? cachedPlatforms : readLocalPlatforms(),
  );

  useEffect(() => {
    listeners.add(setPlatforms);
    if (!initialized) {
      publishPlatforms(readLocalPlatforms());
    } else {
      setPlatforms(cachedPlatforms);
    }

    const onLocal = (event: Event) => {
      const custom = event as CustomEvent<Record<string, DeviceOs>>;
      if (custom.detail && typeof custom.detail === "object") {
        publishPlatforms(custom.detail);
      } else {
        publishPlatforms(readLocalPlatforms());
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === PLATFORMS_STORAGE_KEY || event.key === null) {
        publishPlatforms(readLocalPlatforms());
      }
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener(PLATFORMS_CHANGED_EVENT, onLocal);
      window.addEventListener("storage", onStorage);
    }
    return () => {
      listeners.delete(setPlatforms);
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener(PLATFORMS_CHANGED_EVENT, onLocal);
        window.removeEventListener("storage", onStorage);
      }
    };
  }, []);

  return {
    platforms,
    rememberPlatform: rememberDevicePlatform,
    resolveOs: (
      deviceId: string,
      hint?: { platform?: string | null; formFactor?: string | null; displayName?: string | null },
    ): DeviceOs => {
      const direct = inferDeviceOs({
        platform: hint?.platform ?? platforms[deviceId],
        formFactor: hint?.formFactor,
        displayName: hint?.displayName,
      });
      return direct;
    },
  };
}
