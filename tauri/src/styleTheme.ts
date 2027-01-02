import { useSyncExternalStore } from "react";

// 支持暖心卡通风格 "cartoon" 与官网保持一致
export type StyleTheme = "flat" | "cartoon" | "isometric" | "sketch" | "business" | "linear";

// 集中维护全部界面风格的双语文案与展示顺序，作为设置页按钮与风格预览弹窗的唯一数据源，避免两处文案各自维护产生偏差。
export const STYLE_THEME_OPTIONS: ReadonlyArray<{ value: StyleTheme; zh: string; en: string }> = [
  { value: "flat", zh: "活力扁平", en: "Bold flat" },
  { value: "cartoon", zh: "暖心卡通", en: "Warm cartoon" },
  { value: "isometric", zh: "趣味等距", en: "Isometric" },
  { value: "sketch", zh: "温暖手绘", en: "Hand drawn" },
  { value: "business", zh: "商务", en: "Business" },
  { value: "linear", zh: "SaaS 极简", en: "SaaS minimal" },
];

// 根据当前选中的主题返回 [中文, 英文] 文案元组，未匹配时回退至默认主题，供静态与响应式 i18n 渲染复用。
export function styleThemeCopy(theme: StyleTheme): readonly [string, string] {
  const matched = STYLE_THEME_OPTIONS.find(option => option.value === theme) ?? STYLE_THEME_OPTIONS[0];
  return [matched.zh, matched.en];
}

const key = "aixnn.illustration.style";
const listeners = new Set<() => void>();
export function parseStyleTheme(value: string | null): StyleTheme {
  return value === "cartoon" || value === "isometric" || value === "sketch" || value === "business" || value === "linear" ? value : "flat";
}
let style: StyleTheme = "flat";
try { style = parseStyleTheme(globalThis.localStorage?.getItem(key) ?? null); } catch { /* In-memory preference works without storage. */ }
function applyStyle() {
  if (typeof document !== "undefined") document.documentElement.dataset.style = style;
}
applyStyle();
export function setStyleTheme(next: StyleTheme) {
  style = parseStyleTheme(next);
  applyStyle();
  try { globalThis.localStorage?.setItem(key, style); } catch { /* Private mode retains the selection for this run. */ }
  listeners.forEach(listener => listener());
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
export function useStyleTheme() { return useSyncExternalStore(subscribe, () => style, () => style); }

export function installStyleThemeListeners(): () => void {
  if (typeof window === "undefined") return () => {};
  const onStorage = (event: StorageEvent) => {
    if (event.key !== key && event.key !== null) return;
    style = parseStyleTheme(event.key === null ? null : event.newValue);
    applyStyle();
    listeners.forEach(listener => listener());
  };
  window.addEventListener("storage", onStorage);
  return () => window.removeEventListener("storage", onStorage);
}
