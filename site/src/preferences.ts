import { useEffect, useState } from "react";
import { browserLocale, isLocale, type Locale } from "./i18n";

export type ThemePreference = "system" | "light" | "dark";

const THEME_KEY = "aixnn-theme";
const LOCALE_KEY = "aixnn-locale";

/**
 * `/cli-auth/` 与 `/dashboard/` 共享的 Web 账号会话存储键。
 * 注意：仅面向普通用户控制台与 CLI OAuth 授权页共享登录态；
 * 管理后台 `/aixadmin/` 完全独立且不得写入 Web Storage（由 test-admin-ui.mjs 强约束）。
 */
export const WEB_SESSION_KEY = "aixnn-web-session";

export type StoredWebSession = {
  accessToken: string;
  email?: string;
  expiresAt?: string;
};

/**
 * 读取并校验本地存储的用户会话；若 JSON 损坏、缺少 token 或已过期，则自动清理并返回 null。
 */
export function loadWebSession(nowMs: number = Date.now()): StoredWebSession | null {
  try {
    const raw = localStorage.getItem(WEB_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredWebSession> | null;
    if (!parsed || typeof parsed.accessToken !== "string" || !parsed.accessToken.trim()) {
      localStorage.removeItem(WEB_SESSION_KEY);
      return null;
    }
    if (typeof parsed.expiresAt === "string" && parsed.expiresAt.trim()) {
      const exp = Date.parse(parsed.expiresAt);
      if (!Number.isFinite(exp) || exp <= nowMs) {
        localStorage.removeItem(WEB_SESSION_KEY);
        return null;
      }
    }
    return {
      accessToken: parsed.accessToken,
      email: typeof parsed.email === "string" && parsed.email.trim() ? parsed.email : undefined,
      expiresAt: typeof parsed.expiresAt === "string" && parsed.expiresAt.trim() ? parsed.expiresAt : undefined,
    };
  } catch {
    return null;
  }
}

/** 持久化当前用户会话，保证 `/cli-auth/` 与 `/dashboard/` 跨标签页/页面跳转免重复登录。 */
export function saveWebSession(session: StoredWebSession): void {
  if (!session.accessToken.trim()) return;
  try {
    localStorage.setItem(
      WEB_SESSION_KEY,
      JSON.stringify({
        accessToken: session.accessToken,
        ...(session.email ? { email: session.email } : {}),
        ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
      }),
    );
  } catch {
    // 无痕或禁用存储环境下退化为当前页内存态，不阻断正常使用。
  }
}

/** 清除共享用户会话（退出登录、切换账号或收到 401 时调用）。 */
export function clearWebSession(): void {
  try {
    localStorage.removeItem(WEB_SESSION_KEY);
  } catch {
    // 忽略存储不可用异常。
  }
}

function storedTheme(): ThemePreference {
  try {
    const value = localStorage.getItem(THEME_KEY);
    return value === "light" || value === "dark" || value === "system" ? value : "system";
  } catch {
    return "system";
  }
}

function storedLocale(): Locale {
  try {
    const value = localStorage.getItem(LOCALE_KEY);
    return isLocale(value) ? value : browserLocale();
  } catch {
    return browserLocale();
  }
}

function resolveTheme(preference: ThemePreference): "light" | "dark" {
  if (preference !== "system") return preference;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function persist(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Preferences remain available for this page view when storage is unavailable.
  }
}

export function usePreferences() {
  const [themePreference, setThemePreference] = useState<ThemePreference>(storedTheme);
  const [resolvedTheme, setResolvedTheme] = useState<"light" | "dark">(() => resolveTheme(storedTheme()));
  const [locale, setLocale] = useState<Locale>(storedLocale);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const updateTheme = () => setResolvedTheme(resolveTheme(themePreference));
    updateTheme();
    media.addEventListener("change", updateTheme);
    return () => media.removeEventListener("change", updateTheme);
  }, [themePreference]);

  useEffect(() => {
    document.documentElement.dataset.theme = resolvedTheme;
  }, [resolvedTheme]);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const chooseTheme = (preference: ThemePreference) => {
    setThemePreference(preference);
    setResolvedTheme(resolveTheme(preference));
    persist(THEME_KEY, preference);
  };

  const chooseLocale = (nextLocale: Locale) => {
    setLocale(nextLocale);
    persist(LOCALE_KEY, nextLocale);
  };

  return { locale, chooseLocale, themePreference, chooseTheme, resolvedTheme };
}
