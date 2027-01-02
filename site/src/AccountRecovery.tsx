import { useRef, useState, type FormEvent } from "react";
import type { Locale } from "./i18n";

/**
 * 邮箱验证与密码重置页面的统一错误文案映射，避免暴露内部状态码细节。
 */
export function recoveryError(status: number, zh: boolean): string {
  if (status === 400 || status === 401 || status === 404) {
    return zh ? "链接无效或已过期，请在应用中重新发送邮件。" : "This link is invalid or expired. Request a new email in the app.";
  }
  if (status === 429) {
    return zh ? "尝试次数过多，请稍后重试。" : "Too many attempts. Try again later.";
  }
  return zh ? "暂时无法完成，请稍后重试。" : "Unable to complete this request. Try again later.";
}

/**
 * 邮箱激活与密码重置表单卡片，统一使用新版 Aix 黑洞漩涡徽标与现代 shadcn 表单规范。
 */
export function AccountRecovery({ mode, locale }: { mode: "verify" | "reset"; locale: Locale }) {
  const zh = locale === "zh-CN";
  const text = (chinese: string, english: string) => (zh ? chinese : english);
  const [token, setToken] = useState(() => {
    const url = new URL(window.location.href);
    const value = url.searchParams.get("token") ?? "";
    // 立即从浏览器地址栏移除一次性凭证 token，防止写入历史记录或随 Referer 泄漏。
    url.searchParams.delete("token");
    window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    return value;
  });
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting.current || done) return;
    if (!token) {
      setError(text("链接中缺少验证码，请重新发送邮件。", "The link is missing its code. Request a new email."));
      return;
    }
    if (password.length < 12) {
      setError(text("密码至少需要 12 个字符。", "Use a password with at least 12 characters."));
      return;
    }
    if (new TextEncoder().encode(password).length > 1024) {
      setError(text("密码过长，请使用不超过 1024 字节的密码。", "This password is too long. Use no more than 1024 bytes."));
      return;
    }
    if (password !== confirmation) {
      setError(text("两次密码不一致。", "Passwords do not match."));
      return;
    }
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(mode === "verify" ? "/v1/auth/verify" : "/v1/auth/password-reset/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        referrerPolicy: "no-referrer",
        body: JSON.stringify(mode === "verify" ? { token, password, check_only: false } : { token, password }),
      });
      if (!response.ok) {
        setError(recoveryError(response.status, zh));
        return;
      }
      setToken("");
      setPassword("");
      setConfirmation("");
      setDone(true);
    } catch {
      setError(text("网络连接失败，请检查网络后重试。", "Connection failed. Check your network and try again."));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  };

  return (
    <main className="section">
      <section className="account-recovery" aria-labelledby="account-title">
        <div className="recovery-brand">
          {/* 刷新静态资源版本 v=5 以确保账号恢复页立即生效新版 3D 黑洞品牌 Logo */}
          <img src="/assets/aixnn.svg?v=6" className="brand-spider-logo" alt="" />
          <a href="/" className="eyebrow">aixnn</a>
        </div>
        <h1 id="account-title">
          {mode === "verify" ? text("验证邮箱并设置密码", "Verify email and create password") : text("重置密码", "Reset password")}
        </h1>
        {done ? (
          <div className="recovery-status" role="status">
            <p>{text("密码已保存，请返回应用使用新密码登录。", "Your password is saved. Return to the app and sign in with your new password.")}</p>
            <a className="button button-primary" href="/download/">{text("下载应用", "Download the app")}</a>
          </div>
        ) : !token ? (
          <p className="recovery-alert" role="alert">
            {text(
              "此页面需要邮件中的验证链接。请在应用中发送验证或密码重置邮件，再打开邮件中的链接。",
              "Open the link from your verification or password reset email. Request a new email in the app if needed.",
            )}
          </p>
        ) : (
          <form onSubmit={submit}>
            <p>
              {mode === "verify"
                ? text("设置密码后完成邮箱验证，即可返回应用登录。", "Create a password to finish email verification, then sign in to the app.")
                : text("创建新密码后，旧的登录会话将失效。", "Creating a new password will invalidate previous sign-in sessions.")}
            </p>
            <label htmlFor="new-password">{text("新密码（至少 12 个字符）", "New password (at least 12 characters)")}</label>
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              minLength={12}
              required
              disabled={busy}
              value={password}
              onChange={event => setPassword(event.target.value)}
            />
            <label htmlFor="confirm-password">{text("确认密码", "Confirm password")}</label>
            <input
              id="confirm-password"
              type="password"
              autoComplete="new-password"
              required
              disabled={busy}
              value={confirmation}
              onChange={event => setConfirmation(event.target.value)}
            />
            {error && <p className="recovery-alert" role="alert">{error}</p>}
            <button className="button button-primary" type="submit" disabled={busy}>
              {busy ? text("保存中…", "Saving…") : text("保存密码", "Save password")}
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
