import { useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { KeyRound, UserRound } from "lucide-react";
import { ModalShell } from "../components/ui";
import { useI18n } from "../i18n";
import type { AccountProfile } from "../types";

import { authFailureMessage } from "./authErrors";

export function UserAccountModal({ profile, close, onSecurity, onPasswordSetup, onMfa, onLogout }: {
  profile: AccountProfile; close: () => void; onSecurity: () => void; onPasswordSetup: () => void; onMfa: () => void; onLogout: () => void;
}) {
  const { tr } = useI18n();
  return <ModalShell title={tr("账号信息", "Account information")} icon={<UserRound />} close={close}>
    <dl className="account-details"><dt>{tr("邮箱", "Email")}</dt><dd>{profile.email}</dd><dt>{tr("密码", "Password")}</dt><dd>{profile.offline ? tr("连接后更新", "Updates when connected") : profile.password_configured ? tr("已设置", "Configured") : tr("尚未设置", "Not set")}</dd></dl>
    {profile.offline && <p role="status">{tr("当前显示已保存的账号信息，连接恢复后将自动刷新。", "Showing saved account information. It will refresh when the connection is restored.")}</p>}
    <nav className="account-menu" aria-label={tr("账号设置", "Account settings")}>
      <button disabled={profile.offline} onClick={profile.password_configured ? onSecurity : onPasswordSetup}><span><strong>{profile.password_configured ? tr("修改密码", "Change password") : tr("设置密码", "Set password")}</strong><small>{tr("管理登录时使用的密码", "Manage your sign-in password")}</small></span><span aria-hidden="true">›</span></button>
      <button disabled={profile.offline} onClick={onMfa}><span><strong>{tr("双重验证", "Two-factor authentication")}</strong><small>{tr("为账号增加一层保护", "Add another layer of protection")}</small></span><span aria-hidden="true">›</span></button>
    </nav>
    {/* 退出登录放入统一弹窗底部动作栏，设置密码返回改用柔和次要胶囊按钮对齐弹窗交互规范。 */}
    <div className="modal-actions"><button type="button" className="danger-button" onClick={onLogout}>{tr("退出账号", "Sign out")}</button></div>
  </ModalShell>;
}

export function PasswordSetupModal({ close, onSaved }: { close: () => void; onSaved: () => void }) {
  const { tr, localizeError } = useI18n();
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const [error, setError] = useState("");
  const save = async () => {
    if (submitting.current) return;
    if (password.length < 12 || new TextEncoder().encode(password).length > 1024) { setError(tr("密码至少 12 个字符；当前输入过长时请缩短后重试。", "Use at least 12 characters. Shorten the password if it is too long.")); return; }
    if (password !== confirmation) { setError(tr("两次密码不一致，请重新输入。", "Passwords do not match. Try again.")); return; }
    submitting.current = true; setBusy(true); setError("");
    try { await invoke("control_plane_set_initial_password", { password }); setPassword(""); setConfirmation(""); onSaved(); }
    catch (failure) { const message=authFailureMessage(failure,"password_setup");setError(message ? tr(...message) : localizeError(failure)); }
    finally { submitting.current=false;setBusy(false); }
  };
  return <ModalShell title={tr("设置登录密码", "Set a sign-in password")} icon={<KeyRound />} close={() => { if (!busy) close(); }}>
    <p>{tr("你已登录。设置密码后，下次可以选择密码登录，也可以继续使用验证码登录。", "You are signed in. Set a password for password sign-in, or continue using email codes.")}</p>
    <label className="form-label">{tr("新密码（至少 12 个字符）", "New password (at least 12 characters)")}<input type="password" autoComplete="new-password" disabled={busy} value={password} onChange={event=>setPassword(event.target.value)} /></label>
    <label className="form-label">{tr("确认密码", "Confirm password")}<input type="password" autoComplete="new-password" disabled={busy} value={confirmation} onChange={event=>setConfirmation(event.target.value)} /></label>
    {error && <p role="alert">{error}</p>}
    <div className="modal-actions"><button type="button" className="outline" disabled={busy} onClick={close}>{tr("返回账号信息", "Back to account")}</button><button className="primary" disabled={busy || password.length<12 || !confirmation} onClick={()=>void save()}>{busy ? tr("保存中…", "Saving…") : tr("保存密码", "Save password")}</button></div>
  </ModalShell>;
}
