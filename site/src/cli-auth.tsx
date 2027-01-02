import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { useWebSession, type WebSession } from "./web-session";
import { usePreferences } from "./preferences";
import "./cli-auth.css";

type AuthTab = "email_code" | "password";
type DrawerTab = "security" | "quickstart";
type ToastItem = { id: number; kind: "ok" | "error"; text: string };

// Matches backend LoginResponse (`status: "authenticated" | "mfa_required"`) as well as optional legacy flags.
type LoginOutcome =
  | { status?: "authenticated"; access_token: string; account_id: string; expires_at: string }
  | { status?: "mfa_required"; mfa_required?: true; challenge_token: string; expires_at: string };

type DeviceCodeInfo = {
  user_code: string;
  client_id: string;
  client_name: string | null;
  scope: string;
  status: "pending" | "approved" | "denied" | "consumed";
  expires_at: string;
};

type PkceRequest = {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scope: string;
  state: string;
};

const COPY = {
  "zh-CN": {
    brandTitle: "AIXNN CLI OAuth 授权",
    detailsBtn: "安全说明与指南",
    dashboardLink: "设备控制台",
    themeLight: "浅色",
    themeDark: "深色",
    langToggle: "EN",
    signInTitle: "登录 AIXNN 账号以授权 CLI",
    signInDesc: "登录后即可为当前命令行终端或无头服务器授予访问权限，并与设备控制台共享登录状态。",
    tabEmailCode: "邮箱验证码",
    tabPassword: "密码登录",
    emailLabel: "邮箱地址",
    emailPlaceholder: "name@example.com",
    passwordLabel: "登录密码",
    passwordPlaceholder: "输入账号密码",
    sendCodeBtn: "发送登录验证码",
    sendingCode: "发送中…",
    resendIn: "秒后可重发",
    codeSentHint: "验证码已发送至邮箱，请在 10 分钟内输入：",
    emailCodeLabel: "6 位邮箱验证码",
    emailCodePlaceholder: "输入 6 位数字验证码",
    signInBtn: "登录并继续",
    signingIn: "登录中…",
    mfaTitle: "需要二次验证 (TOTP)",
    mfaDesc: "请输入身份验证器中的 6 位动态验证码或恢复码。",
    mfaLabel: "验证码",
    mfaPlaceholder: "输入 6 位动态码或恢复码",
    mfaVerifyBtn: "验证并继续",
    signedInAs: "当前账号",
    switchAccount: "切换账号",
    goDashboardBtn: "前往设备控制台",
    verifyingSession: "正在验证当前登录状态…",
    lookingUpInitialCode: "正在核对终端授权码",
    enterAnotherCodeBtn: "输入其他用户码",
    retryLookupBtn: "重新查询",
    errSessionExpired: "当前登录会话已失效或已过期，请重新登录。",
    readySignedInHint: "当前账号已登录，可直接输入 8 位终端用户码完成授权，或前往设备控制台管理设备。",
    pkceTitle: "确认授权本地 CLI",
    pkceDesc: "本地 AIXNN CLI 正在通过 OAuth 2.0 PKCE 请求登录你的账号。",
    deviceTitle: "确认授权远程 CLI / 服务器",
    deviceDesc: "请输入或核对终端上显示的 8 位用户码，确认后该服务器将获得登录会话。",
    userCodeLabel: "终端用户码 (XXXX-XXXX)",
    userCodePlaceholder: "例如 ABCD-EFGH",
    lookupBtn: "查询请求",
    lookingUp: "查询中…",
    clientLabel: "请求客户端",
    redirectLabel: "本地回调地址",
    scopeLabel: "请求权限范围",
    statusLabel: "当前状态",
    expiresLabel: "过期时间",
    approveBtn: "允许并授权",
    denyBtn: "拒绝",
    authorizing: "授权中…",
    pkceRedirecting: "授权成功，正在跳回本地 CLI…",
    pkceManualHint: "如果未自动跳转，请点击下方按钮或复制回调链接：",
    pkceOpenCallback: "打开本地回调",
    pkceCopyCallback: "复制回调链接",
    toastCopiedCallback: "已复制回调链接",
    deviceApprovedTitle: "已完成授权",
    deviceApprovedDesc: "你可以关闭此页面并返回服务器终端，CLI 将自动完成登录。",
    deviceDeniedTitle: "已拒绝该授权请求",
    deviceDeniedDesc: "目标服务器未获得任何凭证，你可以安全关闭此页面。",
    statusPending: "等待确认",
    statusApproved: "已批准",
    statusDenied: "已拒绝",
    statusConsumed: "已使用",
    scopeFull: "完整 CLI 权限（节点服务 / SSH / 文件目录）",
    scopeServe: "节点服务端托管",
    scopeSsh: "SSH 终端连接",
    scopeFiles: "文件目录传输",
    invalidPkceTitle: "OAuth 请求参数无效",
    invalidPkceDesc: "缺少 PKCE 必需参数或回调地址不是本机回环地址。",
    errEmailRequired: "请先输入有效的邮箱地址",
    errCodeRequired: "请输入 6 位验证码",
    errPasswordRequired: "请输入密码",
    errMfaRequired: "请输入二次验证码",
    errUserCodeInvalid: "请输入有效的 8 位用户码",
    errNetwork: "网络请求失败，请确认控制平面服务可达",
    errAuthFailed: "账号或验证码校验失败，请重试",
    errNotPending: "该授权码已失效、已被使用或已过期",
    toastCodeSent: "验证码请求已提交，请查收邮件",
    toastSignedIn: "账号登录成功",
    toastApproved: "CLI 授权已批准",
    toastDenied: "已拒绝 CLI 授权",
    drawerTitle: "安全边界与 CLI 使用指南",
    closeDrawer: "关闭",
    drawerTabSecurity: "安全与权限",
    drawerTabQuickstart: "常用命令",
    securityText1: "1. 无头服务器默认使用 RFC 8628 设备授权码流程，无需在远程服务器中输入主账号密码或邮箱验证码。",
    securityText2: "2. 本机终端登录使用 OAuth 2.0 PKCE (S256) 与一次性随机 state，仅允许回调至 127.0.0.1 / localhost / [::1]。",
    securityText3: "3. 签发的会话凭证仅保存于 CLI 私有目录（0700 目录 + 0600 权限文件），可通过 aixnn-cli logout 或账号端撤销。",
    quickstartTitle: "在服务器或本机快速启动：",
    quickstartCommands:
      "# 1. OAuth 登录（自动选择 PKCE 或无头设备码）\naixnn-cli login\n\n# 2. 启动无人值守服务端（SSH + WebSSH + 文件目录）\naixnn-cli serve --name my-server --root-dir /srv/share\n\n# 3. 从另一台设备发起 SSH 或文件浏览\naixnn-cli devices\naixnn-cli ssh <device_id>\naixnn-cli files ls <device_id> /",
  },
  en: {
    brandTitle: "AIXNN CLI OAuth Authorization",
    detailsBtn: "Security & Guide",
    dashboardLink: "Dashboard",
    themeLight: "Light",
    themeDark: "Dark",
    langToggle: "中文",
    signInTitle: "Sign in to authorize AIXNN CLI",
    signInDesc: "Authenticate to grant access to your CLI or headless server. Your sign-in session is shared with the Device Dashboard.",
    tabEmailCode: "Email Code",
    tabPassword: "Password",
    emailLabel: "Email address",
    emailPlaceholder: "name@example.com",
    passwordLabel: "Password",
    passwordPlaceholder: "Enter your password",
    sendCodeBtn: "Send sign-in code",
    sendingCode: "Sending…",
    resendIn: "s to resend",
    codeSentHint: "Enter the 6-digit code sent to your email:",
    emailCodeLabel: "6-digit email code",
    emailCodePlaceholder: "Enter 6-digit code",
    signInBtn: "Sign in & Continue",
    signingIn: "Signing in…",
    mfaTitle: "Two-Factor Verification (TOTP)",
    mfaDesc: "Enter the 6-digit code from your authenticator app or a recovery code.",
    mfaLabel: "Verification code",
    mfaPlaceholder: "Enter 6-digit TOTP or recovery code",
    mfaVerifyBtn: "Verify & Continue",
    signedInAs: "Signed in as",
    switchAccount: "Switch account",
    goDashboardBtn: "Open Dashboard",
    verifyingSession: "Verifying your current session…",
    lookingUpInitialCode: "Checking terminal code",
    enterAnotherCodeBtn: "Enter another code",
    retryLookupBtn: "Retry lookup",
    errSessionExpired: "Your session expired. Please sign in again.",
    readySignedInHint: "You are signed in. Enter an 8-character terminal code below to authorize a CLI, or jump to the Dashboard.",
    pkceTitle: "Authorize Local CLI",
    pkceDesc: "Your local AIXNN CLI is requesting sign-in via OAuth 2.0 PKCE.",
    deviceTitle: "Authorize Remote CLI / Server",
    deviceDesc: "Enter or verify the 8-character user code shown in your terminal to sign that server in.",
    userCodeLabel: "Terminal User Code (XXXX-XXXX)",
    userCodePlaceholder: "e.g. ABCD-EFGH",
    lookupBtn: "Lookup Code",
    lookingUp: "Checking…",
    clientLabel: "Client",
    redirectLabel: "Loopback Redirect",
    scopeLabel: "Requested Scope",
    statusLabel: "Status",
    expiresLabel: "Expires",
    approveBtn: "Approve & Authorize",
    denyBtn: "Deny",
    authorizing: "Authorizing…",
    pkceRedirecting: "Authorized. Redirecting back to local CLI…",
    pkceManualHint: "If redirection does not happen automatically, click or copy the callback link:",
    pkceOpenCallback: "Open Callback",
    pkceCopyCallback: "Copy Link",
    toastCopiedCallback: "Callback URL copied",
    deviceApprovedTitle: "Authorization Complete",
    deviceApprovedDesc: "You can close this tab and return to your terminal. The CLI will finish signing in automatically.",
    deviceDeniedTitle: "Authorization Denied",
    deviceDeniedDesc: "No credentials were issued to the requesting server. You may close this tab.",
    statusPending: "Pending approval",
    statusApproved: "Approved",
    statusDenied: "Denied",
    statusConsumed: "Already used",
    scopeFull: "Full CLI access (daemon, SSH, file directory)",
    scopeServe: "Headless node server",
    scopeSsh: "SSH terminal access",
    scopeFiles: "File directory transfer",
    invalidPkceTitle: "Invalid OAuth Request",
    invalidPkceDesc: "Missing required PKCE parameters or non-loopback redirect URI.",
    errEmailRequired: "Enter a valid email address first",
    errCodeRequired: "Enter the 6-digit email code",
    errPasswordRequired: "Enter your password",
    errMfaRequired: "Enter your TOTP verification code",
    errUserCodeInvalid: "Enter a valid 8-character user code",
    errNetwork: "Network error reaching the control plane",
    errAuthFailed: "Authentication failed. Check your credentials and retry.",
    errNotPending: "This device code is invalid, expired, or already resolved.",
    toastCodeSent: "Sign-in code sent to your email",
    toastSignedIn: "Signed in successfully",
    toastApproved: "CLI authorization approved",
    toastDenied: "CLI authorization denied",
    drawerTitle: "Security Model & CLI Quickstart",
    closeDrawer: "Close",
    drawerTabSecurity: "Security",
    drawerTabQuickstart: "Quickstart",
    securityText1: "1. Headless servers use RFC 8628 Device Authorization Flow so you never enter passwords or email codes inside an SSH session.",
    securityText2: "2. Local CLI login uses OAuth 2.0 PKCE (S256) with single-use state and restricts callbacks to 127.0.0.1 / localhost / [::1].",
    securityText3: "3. Issued session tokens are written only to private 0700/0600 CLI state files and can be revoked anytime via aixnn-cli logout.",
    quickstartTitle: "Start on your server or workstation:",
    quickstartCommands:
      "# 1. OAuth login (auto-selects PKCE or Device Flow)\naixnn-cli login\n\n# 2. Run headless daemon (SSH + WebSSH + File Directory)\naixnn-cli serve --name my-server --root-dir /srv/share\n\n# 3. Connect from another machine\naixnn-cli devices\naixnn-cli ssh <device_id>\naixnn-cli files ls <device_id> /",
  },
} as const;

function parsePkceFromLocation(): { mode: "pkce"; pkce: PkceRequest | null } | { mode: "device"; initialCode: string } {
  const params = new URLSearchParams(window.location.search);
  if (params.get("response_type") === "code" || params.has("code_challenge")) {
    const clientId = params.get("client_id") ?? "";
    const redirectUri = params.get("redirect_uri") ?? "";
    const codeChallenge = params.get("code_challenge") ?? "";
    const codeChallengeMethod = params.get("code_challenge_method") ?? "";
    const state = params.get("state") ?? "";
    const scope = params.get("scope") ?? "cli:full";
    let loopbackOk = false;
    try {
      const parsed = new URL(redirectUri);
      loopbackOk =
        parsed.protocol === "http:" &&
        parsed.pathname === "/callback" &&
        Boolean(parsed.port) &&
        (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]");
    } catch {
      loopbackOk = false;
    }
    if (!clientId || !loopbackOk || codeChallengeMethod !== "S256" || codeChallenge.length !== 43 || state.length < 8) {
      return { mode: "pkce", pkce: null };
    }
    return {
      mode: "pkce",
      pkce: { clientId, redirectUri, codeChallenge, codeChallengeMethod, scope, state },
    };
  }
  return {
    mode: "device",
    initialCode: (params.get("user_code") ?? "").trim().toUpperCase(),
  };
}

function normalizeUserCodeInput(raw: string): string {
  const cleaned = raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (cleaned.length <= 4) return cleaned;
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4, 8)}`;
}

function CliAuthApp() {
  const auth = useWebSession();
  return <CliAuth key={auth.generation} auth={auth} />;
}

function CliAuth({ auth }: { auth: WebSession }) {
  const { locale, chooseLocale, resolvedTheme, chooseTheme } = usePreferences();
  const t = COPY[locale];
  const route = useMemo(() => parsePkceFromLocation(), []);

  // 启动时读取与 /dashboard/ 共享的 Web 会话，避免已登录用户打开授权页还要重新输入账号密码。
  const { session: initialSession, isCurrent, signOut: expireSession, signIn } = auth;
  const accessToken = initialSession?.accessToken ?? "";
  const [accountEmail, setAccountEmail] = useState<string>(() => initialSession?.email ?? "");
  const [verifyingSession, setVerifyingSession] = useState<boolean>(() =>
    Boolean(initialSession?.accessToken)
  );

  const [authTab, setAuthTab] = useState<AuthTab>("email_code");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [emailChallengeId, setEmailChallengeId] = useState("");
  const [emailCode, setEmailCode] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState(auth.error);

  const [userCode, setUserCode] = useState(route.mode === "device" ? route.initialCode : "");
  // URL 已携带 ?user_code=... 时直接进入自动核对/确认视图，不再把用户停留在空白输入框页。
  const [editingCode, setEditingCode] = useState<boolean>(
    () => !(route.mode === "device" && Boolean(route.initialCode))
  );
  const [deviceInfo, setDeviceInfo] = useState<DeviceCodeInfo | null>(null);
  const [deviceResult, setDeviceResult] = useState<"approved" | "denied" | null>(null);
  const [pkceRedirectUrl, setPkceRedirectUrl] = useState("");
  const [resendCooldown, setResendCooldown] = useState(0);
  const autoLookupTokenRef = useRef("");

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("security");
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((kind: "ok" | "error", text: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev, { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  const loadAccountProfile = useCallback(
    async (token: string): Promise<boolean> => {
      try {
        const resp = await fetch("/v1/auth/me", {
          headers: { Authorization: `Bearer ${token}` },
          credentials: "omit",
        });
        if (resp.status === 401 || resp.status === 403) {
          expireSession(t.errSessionExpired);
          return false;
        }
        if (resp.ok) {
          const data = (await resp.json()) as { email: string; expires_at?: string };
          setAccountEmail(data.email);
        }
        return true;
      } catch {
        // 网络抖动时保留现有内存会话，避免误清空有效登录态。
        return true;
      }
    },
    [expireSession, t.errSessionExpired]
  );

  // 挂载时向服务端校验恢复的共享会话是否仍然有效，并在当前页面展示服务器返回的邮箱。
  useEffect(() => {
    if (!initialSession?.accessToken) {
      setVerifyingSession(false);
      return;
    }
    let active = true;
    void loadAccountProfile(initialSession.accessToken).finally(() => {
      if (active) setVerifyingSession(false);
    });
    return () => {
      active = false;
    };
  }, [initialSession, loadAccountProfile]);

  const lookupDeviceInfo = useCallback(
    async (token: string, rawCode: string) => {
      const normalized = normalizeUserCodeInput(rawCode);
      if (normalized.replace("-", "").length !== 8) {
        setErrorMsg(t.errUserCodeInvalid);
        return;
      }
      setBusy(true);
      setErrorMsg("");
      try {
        const resp = await fetch(`/v1/oauth/device/info?user_code=${encodeURIComponent(normalized)}`, {
          headers: { Authorization: `Bearer ${token}` },
          credentials: "omit",
        });
        if (resp.status === 401 || resp.status === 403) {
          expireSession(t.errSessionExpired);
          return;
        }
        if (!resp.ok) {
          setDeviceInfo(null);
          setErrorMsg(t.errNotPending);
          return;
        }
        const info = (await resp.json()) as DeviceCodeInfo;
        setDeviceInfo(info);
        setUserCode(info.user_code);
        setEditingCode(false);
      } catch {
        setErrorMsg(t.errNetwork);
      } finally {
        setBusy(false);
      }
    },
    [expireSession, t]
  );

  // Guard initial ?user_code=... lookup per accessToken so language toggles or failed
  // lookups never trigger repeated/infinite requests.
  useEffect(() => {
    if (
      !verifyingSession &&
      accessToken &&
      route.mode === "device" &&
      route.initialCode &&
      autoLookupTokenRef.current !== accessToken
    ) {
      autoLookupTokenRef.current = accessToken;
      void lookupDeviceInfo(accessToken, route.initialCode);
    }
  }, [verifyingSession, accessToken, route, lookupDeviceInfo]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const timer = window.setTimeout(() => setResendCooldown((prev) => prev - 1), 1000);
    return () => window.clearTimeout(timer);
  }, [resendCooldown]);

  const handleSwitchAccount = async () => {
    if (accessToken) {
      // Best-effort revoke temporary browser bearer token on account switch.
      void fetch("/v1/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${accessToken}` },
        credentials: "omit",
      }).catch(() => undefined);
    }
    expireSession();
    setErrorMsg("");
  };

  const completeLogin = async (outcome: LoginOutcome) => {
    if (
      "challenge_token" in outcome &&
      Boolean(outcome.challenge_token) &&
      (outcome.status === "mfa_required" || ("mfa_required" in outcome && outcome.mfa_required === true))
    ) {
      setMfaToken(outcome.challenge_token);
      setMfaCode("");
      return;
    }
    if ("access_token" in outcome && outcome.access_token) {
      signIn({ accessToken: outcome.access_token, expiresAt: outcome.expires_at });
    }
  };

  const handleSendEmailCode = async () => {
    if (!email.trim() || !email.includes("@")) {
      setErrorMsg(t.errEmailRequired);
      return;
    }
    setBusy(true);
    setErrorMsg("");
    try {
      const resp = await fetch("/v1/auth/email-code", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify({ email: email.trim() }),
      });
      if (resp.status === 401 || resp.status === 403) {
        expireSession(t.errSessionExpired);
        return;
      }
      if (!resp.ok) {
        setErrorMsg(t.errAuthFailed);
        return;
      }
      const data = (await resp.json()) as { challenge_id: string };
      setEmailChallengeId(data.challenge_id);
      setResendCooldown(60);
      pushToast("ok", t.toastCodeSent);
    } catch {
      setErrorMsg(t.errNetwork);
    } finally {
      setBusy(false);
    }
  };

  const handleLoginSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setErrorMsg("");
    if (mfaToken) {
      if (!mfaCode.trim()) {
        setErrorMsg(t.errMfaRequired);
        return;
      }
      setBusy(true);
      try {
        const resp = await fetch("/v1/auth/mfa/challenge/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "omit",
          body: JSON.stringify({ challenge_token: mfaToken, code: mfaCode.trim() }),
        });
        if (!resp.ok) {
          setErrorMsg(t.errAuthFailed);
          return;
        }
        await completeLogin((await resp.json()) as LoginOutcome);
      } catch {
        setErrorMsg(t.errNetwork);
      } finally {
        setBusy(false);
      }
      return;
    }

    if (authTab === "email_code") {
      if (!emailChallengeId || !emailCode.trim()) {
        setErrorMsg(t.errCodeRequired);
        return;
      }
      setBusy(true);
      try {
        const resp = await fetch("/v1/auth/email-code/confirm", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "omit",
          body: JSON.stringify({ challenge_id: emailChallengeId, code: emailCode.trim() }),
        });
        if (!resp.ok) {
          setErrorMsg(t.errAuthFailed);
          return;
        }
        await completeLogin((await resp.json()) as LoginOutcome);
      } catch {
        setErrorMsg(t.errNetwork);
      } finally {
        setBusy(false);
      }
      return;
    }

    if (!email.trim()) {
      setErrorMsg(t.errEmailRequired);
      return;
    }
    if (!password) {
      setErrorMsg(t.errPasswordRequired);
      return;
    }
    setBusy(true);
    try {
      const resp = await fetch("/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify({ email: email.trim(), password }),
      });
      if (resp.status === 401 || resp.status === 403) {
        expireSession(t.errSessionExpired);
        return;
      }
      if (!resp.ok) {
        setErrorMsg(t.errAuthFailed);
        return;
      }
      await completeLogin((await resp.json()) as LoginOutcome);
    } catch {
      setErrorMsg(t.errNetwork);
    } finally {
      setBusy(false);
    }
  };

  const handleDeviceDecision = async (decision: "approve" | "deny") => {
    if (!deviceInfo) return;
    setBusy(true);
    setErrorMsg("");
    try {
      const resp = await fetch("/v1/oauth/device/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
        credentials: "omit",
        body: JSON.stringify({ user_code: deviceInfo.user_code, decision }),
      });
      if (resp.status === 401 || resp.status === 403) {
        expireSession(t.errSessionExpired);
        return;
      }
      if (!resp.ok) {
        setErrorMsg(t.errNotPending);
        return;
      }
      if (decision === "approve") {
        setDeviceResult("approved");
        pushToast("ok", t.toastApproved);
      } else {
        setDeviceResult("denied");
        pushToast("error", t.toastDenied);
      }
    } catch {
      setErrorMsg(t.errNetwork);
    } finally {
      setBusy(false);
    }
  };

  const handlePkceAuthorize = async () => {
    if (route.mode !== "pkce" || !route.pkce) return;
    setBusy(true);
    setErrorMsg("");
    try {
      const resp = await fetch("/v1/oauth/authorize", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
        credentials: "omit",
        body: JSON.stringify({
          client_id: route.pkce.clientId,
          redirect_uri: route.pkce.redirectUri,
          code_challenge: route.pkce.codeChallenge,
          code_challenge_method: route.pkce.codeChallengeMethod,
          scope: route.pkce.scope,
          state: route.pkce.state,
        }),
      });
      if (resp.status === 401 || resp.status === 403) {
        expireSession(t.errSessionExpired);
        return;
      }
      if (!resp.ok) {
        setErrorMsg(t.errAuthFailed);
        return;
      }
      const data = (await resp.json()) as { code: string; state: string; redirect_uri: string };
      const target = new URL(data.redirect_uri);
      target.searchParams.set("code", data.code);
      target.searchParams.set("state", data.state);
      const finalUrl = target.toString();
      setPkceRedirectUrl(finalUrl);
      pushToast("ok", t.toastApproved);
      if (isCurrent()) window.location.assign(finalUrl);
    } catch {
      setErrorMsg(t.errNetwork);
    } finally {
      setBusy(false);
    }
  };

  const handlePkceDeny = () => {
    if (route.mode !== "pkce" || !route.pkce) return;
    pushToast("error", t.toastDenied);
    const target = new URL(route.pkce.redirectUri);
    target.searchParams.set("error", "access_denied");
    target.searchParams.set("state", route.pkce.state);
    window.location.assign(target.toString());
  };

  const scopeBadges = (scope: string) =>
    scope
      .split(/\s+/)
      .filter(Boolean)
      .map((item) => {
        if (item === "cli:full") return t.scopeFull;
        if (item === "cli:serve") return t.scopeServe;
        if (item === "cli:ssh") return t.scopeSsh;
        if (item === "cli:files") return t.scopeFiles;
        return item;
      });

  const statusText = (status: DeviceCodeInfo["status"]) => {
    if (status === "pending") return t.statusPending;
    if (status === "approved") return t.statusApproved;
    if (status === "denied") return t.statusDenied;
    return t.statusConsumed;
  };

  return (
    <div className="cli-auth-shell">
      <header className="cli-auth-header">
        <div className="cli-auth-brand">
          {/* 使用静态公共路径加载 3D 黑洞品牌 Logo（v=5 刷新旧缓存），避免跨入口共享 bundle chunk 破坏静态发布白名单。 */}
          <img src="/assets/aixnn.svg?v=6" className="brand-spider-logo" alt="" />
          <span>{t.brandTitle}</span>
          <span className="cli-auth-badge">{route.mode === "pkce" ? "OAuth PKCE" : "RFC 8628"}</span>
        </div>
        <div className="cli-auth-actions">
          {/* 轻量化单图标开关：点击即切换浅/深色主题与中/英文 */}
          <button
            type="button"
            className="icon-toggle-btn theme-toggle-btn"
            aria-pressed={resolvedTheme === "dark"}
            aria-label={resolvedTheme === "dark" ? t.themeLight : t.themeDark}
            title={resolvedTheme === "dark" ? t.themeLight : t.themeDark}
            onClick={() => chooseTheme(resolvedTheme === "dark" ? "light" : "dark")}
          >
            {resolvedTheme === "dark" ? (
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
              </svg>
            ) : (
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5 8.5 8.5 0 1 0 20.5 14.2Z" />
              </svg>
            )}
          </button>
          <button
            type="button"
            className="icon-toggle-btn language-toggle-btn"
            aria-label={t.langToggle}
            title={t.langToggle}
            onClick={() => chooseLocale(locale === "zh-CN" ? "en" : "zh-CN")}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="m5 8 6 6" /><path d="m4 14 6-6 2-3" /><path d="M2 5h12" /><path d="M7 2h1" /><path d="m22 22-5-10-5 10" /><path d="M14 18h6" />
            </svg>
          </button>
          <a className="ui-btn sm" href="/dashboard/">
            {t.dashboardLink}
          </a>
          <button type="button" className="ui-btn sm" onClick={() => setDrawerOpen(true)}>
            {t.detailsBtn}
          </button>
        </div>
      </header>

      <main className="cli-auth-main">
        {route.mode === "pkce" && !route.pkce ? (
          <section className="ui-card" aria-live="polite">
            <div className="ui-card-header">
              <h1>{t.invalidPkceTitle}</h1>
              <p>{t.invalidPkceDesc}</p>
            </div>
          </section>
        ) : verifyingSession ? (
          <section className="ui-card" aria-live="polite">
            <div className="ui-card-header">
              <h1>{t.brandTitle}</h1>
              <p>{t.verifyingSession}</p>
            </div>
          </section>
        ) : !accessToken ? (
          <section className="ui-card">
            <div className="ui-card-header">
              <h1>{mfaToken ? t.mfaTitle : t.signInTitle}</h1>
              <p>{mfaToken ? t.mfaDesc : t.signInDesc}</p>
            </div>

            {!mfaToken && (
              <div className="ui-tabs" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === "email_code"}
                  className={`ui-tab ${authTab === "email_code" ? "active" : ""}`}
                  onClick={() => {
                    setAuthTab("email_code");
                    setErrorMsg("");
                  }}
                >
                  {t.tabEmailCode}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={authTab === "password"}
                  className={`ui-tab ${authTab === "password" ? "active" : ""}`}
                  onClick={() => {
                    setAuthTab("password");
                    setErrorMsg("");
                  }}
                >
                  {t.tabPassword}
                </button>
              </div>
            )}

            <form onSubmit={handleLoginSubmit} className="ui-field">
              {mfaToken ? (
                <div className="ui-field">
                  <label htmlFor="mfa-code">{t.mfaLabel}</label>
                  <input
                    id="mfa-code"
                    className="ui-input code-input"
                    placeholder={t.mfaPlaceholder}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    autoComplete="one-time-code"
                    disabled={busy}
                  />
                </div>
              ) : (
                <>
                  <div className="ui-field">
                    <label htmlFor="auth-email">{t.emailLabel}</label>
                    <input
                      id="auth-email"
                      type="email"
                      className="ui-input"
                      placeholder={t.emailPlaceholder}
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      autoComplete="email"
                      disabled={busy}
                    />
                  </div>
                  {authTab === "email_code" ? (
                    <>
                      <button
                        type="button"
                        className="ui-btn"
                        onClick={handleSendEmailCode}
                        disabled={busy || resendCooldown > 0}
                      >
                        {busy && !emailChallengeId
                          ? t.sendingCode
                          : resendCooldown > 0
                          ? `${resendCooldown}${t.resendIn}`
                          : t.sendCodeBtn}
                      </button>
                      {emailChallengeId && (
                        <div className="ui-field">
                          <label htmlFor="email-code">{t.emailCodeLabel}</label>
                          <p className="ui-hint-muted">
                            {t.codeSentHint}
                          </p>
                          <input
                            id="email-code"
                            className="ui-input code-input"
                            placeholder={t.emailCodePlaceholder}
                            value={emailCode}
                            onChange={(e) => setEmailCode(e.target.value)}
                            autoComplete="one-time-code"
                            disabled={busy}
                          />
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="ui-field">
                      <label htmlFor="auth-password">{t.passwordLabel}</label>
                      <input
                        id="auth-password"
                        type="password"
                        className="ui-input"
                        placeholder={t.passwordPlaceholder}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="current-password"
                        disabled={busy}
                      />
                    </div>
                  )}
                </>
              )}

              {errorMsg && (
                <div className="ui-alert error" role="alert">
                  {errorMsg}
                </div>
              )}

              {(mfaToken || authTab === "password" || emailChallengeId) && (
                <button type="submit" className="ui-btn primary" disabled={busy}>
                  {busy ? t.signingIn : mfaToken ? t.mfaVerifyBtn : t.signInBtn}
                </button>
              )}
            </form>
          </section>
        ) : route.mode === "pkce" && route.pkce ? (
          <section className="ui-card">
            <div className="ui-card-header">
              <h1>{t.pkceTitle}</h1>
              <p>{t.pkceDesc}</p>
            </div>
            <div className="ui-kv-box">
              <div className="ui-kv-row">
                <span>{t.signedInAs}</span>
                <strong>{accountEmail || "…"}</strong>
              </div>
              <div className="ui-kv-row">
                <span>{t.clientLabel}</span>
                <strong>{route.pkce.clientId}</strong>
              </div>
              <div className="ui-kv-row">
                <span>{t.redirectLabel}</span>
                <strong>{route.pkce.redirectUri}</strong>
              </div>
            </div>
            <div className="ui-field">
              <label>{t.scopeLabel}</label>
              <div className="scope-list">
                {scopeBadges(route.pkce.scope).map((label) => (
                  <span key={label} className="cli-auth-badge ok">
                    {label}
                  </span>
                ))}
              </div>
            </div>
            {errorMsg && (
              <div className="ui-alert error" role="alert">
                {errorMsg}
              </div>
            )}
            {pkceRedirectUrl ? (
              <div className="ui-alert ok" role="status">
                <div>{t.pkceRedirecting}</div>
                <div className="ui-sub-hint">{t.pkceManualHint}</div>
                <div className="ui-row-actions ui-row-actions-top">
                  <a className="ui-btn sm primary" href={pkceRedirectUrl}>
                    {t.pkceOpenCallback}
                  </a>
                  <button
                    type="button"
                    className="ui-btn sm"
                    onClick={() => {
                      void navigator.clipboard?.writeText(pkceRedirectUrl).then(() => {
                        pushToast("ok", t.toastCopiedCallback);
                      });
                    }}
                  >
                    {t.pkceCopyCallback}
                  </button>
                </div>
              </div>
            ) : (
              <div className="ui-row-actions">
                <button type="button" className="ui-btn" onClick={() => void handleSwitchAccount()} disabled={busy}>
                  {t.switchAccount}
                </button>
                <button type="button" className="ui-btn danger" onClick={handlePkceDeny} disabled={busy}>
                  {t.denyBtn}
                </button>
                <button type="button" className="ui-btn primary" onClick={handlePkceAuthorize} disabled={busy}>
                  {busy ? t.authorizing : t.approveBtn}
                </button>
              </div>
            )}
          </section>
        ) : deviceResult ? (
          <section className="ui-card" aria-live="polite">
            <div className="ui-card-header">
              <h1>{deviceResult === "approved" ? t.deviceApprovedTitle : t.deviceDeniedTitle}</h1>
              <p>{deviceResult === "approved" ? t.deviceApprovedDesc : t.deviceDeniedDesc}</p>
            </div>
            <div className={`ui-alert ${deviceResult === "approved" ? "ok" : "error"}`}>
              {deviceInfo?.user_code} · {accountEmail}
            </div>
            {deviceResult === "approved" && (
              <div className="ui-row-actions">
                <a className="ui-btn primary" href="/dashboard/">
                  {t.dashboardLink}
                </a>
              </div>
            )}
          </section>
        ) : (
          <section className="ui-card">
            <div className="ui-card-header">
              <h1>{t.deviceTitle}</h1>
              <p>{deviceInfo && !editingCode ? t.deviceDesc : t.readySignedInHint}</p>
            </div>
            <div className="ui-kv-box">
              <div className="ui-kv-row">
                <span>{t.signedInAs}</span>
                <strong>{accountEmail || "…"}</strong>
              </div>
              {deviceInfo && !editingCode && (
                <>
                  <div className="ui-kv-row">
                    <span>{t.userCodeLabel}</span>
                    <strong>{deviceInfo.user_code}</strong>
                  </div>
                  <div className="ui-kv-row">
                    <span>{t.clientLabel}</span>
                    <strong>{deviceInfo.client_name || deviceInfo.client_id}</strong>
                  </div>
                  <div className="ui-kv-row">
                    <span>{t.statusLabel}</span>
                    <span
                      className={`cli-auth-badge ${
                        deviceInfo.status === "pending"
                          ? "warn"
                          : deviceInfo.status === "approved"
                          ? "ok"
                          : "danger"
                      }`}
                    >
                      {statusText(deviceInfo.status)}
                    </span>
                  </div>
                  <div className="ui-kv-row">
                    <span>{t.expiresLabel}</span>
                    <strong>{new Date(deviceInfo.expires_at).toLocaleTimeString()}</strong>
                  </div>
                  <div className="scope-list">
                    {scopeBadges(deviceInfo.scope).map((label) => (
                      <span key={label} className="cli-auth-badge ok">
                        {label}
                      </span>
                    ))}
                  </div>
                </>
              )}
            </div>

            {!deviceInfo && !editingCode && route.mode === "device" && route.initialCode && busy && (
              <div className="ui-alert" role="status">
                {t.lookingUpInitialCode} {route.initialCode}…
              </div>
            )}

            {editingCode && (
              <form
                className="ui-field"
                onSubmit={(e) => {
                  e.preventDefault();
                  void lookupDeviceInfo(accessToken, userCode);
                }}
              >
                <label htmlFor="device-user-code">{t.userCodeLabel}</label>
                <input
                  id="device-user-code"
                  className="ui-input code-input"
                  placeholder={t.userCodePlaceholder}
                  value={userCode}
                  onChange={(e) => {
                    setUserCode(normalizeUserCodeInput(e.target.value));
                    setDeviceInfo(null);
                  }}
                  disabled={busy}
                />
                <div className="ui-row-actions ui-row-actions-top">
                  <button type="submit" className="ui-btn primary" disabled={busy}>
                    {busy ? t.lookingUp : t.lookupBtn}
                  </button>
                  <a className="ui-btn" href="/dashboard/">
                    {t.goDashboardBtn}
                  </a>
                </div>
              </form>
            )}

            {errorMsg && (
              <div className="ui-alert error" role="alert">
                {errorMsg}
              </div>
            )}

            {deviceInfo && !editingCode ? (
              <>
                {deviceInfo.status === "pending" ? (
                  <div className="ui-row-actions">
                    <button
                      type="button"
                      className="ui-btn danger"
                      onClick={() => void handleDeviceDecision("deny")}
                      disabled={busy}
                    >
                      {t.denyBtn}
                    </button>
                    <button
                      type="button"
                      className="ui-btn primary"
                      onClick={() => void handleDeviceDecision("approve")}
                      disabled={busy}
                    >
                      {busy ? t.authorizing : t.approveBtn}
                    </button>
                  </div>
                ) : (
                  <div className="ui-row-actions">
                    <a className="ui-btn primary" href="/dashboard/">
                      {t.goDashboardBtn}
                    </a>
                  </div>
                )}
                <div className="ui-row-actions">
                  <button
                    type="button"
                    className="ui-btn sm"
                    onClick={() => {
                      setEditingCode(true);
                      setErrorMsg("");
                    }}
                    disabled={busy}
                  >
                    {t.enterAnotherCodeBtn}
                  </button>
                  <button
                    type="button"
                    className="ui-btn sm"
                    onClick={() => void handleSwitchAccount()}
                    disabled={busy}
                  >
                    {t.switchAccount}
                  </button>
                  {deviceInfo.status === "pending" && (
                    <a className="ui-btn sm" href="/dashboard/">
                      {t.goDashboardBtn}
                    </a>
                  )}
                </div>
              </>
            ) : !editingCode ? (
              <div className="ui-row-actions">
                {route.mode === "device" && route.initialCode && !busy && (
                  <button
                    type="button"
                    className="ui-btn primary"
                    onClick={() =>
                      void lookupDeviceInfo(
                        accessToken,
                        route.mode === "device" ? route.initialCode : ""
                      )
                    }
                  >
                    {t.retryLookupBtn}
                  </button>
                )}
                <button
                  type="button"
                  className="ui-btn"
                  onClick={() => {
                    setEditingCode(true);
                    setErrorMsg("");
                  }}
                  disabled={busy}
                >
                  {t.enterAnotherCodeBtn}
                </button>
                <a className="ui-btn" href="/dashboard/">
                  {t.goDashboardBtn}
                </a>
              </div>
            ) : (
              <div className="ui-row-actions">
                <button
                  type="button"
                  className="ui-btn sm"
                  onClick={() => void handleSwitchAccount()}
                  disabled={busy}
                >
                  {t.switchAccount}
                </button>
              </div>
            )}
          </section>
        )}
      </main>

      {drawerOpen && (
        <div className="ui-drawer-backdrop" onClick={() => setDrawerOpen(false)}>
          <aside className="ui-drawer" onClick={(e) => e.stopPropagation()} aria-label={t.drawerTitle}>
            <div className="ui-drawer-head">
              <h2>{t.drawerTitle}</h2>
              <button type="button" className="ui-btn sm" onClick={() => setDrawerOpen(false)}>
                {t.closeDrawer}
              </button>
            </div>
            <div className="ui-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={drawerTab === "security"}
                className={`ui-tab ${drawerTab === "security" ? "active" : ""}`}
                onClick={() => setDrawerTab("security")}
              >
                {t.drawerTabSecurity}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={drawerTab === "quickstart"}
                className={`ui-tab ${drawerTab === "quickstart" ? "active" : ""}`}
                onClick={() => setDrawerTab("quickstart")}
              >
                {t.drawerTabQuickstart}
              </button>
            </div>
            {drawerTab === "security" ? (
              <div className="ui-kv-box">
                <p className="ui-drawer-copy">{t.securityText1}</p>
                <p className="ui-drawer-copy">{t.securityText2}</p>
                <p className="ui-drawer-copy">{t.securityText3}</p>
              </div>
            ) : (
              <div className="ui-field">
                <label>{t.quickstartTitle}</label>
                <pre className="ui-code-block">{t.quickstartCommands}</pre>
              </div>
            )}
          </aside>
        </div>
      )}

      <div className="ui-toast-stack" aria-live="polite">
        {toasts.map((item) => (
          <div key={item.id} className={`ui-toast ${item.kind}`}>
            {item.text}
          </div>
        ))}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<CliAuthApp />);
