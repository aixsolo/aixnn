import { secureEndpoint } from "../../tauri/src/features/secureEndpoint";
import { useCallback, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { usePreferences } from "./preferences";
import "./webssh.css";

type SessionInfo = {
  label: string;
  device_name: string;
  requires_username: boolean;
  expires_at: string;
  device_online: boolean;
  relay_ws_url?: string | null;
};

type ConnectionPhase = "loading" | "ready" | "connecting" | "connected" | "disconnected" | "invalid";
type DrawerTab = "session" | "shortcuts";
type ToastItem = { id: number; kind: "ok" | "error"; text: string };

const COPY = {
  "zh-CN": {
    title: "AIXNN WebSSH",
    details: "会话详情",
    themeLight: "浅色",
    themeDark: "深色",
    langToggle: "EN",
    loading: "正在校验访问令牌...",
    invalidTitle: "访问链接无效或已失效",
    invalidDesc: "该 MagicDNS SSH Token 不存在、已过期、已被吊销，或未开启浏览器 WebSSH 权限。",
    connectTitle: "浏览器直连远程终端",
    connectDesc: "发起端无需安装任何客户端。通过加密通道连接目标设备交互式终端。",
    deviceLabel: "目标设备",
    tokenLabel: "令牌备注",
    statusLabel: "设备状态",
    expiresLabel: "过期时间",
    never: "无限期",
    online: "在线",
    offline: "离线",
    usernameLabelRequired: "登录用户名（@前必填）",
    usernameLabelOptional: "登录用户名（@前，可选）",
    usernamePlaceholder: "输入允许的用户名",
    usernamePlaceholderOptional: "例如 Administrator 或留空",
    usernameMissing: "该访问令牌限制了用户名，请先填写后再连接",
    connect: "连接终端",
    connecting: "正在建立终端通道...",
    disconnect: "断开",
    reconnect: "重新连接",
    connected: "已连接",
    disconnected: "已断开",
    tabSession: "会话信息",
    tabShortcuts: "剪贴板与快捷键",
    hostLabel: "访问域名",
    userUsedLabel: "当前用户名",
    copySelection: "复制选中文本",
    pasteClipboard: "粘贴剪贴板到终端",
    copiedOk: "已复制终端选中文本",
    nothingSelected: "请先在终端中选中需要复制的文本",
    pasteOk: "已将剪贴板内容发送至终端",
    clipboardDenied: "浏览器未授予剪贴板权限，请使用键盘快捷键复制/粘贴",
    wsClosed: "终端连接已关闭",
    exitedWithCode: "远端 Shell 已退出，退出码：",
    closeDrawer: "关闭",
    shortcutCopy: "复制选中",
    shortcutPaste: "粘贴文本",
    shortcutInterrupt: "中断命令",
    shortcutEof: "退出 / EOF",
  },
  en: {
    title: "AIXNN WebSSH",
    details: "Session",
    themeLight: "Light",
    themeDark: "Dark",
    langToggle: "中文",
    loading: "Verifying access token...",
    invalidTitle: "Access link invalid or expired",
    invalidDesc: "This MagicDNS SSH token is missing, expired, revoked, or does not allow browser WebSSH.",
    connectTitle: "Browser Remote Terminal",
    connectDesc: "No client install required. Connect directly over an encrypted tunnel to the target PTY.",
    deviceLabel: "Target Device",
    tokenLabel: "Token Label",
    statusLabel: "Device Status",
    expiresLabel: "Expires",
    never: "Never",
    online: "Online",
    offline: "Offline",
    usernameLabelRequired: "Username (required before @)",
    usernameLabelOptional: "Username (optional before @)",
    usernamePlaceholder: "Enter allowed username",
    usernamePlaceholderOptional: "e.g. Administrator or leave empty",
    usernameMissing: "Username is required by this token policy",
    connect: "Connect Terminal",
    connecting: "Establishing terminal channel...",
    disconnect: "Disconnect",
    reconnect: "Reconnect",
    connected: "Connected",
    disconnected: "Disconnected",
    tabSession: "Session",
    tabShortcuts: "Clipboard & Shortcuts",
    hostLabel: "MagicDNS Host",
    userUsedLabel: "Username",
    copySelection: "Copy Selection",
    pasteClipboard: "Paste Clipboard to Terminal",
    copiedOk: "Terminal selection copied",
    nothingSelected: "Select text in the terminal first",
    pasteOk: "Clipboard sent to terminal",
    clipboardDenied: "Clipboard access denied by browser; use keyboard shortcuts",
    wsClosed: "Terminal connection closed",
    exitedWithCode: "Remote shell exited with code ",
    closeDrawer: "Close",
    shortcutCopy: "Copy selection",
    shortcutPaste: "Paste clipboard",
    shortcutInterrupt: "Interrupt process",
    shortcutEof: "Exit / EOF",
  },
} as const;

function xtermThemeForMode(mode: "light" | "dark") {
  // 对齐全局蓝青黑洞宇宙主题的终端背景、前景色与电青光标色
  return mode === "dark"
    ? {
        background: "#060b14",
        foreground: "#e2ecf8",
        cursor: "#00e5ff",
        selectionBackground: "rgba(14, 165, 233, 0.3)",
      }
    : {
        background: "#f6f9fd",
        foreground: "#0b1528",
        cursor: "#0267d6",
        selectionBackground: "rgba(2, 103, 214, 0.2)",
      };
}

function WebSshApp() {
  const { locale, chooseLocale, resolvedTheme, chooseTheme } = usePreferences();
  const text = COPY[locale];

  const [phase, setPhase] = useState<ConnectionPhase>("loading");
  const [info, setInfo] = useState<SessionInfo | null>(null);
  const [username, setUsername] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("session");
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const termContainerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const toastSeq = useRef(1);

  const pushToast = useCallback((kind: "ok" | "error", message: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text: message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 4200);
  }, []);

  const loadInfo = useCallback(async () => {
    try {
      const securePage = secureEndpoint(window.location.href);
      if (securePage !== window.location.href) {
        window.location.replace(securePage);
        return;
      }
      const response = await fetch("/v1/mdns-ssh/session-info", { cache: "no-store" });
      if (!response.ok) {
        setPhase("invalid");
        return;
      }
      const data = (await response.json()) as SessionInfo;
      if (data.relay_ws_url) data.relay_ws_url = secureEndpoint(data.relay_ws_url, "ws");
      setInfo(data);
      setPhase((current) => (current === "loading" || current === "invalid" ? "ready" : current));
    } catch {
      setPhase("invalid");
    }
  }, []);

  useEffect(() => {
    void loadInfo();
  }, [loadInfo]);

  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = xtermThemeForMode(resolvedTheme);
    }
  }, [resolvedTheme]);

  useEffect(() => {
    return () => {
      wsRef.current?.close();
      termRef.current?.dispose();
    };
  }, []);

  const disconnect = useCallback(() => {
    wsRef.current?.close();
    wsRef.current = null;
    setPhase((prev) => (prev === "connected" || prev === "connecting" ? "disconnected" : prev));
  }, []);

  const connect = useCallback(() => {
    const cleanUser = username.trim();
    if (info?.requires_username && !cleanUser) {
      pushToast("error", text.usernameMissing);
      return;
    }

    wsRef.current?.close();
    wsRef.current = null;
    termRef.current?.dispose();
    termRef.current = null;

    setPhase("connecting");

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: xtermThemeForMode(resolvedTheme),
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    termRef.current = term;
    fitRef.current = fitAddon;

    const wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    // 若控制面分配了支持 WebSSH 卸载的边缘 Relay，则直接连向该 Relay WSS，避免终端字节流经过主服务器。
    const ws = new WebSocket(info?.relay_ws_url || secureEndpoint(`${wsProtocol}//${window.location.host}/v1/mdns-ssh/ws`, "ws"));
    ws.binaryType = "arraybuffer";
    wsRef.current = ws;

    const sendBytes = (data: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(new TextEncoder().encode(data));
      }
    };

    const sendResize = (cols: number, rows: number) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "resize", cols, rows }));
      }
    };

    term.onData(sendBytes);
    term.onResize(({ cols, rows }) => sendResize(cols, rows));

    ws.onopen = () => {
      if (termContainerRef.current) {
        term.open(termContainerRef.current);
        fitAddon.fit();
      }
      ws.send(
        JSON.stringify({
          type: "auth",
          username: cleanUser,
          cols: term.cols || 120,
          rows: term.rows || 36,
        }),
      );
    };

    ws.onmessage = (event) => {
      if (typeof event.data === "string") {
        try {
          const msg = JSON.parse(event.data) as {
            type: string;
            message?: string;
            code?: string | number | null;
          };
          if (msg.type === "ready") {
            setPhase("connected");
            window.requestAnimationFrame(() => {
              fitAddon.fit();
              term.focus();
            });
          } else if (msg.type === "exit") {
            pushToast("ok", `${text.exitedWithCode}${msg.code ?? 0}`);
            setPhase("disconnected");
          } else if (msg.type === "error") {
            pushToast("error", msg.message || text.wsClosed);
            setPhase("disconnected");
          }
        } catch {
          // Ignore malformed control frames safely.
        }
        return;
      }
      if (event.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(event.data));
      } else if (event.data instanceof Blob) {
        void event.data.arrayBuffer().then((buf) => term.write(new Uint8Array(buf)));
      }
    };

    ws.onerror = () => {
      pushToast("error", text.wsClosed);
      setPhase("disconnected");
    };

    ws.onclose = () => {
      setPhase((current) => (current === "invalid" || current === "ready" ? current : "disconnected"));
    };
  }, [info?.requires_username, pushToast, resolvedTheme, text.exitedWithCode, text.usernameMissing, text.wsClosed, username]);

  // Keep xterm dimensions synchronized whenever the browser window resizes while attached.
  useEffect(() => {
    const host = termContainerRef.current;
    if (!host) return;
    const observer = new ResizeObserver(() => {
      if (fitRef.current && phase === "connected") {
        fitRef.current.fit();
      }
    });
    observer.observe(host);
    return () => observer.disconnect();
  }, [phase]);

  const copySelection = async () => {
    const selected = termRef.current?.getSelection() ?? "";
    if (!selected) {
      pushToast("error", text.nothingSelected);
      return;
    }
    try {
      await navigator.clipboard.writeText(selected);
      pushToast("ok", text.copiedOk);
    } catch {
      pushToast("error", text.clipboardDenied);
    }
  };

  const pasteClipboard = async () => {
    try {
      const content = await navigator.clipboard.readText();
      if (content && wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(new TextEncoder().encode(content));
        pushToast("ok", text.pasteOk);
      }
    } catch {
      pushToast("error", text.clipboardDenied);
    }
  };

  const pillClass =
    phase === "connected" ? "webssh-pill connected" : phase === "invalid" ? "webssh-pill error" : "webssh-pill";
  const pillLabel =
    phase === "connected"
      ? text.connected
      : phase === "connecting"
        ? text.connecting
        : phase === "disconnected"
          ? text.disconnected
          : info?.device_online
            ? text.online
            : text.offline;

  return (
    <div className="webssh-shell">
      <header className="webssh-header">
        <div className="webssh-brand">
          {/* 统一复用 3D 黑洞品牌标识（v=5 强制刷新静态缓存），保持所有 Web 入口品牌一致 */}
          <img src="/assets/aixnn.svg?v=6" className="brand-spider-logo" alt="" />
          <span className="webssh-brand-title">{text.title}</span>
          {info && (
            <span className="webssh-pill">
              {info.device_name} · {info.label}
            </span>
          )}
          <span className={pillClass}>{pillLabel}</span>
        </div>

        <div className="webssh-actions">
          {phase === "connected" && (
            <button type="button" className="webssh-btn danger" onClick={disconnect}>
              {text.disconnect}
            </button>
          )}
          {phase === "disconnected" && (
            <button type="button" className="webssh-btn primary" onClick={connect}>
              {text.reconnect}
            </button>
          )}
          <button
            type="button"
            className="webssh-btn"
            onClick={() => setDrawerOpen(true)}
            aria-label={text.details}
          >
            {text.details}
          </button>
          {/* 轻量化单图标开关：直接点击切换浅/深色主题与中/英文 */}
          <button
            type="button"
            className="icon-toggle-btn theme-toggle-btn"
            aria-pressed={resolvedTheme === "dark"}
            aria-label={resolvedTheme === "dark" ? text.themeLight : text.themeDark}
            title={resolvedTheme === "dark" ? text.themeLight : text.themeDark}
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
            aria-label={text.langToggle}
            title={text.langToggle}
            onClick={() => chooseLocale(locale === "zh-CN" ? "en" : "zh-CN")}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="m5 8 6 6" /><path d="m4 14 6-6 2-3" /><path d="M2 5h12" /><path d="M7 2h1" /><path d="m22 22-5-10-5 10" /><path d="M14 18h6" />
            </svg>
          </button>
        </div>
      </header>

      <main className="webssh-main">
        {phase === "loading" && (
          <div className="webssh-center">
            <section className="webssh-card">
              <h1>{text.loading}</h1>
            </section>
          </div>
        )}

        {phase === "invalid" && (
          <div className="webssh-center">
            <section className="webssh-card">
              <h1>{text.invalidTitle}</h1>
              <p>{text.invalidDesc}</p>
            </section>
          </div>
        )}

        {phase === "ready" && info && (
          <div className="webssh-center">
            <form
              className="webssh-card"
              onSubmit={(event) => {
                event.preventDefault();
                connect();
              }}
            >
              <h1>{text.connectTitle}</h1>
              <p>{text.connectDesc}</p>
              <dl className="webssh-meta-grid">
                <dt>{text.deviceLabel}</dt>
                <dd>{info.device_name}</dd>
                <dt>{text.tokenLabel}</dt>
                <dd>{info.label}</dd>
                <dt>{text.statusLabel}</dt>
                <dd>{info.device_online ? text.online : text.offline}</dd>
                <dt>{text.expiresLabel}</dt>
                <dd>{info.expires_at.startsWith("9999-12-31T23:59:59") ? text.never : new Date(info.expires_at).toLocaleString()}</dd>
              </dl>
              <div className="webssh-field">
                <label htmlFor="webssh-username">
                  {info.requires_username ? text.usernameLabelRequired : text.usernameLabelOptional}
                </label>
                <input
                  id="webssh-username"
                  type="text"
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  placeholder={
                    info.requires_username ? text.usernamePlaceholder : text.usernamePlaceholderOptional
                  }
                  autoFocus
                />
              </div>
              <button type="submit" className="webssh-btn primary" disabled={!info.device_online}>
                {text.connect}
              </button>
            </form>
          </div>
        )}

        <div
          className={
            phase === "connecting" || phase === "connected" || phase === "disconnected"
              ? "webssh-term-stage"
              : "webssh-term-stage is-hidden"
          }
        >
          <div ref={termContainerRef} className="webssh-term-mount" />
        </div>
      </main>

      {drawerOpen && (
        <div
          className="webssh-drawer-backdrop"
          role="presentation"
          onClick={(event) => {
            if (event.target === event.currentTarget) setDrawerOpen(false);
          }}
        >
          <aside className="webssh-drawer" role="dialog" aria-modal="true" aria-label={text.details}>
            <div className="webssh-drawer-head">
              <h2>{text.details}</h2>
              <button type="button" className="webssh-btn" onClick={() => setDrawerOpen(false)}>
                {text.closeDrawer}
              </button>
            </div>
            <div className="webssh-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                className="webssh-tab"
                aria-selected={drawerTab === "session"}
                onClick={() => setDrawerTab("session")}
              >
                {text.tabSession}
              </button>
              <button
                type="button"
                role="tab"
                className="webssh-tab"
                aria-selected={drawerTab === "shortcuts"}
                onClick={() => setDrawerTab("shortcuts")}
              >
                {text.tabShortcuts}
              </button>
            </div>
            <div className="webssh-drawer-body">
              {drawerTab === "session" ? (
                <>
                  <dl className="webssh-meta-grid">
                    <dt>{text.hostLabel}</dt>
                    <dd>{window.location.host}</dd>
                    <dt>{text.deviceLabel}</dt>
                    <dd>{info?.device_name ?? "-"}</dd>
                    <dt>{text.tokenLabel}</dt>
                    <dd>{info?.label ?? "-"}</dd>
                    <dt>{text.userUsedLabel}</dt>
                    <dd>{username.trim() || "-"}</dd>
                    <dt>{text.expiresLabel}</dt>
                    <dd>{info ? info.expires_at.startsWith("9999-12-31T23:59:59") ? text.never : new Date(info.expires_at).toLocaleString() : "-"}</dd>
                  </dl>
                  {phase === "connected" ? (
                    <button type="button" className="webssh-btn danger" onClick={disconnect}>
                      {text.disconnect}
                    </button>
                  ) : (
                    info && (
                      <button type="button" className="webssh-btn primary" onClick={connect}>
                        {text.reconnect}
                      </button>
                    )
                  )}
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="webssh-btn"
                    onClick={() => void copySelection()}
                    disabled={phase !== "connected" && phase !== "disconnected"}
                  >
                    {text.copySelection}
                  </button>
                  <button
                    type="button"
                    className="webssh-btn"
                    onClick={() => void pasteClipboard()}
                    disabled={phase !== "connected"}
                  >
                    {text.pasteClipboard}
                  </button>
                  <div className="webssh-shortcut-row">
                    <span>{text.shortcutCopy}</span>
                    <code>Ctrl + Shift + C</code>
                  </div>
                  <div className="webssh-shortcut-row">
                    <span>{text.shortcutPaste}</span>
                    <code>Ctrl + Shift + V</code>
                  </div>
                  <div className="webssh-shortcut-row">
                    <span>{text.shortcutInterrupt}</span>
                    <code>Ctrl + C</code>
                  </div>
                  <div className="webssh-shortcut-row">
                    <span>{text.shortcutEof}</span>
                    <code>Ctrl + D</code>
                  </div>
                </>
              )}
            </div>
          </aside>
        </div>
      )}

      {toasts.length > 0 && (
        <div className="webssh-toast-stack" aria-live="polite">
          {toasts.map((item) => (
            <div key={item.id} className={`webssh-toast ${item.kind === "error" ? "error" : ""}`}>
              {item.text}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<WebSshApp />);
