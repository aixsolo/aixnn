import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { usePreferences } from "./preferences";
import {
    adminRequest,
    AdminError,
    userListPath,
    type RelayServer,
    type RelayInput,
    type RelayServerProbeList,
    type RelayServerProbeResult,
    type TransportProbe,
    type UsersPage,
} from "./admin-api";
import { scheduleSessionExpiry } from "./admin-session";
import {
    buildRelayDeploySnippets,
    defaultDeployDraft,
    deployDraftFromServer,
    toRelayInput,
    type DeployDraft,
} from "./relay-deploy";
import "./styles.css";
import "./admin.css";

type Session = {
    access_token: string;
    expires_at: string;
    account_id: string;
};
type LoginResult = Session & {
    status?: "authenticated" | "mfa_required";
    challenge_token?: string;
};
type Section = "relays" | "relay-status" | "relay-deploy" | "users";

const blank: RelayInput = {
    name: "",
    region: "",
    udp_address: "",
    wss_url: "",
    ssh_gateway_host: "",
    ssh_gateway_port: null,
    priority: 100,
    enabled: false,
    key_ref: "",
};

function latencyTier(ms: number | null): "good" | "warn" | "slow" | "none" {
    if (ms === null) return "none";
    if (ms < 50) return "good";
    if (ms <= 150) return "warn";
    return "slow";
}

function latencyBarPercent(ms: number | null): number {
    if (ms === null) return 0;
    return Math.max(8, Math.min(100, Math.round((ms / 250) * 100)));
}

function AdminApp() {
    const preferences = usePreferences();
    const zh = preferences.locale === "zh-CN";
    const t = (cn: string, en: string) => (zh ? cn : en);
    const [session, setSession] = useState<Session | null>(null);
    const sessionRef = useRef<Session | null>(null);
    const [section, setSection] = useState<Section>("relays");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [code, setCode] = useState("");
    const [challenge, setChallenge] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [notice, setNotice] = useState("");
    const [servers, setServers] = useState<RelayServer[]>([]);
    const [latestRelayVersion, setLatestRelayVersion] = useState<string | null>(null);
    const [mode, setMode] = useState("");
    const [updatingId, setUpdatingId] = useState<string | null>(null);
    const [updatingAll, setUpdatingAll] = useState(false);
    const [loading, setLoading] = useState(false);
    const [editor, setEditor] = useState<RelayServer | "new" | null>(null);
    const [draft, setDraft] = useState<RelayInput>(blank);
    const [search, setSearch] = useState("");
    const [query, setQuery] = useState("");
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(25);
    const [users, setUsers] = useState<UsersPage | null>(null);
    const [revision, setRevision] = useState(0);

    const [probes, setProbes] = useState<Record<string, RelayServerProbeResult>>({});
    const [probingAll, setProbingAll] = useState(false);
    const [probingId, setProbingId] = useState<string | null>(null);
    const [probeCheckedAt, setProbeCheckedAt] = useState<string | null>(null);
    const [probeNotice, setProbeNotice] = useState("");
    const [deploySourceId, setDeploySourceId] = useState<string>("new");
    const [deployDraft, setDeployDraft] = useState<DeployDraft>(defaultDeployDraft);
    const [copiedCard, setCopiedCard] = useState<string | null>(null);

    const mutation = useRef(false);
    const autoProbedRef = useRef(false);
    const editorRef = useRef<HTMLDialogElement>(null);

    function message(reason: unknown) {
        if (reason instanceof AdminError) {
            if (reason.status === 401)
                return t("登录已过期，请重新登录。", "Your session expired. Sign in again.");
            if (reason.status === 403)
                return t("此账号没有管理权限。请联系管理员配置授权。", "This account has no administrator access. Contact your administrator.");
            if (reason.status === 409)
                return t("配置冲突：请刷新后重试。修改传输配置或删除节点前，请先停用并等待现有分配到期。", "Configuration conflict. Refresh and try again. Disable the node and wait for existing assignments to expire before changing its transport or deleting it.");
            if (reason.status === 429)
                return t("请求过于频繁，请稍后重试。", "Too many attempts. Try again later.");
            if (reason.status === 400)
                return t("请检查填写内容；启用节点前需在服务器配置对应密钥引用。", "Check the fields. Enabling a node requires its key reference to be configured on the server.");
        }
        return t("请求失败，请检查网络或稍后重试。", "Request failed. Check your connection and try again.");
    }

    function forget() {
        sessionRef.current = null;
        setSession(null);
        setServers([]);
        setUsers(null);
        setEditor(null);
        setChallenge("");
        setPassword("");
        setCode("");
        setProbes({});
        setProbeCheckedAt(null);
        setProbeNotice("");
        setProbingAll(false);
        setProbingId(null);
        autoProbedRef.current = false;
    }

    function failure(reason: unknown) {
        if (reason instanceof AdminError && (reason.status === 401 || reason.status === 403))
            forget();
        setError(message(reason));
    }

    useEffect(() => {
        if (!session) return;
        return scheduleSessionExpiry(session.expires_at, () => {
            forget();
            setError(t("登录已过期，请重新登录。", "Your session expired. Sign in again."));
        });
    }, [session]);

    useEffect(() => {
        const timer = setTimeout(() => {
            setQuery(search.trim());
            setPage(1);
        }, 300);
        return () => clearTimeout(timer);
    }, [search]);

    useEffect(() => {
        if (!session) return;
        const controller = new AbortController();
        let current = true;
        setLoading(true);
        setError("");
        const request =
            section === "users"
                ? adminRequest<UsersPage>(userListPath(page, pageSize, query), session.access_token, {
                      signal: controller.signal,
                  }).then(result => {
                      if (current) setUsers(result);
                  })
                : adminRequest<{
                      servers: RelayServer[];
                      managed_mode: boolean;
                      latest_relay_version?: string | null;
                  }>("/v1/admin/relay-servers", session.access_token, {
                      signal: controller.signal,
                  }).then(result => {
                      if (current) {
                          setServers(result.servers);
                          setMode(result.managed_mode ? "managed" : "legacy");
                          setLatestRelayVersion(result.latest_relay_version ?? null);
                      }
                  });
        request
            .catch(reason => {
                if (current && !controller.signal.aborted) failure(reason);
            })
            .finally(() => {
                if (current) setLoading(false);
            });
        return () => {
            current = false;
            controller.abort();
        };
    }, [session, section, page, pageSize, query, revision]);

    useEffect(() => {
        if (editor) editorRef.current?.showModal();
        else editorRef.current?.close();
    }, [editor]);

    useEffect(() => {
        if (!session || section === "users") return;
        const hasPendingUpdate = servers.some(server =>
            ["queued", "downloading", "verifying", "restarting"].includes(
                server.runtime?.update_state ?? "",
            ),
        );
        if (!hasPendingUpdate) return;
        const timer = window.setInterval(() => {
            void adminRequest<{
                servers: RelayServer[];
                managed_mode: boolean;
                latest_relay_version?: string | null;
            }>("/v1/admin/relay-servers", session.access_token)
                .then(result => {
                    setServers(result.servers);
                    setLatestRelayVersion(result.latest_relay_version ?? null);
                })
                .catch(() => {});
        }, 2000);
        return () => window.clearInterval(timer);
    }, [session, section, servers]);

    async function triggerRelayUpdate(server: RelayServer) {
        if (!session || updatingId || updatingAll) return;
        setUpdatingId(server.id);
        setError("");
        setNotice("");
        try {
            await adminRequest(`/v1/admin/relay-servers/${encodeURIComponent(server.id)}/update`, session.access_token, {
                method: "POST",
                body: latestRelayVersion ? { target_version: latestRelayVersion } : {},
            });
            setNotice(
                t(
                    `已向中继节点 ${server.name} 下发签名更新指令，正在等待节点下载校验并重启。`,
                    `Queued signed update command for ${server.name}. Waiting for download, verification, and restart.`,
                ),
            );
            setRevision(value => value + 1);
        } catch (reason) {
            failure(reason);
        } finally {
            setUpdatingId(null);
        }
    }

    async function triggerUpdateAllRelays() {
        if (!session || updatingAll || updatingId) return;
        setUpdatingAll(true);
        setError("");
        setNotice("");
        try {
            const res = await adminRequest<{ triggered: string[]; skipped: Array<{ id: string; reason: string }> }>(
                "/v1/admin/relay-servers/update-all",
                session.access_token,
                {
                    method: "POST",
                    body: latestRelayVersion ? { target_version: latestRelayVersion } : {},
                },
            );
            setNotice(
                t(
                    `已向 ${res.triggered.length} 台在线节点下发更新（跳过 ${res.skipped.length} 台）。`,
                    `Triggered updates for ${res.triggered.length} online relay(s) (${res.skipped.length} skipped).`,
                ),
            );
            setRevision(value => value + 1);
        } catch (reason) {
            failure(reason);
        } finally {
            setUpdatingAll(false);
        }
    }

    function updateStateText(stateName: string | null | undefined): string {
        switch (stateName) {
            case "queued":
                return t("更新排队中…", "Update queued…");
            case "downloading":
                return t("正在下载更新…", "Downloading update…");
            case "verifying":
                return t("校验签名与配置…", "Verifying signature…");
            case "restarting":
                return t("正在安全重启…", "Restarting…");
            case "up_to_date":
                return t("已是最新版本", "Up to date");
            case "failed":
                return t("更新失败", "Update failed");
            default:
                return "";
        }
    }

    async function probeAll() {
        if (!session || probingAll) return;
        setProbingAll(true);
        setProbeNotice("");
        try {
            const response = await adminRequest<RelayServerProbeList>(
                "/v1/admin/relay-servers/probe",
                session.access_token,
                { method: "POST" },
            );
            const next: Record<string, RelayServerProbeResult> = {};
            for (const item of response.results) {
                next[item.id] = item;
            }
            setProbes(next);
            setProbeCheckedAt(response.checked_at);
        } catch (reason) {
            if (reason instanceof AdminError && reason.status === 404) {
                setProbeNotice(
                    t(
                        "当前后端版本尚未启用实时探测接口，请更新控制平面服务后重试。",
                        "Live probe endpoint is not available on this backend build yet.",
                    ),
                );
            } else {
                failure(reason);
            }
        } finally {
            setProbingAll(false);
        }
    }

    async function probeOne(id: string) {
        if (!session || probingId || probingAll) return;
        setProbingId(id);
        setProbeNotice("");
        try {
            const result = await adminRequest<RelayServerProbeResult>(
                `/v1/admin/relay-servers/${encodeURIComponent(id)}/probe`,
                session.access_token,
                { method: "POST" },
            );
            setProbes(previous => ({ ...previous, [result.id]: result }));
            setProbeCheckedAt(result.checked_at);
        } catch (reason) {
            if (reason instanceof AdminError && reason.status === 404) {
                setProbeNotice(
                    t(
                        "当前后端版本尚未启用实时探测接口，或节点不存在。",
                        "Live probe endpoint is unavailable on this backend build, or the node was removed.",
                    ),
                );
            } else {
                failure(reason);
            }
        } finally {
            setProbingId(null);
        }
    }

    useEffect(() => {
        if (
            session &&
            section === "relay-status" &&
            servers.length > 0 &&
            !autoProbedRef.current &&
            Object.keys(probes).length === 0
        ) {
            autoProbedRef.current = true;
            void probeAll();
        }
    }, [session, section, servers]);

    async function login(event: FormEvent) {
        event.preventDefault();
        if (mutation.current) return;
        mutation.current = true;
        setBusy(true);
        setError("");
        try {
            const result = await adminRequest<LoginResult>(
                challenge ? "/v1/auth/mfa/challenge/verify" : "/v1/auth/login",
                "",
                {
                    method: "POST",
                    body: challenge ? { challenge_token: challenge, code } : { email, password },
                },
            );
            setPassword("");
            setCode("");
            if (result.status === "mfa_required" && result.challenge_token) {
                setChallenge(result.challenge_token);
                return;
            }
            if (!result.access_token || !Number.isFinite(Date.parse(result.expires_at)))
                throw new Error("Invalid session");
            await adminRequest("/v1/admin/session", result.access_token);
            sessionRef.current = result;
            setSession(result);
            setChallenge("");
            setNotice("");
        } catch (reason) {
            setError(
                reason instanceof AdminError && reason.status === 401
                    ? t(
                          "邮箱、密码或验证码不正确，请重试。",
                          "Check your email, password or verification code and try again.",
                      )
                    : message(reason),
            );
        } finally {
            mutation.current = false;
            setBusy(false);
        }
    }

    async function logout() {
        const token = sessionRef.current?.access_token;
        forget();
        setError("");
        if (token) {
            try {
                await adminRequest("/v1/auth/logout", token, { method: "POST" });
            } catch {
                /* Local credentials are already cleared. */
            }
        }
    }

    function edit(server: RelayServer | "new", prefill?: RelayInput) {
        setDraft(
            prefill
                ? { ...prefill }
                : server === "new"
                  ? { ...blank }
                  : {
                        name: server.name,
                        region: server.region,
                        udp_address: server.udp_address,
                        wss_url: server.wss_url ?? "",
                        ssh_gateway_host: server.ssh_gateway_host ?? "",
                        ssh_gateway_port: server.ssh_gateway_port ?? null,
                        priority: server.priority,
                        enabled: server.enabled,
                        key_ref: server.key_ref,
                    },
        );
        setEditor(server);
        setError("");
    }

    function openDeployFor(server?: RelayServer) {
        if (server) {
            setDeploySourceId(server.id);
            setDeployDraft(deployDraftFromServer(server));
        } else {
            setDeploySourceId("new");
            setDeployDraft(defaultDeployDraft);
        }
        setSection("relay-deploy");
        setNotice("");
    }

    async function save(event: FormEvent) {
        event.preventDefault();
        if (!session || !editor || mutation.current) return;
        if (
            editor !== "new" &&
            editor.enabled &&
            !draft.enabled &&
            !window.confirm(
                t(
                    "停用后停止为此节点签发新凭证。已有凭证在有效期内继续生效。确定停用？",
                    "Disabling stops new capability issuance. Existing capabilities remain valid until expiry. Disable this relay?",
                ),
            )
        )
            return;
        mutation.current = true;
        setBusy(true);
        setError("");
        try {
            await adminRequest(
                `/v1/admin/relay-servers${editor === "new" ? "" : `/${encodeURIComponent(editor.id)}`}`,
                session.access_token,
                {
                    method: editor === "new" ? "POST" : "PATCH",
                    body: {
                        ...draft,
                        wss_url: draft.wss_url?.trim() || null,
                        ssh_gateway_host: draft.ssh_gateway_host?.trim() || null,
                        ssh_gateway_port: draft.ssh_gateway_host?.trim()
                            ? (draft.ssh_gateway_port || 2222)
                            : null,
                        ...(editor === "new" ? {} : { version: editor.version }),
                    },
                },
            );
            setEditor(null);
            setRevision(value => value + 1);
            setNotice(t("中继配置已保存。", "Relay configuration saved."));
        } catch (reason) {
            failure(reason);
        } finally {
            mutation.current = false;
            setBusy(false);
        }
    }

    async function remove() {
        if (!session || !editor || editor === "new" || mutation.current) return;
        if (
            !window.confirm(
                t(
                    `删除中继配置“${editor.name}”？已有凭证在有效期内继续生效。托管模式不会自动恢复为兼容模式。`,
                    `Delete relay configuration “${editor.name}”? Existing capabilities remain valid until expiry. Managed mode will remain enabled.`,
                ),
            )
        )
            return;
        mutation.current = true;
        setBusy(true);
        setError("");
        try {
            await adminRequest(`/v1/admin/relay-servers/${encodeURIComponent(editor.id)}`, session.access_token, {
                method: "DELETE",
                body: { version: editor.version },
            });
            setEditor(null);
            setRevision(value => value + 1);
            setNotice(t("中继配置已删除。", "Relay configuration deleted."));
        } catch (reason) {
            failure(reason);
        } finally {
            mutation.current = false;
            setBusy(false);
        }
    }

    async function copySnippet(cardId: string, text: string) {
        try {
            await navigator.clipboard.writeText(text);
            setCopiedCard(cardId);
            setTimeout(() => setCopiedCard(prev => (prev === cardId ? null : prev)), 2000);
        } catch {
            setProbeNotice(t("浏览器未授权剪贴板写入，请手动复制代码块。", "Clipboard write unavailable; copy the code block manually."));
        }
    }

    const overallBadge = (probe: RelayServerProbeResult | undefined) => {
        if (!probe) {
            return <span className="admin-badge">{t("未探测", "Unprobed")}</span>;
        }
        const labels = {
            healthy: t("健康", "Healthy"),
            degraded: t("降级", "Degraded"),
            offline: t("离线", "Offline"),
            key_unconfigured: t("缺密钥", "Missing key"),
        } as const;
        const classes = {
            healthy: "healthy",
            degraded: "degraded",
            offline: "offline",
            key_unconfigured: "unconfigured",
        } as const;
        return <span className={`admin-badge ${classes[probe.overall]}`}>{labels[probe.overall]}</span>;
    };

    const transportLabel = (probe: TransportProbe) => {
        if (probe.status === "ok" && probe.latency_ms !== null) {
            return `${probe.latency_ms} ms`;
        }
        const map: Record<TransportProbe["status"], string> = {
            ok: t("正常", "OK"),
            timeout: t("超时", "Timeout"),
            unreachable: t("不可达", "Unreachable"),
            auth_rejected: t("鉴权失败", "Auth rejected"),
            key_unconfigured: t("未配密钥", "No key"),
            not_configured: t("未配置", "Not set"),
        };
        return map[probe.status];
    };

    const controls = (
        <div className="admin-preferences">
            {/* 统一使用细线单图标按钮切换亮/暗主题与中/英文 */}
            <button
                type="button"
                className="icon-toggle-btn theme-toggle-btn"
                aria-pressed={preferences.resolvedTheme === "dark"}
                aria-label={preferences.resolvedTheme === "dark" ? t("切换到浅色", "Switch to light mode") : t("切换到深色", "Switch to dark mode")}
                title={preferences.resolvedTheme === "dark" ? t("切换到浅色", "Switch to light mode") : t("切换到深色", "Switch to dark mode")}
                onClick={() => preferences.chooseTheme(preferences.resolvedTheme === "dark" ? "light" : "dark")}
            >
                {preferences.resolvedTheme === "dark" ? (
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
                aria-label={t("Switch to English", "切换为中文")}
                title={t("Switch to English", "切换为中文")}
                onClick={() => preferences.chooseLocale(preferences.locale === "zh-CN" ? "en" : "zh-CN")}
            >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="m5 8 6 6" /><path d="m4 14 6-6 2-3" /><path d="M2 5h12" /><path d="M7 2h1" /><path d="m22 22-5-10-5 10" /><path d="M14 18h6" />
                </svg>
            </button>
        </div>
    );
    const date = (value: string) => new Date(value).toLocaleString(preferences.locale);

    if (!session) {
        return (
            <main className="admin-login">
                <div className="admin-login-controls">{controls}</div>
                <section className="admin-login-panel">
                    <span className="admin-brand">
                        {/* 刷新缓存版本号 v=5，确保管理端登录页展示新版 3D 黑洞品牌 Logo */}
                        <img src="/assets/aixnn.svg?v=6" className="admin-brand-logo" alt="" />
                        AIxNN <span>aixadmin</span>
                    </span>
                    <h1>{t("管理后台登录", "Administrator sign in")}</h1>
                    <p>{t("使用已授权的 AIxNN 管理员账号登录。", "Sign in with an authorized AIxNN administrator account.")}</p>
                    {error && (
                        <p role="alert" className="admin-error">
                            {error}
                        </p>
                    )}
                    <form onSubmit={login}>
                        {challenge ? (
                            <label>
                                {t("验证器验证码", "Authenticator code")}
                                <input
                                    autoFocus
                                    inputMode="numeric"
                                    autoComplete="one-time-code"
                                    value={code}
                                    maxLength={8}
                                    required
                                    onChange={event => setCode(event.target.value)}
                                />
                            </label>
                        ) : (
                            <>
                                <label>
                                    {t("邮箱", "Email")}
                                    <input
                                        type="email"
                                        autoComplete="username"
                                        required
                                        maxLength={254}
                                        value={email}
                                        onChange={event => setEmail(event.target.value)}
                                    />
                                </label>
                                <label>
                                    {t("密码", "Password")}
                                    <input
                                        type="password"
                                        autoComplete="current-password"
                                        required
                                        maxLength={1024}
                                        value={password}
                                        onChange={event => setPassword(event.target.value)}
                                    />
                                </label>
                            </>
                        )}
                        <button className="admin-primary" disabled={busy}>
                            {busy
                                ? t("正在验证…", "Verifying…")
                                : challenge
                                  ? t("验证并登录", "Verify and sign in")
                                  : t("登录", "Sign in")}
                        </button>
                        {challenge && (
                            <button
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                    setChallenge("");
                                    setCode("");
                                    setError("");
                                }}
                            >
                                {t("返回登录", "Back to sign in")}
                            </button>
                        )}
                    </form>
                    <p className="admin-hint">
                        {t(
                            "登录凭证仅保存在当前页面内存中，刷新后需重新登录。",
                            "Credentials stay in page memory. Reloading requires signing in again.",
                        )}
                    </p>
                </section>
            </main>
        );
    }

    const probeList = servers.map(server => probes[server.id]).filter((p): p is RelayServerProbeResult => Boolean(p));
    const healthyCount = probeList.filter(p => p.overall === "healthy").length;
    const degradedOrOfflineCount = probeList.filter(p => p.overall === "degraded" || p.overall === "offline").length;
    const reachableLatencies = probeList
        .map(p => p.best_latency_ms)
        .filter((v): v is number => typeof v === "number");
    const avgLatency =
        reachableLatencies.length > 0
            ? Math.round(reachableLatencies.reduce((a, b) => a + b, 0) / reachableLatencies.length)
            : null;
    const bestLatency = reachableLatencies.length > 0 ? Math.min(...reachableLatencies) : null;
    const totalActiveEndpoints = servers.reduce((sum, s) => sum + (s.active_endpoints ?? 0), 0);
    const totalActiveAssignments = servers.reduce((sum, s) => sum + (s.active_assignments ?? 0), 0);

    const headingBySection: Record<Section, { title: string; subtitle: string }> = {
        relays: {
            title: t("中继服务器", "Relay servers"),
            subtitle: t(
                "管理中继分配配置与服务端密钥引用。地址及优先级变更在下次分配或重新连接时生效。",
                "Manage relay assignments and key references. Address and priority changes apply on the next assignment or reconnection.",
            ),
        },
        "relay-status": {
            title: t("状态与延迟", "Status & latency"),
            subtitle: t(
                "由控制平面实时发起 UDP 与 WSS 握手探测（AIXRLY02 → AIXACK02），监控各中继节点连通性、RTT 延迟与活跃负载。",
                "Live UDP and WSS handshake probes (AIXRLY02 → AIXACK02) run from the control plane to measure reachability, RTT latency, and active load.",
            ),
        },
        "relay-deploy": {
            title: t("部署与接入", "Deployment"),
            subtitle: t(
                "生成独立中继节点（aixnn-opaque-relay）的密钥、Docker Compose、Nginx WSS 反代与控制平面接入配置。",
                "Generate keys, Docker Compose, Nginx WSS reverse-proxy config, and control-plane onboarding commands for standalone relay nodes.",
            ),
        },
        users: {
            title: t("用户管理", "Users"),
            subtitle: t(
                "查找平台账号，查看验证状态与注册时间。",
                "Find platform accounts and review verification and registration dates.",
            ),
        },
    };

    const deploySnippets = buildRelayDeploySnippets(deployDraft);

    return (
        <div className="admin-shell">
            <aside className="admin-sidebar">
                <span className="admin-brand">
                    {/* 刷新缓存版本号 v=5，确保管理端侧边栏同步展示新版 3D 黑洞品牌 Logo */}
                    <img src="/assets/aixnn.svg?v=6" className="admin-brand-logo" alt="" />
                    AIxNN <span>aixadmin</span>
                </span>
                <p className="admin-caption admin-nav-group">{t("中继管理", "Relay management")}</p>
                <nav aria-label={t("管理导航", "Administration navigation")}>
                    <button
                        aria-current={section === "relays" ? "page" : undefined}
                        onClick={() => {
                            setSection("relays");
                            setNotice("");
                        }}
                    >
                        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                            <path d="M4 7h15m-4-4 4 4-4 4M20 17H5m4-4-4 4 4 4" />
                        </svg>
                        {t("中继服务器", "Relay servers")}
                    </button>
                    <button
                        aria-current={section === "relay-status" ? "page" : undefined}
                        onClick={() => {
                            setSection("relay-status");
                            setNotice("");
                        }}
                    >
                        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                            <path d="M3 12h4l3-7 4 14 3-7h4" />
                        </svg>
                        {t("状态与延迟", "Status & latency")}
                    </button>
                    <button
                        aria-current={section === "relay-deploy" ? "page" : undefined}
                        onClick={() => {
                            setSection("relay-deploy");
                            setNotice("");
                        }}
                    >
                        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                            <rect x="3" y="4" width="18" height="6" rx="1.5" />
                            <rect x="3" y="14" width="18" height="6" rx="1.5" />
                            <path d="M7 7h.01M7 17h.01" />
                        </svg>
                        {t("部署与接入", "Deployment")}
                    </button>
                    <p className="admin-caption admin-nav-group">{t("平台", "Platform")}</p>
                    <button
                        aria-current={section === "users" ? "page" : undefined}
                        onClick={() => {
                            setSection("users");
                            setNotice("");
                        }}
                    >
                        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                            <circle cx="12" cy="8" r="3" />
                            <path d="M5 21v-3a7 7 0 0 1 14 0v3" />
                        </svg>
                        {t("用户管理", "Users")}
                    </button>
                </nav>
                <div className="admin-sidebar-bottom">
                    <span className="admin-caption">{email}</span>
                    <button onClick={logout}>{t("退出登录", "Sign out")}</button>
                </div>
            </aside>
            <div className="admin-workspace">
                <header className="admin-topbar">
                    <span>{t("平台管理", "Platform administration")}</span>
                    {controls}
                </header>
                <main className="admin-main">
                    <div className="admin-heading">
                        <div>
                            <p className="admin-caption">{t("AIxNN 控制平面", "AIxNN control plane")}</p>
                            <h1>{headingBySection[section].title}</h1>
                            <p>{headingBySection[section].subtitle}</p>
                        </div>
                        <div className="admin-actions">
                            {section === "relays" &&
                                servers.some(s => s.runtime?.connected && s.runtime?.self_update_supported) && (
                                    <button
                                        disabled={loading || updatingAll || Boolean(updatingId)}
                                        onClick={triggerUpdateAllRelays}
                                    >
                                        {updatingAll ? t("下发更新中…", "Updating…") : t("更新在线节点", "Update relays")}
                                    </button>
                                )}
                            {(section === "relays" || section === "relay-status") && (
                                <button
                                    disabled={loading || probingAll || servers.length === 0}
                                    onClick={probeAll}
                                >
                                    {probingAll
                                        ? t("探测中…", "Probing…")
                                        : section === "relay-status"
                                          ? t("立即探测全部", "Probe all now")
                                          : t("探测全部", "Probe all")}
                                </button>
                            )}
                            <button disabled={loading} onClick={() => setRevision(value => value + 1)}>
                                {t("刷新", "Refresh")}
                            </button>
                            {section === "relays" && (
                                <button className="admin-primary" onClick={() => edit("new")}>
                                    {t("添加中继", "Add relay")}
                                </button>
                            )}
                        </div>
                    </div>

                    {error && (
                        <p role="alert" className="admin-error">
                            {error}
                        </p>
                    )}
                    {notice && (
                        <p role="status" className="admin-success">
                            {notice}
                        </p>
                    )}
                    {probeNotice && (
                        <p role="status" className="admin-error">
                            {probeNotice}
                        </p>
                    )}

                    {section === "relays" && (
                        <>
                            <div className="admin-summary admin-summary-4">
                                <div>
                                    <span>{t("已配置节点", "Configured nodes")}</span>
                                    <strong>{loading || error ? "—" : servers.length}</strong>
                                </div>
                                <div>
                                    <span>{t("已启用配置", "Enabled configurations")}</span>
                                    <strong>{loading || error ? "—" : servers.filter(server => server.enabled).length}</strong>
                                </div>
                                <div>
                                    <span>{t("可达节点 / 平均延迟", "Reachable / Avg latency")}</span>
                                    <strong>
                                        {loading || error
                                            ? "—"
                                            : probeList.length === 0
                                              ? t("未探测", "Unprobed")
                                              : `${healthyCount + probeList.filter(p => p.overall === "degraded").length}/${servers.length} · ${avgLatency !== null ? `${avgLatency} ms` : "—"}`}
                                    </strong>
                                </div>
                                <div>
                                    <span>{t("分配模式 / 活跃端点", "Mode / Active endpoints")}</span>
                                    <strong>
                                        {loading || error || !mode
                                            ? "—"
                                            : `${mode === "managed" ? t("托管", "Managed") : t("兼容", "Legacy")} · ${totalActiveEndpoints}`}
                                    </strong>
                                </div>
                            </div>

                            <section className="admin-panel">
                                <div className="admin-panel-heading">
                                    <h2>{t("节点配置", "Relay configuration")}</h2>
                                    <span>
                                        {latestRelayVersion
                                            ? t(
                                                  `线上最新中继版本：v${latestRelayVersion}`,
                                                  `Latest relay release: v${latestRelayVersion}`,
                                              )
                                            : probeCheckedAt
                                              ? t(`最近探测：${date(probeCheckedAt)}`, `Last probed: ${date(probeCheckedAt)}`)
                                              : t("点击“探测全部”测量实时 UDP/WSS 连通性与延迟", "Click Probe all to measure live UDP/WSS reachability and latency")}
                                    </span>
                                </div>
                                <div className="admin-table-scroll" tabIndex={0} aria-label={t("中继节点列表", "Relay server list")}>
                                    <table aria-busy={loading}>
                                        <thead>
                                            <tr>
                                                {[
                                                    t("名称 / 区域", "Name / region"),
                                                    t("传输地址", "Transport addresses"),
                                                    t("配置状态", "Configuration"),
                                                    t("运行状态 / 延迟", "Health / latency"),
                                                    t("活跃负载", "Active load"),
                                                    t("密钥引用", "Key reference"),
                                                    t("优先级", "Priority"),
                                                    t("操作", "Actions"),
                                                ].map(label => (
                                                    <th key={label} scope="col">
                                                        {label}
                                                    </th>
                                                ))}
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {servers.map(server => {
                                                const probe = probes[server.id];
                                                const endpoints = server.active_endpoints ?? 0;
                                                const assignments = server.active_assignments ?? 0;
                                                const rt = server.runtime;
                                                const canSelfUpdate = Boolean(rt?.connected && rt?.self_update_supported);
                                                const hasNewVersion = Boolean(
                                                    latestRelayVersion &&
                                                        rt?.running_version &&
                                                        rt.running_version !== latestRelayVersion,
                                                );
                                                const updateBusy = ["queued", "downloading", "verifying", "restarting"].includes(
                                                    rt?.update_state ?? "",
                                                );
                                                const updateNote = updateStateText(rt?.update_state);
                                                return (
                                                    <tr key={server.id}>
                                                        <td>
                                                            <strong>{server.name}</strong>
                                                            <small>{server.region}</small>
                                                            {rt?.running_version && (
                                                                <small>
                                                                    v{rt.running_version}
                                                                    {rt.platform ? ` (${rt.platform})` : ""} ·{" "}
                                                                    {rt.connected ? t("控制通道在线", "Control online") : t("离线", "Offline")}
                                                                    {hasNewVersion && latestRelayVersion
                                                                        ? ` → v${latestRelayVersion}`
                                                                        : ""}
                                                                </small>
                                                            )}
                                                            {updateNote && (
                                                                <small>
                                                                    {updateNote}
                                                                    {rt?.update_message ? `：${rt.update_message}` : ""}
                                                                </small>
                                                            )}
                                                        </td>
                                                        <td>
                                                            <code>{server.udp_address}</code>
                                                            <small>{server.wss_url ?? t("未配置 WSS", "WSS not configured")}</small>
                                                            {server.ssh_gateway_host && (
                                                                <small>
                                                                    SSH: {server.ssh_gateway_host}:{server.ssh_gateway_port ?? 2222}
                                                                </small>
                                                            )}
                                                        </td>
                                                        <td>
                                                            <span className={`admin-badge ${server.enabled ? "enabled" : ""}`}>
                                                                {server.enabled ? t("已启用", "Enabled") : t("已停用", "Disabled")}
                                                            </span>
                                                        </td>
                                                        <td>
                                                            {overallBadge(probe)}
                                                            <small>
                                                                {probe
                                                                    ? `UDP: ${transportLabel(probe.udp)} · WSS: ${transportLabel(probe.wss)}${probe.ssh_gateway && probe.ssh_gateway.status !== "not_configured" ? ` · SSH: ${transportLabel(probe.ssh_gateway)}` : ""}`
                                                                    : t("点击探测检查链路", "Probe to check paths")}
                                                            </small>
                                                        </td>
                                                        <td>
                                                            <strong>{t(`${endpoints} 端点`, `${endpoints} endpoints`)}</strong>
                                                            <small>{t(`${assignments} 有效租约`, `${assignments} assignments`)}</small>
                                                        </td>
                                                        <td>
                                                            <code>{server.key_ref}</code>
                                                            <small>
                                                                {server.key_configured
                                                                    ? t("服务端已配置", "Configured on server")
                                                                    : t("服务端未配置", "Not configured on server")}
                                                            </small>
                                                        </td>
                                                        <td>{server.priority}</td>
                                                        <td>
                                                            <div className="admin-row-actions">
                                                                <button
                                                                    disabled={
                                                                        !canSelfUpdate ||
                                                                        updateBusy ||
                                                                        updatingAll ||
                                                                        updatingId === server.id
                                                                    }
                                                                    title={
                                                                        canSelfUpdate
                                                                            ? t(
                                                                                  hasNewVersion && latestRelayVersion
                                                                                      ? `升级到 v${latestRelayVersion}`
                                                                                      : "检查或重装签名版本",
                                                                                  hasNewVersion && latestRelayVersion
                                                                                      ? `Upgrade to v${latestRelayVersion}`
                                                                                      : "Trigger signed relay update check",
                                                                              )
                                                                            : t(
                                                                                  "需要 v0.2.87+ 且配置了控制通道与可写状态目录",
                                                                                  "Requires connected v0.2.87+ relay with writable state dir",
                                                                              )
                                                                    }
                                                                    onClick={() => triggerRelayUpdate(server)}
                                                                    aria-label={t(`更新 ${server.name}`, `Update ${server.name}`)}
                                                                >
                                                                    {updatingId === server.id || updateBusy
                                                                        ? t("更新中…", "Updating…")
                                                                        : hasNewVersion
                                                                          ? t("升级", "Upgrade")
                                                                          : t("更新", "Update")}
                                                                </button>
                                                                <button
                                                                    disabled={probingAll || probingId === server.id}
                                                                    onClick={() => probeOne(server.id)}
                                                                    aria-label={t(`探测 ${server.name}`, `Probe ${server.name}`)}
                                                                >
                                                                    {probingId === server.id ? t("探测中…", "Probing…") : t("探测", "Probe")}
                                                                </button>
                                                                <button onClick={() => openDeployFor(server)}>
                                                                    {t("部署", "Deploy")}
                                                                </button>
                                                                <button
                                                                    onClick={() => edit(server)}
                                                                    aria-label={t(`编辑 ${server.name}`, `Edit ${server.name}`)}
                                                                >
                                                                    {t("编辑", "Edit")}
                                                                </button>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                                {!servers.length && (
                                    <div className="admin-empty">
                                        {loading
                                            ? t("正在加载中继配置…", "Loading relay configuration…")
                                            : error
                                              ? t("无法加载配置，请重试。", "Unable to load configuration. Try again.")
                                              : t("尚未添加中继服务器。添加节点后可启用托管分配。", "No relay servers yet. Add a node to configure managed assignment.")}
                                    </div>
                                )}
                            </section>
                        </>
                    )}

                    {section === "relay-status" && (
                        <>
                            <div className="admin-summary admin-summary-4">
                                <div>
                                    <span>{t("健康节点", "Healthy nodes")}</span>
                                    <strong>{loading || error ? "—" : probeList.length ? `${healthyCount} / ${servers.length}` : "—"}</strong>
                                </div>
                                <div>
                                    <span>{t("降级 / 离线", "Degraded / offline")}</span>
                                    <strong>{loading || error ? "—" : probeList.length ? degradedOrOfflineCount : "—"}</strong>
                                </div>
                                <div>
                                    <span>{t("最佳延迟", "Best latency")}</span>
                                    <strong>{bestLatency !== null ? `${bestLatency} ms` : "—"}</strong>
                                </div>
                                <div>
                                    <span>{t("全网活跃负载", "Total active load")}</span>
                                    <strong>
                                        {loading || error
                                            ? "—"
                                            : t(`${totalActiveEndpoints} 端点 / ${totalActiveAssignments} 租约`, `${totalActiveEndpoints} ep / ${totalActiveAssignments} leases`)}
                                    </strong>
                                </div>
                            </div>

                            <section className="admin-panel">
                                <div className="admin-panel-heading">
                                    <h2>{t("链路连通性与 RTT 延迟监控", "Path reachability & RTT latency")}</h2>
                                    <span>
                                        {probeCheckedAt
                                            ? t(`最近检查：${date(probeCheckedAt)}`, `Last checked: ${date(probeCheckedAt)}`)
                                            : t("探测包直接由控制平面发送至目标中继端口", "Probes are sent from control plane to each relay")}
                                    </span>
                                </div>
                                <div className="admin-table-scroll" tabIndex={0} aria-label={t("中继状态监控列表", "Relay status monitor")}>
                                    <table aria-busy={loading || probingAll}>
                                        <thead>
                                            <tr>
                                                {[
                                                    t("节点", "Node"),
                                                    t("总状态", "Overall"),
                                                    t("UDP 通道延迟", "UDP path"),
                                                    t("WSS 通道延迟", "WSS path"),
                                                    t("活跃端点 / 租约", "Active load"),
                                                    t("最后探测时间", "Checked at"),
                                                    t("操作", "Actions"),
                                                ].map(label => (
                                                    <th key={label} scope="col">
                                                        {label}
                                                    </th>
                                                ))}
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {servers.map(server => {
                                                const probe = probes[server.id];
                                                const udpTier = latencyTier(probe?.udp.latency_ms ?? null);
                                                const wssTier = latencyTier(probe?.wss.latency_ms ?? null);
                                                return (
                                                    <tr key={server.id}>
                                                        <td>
                                                            <strong>{server.name}</strong>
                                                            <small>
                                                                {server.region} · {t("优先级", "Priority")} {server.priority} ·{" "}
                                                                {server.enabled ? t("已启用", "Enabled") : t("已停用", "Disabled")}
                                                            </small>
                                                        </td>
                                                        <td>{overallBadge(probe)}</td>
                                                        <td>
                                                            <div className="admin-latency-cell">
                                                                <div className="admin-latency-row">
                                                                    <code>{server.udp_address}</code>
                                                                    <strong>{probe ? transportLabel(probe.udp) : "—"}</strong>
                                                                </div>
                                                                <div className="admin-latency-bar">
                                                                    <span
                                                                        className={`admin-latency-fill ${udpTier}`}
                                                                        style={{ width: `${latencyBarPercent(probe?.udp.latency_ms ?? null)}%` }}
                                                                    />
                                                                </div>
                                                            </div>
                                                        </td>
                                                        <td>
                                                            <div className="admin-latency-cell">
                                                                <div className="admin-latency-row">
                                                                    <code>{server.wss_url ?? t("未配置", "Not configured")}</code>
                                                                    <strong>{probe ? transportLabel(probe.wss) : "—"}</strong>
                                                                </div>
                                                                <div className="admin-latency-bar">
                                                                    <span
                                                                        className={`admin-latency-fill ${wssTier}`}
                                                                        style={{ width: `${latencyBarPercent(probe?.wss.latency_ms ?? null)}%` }}
                                                                    />
                                                                </div>
                                                            </div>
                                                        </td>
                                                        <td>
                                                            <strong>{t(`${server.active_endpoints ?? 0} 端点`, `${server.active_endpoints ?? 0} endpoints`)}</strong>
                                                            <small>{t(`${server.active_assignments ?? 0} 活跃分配`, `${server.active_assignments ?? 0} assignments`)}</small>
                                                        </td>
                                                        <td>{probe ? date(probe.checked_at) : "—"}</td>
                                                        <td>
                                                            <div className="admin-row-actions">
                                                                <button
                                                                    disabled={probingAll || probingId === server.id}
                                                                    onClick={() => probeOne(server.id)}
                                                                >
                                                                    {probingId === server.id ? t("探测中…", "Probing…") : t("探测", "Probe")}
                                                                </button>
                                                                <button onClick={() => openDeployFor(server)}>
                                                                    {t("部署配置", "Deploy")}
                                                                </button>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                                {!servers.length && (
                                    <div className="admin-empty">
                                        {loading
                                            ? t("正在加载中继列表…", "Loading relay servers…")
                                            : t("暂无可探测的中继节点。", "No relay servers configured to probe.")}
                                    </div>
                                )}
                            </section>
                        </>
                    )}

                    {section === "relay-deploy" && (
                        <>
                            <section className="admin-panel admin-deploy-panel">
                                <div className="admin-panel-heading">
                                    <h2>{t("新节点部署参数生成器", "Node deployment manifest generator")}</h2>
                                    <div className="admin-deploy-source">
                                        <label>
                                            <span>{t("预设模板", "Template")}</span>
                                            <select
                                                value={deploySourceId}
                                                onChange={event => {
                                                    const id = event.target.value;
                                                    setDeploySourceId(id);
                                                    if (id === "new") {
                                                        setDeployDraft(defaultDeployDraft);
                                                    } else {
                                                        const match = servers.find(s => s.id === id);
                                                        if (match) setDeployDraft(deployDraftFromServer(match));
                                                    }
                                                }}
                                            >
                                                <option value="new">{t("新建独立中继节点", "New standalone relay node")}</option>
                                                {servers.map(server => (
                                                    <option key={server.id} value={server.id}>
                                                        {server.name} ({server.region})
                                                    </option>
                                                ))}
                                            </select>
                                        </label>
                                        <button
                                            className="admin-primary"
                                            type="button"
                                            onClick={() => edit("new", toRelayInput(deployDraft))}
                                        >
                                            {t("使用当前参数添加节点", "Open Add Relay with these parameters")}
                                        </button>
                                    </div>
                                </div>
                                <div className="admin-deploy-form">
                                    <label>
                                        {t("节点名称", "Node name")}
                                        <input
                                            value={deployDraft.name}
                                            onChange={event => setDeployDraft({ ...deployDraft, name: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("区域标识", "Region")}
                                        <input
                                            value={deployDraft.region}
                                            onChange={event => setDeployDraft({ ...deployDraft, region: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("节点公网 IP", "Public IP")}
                                        <input
                                            value={deployDraft.public_ip}
                                            onChange={event => setDeployDraft({ ...deployDraft, public_ip: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("UDP 端口", "UDP port")}
                                        <input
                                            type="number"
                                            min={1}
                                            max={65535}
                                            value={deployDraft.udp_port}
                                            onChange={event => setDeployDraft({ ...deployDraft, udp_port: Number(event.target.value) })}
                                        />
                                    </label>
                                    <label>
                                        {t("WSS 域名", "WSS domain")}
                                        <input
                                            value={deployDraft.domain}
                                            placeholder="relay.example.com"
                                            onChange={event => setDeployDraft({ ...deployDraft, domain: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("SSH 网关域名（可选）", "SSH gateway host (optional)")}
                                        <input
                                            value={deployDraft.ssh_gateway_host}
                                            placeholder="ssh-edge.example.com"
                                            onChange={event => setDeployDraft({ ...deployDraft, ssh_gateway_host: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("SSH 网关端口", "SSH gateway port")}
                                        <input
                                            type="number"
                                            min={1}
                                            max={65535}
                                            placeholder="2222"
                                            value={deployDraft.ssh_gateway_port}
                                            onChange={event => setDeployDraft({ ...deployDraft, ssh_gateway_port: Number(event.target.value) })}
                                        />
                                    </label>
                                    <label>
                                        {t("密钥引用（key_ref）", "Key reference")}
                                        <input
                                            value={deployDraft.key_ref}
                                            onChange={event => setDeployDraft({ ...deployDraft, key_ref: event.target.value })}
                                        />
                                    </label>
                                    <label>
                                        {t("优先级", "Priority")}
                                        <input
                                            type="number"
                                            min={0}
                                            max={1000000}
                                            value={deployDraft.priority}
                                            onChange={event => setDeployDraft({ ...deployDraft, priority: Number(event.target.value) })}
                                        />
                                    </label>
                                </div>

                                <div className="admin-deploy-grid">
                                    {(
                                        [
                                            {
                                                id: "env",
                                                title: t("1. 在中继节点生成 32 字节密钥与 .env", "1. Generate key & .env on relay host"),
                                                code: deploySnippets.keyAndEnvCommand,
                                            },
                                            {
                                                id: "compose",
                                                title: t("2. 启动独立中继容器 (relay/docker-compose.yml)", "2. Start standalone relay container"),
                                                code: deploySnippets.composeCommand,
                                            },
                                            {
                                                id: "nginx",
                                                title: t("3. 配置 Nginx TLS WebSocket 反代", "3. Configure Nginx TLS /v1/relay/ws"),
                                                code: deploySnippets.nginxVhost,
                                            },
                                            {
                                                id: "control-plane",
                                                title: t("4. 将 key_ref 接入控制平面", "4. Register key_ref on control plane"),
                                                code: deploySnippets.controlPlaneKeyCommand,
                                            },
                                        ] as const
                                    ).map(card => (
                                        <article key={card.id} className="admin-code-card">
                                            <div className="admin-code-head">
                                                <h3>{card.title}</h3>
                                                <button type="button" onClick={() => copySnippet(card.id, card.code)}>
                                                    {copiedCard === card.id ? t("已复制", "Copied") : t("复制", "Copy")}
                                                </button>
                                            </div>
                                            <pre className="admin-pre">
                                                <code>{card.code}</code>
                                            </pre>
                                        </article>
                                    ))}
                                </div>
                            </section>

                            <section className="admin-panel admin-deploy-checklist">
                                <div className="admin-panel-heading">
                                    <h2>{t("已注册节点部署就绪清单", "Registered node readiness checklist")}</h2>
                                    <span>{t("核对密钥、WSS 与实时探测状态", "Verify key reference, WSS URL, and probe health")}</span>
                                </div>
                                <div className="admin-table-scroll" tabIndex={0}>
                                    <table>
                                        <thead>
                                            <tr>
                                                {[
                                                    t("节点", "Node"),
                                                    t("密钥引用", "Key ref"),
                                                    t("WSS 通道", "WSS URL"),
                                                    t("启用状态", "Enabled"),
                                                    t("最近探测", "Probe status"),
                                                ].map(label => (
                                                    <th key={label} scope="col">
                                                        {label}
                                                    </th>
                                                ))}
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {servers.map(server => {
                                                const probe = probes[server.id];
                                                return (
                                                    <tr key={server.id}>
                                                        <td>
                                                            <strong>{server.name}</strong>
                                                            <small>{server.udp_address}</small>
                                                        </td>
                                                        <td>
                                                            <span className={`admin-badge ${server.key_configured ? "healthy" : "offline"}`}>
                                                                {server.key_ref} · {server.key_configured ? t("已就绪", "Ready") : t("缺失", "Missing")}
                                                            </span>
                                                        </td>
                                                        <td>
                                                            <code>{server.wss_url ?? t("未配置", "Not configured")}</code>
                                                        </td>
                                                        <td>
                                                            <span className={`admin-badge ${server.enabled ? "enabled" : ""}`}>
                                                                {server.enabled ? t("已启用", "Enabled") : t("已停用", "Disabled")}
                                                            </span>
                                                        </td>
                                                        <td>
                                                            {overallBadge(probe)}
                                                            {probe?.best_latency_ms !== null && probe?.best_latency_ms !== undefined && (
                                                                <small>{probe.best_latency_ms} ms</small>
                                                            )}
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                            </section>
                        </>
                    )}

                    {section === "users" && (
                        <section className="admin-panel">
                            <div className="admin-panel-heading">
                                <label className="admin-search">
                                    {t("搜索用户", "Search users")}
                                    <input
                                        type="search"
                                        value={search}
                                        maxLength={200}
                                        placeholder={t("邮箱关键词", "Email keyword")}
                                        onChange={event => setSearch(event.target.value)}
                                    />
                                </label>
                                <label>
                                    {t("每页", "Per page")}
                                    <select
                                        value={pageSize}
                                        onChange={event => {
                                            setPageSize(Number(event.target.value));
                                            setPage(1);
                                        }}
                                    >
                                        {[10, 25, 50, 100].map(value => (
                                            <option key={value}>{value}</option>
                                        ))}
                                    </select>
                                </label>
                            </div>
                            <div className="admin-table-scroll" tabIndex={0} aria-label={t("用户列表", "User list")}>
                                <table aria-busy={loading}>
                                    <thead>
                                        <tr>
                                            {[
                                                t("邮箱", "Email"),
                                                t("账号 ID", "Account ID"),
                                                t("邮箱验证", "Email verification"),
                                                t("注册时间", "Registered"),
                                            ].map(label => (
                                                <th key={label} scope="col">
                                                    {label}
                                                </th>
                                            ))}
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {!loading &&
                                            users?.items.map(user => (
                                                <tr key={user.id}>
                                                    <td>{user.email}</td>
                                                    <td>
                                                        <code>{user.id}</code>
                                                    </td>
                                                    <td>
                                                        <span className={`admin-badge ${user.verified ? "enabled" : ""}`}>
                                                            {user.verified ? t("已验证", "Verified") : t("未验证", "Unverified")}
                                                        </span>
                                                    </td>
                                                    <td>{date(user.created_at)}</td>
                                                </tr>
                                            ))}
                                    </tbody>
                                </table>
                            </div>
                            {(loading || !users?.items.length) && (
                                <div className="admin-empty" role="status">
                                    {loading
                                        ? t("正在加载用户…", "Loading users…")
                                        : error
                                          ? t("无法加载用户，请重试。", "Unable to load users. Try again.")
                                          : t("没有符合条件的用户。", "No matching users.")}
                                </div>
                            )}
                            <div className="admin-pagination">
                                <span aria-live="polite">
                                    {users && !loading
                                        ? t(
                                              `共 ${users.total} 位用户，第 ${users.page} / ${Math.max(1, Math.ceil(users.total / users.page_size))} 页`,
                                              `${users.total} users · Page ${users.page} of ${Math.max(1, Math.ceil(users.total / users.page_size))}`,
                                          )
                                        : "—"}
                                </span>
                                <div>
                                    <button disabled={loading || page <= 1} onClick={() => setPage(value => value - 1)}>
                                        {t("上一页", "Previous")}
                                    </button>
                                    <button
                                        disabled={loading || !users || page * pageSize >= users.total}
                                        onClick={() => setPage(value => value + 1)}
                                    >
                                        {t("下一页", "Next")}
                                    </button>
                                </div>
                            </div>
                        </section>
                    )}
                </main>
            </div>

            <dialog
                aria-labelledby="relay-editor-title"
                ref={editorRef}
                onCancel={event => {
                    if (busy) event.preventDefault();
                    else setEditor(null);
                }}
                className="admin-dialog"
            >
                <form onSubmit={save}>
                    <div className="admin-heading">
                        <h2 id="relay-editor-title">
                            {editor === "new"
                                ? t("添加中继服务器", "Add relay server")
                                : t("编辑中继服务器", "Edit relay server")}
                        </h2>
                        <button
                            type="button"
                            disabled={busy}
                            onClick={() => setEditor(null)}
                            aria-label={t("关闭", "Close")}
                        >
                            ×
                        </button>
                    </div>
                    <p className="admin-hint">
                        {t(
                            "首次添加节点后，新连接使用托管分配；仅保存配置与密钥引用，密钥留在服务器。",
                            "Adding the first node enables managed assignment for new connections. Secret keys remain on the server.",
                        )}
                    </p>
                    {error && (
                        <p role="alert" className="admin-error">
                            {error}
                        </p>
                    )}
                    <div className="admin-form-grid">
                        {(
                            [
                                ["name", t("名称", "Name")],
                                ["region", t("区域", "Region")],
                                ["udp_address", t("UDP 地址（IP:端口）", "UDP address (IP:port)")],
                                ["wss_url", t("WSS 地址（可选）", "WSS URL (optional)")],
                                ["key_ref", t("服务端密钥引用", "Server-side key reference")],
                            ] as const
                        ).map(([key, label]) => (
                            <label key={key}>
                                {label}
                                <input
                                    value={draft[key] ?? ""}
                                    required={key !== "wss_url"}
                                    maxLength={
                                        key === "wss_url"
                                            ? 2048
                                            : key === "name"
                                              ? 120
                                              : key === "region" || key === "key_ref"
                                                ? 80
                                                : 256
                                    }
                                    onChange={event => setDraft({ ...draft, [key]: event.target.value })}
                                />
                            </label>
                        ))}
                        <label>
                            {t("SSH 网关域名（可选）", "SSH gateway host (optional)")}
                            <input
                                value={draft.ssh_gateway_host ?? ""}
                                maxLength={253}
                                placeholder={t("例如 ssh-hk.aixnn.com（留空不开启）", "e.g. ssh-hk.aixnn.com (leave empty to disable)")}
                                onChange={event => setDraft({ ...draft, ssh_gateway_host: event.target.value })}
                            />
                        </label>
                        <label>
                            {t("SSH 网关端口（可选）", "SSH gateway port (optional)")}
                            <input
                                type="number"
                                min={1}
                                max={65535}
                                placeholder="2222"
                                value={draft.ssh_gateway_port ?? ""}
                                onChange={event =>
                                    setDraft({
                                        ...draft,
                                        ssh_gateway_port: event.target.value ? Number(event.target.value) : null,
                                    })
                                }
                            />
                        </label>
                        <label>
                            {t("优先级（数值越小越优先）", "Priority (lower first)")}
                            <input
                                type="number"
                                min={0}
                                max={1000000}
                                required
                                value={draft.priority}
                                onChange={event => setDraft({ ...draft, priority: Number(event.target.value) })}
                            />
                        </label>
                    </div>
                    <label className="admin-checkbox">
                        <input
                            type="checkbox"
                            checked={draft.enabled}
                            onChange={event => setDraft({ ...draft, enabled: event.target.checked })}
                        />
                        {t("启用此节点进行新连接分配", "Enable this node for new assignments")}
                    </label>
                    <footer className="admin-dialog-actions">
                        {editor && editor !== "new" && (
                            <button className="admin-delete" type="button" disabled={busy} onClick={remove}>
                                {t("删除配置", "Delete configuration")}
                            </button>
                        )}
                        <button type="button" disabled={busy} onClick={() => setEditor(null)}>
                            {t("取消", "Cancel")}
                        </button>
                        <button className="admin-primary" disabled={busy}>
                            {busy ? t("正在保存…", "Saving…") : t("保存配置", "Save configuration")}
                        </button>
                    </footer>
                </form>
            </dialog>
        </div>
    );
}

createRoot(document.getElementById("root")!).render(<AdminApp />);
