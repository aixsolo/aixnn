export type RelayRuntimeStatus = {
    connected: boolean;
    running_version: string | null;
    platform: string | null;
    ssh_gateway_enabled: boolean;
    self_update_supported: boolean;
    started_at: string | null;
    last_seen_at: string | null;
    update_state: string | null;
    update_target_version: string | null;
    update_message: string | null;
    update_updated_at: string | null;
};
export type RelayServer = {
    id: string;
    name: string;
    region: string;
    udp_address: string;
    wss_url: string | null;
    ssh_gateway_host?: string | null;
    ssh_gateway_port?: number | null;
    priority: number;
    enabled: boolean;
    key_ref: string;
    key_configured: boolean;
    active_assignments?: number;
    active_endpoints?: number;
    runtime?: RelayRuntimeStatus | null;
    version: number;
    created_at: string;
    updated_at: string;
};
export type RelayInput = Pick<RelayServer, "name" | "region" | "udp_address" | "wss_url" | "ssh_gateway_host" | "ssh_gateway_port" | "priority" | "enabled" | "key_ref">;
export type TransportProbeStatus =
    | "ok"
    | "timeout"
    | "unreachable"
    | "auth_rejected"
    | "key_unconfigured"
    | "not_configured";
export type TransportProbe = {
    status: TransportProbeStatus;
    latency_ms: number | null;
};
export type RelayServerProbeResult = {
    id: string;
    overall: "healthy" | "degraded" | "offline" | "key_unconfigured";
    udp: TransportProbe;
    wss: TransportProbe;
    ssh_gateway?: TransportProbe;
    best_latency_ms: number | null;
    checked_at: string;
};
export type RelayServerProbeList = {
    checked_at: string;
    results: RelayServerProbeResult[];
};
export type AdminUser = {
    id: string;
    email: string;
    verified: boolean;
    created_at: string;
};
export type UsersPage = {
    items: AdminUser[];
    total: number;
    page: number;
    page_size: number;
};
export class AdminError extends Error {
    constructor(public status: number) { super(`Request failed (${status})`); }
}
export async function adminRequest<T>(path: string, token: string, options: {
    method?: string;
    body?: unknown;
    signal?: AbortSignal;
} = {}): Promise<T> {
    const response = await fetch(path, { method: options.method ?? "GET", credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", signal: options.signal, headers: { Accept: "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}) }, ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}) });
    if (!response.ok)
        throw new AdminError(response.status);
    return response.status === 204 ? undefined as T : response.json();
}
export function userListPath(page: number, pageSize: number, search: string) {
    const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (search.trim())
        params.set("search", search.trim());
    return `/v1/admin/users?${params}`;
}
