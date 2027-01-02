/**
 * Typed control-plane API client and pure view helpers for the AIXNN Device Dashboard.
 * The caller supplies the shared web session via Authorization headers
 * (`credentials: "omit"`), avoiding ambient cookie/CSRF exposure.
 */

export type DashboardLocale = "zh-CN" | "en";

export type AccountProfile = {
  account_id: string;
  email: string;
  password_configured: boolean;
  has_primary_device?: boolean;
  expires_at: string;
};

// Matches backend/src/main.rs::LoginResponse (`status: "authenticated" | "mfa_required"`).
export type LoginOutcome =
  | {
      status?: "authenticated";
      access_token: string;
      account_id: string;
      expires_at: string;
    }
  | {
      status?: "mfa_required";
      mfa_required?: true;
      challenge_token: string;
      expires_at: string;
    };

export type OAuthDeviceInfo = {
  user_code: string;
  client_id: string;
  client_name: string | null;
  scope: string;
  status: "pending" | "approved" | "denied" | "consumed";
  expires_at: string;
};

export type OwnedDevice = {
  id: string;
  form_factor: string;
  receiver_policy_version: number | null;
  allowed_owner_scopes: string[];
  receiver_readiness: string;
  online: boolean;
  display_name: string;
  status: string;
  last_seen_at: string | null;
  claimed_at: string | null;
};

export type SshTokenSummary = {
  id: string;
  device_id: string;
  token_prefix: string;
  label: string;
  allowed_username: string | null;
  allow_native_ssh: boolean;
  allow_web_ssh: boolean;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
};

export type CreateSshTokenRequest = {
  label?: string;
  never_expires?: boolean;
  allowed_username?: string;
  expires_in_seconds: number;
  allow_native_ssh: boolean;
  allow_web_ssh: boolean;
};

export type CreateSshTokenResponse = {
  token_info: SshTokenSummary;
  token: string;
  magic_dns_host: string;
  ssh_command: string;
  direct_ssh_command?: string;
  direct_ssh_host?: string;
  direct_ssh_port?: number;
  client_ssh_command?: string;
  web_url: string;
};

export type TemporaryAccess = {
  id: string;
  device_id: string;
  kind: string;
  purpose: string;
  capabilities: string[];
  expires_at: string;
  max_uses: number;
  until_revoked: boolean;
  uses: number;
  revoked_at: string | null;
  created_at: string;
};

export type TemporaryAccessCreated = {
  access: TemporaryAccess;
  credential: string;
};

export type CreateTemporaryAccessRequest = {
  kind: "password" | "one_time_code" | "security_code";
  purpose: string;
  capabilities: string[];
  until_revoked?: boolean;
  expires_at?: string;
  max_uses?: number;
};

export type Grant = {
  id: string;
  issuer_account_id: string;
  subject_account_id: string;
  device_id: string;
  capabilities: string[];
  requires_local_confirmation: boolean;
  starts_at: string;
  expires_at: string;
  max_uses: number | null;
  uses: number;
  revoked_at: string | null;
  created_at: string;
};

export type CreateGrantRequest = {
  subject_account_id: string;
  capabilities: string[];
  expires_at: string;
  max_uses?: number;
  requires_local_confirmation: boolean;
};

export type VirtualLan = {
  permanent?: boolean;
  id: string;
  name: string;
  cidr: string;
  owner_account_id: string;
  expires_at: string;
  created_at: string;
  membership_status: string;
};

export type VirtualLanPeer = {
  tunnel_connected?: boolean | null;
  device_id: string;
  virtual_ip: string;
  account_id: string;
  display_name: string;
};

export type AuditEvent = {
  id: string;
  actor_account_id: string | null;
  device_id: string | null;
  kind: string;
  detail: unknown;
  occurred_at: string;
};

export type MfaStatus = {
  enabled: boolean;
};

export type TotpEnrollmentStart = {
  enrollment_id: string;
  secret: string;
  otpauth_uri: string;
  expires_at: string;
};

export type RecoveryCodesResponse = {
  recovery_codes: string[];
};

export type TrustedSigninClient = {
  id: string;
  label: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
};

export type DeviceStatusFilter = "all" | "online" | "offline" | "isolated" | "retired";

// Authoritative capability subset aligned with backend/src/main.rs::CAPABILITIES.
export const CAPABILITY_OPTIONS = [
  "ssh.terminal",
  "sftp.read",
  "sftp.write",
  "device.connect",
  "port.forward",
  "network.proxy",
  "screen.share",
  "desktop.control",
  "clipboard.read",
  "clipboard.write",
  "usb.view",
  "usb.control",
] as const;

export class DashboardApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: string;
    token?: string;
    body?: unknown;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const resp = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    credentials: "omit",
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    try {
      const data = (await resp.json()) as { error?: string; message?: string };
      message = data.error || data.message || message;
    } catch {
      // Fall back to HTTP status string when error body is empty or non-JSON.
    }
    throw new DashboardApiError(resp.status, message);
  }

  if (resp.status === 204 || resp.headers.get("content-length") === "0") {
    return undefined as T;
  }
  const text = await resp.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

/** Checks whether a login/email-confirm response demands TOTP/recovery MFA verification. */
export function isMfaChallengeOutcome(
  outcome: LoginOutcome,
): outcome is Extract<LoginOutcome, { challenge_token: string }> {
  return (
    "challenge_token" in outcome
    && typeof outcome.challenge_token === "string"
    && outcome.challenge_token.length > 0
    && (outcome.status === "mfa_required" || outcome.mfa_required === true)
  );
}

/** Normalizes user-entered 8-character RFC 8628 device codes into canonical XXXX-XXXX form. */
export function normalizeUserCodeInput(raw: string): string {
  const cleaned = raw.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
  return cleaned.length > 4 ? `${cleaned.slice(0, 4)}-${cleaned.slice(4)}` : cleaned;
}

/** Formats canonical MagicDNS hostname used by OpenSSH ProxyCommand & aixnn-cli ssh. */
export function deviceMagicDnsHost(deviceId: string): string {
  const trimmed = deviceId.trim();
  return trimmed ? `${trimmed}.aixnn.com` : "";
}

/** Filters devices across search query and Tailscale-style lifecycle/online tabs. */
export function filterDevices(
  devices: OwnedDevice[],
  query: string,
  statusFilter: DeviceStatusFilter,
): OwnedDevice[] {
  const needle = query.trim().toLowerCase();
  return devices.filter(device => {
    const lifecycle = device.status.toLowerCase();
    if (statusFilter === "online" && (!device.online || lifecycle !== "active")) {
      return false;
    }
    if (statusFilter === "offline" && (device.online || lifecycle !== "active")) {
      return false;
    }
    if (statusFilter === "isolated" && lifecycle !== "isolated") {
      return false;
    }
    if (statusFilter === "retired" && lifecycle !== "retired" && lifecycle !== "unclaimed") {
      return false;
    }
    if (!needle) {
      return true;
    }
    return (
      device.display_name.toLowerCase().includes(needle)
      || device.id.toLowerCase().includes(needle)
      || device.form_factor.toLowerCase().includes(needle)
      || device.status.toLowerCase().includes(needle)
    );
  });
}

/** Aggregates machine & Virtual LAN counters for the Dashboard summary bar. */
export function summarizeDevices(
  devices: OwnedDevice[],
  lans: VirtualLan[],
): { total: number; online: number; ready: number; activeLans: number } {
  const total = devices.length;
  let online = 0;
  let ready = 0;
  for (const d of devices) {
    if (d.online && d.status === "active") online += 1;
    if (d.receiver_readiness === "ready" && d.status === "active") ready += 1;
  }
  const activeLans = lans.filter(lan => lan.membership_status === "accepted").length;
  return { total, online, ready, activeLans };
}

/** Formats an ISO timestamp into compact relative phrasing for dense device tables. */
export function formatRelativeTime(
  iso: string | null,
  locale: DashboardLocale,
  nowMs: number = Date.now(),
): string {
  if (!iso) {
    return locale === "zh-CN" ? "从未上线" : "Never seen";
  }
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) {
    return iso;
  }
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) {
    return locale === "zh-CN" ? "刚刚" : "Just now";
  }
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) {
    return locale === "zh-CN" ? `${diffMin} 分钟前` : `${diffMin}m ago`;
  }
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) {
    return locale === "zh-CN" ? `${diffHr} 小时前` : `${diffHr}h ago`;
  }
  const diffDays = Math.floor(diffHr / 24);
  return locale === "zh-CN" ? `${diffDays} 天前` : `${diffDays}d ago`;
}
