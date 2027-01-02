import type { ComponentType } from "react";
import { getEffectiveLanguage, tr } from "./i18n";
import {
  HardDrive,
  Monitor,
  Settings,
  Sparkles,
  type LucideProps,
} from "lucide-react";

export type Role = "Guest" | "Member" | "Administrator";
// Match the serde `snake_case` representation accepted by the Tauri boundary.
// Keeping this as a narrow union prevents callers from supplying arbitrary
// capability identifiers to the grant issuer.
export type Capability =
  | "view_status"
  | "request_session"
  | "ssh_bootstrap"
  | "remote_control"
  | "file_transfer"
  | "terminal"
  | "ssh_terminal"
  | "sftp_read"
  | "sftp_write"
  | "port_forward"
  | "network_proxy"
  | "usb_view"
  | "usb_control"
  | "usb_debug_execute"
  | "screen_share"
  | "desktop_control"
  | "clipboard_read"
  | "clipboard_write"
  | "ai_mcp_generate"
  | "ssh_key_manage";
export type DeviceStatus =
  | "Unclaimed"
  | "Active"
  | "Isolated"
  | "Suspended"
  | "Retired"
  | "Revoked";
export type Account = { id: string; display_name: string; role: Role };
export type Grant = {
  id: string;
  issuer: string;
  subject: string;
  device: string;
  capabilities: Capability[];
  requires_local_confirmation: boolean;
  starts_at: string | null;
  expires_at: string | null;
  max_uses: number | null;
  uses: number;
  revoked: boolean;
};
export type ConnectionMethods = { security_code: boolean; password: boolean; invitation: boolean };
export type Snapshot = {
  connection_methods?: ConnectionMethods;
  device_id: string;
  receive_enabled: boolean;
  unattended_access_enabled: boolean;
  connection_mode: string;
  audit_events: number;
  device_status: DeviceStatus;
};
export type Audit = {
  at: string;
  occurred_at?: string;
  kind: string;
  detail: unknown;
};
export type AuditExport = {
  exported_at: string;
  integrity_verified: boolean;
  records: Audit[];
};
export type SshPreview = {
  profile_id: string;
  alias: string;
  action: string;
  managed_block: string;
};
export type Page = "home" | "devices" | "ai" | "settings";
export type Modal =
  | "account"
  | "grant"
  | "profiles"
  | "audit"
  | "control-plane"
  | "user-account"
  | "account-security"
  | "account-mfa"
  | "password-setup"
  | "endpoint"
  | "quick-network-config"
  | "node-directory"
  | "updates"
  | "debug"
  | null;
export type ControlPlaneConfig = {
  local_owner_mismatch?: boolean;
  base_url: string;
  authenticated: boolean;
  account_id: string | null;
  email?: string | null;
  expires_at?: string | null;
  token_storage: string;
};
export type AccountProfile = {
  account_id: string;
  email: string;
  password_configured: boolean;
  has_primary_device?: boolean;
  expires_at: string;
  offline?: boolean;
};
export type NodeEntry = {
  id: string;
  origin: string;
  display_name: string;
  environment: string;
  region: string;
  source: "official" | "custom" | "unverified";
  public_key_pin: string | null;
  expires_at: string | null;
};
export type RemoteGrant = {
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
export type RemoteTemporaryAccess = {
  id: string;
  device_id: string;
  kind: "password" | "one_time_code" | "security_code" | "invitation";
  purpose: string;
  capabilities: string[];
  expires_at: string;
  until_revoked?: boolean;
  max_uses: number;
  uses: number;
  revoked_at: string | null;
  created_at: string;
};
export type TemporaryAccessCreated = {
  access: RemoteTemporaryAccess;
  credential: string;
};
export type RemoteContact = {
  account_id: string;
  contact_account_id: string;
  note: string;
  group_name: string;
  created_at: string;
};
export type RemoteInvitation = {
  id: string;
  inviter_account_id: string;
  invitee_account_id: string;
  status: string;
  expires_at: string;
  accepted_at: string | null;
  created_at: string;
};
export type RemoteSessionGrant = {
  id: string;
  expires_at: string;
  state: "issued" | "consumed" | "failed";
};
export type DirectEndpointReadinessState = {
  state: "ready" | "confirmation_required" | "stale" | "unavailable";
};
export type RemoteCtunSession = {
  id: string;
  state: "direct_pinned" | "turn_quic" | "opaque_quic_relay" | "opaque_quic_relay_udp" | "opaque_quic_relay_wss";
  path_attempts: Array<{
    transport: "direct_pinned" | "turn_quic" | "opaque_quic_relay" | "opaque_quic_relay_udp" | "opaque_quic_relay_wss";
    candidate_index: number | null;
    outcome: "connected" | "nominated" | "failed" | "invalid_client";
  }>;
};
export type RemoteDesktopFrame = {
  jpeg_base64?: string;
  sequence: number;
  captured_at_micros: number;
  width: number;
  height: number;
  stride: number;
  pixel_format: number;
  pixels: number[];
};
export type RemoteDisplayDescriptor = {
  index: number;
  width: number;
  height: number;
  origin_x: number;
  origin_y: number;
  input_width: number;
  input_height: number;
  primary: boolean;
};
export type DesktopInputEvent =
  | { pointer_move: { sequence: number; x: number; y: number } }
  | {
      pointer_button: {
        sequence: number;
        button: "primary" | "secondary" | "middle";
        down: boolean;
      };
    }
  | { scroll: { sequence: number; horizontal: number; vertical: number } }
  | { key: { sequence: number; key_code: number; down: boolean } };
export type RemoteTerminalAction =
  "system_info" | "current_directory" | "current_identity";
export type RemoteTerminalRequestAction =
  | RemoteTerminalAction
  | { command: string };
export type RemoteTerminalResult = {
  operation_id: string;
  status: "completed" | "cancelled" | "timed_out" | "failed";
  output: string;
  message: string;
};
export type SftpOperation = "list" | "read" | "write";
export type SftpResult = {
  operation_id: string;
  status:
    | "running"
    | "completed"
    | "cancelled"
    | "timed_out"
    | "failed"
    | "unavailable"
    | "backpressured";
  entries: string[];
  bytes: number[] | null;
  bytes_transferred: number;
  total_bytes: number | null;
  resumable: boolean;
  resumed_from: number;
  message: string;
};
export type RemotePortForward = {
  id: string;
  local_port: number;
  state: "listening_loopback_once";
};
export type RemoteNetworkProxy = {
  id: string;
  local_port: number;
  username: string;
  password: string;
  address: string;
  mode: "loopback" | "lan";
};
export type SystemProxyStatus = { supported: boolean; enabled: boolean; detail: string | null };
export type TurnCredentialState = {
  id: string;
  expires_at: string;
  state: "native_turn_ready";
};
export const remoteSessionCapabilities = [
  "device.connect",
  "ssh.terminal",
  "sftp.read",
  "sftp.write",
  "port.forward",
  "network.proxy",
  "usb.control",
  "screen.share",
  "desktop.control",
  "clipboard.read",
  "clipboard.write",
] as const;
export function remoteSessionCapabilityLabel(value: string) {
  if (value === "usb.control") return tr("远程 USB（Linux 驱动及本机批准）", "Remote USB (Linux driver and target approval)");
  return value;
}
export type RemoteSessionCapability =
  (typeof remoteSessionCapabilities)[number];
export type RemoteCtunCapability = RemoteSessionCapability | "device.connect";
export function isRemoteSessionCapability(
  value: string,
): value is RemoteSessionCapability {
  return remoteSessionCapabilities.includes(value as RemoteSessionCapability);
}
export type RemoteCtunWorkspace = {
  source_grant_id?: string;
  source_device_id?: string;
  session: RemoteSessionGrant | null;
  capability: RemoteCtunCapability | null;
  direct_ctun: RemoteCtunSession | null;
  terminal_result: RemoteTerminalResult | null;
  sftp_result: SftpResult | null;
  forward: RemotePortForward | null;
  network_proxy?: RemoteNetworkProxy | null;
};
export const emptyRemoteCtunWorkspace = (): RemoteCtunWorkspace => ({
  session: null,
  capability: null,
  direct_ctun: null,
  terminal_result: null,
  sftp_result: null,
  forward: null,
});
export type ConnectionPermissions = { collaboration: boolean; voice: boolean; camera: boolean; microphone: boolean; mirror: boolean; audio: boolean; screenshot: boolean; mouse: boolean; keyboard: boolean; desktop: boolean; clipboard: boolean; files: boolean; ssh: boolean; network: boolean; forward: boolean; usb: boolean; ai_share: boolean; aix_control: boolean };
export type RemoteAixControlStatus = {
  enabled: boolean;
  installed: boolean;
  version?: string | null;
  update_domain: string;
};
export type AixControlStatus = {
  enabled: boolean;
  installed: boolean;
  downloading: boolean;
  binaryPath?: string | null;
  source?: string | null;
  version?: string | null;
  updateDomain: string;
  mode: string;
  defaultMode: string;
  supportedModes: string[];
  sidecarRunning: boolean;
  mcpHttpRunning: boolean;
  mcpHttpEndpoint?: string | null;
  mcpHttpToken?: string | null;
  lastError?: string | null;
};
export type AixControlUpdateCheck = {
  update_domain: string;
  manifest_url: string;
  current_version: string;
  latest_version: string;
  update_available: boolean;
  platform_key: string;
  target_url?: string | null;
  sha256?: string | null;
  notes?: string | null;
  published_at?: string | null;
};
export type AixControlUpdateResult = {
  update: {
    updated: boolean;
    update_domain: string;
    previous_version: string;
    new_version: string;
    sha256_verified: boolean;
  };
  status: AixControlStatus;
};
export type AixControlRemoteMcpBridgeHandle = {
  id: string;
  ctunId: string;
  deviceId: string;
  listenAddr: string;
  localPort: number;
  mcpUrl: string;
  bearerToken: string;
  mcpClientConfigJson: string;
};
export type AixControlFleetTarget = {
  ctun_id: string;
  device_id: string;
  device_name?: string | null;
};
export type AixControlFleetNodeResult = {
  ctunId: string;
  deviceId: string;
  deviceName?: string | null;
  ok: boolean;
  elapsedMs: number;
  payload?: unknown;
  error?: string | null;
};
export type AixControlFleetBroadcastReport = {
  toolName: string;
  total: number;
  succeeded: number;
  failed: number;
  totalElapsedMs: number;
  results: AixControlFleetNodeResult[];
};
export type LinuxVideoHealth = {
  status: "checking" | "runtime" | "incompatible" | "plugins" | "permission" | "no_device" | "no_encoder" | "detected" | "start_failed" | "unknown";
  family: "deb" | "fedora" | "arch" | "other";
  elements: number;
  gpu: "unknown" | "absent" | "accessible" | "denied";
};
export type DeviceConnectionInfo = {
  linux_video?: LinuxVideoHealth;
  alias?: string;
  addresses?: Array<{ interface: string; ip: string; scope: string }>;
  public_ips?: string[];
  name: string;
  os: string;
  architecture: string;
  permissions: ConnectionPermissions;
  screen_capture_available?: boolean;
  desktop_input_available?: boolean;
  form_factor?: string | null;
  headless?: boolean;
  aix_control?: RemoteAixControlStatus;
};
export type ActiveConnectionStatus = {
  session_id: string;
  requester: string | null;
  capability: string;
  requested_tool?: string | null;
  expires_at: string;
  connection_permissions: ConnectionPermissions | null;
};
export type DirectOfferStatus = {
  active_connections?: ActiveConnectionStatus[];
  connection_permissions: ConnectionPermissions | null;
  pending_requester: string | null;
  active_requester: string | null;
  running: boolean;
  ready: boolean;
  active_direct_session: string | null;
  pending_direct_session: string | null;
  pending_capability: string | null;
  pending_requested_tool?: string | null;
  pending_one_time_invitation?: boolean;
  pending_remember_device_id?: string | null;
  pending_remember_device_name?: string | null;
  pending_expires_at: string | null;
  capability: string | null;
  expires_at: string | null;
  transport: string;
  desktop_consent: boolean;
  clipboard_consent: boolean;
};
// Browser-safe presentation contract. Native candidates and certificates must remain Rust-only.
export type LocalEndpointStatus = {
  running: boolean;
  state: "listening" | "expired" | "stopped";
  expires_at: string | null;
  reachability: string;
  cleanup_pending: boolean;
  candidate_count: number;
};
// `enabled` tracks per-row host availability so destinations can be toggled without removal.
export type PortForwardDestination = { label: string; address: string; enabled?: boolean };
export type DirectNetworkPolicy = { networks: string[] };
export type RemoteDevice = {
  id: string;
  form_factor?: string | null;
  platform?: string | null;
  // Advisory presence; absent/null means unknown with older control planes.
  online?: boolean | null;
  connection_ready?: boolean | null;
  display_name: string;
  status: string;
  last_seen_at: string | null;
  claimed_at: string | null;
};

/**
 * Returns true when a device runs in a CLI or headless (windowless) environment,
 * where remote desktop, view-only, mirror, and extended-display tools do not apply.
 */
export function isHeadlessFormFactor(formFactor?: string | null): boolean {
  const normalized = (formFactor ?? "").trim().toLowerCase();
  return Boolean(normalized) && (normalized.includes("headless") || normalized.includes("cli"));
}
// Browser-safe LAN discovery metadata. Native candidate addresses and
// certificate fingerprints never cross the Tauri boundary.
export type LanPeer = {
  device_id: string;
  display_name: string;
  platform: string;
  candidate_count: number;
};
// Metadata-only audit DTO returned by the authenticated control plane. It must
// never contain credentials, session artifacts, or business payload data.
export type RemoteAuditEvent = {
  id: string;
  actor_account_id: string | null;
  device_id: string | null;
  kind: string;
  detail: unknown;
  occurred_at: string;
};
export type DebugAction = "device_state" | "product_model" | "android_version";
export type DebugTarget = { handle: string; label: string };
export type DebugInventory = {
  operation_id: string;
  status: string;
  targets: DebugTarget[];
  message: string;
};
export type DebugResult = {
  operation_id: string;
  action: DebugAction;
  status: string;
  output: string;
  message: string;
};
// Read-only platform preflight. It reports capability/permission state only and
// never opens a desktop capture, input, or media transport path.
export type DesktopPrivacyStatus = {
  platform: string;
  screen_capture: "granted" | "denied" | "unsupported";
  accessibility_input: "granted" | "denied" | "unsupported";
  screenshot_probe: "granted" | "denied" | "unsupported";
  detail: string;
};

// Full persisted capability vocabulary. Historical grants remain displayable
// even when their producer/consumer path is no longer offered by the UI.
function capabilityOption(id: Capability, zh: string, en: string) {
  return { id, get label() { return tr(zh, en); } };
}
export const capabilities: { id: Capability; label: string }[] = [
  capabilityOption("view_status", "查看状态", "View status"),
  capabilityOption("request_session", "请求会话", "Request session"),
  capabilityOption("ssh_bootstrap", "SSH 引导（需要特权确认）", "SSH Bootstrap (privileged confirmation)"),
  capabilityOption("remote_control", "远程控制", "Remote control"),
  capabilityOption("file_transfer", "文件传输", "File transfer"),
  capabilityOption("terminal", "终端", "Terminal"),
  capabilityOption("ssh_terminal", "SSH 终端", "SSH terminal"),
  capabilityOption("sftp_read", "SFTP 读取", "SFTP read"),
  capabilityOption("sftp_write", "SFTP 写入", "SFTP write"),
  capabilityOption("port_forward", "端口转发", "Port forward"),
  capabilityOption("network_proxy", "临时网络代理", "Temporary network proxy"),
  capabilityOption("usb_view", "USB 查看", "USB view"),
  capabilityOption("usb_control", "USB 控制", "USB control"),
  capabilityOption("usb_debug_execute", "受控调试", "Controlled debug"),
  capabilityOption("screen_share", "屏幕共享", "Screen share"),
  capabilityOption("desktop_control", "桌面控制", "Desktop control"),
  capabilityOption("clipboard_read", "剪贴板读取", "Clipboard read"),
  capabilityOption("clipboard_write", "剪贴板写入", "Clipboard write"),
  capabilityOption("ai_mcp_generate", "MCP 配置", "MCP config"),
  capabilityOption("ssh_key_manage", "SSH 密钥管理", "SSH key management"),
];

// Only scopes with a complete local issuance-and-consumption path can be
// created from the desktop. Other values above remain readable for legacy data.
export const grantableCapabilities: { id: Capability; label: string }[] = [
  capabilityOption("ssh_bootstrap", "SSH 引导（需要特权确认）", "SSH Bootstrap (privileged confirmation)"),
  capabilityOption("usb_debug_execute", "受控调试", "Controlled debug"),
];
const nav: { id: Page; label: string; icon: typeof Monitor }[] = [
  { id: "home", get label() { return tr("主页", "Home"); }, icon: Monitor },
  { id: "devices", get label() { return tr("设备", "Devices"); }, icon: HardDrive },
  { id: "ai", get label() { return tr("AI 专区", "AI Zone"); }, icon: Sparkles },
  { id: "settings", get label() { return tr("设置", "Settings"); }, icon: Settings },
];

export type NavItem = {
  id: Page;
  label: string;
  icon: ComponentType<LucideProps>;
};
export const navItems: NavItem[] = nav;

export function capabilityLabel(value: Capability) {
  return capabilities.find((c) => c.id === value)?.label ?? value;
}
export function shortId(value: string) {
  return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-5)}` : value;
}
export function formatDate(value: string) {
  return new Date(value).toLocaleString(getEffectiveLanguage() === "zh" ? "zh-CN" : "en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
export function isPrivateOrLoopbackHost(value: string) {
  if (value === "localhost" || value === "::1") return true;
  if (/^(fc|fd|fe80):/i.test(value)) return true;
  const parts = value.split(".").map((part) => Number(part));
  if (
    parts.length !== 4 ||
    parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
  )
    return false;
  return (
    parts[0] === 127 ||
    parts[0] === 10 ||
    (parts[0] === 192 && parts[1] === 168) ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 169 && parts[1] === 254)
  );
}

export type CreateDeviceSshTokenRequest = {
  never_expires: boolean;
  label: string;
  allowed_username: string | null;
  expires_in_seconds: number;
  allow_native_ssh: boolean;
  allow_web_ssh: boolean;
};

export type DeviceSshTokenSummary = {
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

/** 账号维度 MagicDNS 令牌汇总（附带所属设备名与在线状态），供设备页独立 MagicDNS 标签页使用。 */
export type AccountDeviceSshTokenSummary = DeviceSshTokenSummary & {
  device_name: string;
  device_online: boolean;
  platform: string | null;
  form_factor: string | null;
};

export type DeviceSshTokenCreated = {
  token_info: DeviceSshTokenSummary;
  token: string;
  magic_dns_host: string;
  ssh_command: string;
  direct_ssh_command?: string;
  direct_ssh_host?: string;
  direct_ssh_port?: number;
  client_ssh_command?: string;
  web_url: string;
};

export type QuotaResetPeriod = "daily" | "cumulative";

export type DetectedLocalAccount = {
  tool_id: string;
  label: string;
  email: string | null;
  account_id: string | null;
  plan_type: string | null;
  source_hint: string;
  fingerprint: string;
  auth_kind: string;
  expires_at: number | null;
  can_refresh: boolean;
};

export type ImportedAccountSummary = {
  id: string;
  tool_id: string;
  label: string;
  email: string | null;
  account_id: string | null;
  plan_type: string | null;
  auth_kind: string;
  fingerprint: string;
  token_preview: string;
  expires_at: number | null;
  can_refresh: boolean;
  imported_at: string;
  last_checked_at: string | null;
  last_status: string | null;
  active: boolean;
};

export type DeviceToolQuotaPolicy = {
  device_id: string;
  device_name: string;
  whitelisted: boolean;
  token_limit: number | null;
  reset_period: QuotaResetPeriod;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  last_reset_day: string;
  last_used_at: string | null;
  connected: boolean;
  active_streams: number;
};

export type ScopedProxyTokenSummary = {
  id: string;
  tool_id: string;
  device_id: string;
  device_name: string;
  label: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
};

export type ScopedProxyTokenCreated = {
  summary: ScopedProxyTokenSummary;
  token: string;
};

export type InstalledAiTool = {
  id: string;
  name_zh: string;
  name_en: string;
  installed: boolean;
  version: string | null;
  executable_path: string | null;
  config_dir: string | null;
  enabled: boolean;
  protocols: string[];
  detected_login: DetectedLocalAccount | null;
  imported_accounts: ImportedAccountSummary[];
  devices: DeviceToolQuotaPolicy[];
  scoped_tokens: ScopedProxyTokenSummary[];
  total_tokens_forwarded: number;
  whitelisted_count: number;
  active_device_count: number;
};

export type CliProxyCoreStatus = {
  installed: boolean;
  running: boolean;
  version: string | null;
  latest_version: string | null;
  update_available: boolean;
  listen_addr: string | null;
  binary_path: string | null;
  last_error: string | null;
};

export type GlobalProxyTokenItem = {
  id: string;
  device_id: string;
  label: string;
  token: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  total_tokens: number;
  enabled_tools: string[];
};

export type AiShareStateSnapshot = {
  global_enabled: boolean;
  gateway_addr: string | null;
  gateway_port: number | null;
  default_token_limit: number;
  total_tokens_forwarded: number;
  orca_magic_token: string | null;
  global_tokens: GlobalProxyTokenItem[];
  lan_ips: string[];
  public_ips: string[];
  tools: InstalledAiTool[];
  core_status: CliProxyCoreStatus;
};

export type RemoteAllowedTool = {
  id: string;
  name_zh: string;
  name_en: string;
  protocols: string[];
  token_limit: number | null;
  used_tokens: number;
  remaining_tokens: number | null;
  reset_period: QuotaResetPeriod;
};

export type RemoteAiCatalog = {
  gateway_label: string;
  orca_ws_label: string | null;
  gateway_token: string;
  host_device_id: string;
  allowed_tools: RemoteAllowedTool[];
};

export type RemoteAiProxyHandle = {
  id: string;
  ctun_id: string;
  device_id: string;
  listen_addr: string;
  local_port: number;
  openai_base_url: string;
  anthropic_base_url: string;
  gemini_base_url: string;
  orca_ws_url: string | null;
  allowed_tools: RemoteAllowedTool[];
};

export type AccountTestResult = {
  ok: boolean;
  status: string;
  detail: string;
};
